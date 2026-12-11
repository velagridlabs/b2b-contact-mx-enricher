import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { Actor, log } from 'apify';
import { crawlDomain, buildFailureRecord } from './crawler.js';
import { createDnsCache } from './dns_auth.js';
import { createTagContainerCache } from './tech_stack.js';
import { applyBillingGate } from './quality.js';
import { normalizeTargetDomain } from './ssrf.js';
import { resolveConcurrency, runMemoryMbytes } from './memory.js';
import {
    chargeIdempotencyKey,
    createRunControl,
    createSerialPersister,
    registerShutdownHandlers,
    scheduleTimeoutGuard,
} from './run_state.js';

export const CHARGE_EVENT_NAME = 'domain-enriched';

/**
 * Push one record, retrying transient platform errors (e.g. API timeouts) so a billed row is
 * never silently lost. Throws the last error after `attempts` tries.
 */
export async function pushWithRetry(pushDataFn, record, { attempts = 3, baseDelayMs = 1000 } = {}) {
    let lastErr;
    for (let i = 1; i <= attempts; i += 1) {
        try {
            return await pushDataFn(record);
        } catch (err) {
            lastErr = err;
            if (i < attempts) {
                log.warning(`pushData failed (attempt ${i}/${attempts}): ${err?.message || err}; retrying.`);
                await new Promise((r) => { setTimeout(r, baseDelayMs * i); });
            }
        }
    }
    throw lastErr;
}

/**
 * Clamp an integer input value to [min, max] with a fallback default.
 * @param {unknown} val
 * @param {number} min
 * @param {number} max
 * @param {number} fallback
 */
function clampInt(val, min, max, fallback) {
    const n = Number(val);
    if (!Number.isFinite(n)) return fallback;
    return Math.max(min, Math.min(max, Math.round(n)));
}

// Bulk `domainsText` bounds: hostile or accidental megabyte pastes must not cause unbounded work
export const MAX_DOMAINS_TEXT_CHARS = 500_000;
/** Default parallel domains: runs cleanly at the default 1024 MB; lowered on smaller runs (see memory.js). */
export const DEFAULT_MAX_CONCURRENCY = 10;
export const MAX_DOMAINS_TEXT_TOKENS = 20_000;
export const MAX_DOMAINS_TEXT_DOMAINS = 10_000;
const MAX_TOKEN_LENGTH = 2_048;
const MAX_REPORTED_REJECTIONS = 50;

const LEADING_WRAPPERS = new Set(['"', "'", '`', '<', '(', '[', '{']);
const TRAILING_WRAPPERS = new Set(['"', "'", '`', '>', ')', ']', '}', '.', ':', '!', '?']);

/**
 * Strip wrapping quotes/brackets and trailing sentence punctuation from a pasted list entry
 * (index scan, so cost is linear in the token length).
 * @param {string} piece
 */
function trimListPunctuation(piece) {
    let start = 0;
    let end = piece.length;
    while (start < end && LEADING_WRAPPERS.has(piece[start])) start += 1;
    while (end > start && TRAILING_WRAPPERS.has(piece[end - 1])) end -= 1;
    return piece.slice(start, end);
}

const HOST_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const HOST_TLD_RE = /^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/;

/**
 * Strict RFC 1123 hostname syntax (labels, no empty labels, alphabetic or punycode TLD).
 * @param {string} host lowercase canonical host from the URL parser
 */
function isValidHostnameSyntax(host) {
    if (host.length > 253) return false;
    const labels = host.split('.');
    if (labels.length < 2) return false;
    return labels.every((l) => HOST_LABEL_RE.test(l)) && HOST_TLD_RE.test(labels[labels.length - 1]);
}

/**
 * Parse the bulk `domainsText` input: domains or URLs separated by newlines, commas, semicolons
 * or any whitespace. Every entry is normalized with the same strict SSRF-safe validator the crawler
 * uses (private / loopback / link-local / metadata IPs, internal hostnames, credentialed URLs,
 * non-http(s) schemes and malformed values are rejected), then deduplicated case-insensitively by
 * canonical domain while preserving first-seen order. Rejected entries are never enriched or billed.
 *
 * @param {unknown} rawText
 * @returns {{
 *   domains: string[],
 *   rejected: Array<{ entry: string, reason: string }>,
 *   rejectedCount: number,
 *   duplicatesRemoved: number,
 *   truncated: boolean,
 * }}
 */
export function parseDomainsText(rawText) {
    const result = {
        domains: [], rejected: [], rejectedCount: 0, duplicatesRemoved: 0, truncated: false,
    };
    if (typeof rawText !== 'string' || rawText.length === 0) return result;

    let text = rawText;
    if (text.length > MAX_DOMAINS_TEXT_CHARS) {
        text = text.slice(0, MAX_DOMAINS_TEXT_CHARS);
        result.truncated = true;
    }

    const reject = (entry, reason) => {
        result.rejectedCount += 1;
        if (result.rejected.length < MAX_REPORTED_REJECTIONS) {
            result.rejected.push({ entry: entry.slice(0, 120), reason });
        }
    };

    const seen = new Set();
    let tokenCount = 0;
    // A linear split (no backtracking regex over the whole text)
    for (const piece of text.split(/[\s,;]+/)) {
        // Strip wrapping quotes/brackets and trailing sentence punctuation from pasted lists
        if (!piece) continue;
        if (piece.length > MAX_TOKEN_LENGTH) {
            // Rejected before any per-character cleanup, so hostile megabyte tokens stay linear
            tokenCount += 1;
            reject(piece, 'ENTRY_TOO_LONG');
            continue;
        }
        const token = trimListPunctuation(piece);
        if (!token) continue;

        if (++tokenCount > MAX_DOMAINS_TEXT_TOKENS) {
            result.truncated = true;
            break;
        }
        let canonical;
        try {
            canonical = normalizeTargetDomain(token).domain;
        } catch (err) {
            reject(token, err?.code ?? 'INVALID_DOMAIN');
            continue;
        }
        if (!isValidHostnameSyntax(canonical)) {
            reject(token, 'INVALID_HOST');
            continue;
        }

        if (seen.has(canonical)) {
            result.duplicatesRemoved += 1;
            continue;
        }
        if (result.domains.length >= MAX_DOMAINS_TEXT_DOMAINS) {
            result.truncated = true;
            break;
        }
        seen.add(canonical);
        result.domains.push(token);
    }

    return result;
}

/**
 * Parse and sanitize Actor input into validated runtime options.
 * `domains[]` entries come first (unchanged behavior), followed by validated `domainsText` entries;
 * the pipeline then deduplicates the combined list by canonical domain.
 * @param {Record<string, any> | null | undefined} rawInput
 */
export function parseActorInput(rawInput) {
    const input = rawInput && typeof rawInput === 'object' ? rawInput : {};
    const rawDomains = Array.isArray(input.domains) ? input.domains : [];
    const domainsText = parseDomainsText(input.domainsText);

    return {
        domains: [
            ...rawDomains
                .filter((d) => typeof d === 'string')
                .map((d) => d.trim())
                .filter((d) => d.length > 0),
            ...domainsText.domains,
        ],
        domainsText: {
            accepted: domainsText.domains.length,
            rejectedCount: domainsText.rejectedCount,
            rejected: domainsText.rejected,
            duplicatesRemoved: domainsText.duplicatesRemoved,
            truncated: domainsText.truncated,
        },
        maxPagesPerDomain: clampInt(input.maxPagesPerDomain, 1, 8, 5),
        verifyDnsAuth: input.verifyDnsAuth !== false,
        detectTechStack: input.detectTechStack !== false,
        checkAiReadiness: input.checkAiReadiness !== false,
        maxConcurrency: clampInt(input.maxConcurrency, 1, 20, DEFAULT_MAX_CONCURRENCY),
        requestTimeoutMs: clampInt(input.requestTimeoutMs, 3_000, 30_000, 12_000),
    };
}

/**
 * Canonical identity of an input, used for deduplication and for resuming restarted runs.
 * @param {string} raw
 */
export function inputKey(raw) {
    try {
        return `domain:${normalizeTargetDomain(raw).domain}`;
    } catch {
        return `raw:${raw.toLowerCase()}`;
    }
}

/**
 * Deduplicate domain inputs by canonical domain while preserving invalid/blocked inputs
 * once each so the user gets transparent failure diagnostics without ever being charged.
 * @param {string[]} domains
 * @returns {{ items: string[], duplicateCount: number }}
 */
export function deduplicateInputs(domains) {
    const seenKeys = new Set();
    const items = [];
    let duplicateCount = 0;

    for (const raw of domains) {
        const key = inputKey(raw);

        if (seenKeys.has(key)) {
            duplicateCount += 1;
            continue;
        }
        seenKeys.add(key);
        items.push(raw);
    }

    return { items, duplicateCount };
}

export const STATE_KEY = 'PROCESSED_DOMAINS';
export const SUMMARY_KEY = 'RUN_SUMMARY';

/**
 * Normalize a persisted PROCESSED_DOMAINS record (or nothing) into the cumulative ledger shape.
 * `done[inputKey]` is one of:
 * - `'enriched'`: row delivered and charge recorded (never charged or delivered again);
 * - `'failed'`: free failure row delivered;
 * - `'delivering'`: about to push the row (on resume, the dataset tells whether it landed);
 * - `'delivered'`: row delivered, charge not confirmed (settled on resume with the same
 *   idempotency key, which the platform deduplicates within the run);
 * - `true`: finished in a version that did not record the outcome.
 * @param {any} raw
 */
export function normalizeState(raw) {
    const state = raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : {};
    if (!state.done || typeof state.done !== 'object') state.done = {};
    for (const field of ['enriched', 'failed', 'charged', 'segments']) {
        if (!Number.isFinite(state[field])) state[field] = 0;
    }
    if (!state.notBilled || typeof state.notBilled !== 'object' || Array.isArray(state.notBilled)) state.notBilled = {};
    return state;
}

/**
 * Cumulative run summary (RUN_SUMMARY). Built from the persisted ledger, so a resurrected or
 * migrated run reports totals for the whole run, not only its last segment.
 */
export function buildRunSummary({
    input,
    state,
    stats = {},
    status,
    startedAt,
    now = Date.now,
    platformChargedEventCount = null,
    concurrency = null,
}) {
    const { items: uniqueInputs, duplicateCount } = deduplicateInputs(input.domains);
    let processed = 0;
    let awaitingChargeConfirmation = 0;
    for (const raw of uniqueInputs) {
        const value = state.done[inputKey(raw)];
        if (value === undefined) continue;
        processed += 1;
        if (value === 'delivered') awaitingChargeConfirmation += 1;
    }
    const remainingDomains = uniqueInputs.length - processed;
    return {
        status,
        totalInputDomains: input.domains.length,
        uniqueDomains: uniqueInputs.length,
        duplicatesRemoved: duplicateCount,
        processedDomains: processed,
        remainingDomains,
        enrichedCount: state.enriched,
        failedCount: state.failed,
        // Free rows by status: failed, blocked_challenge, parked_domain, placeholder_page, no_contact_data
        notBilledByStatus: { ...(state.notBilled ?? {}) },
        chargedCount: state.charged,
        platformChargedEventCount,
        awaitingChargeConfirmation,
        skippedDueToBudget: stats.chargeLimitReached ? remainingDomains : 0,
        chargeLimitReached: stats.chargeLimitReached ?? false,
        interruptedInThisSegment: stats.interrupted ?? 0,
        runSegments: state.segments,
        durationMs: now() - startedAt,
        updatedAt: new Date(now()).toISOString(),
        finishedAt: status === 'running' ? null : new Date(now()).toISOString(),
        ...(concurrency ? { concurrency: { ...concurrency } } : {}),
        ...(input.domainsText ? { domainsText: input.domainsText } : {}),
    };
}

/**
 * Execute bounded-concurrency enrichment with strict Pay-per-Event billing semantics:
 * - Charges `domain-enriched` (count: 1) ONLY after a domain is successfully enriched and its row
 *   delivered, with a deterministic per-run, per-domain idempotency key.
 * - Never charges for invalid, SSRF-blocked, DNS-failed, or unreachable domains.
 * - Respects `eventChargeLimitReached` and stops processing when the budget is reached. The budget
 *   check reserves a unit synchronously and the reservation is handed to `chargeFn` without an
 *   `await` in between, so concurrent workers cannot both spend the last unit.
 * - Crash-safe ledger in `state`, persisted (`persist`) right after every billing step:
 *     persist `delivering` -> push row (with retries) -> charge -> persist `enriched`.
 *   A run killed at any point is resumed without charging or re-delivering any domain it already
 *   billed: rows that landed are found with `findDeliveredRows` and only settled (charged with the
 *   same idempotency key, deduplicated by the platform within the run), never pushed twice.
 *
 * @param {{
 *   input: ReturnType<typeof parseActorInput>,
 *   enrichFn?: typeof crawlDomain,
 *   chargeFn?: (opts: { eventName: string, count: number, idempotencyKey?: string }) => Promise<{ eventChargeLimitReached: boolean, chargedCount: number }>,
 *   pushDataFn?: (item: any) => Promise<void>,
 *   isPayPerEvent?: boolean,
 *   getRemainingChargeable?: () => number,
 *   state?: Record<string, any>,
 *   persist?: () => Promise<void>,
 *   findDeliveredRows?: ((keys: Set<string>) => Promise<Map<string, string>>) | null,
 *   idempotencyKey?: (key: string) => string,
 *   control?: ReturnType<typeof createRunControl>,
 *   stats?: Record<string, any>,
 * }} deps
 */
export async function runEnrichmentPipeline({
    input,
    enrichFn = crawlDomain,
    chargeFn = (opts) => Actor.charge(opts),
    pushDataFn = (item) => Actor.pushData(item),
    isPayPerEvent = false,
    getRemainingChargeable = () => Infinity,
    state = {},
    persist = async () => {},
    findDeliveredRows = null,
    idempotencyKey = (key) => chargeIdempotencyKey(null, CHARGE_EVENT_NAME, key),
    control = createRunControl(),
    stats = {},
}) {
    const startedAt = Date.now();
    const { items: uniqueInputs } = deduplicateInputs(input.domains);
    const dnsCache = createDnsCache();
    const tagContainerCache = createTagContainerCache();
    normalizeState(state);
    stats.interrupted = 0;
    stats.chargeLimitReached = false;

    let fatalError = null;
    let nextIndex = 0;
    // Budget units promised to domains inside the billing section but not yet passed to chargeFn
    let reserved = 0;

    const remainingChargeable = () => (isPayPerEvent ? getRemainingChargeable() : Infinity);
    const limitReached = () => {
        stats.chargeLimitReached = true;
    };

    const recordCharge = async (key, chargeResult, label) => {
        const chargedCount = chargeResult?.chargedCount ?? 0;
        if (isPayPerEvent && chargedCount === 0) {
            limitReached();
            log.info(`Spending limit prevented charging "${label}"; its row stays free of charge.`);
        }
        state.done[key] = 'enriched';
        state.charged += chargedCount;
        await persist();
        if (chargeResult?.eventChargeLimitReached) limitReached();
    };

    // Resume, step 1: domains killed around their push. Only the dataset knows whether the row landed.
    const unsure = Object.keys(state.done).filter((key) => state.done[key] === 'delivering');
    if (unsure.length > 0) {
        /** @type {Map<string, string>} */
        let landed = new Map();
        if (findDeliveredRows) {
            try {
                landed = await findDeliveredRows(new Set(unsure));
            } catch (err) {
                log.warning(`Could not check the dataset for rows delivered before the restart (${err?.message || err}); re-enriching those domains (charges stay idempotent).`);
            }
        }
        for (const key of unsure) {
            const rowStatus = landed.get(key);
            if (rowStatus === 'enriched') {
                state.done[key] = 'delivered';
                state.enriched += 1;
            } else if (rowStatus === 'failed') {
                state.done[key] = 'failed';
                state.failed += 1;
            } else {
                delete state.done[key];
            }
        }
        await persist();
    }

    // Resume, step 2: settle domains whose rows were delivered but whose charge was unconfirmed
    for (const [key, status] of Object.entries(state.done)) {
        if (status !== 'delivered') continue;
        if (stats.chargeLimitReached || control.hardStopped) break;
        if (remainingChargeable() <= 0) {
            limitReached();
            break;
        }
        // A platform error here fails the run; the domain stays `delivered` for the next resume
        const chargeResult = await chargeFn({ eventName: CHARGE_EVENT_NAME, count: 1, idempotencyKey: idempotencyKey(key) });
        await recordCharge(key, chargeResult, key);
    }

    const pendingInputs = uniqueInputs.filter((raw) => !Object.hasOwn(state.done, inputKey(raw)));
    if (pendingInputs.length > 0 && remainingChargeable() <= 0) {
        limitReached();
        log.warning('Pay-per-event spending limit is already reached before processing started.');
    }

    /**
     * Deliver a free failure row exactly once.
     * @param {string} key
     * @param {any} record
     */
    const commitFailure = async (key, record) => {
        state.done[key] = 'delivering';
        await persist();
        try {
            await pushWithRetry(pushDataFn, record);
        } catch (err) {
            delete state.done[key];
            await persist();
            throw err;
        }
        state.done[key] = 'failed';
        state.failed += 1;
        const reason = String(record?.status || 'failed');
        state.notBilled[reason] = (state.notBilled[reason] ?? 0) + 1;
        await persist();
    };

    /**
     * Deliver, charge and record one enriched domain. Runs to completion once entered.
     * @param {string} key
     * @param {any} result
     */
    const commitEnriched = async (key, result) => {
        let released = false;
        const release = () => {
            if (!released) {
                released = true;
                reserved -= 1;
            }
        };
        try {
            state.done[key] = 'delivering';
            await persist();
            try {
                // A billed row must reach the dataset: retry transient platform errors
                await pushWithRetry(pushDataFn, result);
            } catch (err) {
                // Delivery failed for good: nothing is charged and the domain stays pending
                delete state.done[key];
                await persist();
                throw err;
            }

            let chargePromise;
            try {
                // Called synchronously: the SDK takes the unit out of the budget before its first await
                chargePromise = chargeFn({ eventName: CHARGE_EVENT_NAME, count: 1, idempotencyKey: idempotencyKey(key) });
            } finally {
                release();
            }
            let chargeResult;
            try {
                chargeResult = await chargePromise;
            } catch (err) {
                // The platform may have registered the charge before the client call failed: the row
                // is delivered, the domain stays `delivered` (settled idempotently on resume) and the
                // run fails so the platform error is visible.
                state.done[key] = 'delivered';
                state.enriched += 1;
                await persist();
                throw err;
            }
            state.enriched += 1;
            await recordCharge(key, chargeResult, result.domain);
        } finally {
            release();
        }
    };

    const workerCount = Math.min(input.maxConcurrency, Math.max(1, pendingInputs.length));

    const runWorker = async () => {
        while (!fatalError && !control.stopped) {
            if (stats.chargeLimitReached || remainingChargeable() <= 0) {
                limitReached();
                break;
            }

            const idx = nextIndex++;
            if (idx >= pendingInputs.length) break;

            const rawDomain = pendingInputs[idx];
            const key = inputKey(rawDomain);

            let result;
            try {
                result = await enrichFn(rawDomain, {
                    maxPagesPerDomain: input.maxPagesPerDomain,
                    verifyDnsAuth: input.verifyDnsAuth,
                    detectTechStack: input.detectTechStack,
                    checkAiReadiness: input.checkAiReadiness,
                    requestTimeoutMs: input.requestTimeoutMs,
                    dnsCache,
                    tagContainerCache,
                });
            } catch (err) {
                result = buildFailureRecord({
                    input: rawDomain,
                    domain: rawDomain,
                    errorCode: 'UNEXPECTED_ERROR',
                    error: err.message,
                });
                log.warning(`Unexpected error enriching "${rawDomain}": ${err.message}`);
            }

            if (control.hardStopped) {
                // Shutdown in progress: leave the domain pending so a resume enriches and bills it once
                stats.interrupted += 1;
                break;
            }

            // Customer-value billing gate: only an `enriched` row with an email, phone or social
            // profile is billable. Anything else (failed, bot challenge, parked, placeholder, no
            // contact data) is delivered once, free, with an honest status and reason.
            const gate = applyBillingGate(result);
            result = gate.record;
            if (!gate.billable) {
                // Invalid, SSRF-blocked, unreachable, junk or contact-less domain — DO NOT CHARGE
                if (result.status !== 'failed') {
                    log.info(`Not billed: "${rawDomain}" is ${result.status} (${result.errorCode}).`);
                } else if (result.errorCode !== 'UNEXPECTED_ERROR') {
                    log.warning(`Skipped billing for "${rawDomain}" (${result.errorCode}: ${result.error})`);
                }
                await control.track(commitFailure(key, result));
                continue;
            }

            // Budget gate: no await between this check and the reservation
            if (stats.chargeLimitReached || remainingChargeable() - reserved <= 0) {
                limitReached();
                log.info(`Budget limit reached before billing "${result.domain}"; stopping further processing.`);
                break;
            }
            reserved += 1;
            await control.track(commitEnriched(key, result));

            log.info(
                `Enriched ${result.domain} | pages=${result.pagesCrawledCount} | emails=${result.emailList?.length ?? 0} | `
                + `mx=${result.emailProvider ?? 'n/a'} | tech=${result.techStack?.length ?? 0}`,
            );

            if (stats.chargeLimitReached) {
                log.info('Event charge limit reached — halting remaining domains cleanly.');
                break;
            }
        }
    };

    // Let in-flight domains finish (and be delivered) even if one worker hits a platform error
    const workers = Array.from({ length: workerCount }, () => runWorker().catch((err) => {
        fatalError ??= err;
    }));
    await Promise.all(workers);
    if (fatalError) throw fatalError;

    return buildRunSummary({
        input,
        state,
        stats,
        status: control.stopReason ?? 'completed',
        startedAt,
    });
}

/**
 * Find rows of the given domains among the newest dataset rows (input key -> row status). Used only
 * on resume, for the few domains (at most the concurrency) whose push was in flight when the
 * previous segment died.
 * @param {Set<string>} keys
 * @param {{ pageSize?: number, maxRows?: number }} [options]
 * @returns {Promise<Map<string, string>>}
 */
export async function findDeliveredDomainRows(keys, { pageSize = 1000, maxRows = 10_000 } = {}) {
    const dataset = await Actor.openDataset();
    const found = new Map();
    for (let offset = 0; offset < maxRows && found.size < keys.size; offset += pageSize) {
        const { items } = await dataset.getData({ desc: true, offset, limit: pageSize, fields: ['input', 'status'] });
        for (const row of items) {
            const key = inputKey(String(row?.input ?? ''));
            if (keys.has(key) && !found.has(key)) found.set(key, row.status === 'enriched' ? 'enriched' : 'failed');
        }
        if (items.length < pageSize) break;
    }
    return found;
}

/**
 * One run segment (a fresh start, a resurrect or a post-migration restart), with every platform
 * dependency injected: loads the ledger, registers shutdown handlers and the timeout guard, runs
 * the pipeline and always leaves a durable PROCESSED_DOMAINS and a cumulative RUN_SUMMARY behind.
 */
export async function executeRun({
    input,
    isPayPerEvent,
    enrichFn,
    chargeFn,
    pushDataFn,
    getValue,
    setValue,
    on = () => {},
    getRemainingChargeable = () => Infinity,
    getChargedEventCount = null,
    findDeliveredRows = null,
    runId = null,
    timeoutAt = null,
    now = Date.now,
    summaryIntervalMs = 5_000,
    concurrency = null,
}) {
    const startedAt = now();
    const state = normalizeState(await getValue(STATE_KEY));
    state.segments += 1;
    if (state.segments > 1) {
        log.info(`Resuming run (segment ${state.segments}): ${Object.keys(state.done).length} domains already processed, ${state.charged} events already charged. They will not be charged again.`);
    }

    const control = createRunControl();
    const stats = {};
    let status = 'running';

    const statePersister = createSerialPersister({
        write: (snapshot) => setValue(STATE_KEY, snapshot),
        snapshot: () => state,
        logger: log,
        label: STATE_KEY,
    });
    const currentSummary = () => buildRunSummary({
        input,
        state,
        stats,
        status: control.stopReason ?? status,
        startedAt,
        now,
        platformChargedEventCount: isPayPerEvent && getChargedEventCount ? getChargedEventCount() : null,
        concurrency,
    });
    const summaryPersister = createSerialPersister({
        write: (snapshot) => setValue(SUMMARY_KEY, snapshot),
        snapshot: currentSummary,
        logger: log,
        label: SUMMARY_KEY,
    });

    registerShutdownHandlers({
        on,
        control,
        flushState: statePersister.flush,
        flushSummary: summaryPersister.flush,
        logger: log,
    });
    const cancelTimeoutGuard = scheduleTimeoutGuard({
        timeoutAt,
        control,
        logger: log,
        now,
        onHardStop: async () => {
            await control.drain();
            await statePersister.flushSafe();
            await summaryPersister.flushSafe();
        },
    });

    // State after every billing step; the summary at start and then at most every few seconds, so
    // even a hard kill leaves a recent cumulative RUN_SUMMARY behind
    let lastSummaryAt = now();
    const persist = async () => {
        await statePersister.flushSafe();
        if (now() - lastSummaryAt >= summaryIntervalMs) {
            lastSummaryAt = now();
            summaryPersister.flushSafe();
        }
    };

    await statePersister.flushSafe();
    await summaryPersister.flushSafe();
    try {
        await runEnrichmentPipeline({
            input,
            enrichFn,
            chargeFn,
            pushDataFn,
            isPayPerEvent,
            getRemainingChargeable,
            state,
            persist,
            findDeliveredRows,
            idempotencyKey: (key) => chargeIdempotencyKey(runId, CHARGE_EVENT_NAME, key),
            control,
            stats,
        });
        status = 'completed';
    } catch (err) {
        status = 'failed';
        throw err;
    } finally {
        cancelTimeoutGuard();
        await statePersister.flushSafe();
        await summaryPersister.flushSafe();
    }

    return currentSummary();
}

export async function main() {
    await Actor.init();

    try {
        const rawInput = await Actor.getInput();
        const input = parseActorInput(rawInput);

        if (input.domainsText.rejectedCount > 0) {
            log.warning(
                `Ignored ${input.domainsText.rejectedCount} invalid/blocked entr${input.domainsText.rejectedCount === 1 ? 'y' : 'ies'} `
                + `in "domainsText" (never enriched, never billed): `
                + input.domainsText.rejected.slice(0, 5).map((r) => `${r.entry} [${r.reason}]`).join(', '),
            );
        }
        if (input.domainsText.truncated) {
            log.warning('"domainsText" exceeded the input size/entry limits and was truncated.');
        }

        if (input.domains.length === 0) {
            await Actor.fail('Provide at least one valid domain or URL in "domains" or "domainsText".');
            return;
        }

        const chargingManager = Actor.getChargingManager();
        const pricingInfo = chargingManager.getPricingInfo();
        const env = Actor.getEnv();

        // Small runs get proportionally little CPU: cap the parallel domains so they do not starve
        const concurrency = resolveConcurrency(input.maxConcurrency, runMemoryMbytes(process.env, env.memoryMbytes));
        input.maxConcurrency = concurrency.effective;
        if (concurrency.clamped) {
            log.warning(
                `maxConcurrency ${concurrency.requested} lowered to ${concurrency.effective}: `
                + `${concurrency.memoryMbytes} MB of run memory sustains ${concurrency.memoryCap} domains in parallel. `
                + 'Give the run 1024 MB or more to enrich more domains at once.',
            );
        }

        log.info(
            `Starting B2B Contact, Tech Stack & MX/SPF/DMARC Enricher (VelaGrid Labs) | `
            + `inputs=${input.domains.length}, maxPages=${input.maxPagesPerDomain}, `
            + `concurrency=${concurrency.effective} (requested ${concurrency.requested}, memory cap ${concurrency.memoryCap} `
            + `at ${concurrency.memoryMbytes ?? 'unknown'} MB), ppe=${pricingInfo.isPayPerEvent}`,
        );

        const summary = await executeRun({
            input,
            isPayPerEvent: pricingInfo.isPayPerEvent,
            enrichFn: crawlDomain,
            chargeFn: (opts) => Actor.charge(opts),
            pushDataFn: (item) => Actor.pushData(item),
            // PROCESSED_DOMAINS is written right after every charge, not only on the periodic event
            getValue: (key) => Actor.getValue(key),
            setValue: (key, value) => Actor.setValue(key, value),
            on: (event, handler) => Actor.on(event, handler),
            getRemainingChargeable: () =>
                chargingManager.calculateMaxEventChargeCountWithinLimit(CHARGE_EVENT_NAME),
            getChargedEventCount: () => chargingManager.getChargedEventCount(CHARGE_EVENT_NAME),
            findDeliveredRows: findDeliveredDomainRows,
            runId: env.actorRunId,
            timeoutAt: env.timeoutAt,
            concurrency,
        });

        log.info(
            `Run ${summary.status} in ${summary.durationMs}ms | enriched=${summary.enrichedCount}, `
            + `failed(unbilled)=${summary.failedCount}, charged=${summary.chargedCount}, `
            + `remaining=${summary.remainingDomains}, duplicatesSkipped=${summary.duplicatesRemoved}, `
            + `limitReached=${summary.chargeLimitReached}, segments=${summary.runSegments}`,
        );

        if (summary.status === 'timeout' && summary.remainingDomains > 0) {
            await Actor.exit(
                `Stopped before the run timeout: ${summary.processedDomains}/${summary.uniqueDomains} domains processed. `
                + 'Resurrect the run or raise its timeout to continue; already billed domains are never charged again.',
            );
            return;
        }
    } catch (err) {
        // `Actor.exit()` terminates the process, so a `finally` would report crashes as SUCCEEDED
        log.exception(err, 'Run failed');
        await Actor.fail(`Run failed: ${err.message}`);
        return;
    }
    await Actor.exit();
}

const isDirectRun = (() => {
    if (!process.argv[1]) return false;
    try {
        const entryReal = fs.realpathSync(path.resolve(process.argv[1]));
        return import.meta.url === pathToFileURL(entryReal).href;
    } catch {
        return false;
    }
})();

if (isDirectRun) {
    await main();
}
