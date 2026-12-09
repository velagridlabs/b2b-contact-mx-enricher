import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { Actor, log } from 'apify';
import { crawlDomain, buildFailureRecord } from './crawler.js';
import { createDnsCache } from './dns_auth.js';
import { normalizeTargetDomain } from './ssrf.js';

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
        maxConcurrency: clampInt(input.maxConcurrency, 1, 20, 6),
        requestTimeoutMs: clampInt(input.requestTimeoutMs, 3_000, 30_000, 12_000),
    };
}

/**
 * Canonical identity of an input, used for deduplication and for resuming restarted runs.
 * @param {string} raw
 */
function inputKey(raw) {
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

/**
 * Execute bounded-concurrency enrichment with strict Pay-per-Event billing semantics:
 * - Charges `domain-enriched` (count: 1) ONLY after a domain is successfully enriched.
 * - Never charges for invalid, SSRF-blocked, DNS-failed, or unreachable domains.
 * - Respects `eventChargeLimitReached` and stops processing immediately when budget is reached.
 *   (The budget check and `chargeFn` call have no `await` between them, so concurrent workers
 *   cannot both spend the last unit.)
 * - Records finished domains in `state`, so a migrated/resurrected run never bills one twice.
 *
 * @param {{
 *   input: ReturnType<typeof parseActorInput>,
 *   enrichFn?: typeof crawlDomain,
 *   chargeFn?: (opts: { eventName: string, count: number }) => Promise<{ eventChargeLimitReached: boolean, chargedCount: number }>,
 *   pushDataFn?: (item: any) => Promise<void>,
 *   isPayPerEvent?: boolean,
 *   getRemainingChargeable?: () => number,
 *   state?: { done?: Record<string, boolean> },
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
}) {
    const startedAt = Date.now();
    const { items: uniqueInputs, duplicateCount } = deduplicateInputs(input.domains);
    const dnsCache = createDnsCache();
    state.done ??= {};
    const pendingInputs = uniqueInputs.filter((raw) => !state.done[inputKey(raw)]);

    let fatalError = null;
    let nextIndex = 0;
    let chargeLimitReached = isPayPerEvent && getRemainingChargeable() <= 0;
    let enrichedCount = 0;
    let failedCount = 0;
    let chargedCount = 0;
    let skippedDueToBudget = 0;

    if (chargeLimitReached) {
        log.warning('Pay-per-event spending limit is already reached before processing started.');
    }

    const workerCount = Math.min(input.maxConcurrency, Math.max(1, pendingInputs.length));

    const runWorker = async () => {
        while (!fatalError) {
            if (chargeLimitReached || (isPayPerEvent && getRemainingChargeable() <= 0)) {
                chargeLimitReached = true;
                break;
            }

            const idx = nextIndex++;
            if (idx >= pendingInputs.length) break;

            const rawDomain = pendingInputs[idx];

            let result;
            try {
                result = await enrichFn(rawDomain, {
                    maxPagesPerDomain: input.maxPagesPerDomain,
                    verifyDnsAuth: input.verifyDnsAuth,
                    detectTechStack: input.detectTechStack,
                    checkAiReadiness: input.checkAiReadiness,
                    requestTimeoutMs: input.requestTimeoutMs,
                    dnsCache,
                });
            } catch (err) {
                log.warning(`Unexpected error enriching "${rawDomain}": ${err.message}`);
                failedCount += 1;
                await pushDataFn(buildFailureRecord({
                    input: rawDomain,
                    domain: rawDomain,
                    errorCode: 'UNEXPECTED_ERROR',
                    error: err.message,
                }));
                state.done[inputKey(rawDomain)] = true;
                continue;
            }

            if (result.status !== 'enriched') {
                // Invalid, SSRF-blocked, or unreachable domain — DO NOT CHARGE
                failedCount += 1;
                log.warning(`Skipped billing for "${rawDomain}" (${result.errorCode}: ${result.error})`);
                await pushDataFn(result);
                state.done[inputKey(rawDomain)] = true;
                continue;
            }

            // Re-check budget right before charging to prevent concurrent over-charging
            if (chargeLimitReached || (isPayPerEvent && getRemainingChargeable() <= 0)) {
                chargeLimitReached = true;
                skippedDueToBudget += 1;
                log.info(`Budget limit reached before billing "${result.domain}"; stopping further processing.`);
                break;
            }

            let chargeResult;
            try {
                chargeResult = await chargeFn({
                    eventName: CHARGE_EVENT_NAME,
                    count: 1,
                });
            } catch (err) {
                // The platform may have registered the charge before the client call failed
                // (e.g. an API timeout): deliver the row, mark it done, then fail the run.
                state.done[inputKey(rawDomain)] = true;
                await pushWithRetry(pushDataFn, result).catch(() => {});
                throw err;
            }

            if (chargeResult?.eventChargeLimitReached) {
                chargeLimitReached = true;
            }

            if (isPayPerEvent && (chargeResult?.chargedCount ?? 0) === 0) {
                chargeLimitReached = true;
                skippedDueToBudget += 1;
                log.info(`Spending limit prevented charging "${result.domain}"; item omitted.`);
                break;
            }

            chargedCount += chargeResult?.chargedCount ?? 0;
            enrichedCount += 1;
            // Mark as billed before pushing: a restart must never charge this domain again
            state.done[inputKey(rawDomain)] = true;
            // A billed row must reach the dataset: retry transient platform errors
            await pushWithRetry(pushDataFn, result);

            log.info(
                `Enriched ${result.domain} | pages=${result.pagesCrawledCount} | emails=${result.emailList.length} | `
                + `mx=${result.emailProvider ?? 'n/a'} | tech=${result.techStack.length}`,
            );

            if (chargeLimitReached) {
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

    const remainingUnprocessed = Math.max(0, pendingInputs.length - nextIndex) + skippedDueToBudget;

    return {
        totalInputDomains: input.domains.length,
        uniqueDomains: uniqueInputs.length,
        duplicatesRemoved: duplicateCount,
        enrichedCount,
        failedCount,
        chargedCount,
        skippedDueToBudget: remainingUnprocessed,
        chargeLimitReached,
        durationMs: Date.now() - startedAt,
        ...(input.domainsText ? { domainsText: input.domainsText } : {}),
    };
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

        log.info(
            `Starting B2B Contact, Tech Stack & MX/SPF/DMARC Enricher (VelaGrid Labs) | `
            + `inputs=${input.domains.length}, maxPages=${input.maxPagesPerDomain}, `
            + `concurrency=${input.maxConcurrency}, ppe=${pricingInfo.isPayPerEvent}`,
        );

        // Persisted on `migrating` / `persistState`, restored after a migration or resurrection
        const state = await Actor.useState('PROCESSED_DOMAINS', { done: {} });

        const summary = await runEnrichmentPipeline({
            input,
            state,
            isPayPerEvent: pricingInfo.isPayPerEvent,
            getRemainingChargeable: () =>
                chargingManager.calculateMaxEventChargeCountWithinLimit(CHARGE_EVENT_NAME),
        });

        await Actor.setValue('RUN_SUMMARY', summary);

        log.info(
            `Run finished in ${summary.durationMs}ms | enriched=${summary.enrichedCount}, `
            + `failed(unbilled)=${summary.failedCount}, charged=${summary.chargedCount}, `
            + `duplicatesSkipped=${summary.duplicatesRemoved}, limitReached=${summary.chargeLimitReached}`,
        );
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
