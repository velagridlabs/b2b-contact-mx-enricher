import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { Actor, log } from 'apify';
import { crawlDomain } from './crawler.js';
import { createDnsCache } from './dns_auth.js';
import { normalizeTargetDomain } from './ssrf.js';

export const CHARGE_EVENT_NAME = 'domain-enriched';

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

/**
 * Parse and sanitize Actor input into validated runtime options.
 * @param {Record<string, any> | null | undefined} rawInput
 */
export function parseActorInput(rawInput) {
    const input = rawInput && typeof rawInput === 'object' ? rawInput : {};
    const rawDomains = Array.isArray(input.domains) ? input.domains : [];

    return {
        domains: rawDomains
            .filter((d) => typeof d === 'string')
            .map((d) => d.trim())
            .filter((d) => d.length > 0),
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
                await pushDataFn({
                    input: rawDomain,
                    domain: rawDomain,
                    finalUrl: null,
                    status: 'failed',
                    errorCode: 'UNEXPECTED_ERROR',
                    httpStatus: null,
                    title: null,
                    description: null,
                    language: null,
                    emailList: [],
                    emails: [],
                    phones: [],
                    socialLinks: {
                        linkedin: null,
                        twitter: null,
                        github: null,
                        instagram: null,
                        youtube: null,
                        facebook: null,
                    },
                    emailProvider: null,
                    hasSpf: null,
                    dmarcPolicy: null,
                    dnsAuth: null,
                    techStack: [],
                    techStackByCategory: {},
                    hasLlmsTxt: null,
                    aiReadiness: null,
                    pagesCrawled: [],
                    pagesCrawledCount: 0,
                    enrichedAt: new Date().toISOString(),
                    error: err.message,
                });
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

            const chargeResult = await chargeFn({
                eventName: CHARGE_EVENT_NAME,
                count: 1,
            });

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
            await pushDataFn(result);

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
    };
}

export async function main() {
    await Actor.init();

    try {
        const rawInput = await Actor.getInput();
        const input = parseActorInput(rawInput);

        if (input.domains.length === 0) {
            await Actor.fail('Input field "domains" is required and must contain at least one domain or URL.');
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
