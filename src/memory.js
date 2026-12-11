/**
 * Memory-capped concurrency. Apify gives a run CPU in proportion to its memory (1 vCPU per 4 GB),
 * so a small run is CPU-bound long before it is memory-bound: at 512 MB (0.125 vCPU) 10 domains in
 * parallel starved the event loop and 37 domains timed out, while 6 in parallel recovered 165
 * enriched domains. At 1024 MB, 10 in parallel ran cleanly (167 enriched, 277 MiB peak).
 *
 * Below 1024 MB the run gets 6 domains in flight per 512 MB (256 MB → 3, 512 MB → 6, 768 MB → 9);
 * from 1024 MB up the requested `maxConcurrency` is used as is.
 */

/** Highest accepted `maxConcurrency` input. */
export const MAX_CONCURRENCY = 20;
/** Domains in flight per 512 MB of run memory below FULL_CONCURRENCY_MEMORY_MB. */
export const CONCURRENCY_PER_512_MB = 6;
/** From this run memory on, the requested concurrency is not capped. */
export const FULL_CONCURRENCY_MEMORY_MB = 1024;

/**
 * Run memory in MB from the platform environment, else from `Actor.getEnv().memoryMbytes`;
 * null when unknown (e.g. a local run).
 * @param {NodeJS.ProcessEnv} [env]
 * @param {number | null | undefined} [actorEnvMemoryMbytes]
 * @returns {number | null}
 */
export function runMemoryMbytes(env = process.env, actorEnvMemoryMbytes = null) {
    for (const value of [env.ACTOR_MEMORY_MBYTES, env.APIFY_MEMORY_MBYTES, actorEnvMemoryMbytes]) {
        const n = Number(value);
        if (value !== null && value !== undefined && value !== '' && Number.isFinite(n) && n > 0) return Math.trunc(n);
    }
    return null;
}

/**
 * Highest concurrency the run memory (and the CPU that comes with it) sustains.
 * @param {number | null | undefined} memoryMbytes
 * @returns {number} MAX_CONCURRENCY when the memory is unknown or at least 1024 MB
 */
export function memorySafeConcurrency(memoryMbytes) {
    if (!Number.isFinite(memoryMbytes) || memoryMbytes <= 0) return MAX_CONCURRENCY;
    if (memoryMbytes >= FULL_CONCURRENCY_MEMORY_MB) return MAX_CONCURRENCY;
    const fit = Math.floor((memoryMbytes * CONCURRENCY_PER_512_MB) / 512);
    return Math.max(1, Math.min(MAX_CONCURRENCY, fit));
}

/**
 * The concurrency a run actually uses: the requested value, lowered to what the memory allows.
 * @param {number} requested
 * @param {number | null | undefined} memoryMbytes
 * @returns {{ requested: number, effective: number, memoryMbytes: number | null, memoryCap: number, clamped: boolean }}
 */
export function resolveConcurrency(requested, memoryMbytes) {
    const memoryCap = memorySafeConcurrency(memoryMbytes);
    const effective = Math.max(1, Math.min(requested, memoryCap));
    return {
        requested,
        effective,
        memoryMbytes: Number.isFinite(memoryMbytes) && memoryMbytes > 0 ? memoryMbytes : null,
        memoryCap,
        clamped: effective < requested,
    };
}
