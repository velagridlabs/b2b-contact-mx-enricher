import test from 'node:test';
import assert from 'node:assert/strict';

import {
    MAX_CONCURRENCY,
    memorySafeConcurrency,
    resolveConcurrency,
    runMemoryMbytes,
} from '../src/memory.js';
import { buildRunSummary, normalizeState, parseActorInput, DEFAULT_MAX_CONCURRENCY } from '../src/main.js';

test('memory cap: 256 MB → 3, 512 MB → 6, 768 MB → 9, ≥1024 MB uncapped', () => {
    assert.equal(memorySafeConcurrency(128), 1);
    assert.equal(memorySafeConcurrency(256), 3);
    assert.equal(memorySafeConcurrency(512), 6);
    assert.equal(memorySafeConcurrency(768), 9);
    assert.equal(memorySafeConcurrency(1024), MAX_CONCURRENCY);
    assert.equal(memorySafeConcurrency(2048), MAX_CONCURRENCY);
    assert.equal(memorySafeConcurrency(32768), MAX_CONCURRENCY);
    assert.equal(memorySafeConcurrency(64), 1, 'never below 1');
});

test('memory cap: unknown memory (local run) does not cap', () => {
    for (const m of [null, undefined, 0, -1, Number.NaN]) assert.equal(memorySafeConcurrency(m), MAX_CONCURRENCY);
    assert.deepEqual(resolveConcurrency(DEFAULT_MAX_CONCURRENCY, null), {
        requested: 10, effective: 10, memoryMbytes: null, memoryCap: MAX_CONCURRENCY, clamped: false,
    });
});

test('resolveConcurrency: default 10 at 256/512/1024/2048 MB', () => {
    const cases = [[256, 3, true], [512, 6, true], [1024, 10, false], [2048, 10, false]];
    for (const [mem, effective, clamped] of cases) {
        const r = resolveConcurrency(DEFAULT_MAX_CONCURRENCY, mem);
        assert.equal(r.effective, effective, `${mem} MB`);
        assert.equal(r.clamped, clamped, `${mem} MB`);
        assert.equal(r.requested, 10);
        assert.equal(r.memoryMbytes, mem);
    }
});

test('resolveConcurrency: a lower user maxConcurrency is kept as is', () => {
    for (const mem of [256, 512, 1024, 2048]) {
        const r = resolveConcurrency(2, mem);
        assert.equal(r.effective, 2, `${mem} MB`);
        assert.equal(r.clamped, false);
    }
    assert.equal(resolveConcurrency(1, 128).effective, 1);
    assert.equal(resolveConcurrency(6, 512).clamped, false);
});

test('resolveConcurrency: a higher user maxConcurrency is capped below 1024 MB and honoured from 1024 MB', () => {
    assert.equal(resolveConcurrency(20, 256).effective, 3);
    assert.equal(resolveConcurrency(20, 512).effective, 6);
    assert.equal(resolveConcurrency(20, 1024).effective, 20);
    assert.equal(resolveConcurrency(20, 2048).effective, 20);
    assert.equal(resolveConcurrency(15, 1024).clamped, false);
    // parseActorInput clamps the raw input to 1..20 first
    assert.equal(resolveConcurrency(parseActorInput({ domains: ['a.io'], maxConcurrency: 99 }).maxConcurrency, 2048).effective, 20);
});

test('runMemoryMbytes: platform env first, then Actor.getEnv().memoryMbytes, else null', () => {
    assert.equal(runMemoryMbytes({ ACTOR_MEMORY_MBYTES: '512' }, 4096), 512);
    assert.equal(runMemoryMbytes({ APIFY_MEMORY_MBYTES: '256' }, 4096), 256);
    assert.equal(runMemoryMbytes({ ACTOR_MEMORY_MBYTES: '1024', APIFY_MEMORY_MBYTES: '256' }), 1024);
    assert.equal(runMemoryMbytes({}, 2048), 2048);
    assert.equal(runMemoryMbytes({ ACTOR_MEMORY_MBYTES: '' , APIFY_MEMORY_MBYTES: 'abc' }, null), null);
    assert.equal(runMemoryMbytes({}), null);
    assert.equal(runMemoryMbytes({ APIFY_MEMORY_MBYTES: '0' }, undefined), null);
});

test('RUN_SUMMARY records the concurrency decision when given', () => {
    const input = parseActorInput({ domains: ['a.io'] });
    const concurrency = resolveConcurrency(input.maxConcurrency, 512);
    const base = { input, state: normalizeState(null), status: 'running', startedAt: 0, now: () => 1 };
    assert.deepEqual(buildRunSummary({ ...base, concurrency }).concurrency, {
        requested: 10, effective: 6, memoryMbytes: 512, memoryCap: 6, clamped: true,
    });
    assert.equal('concurrency' in buildRunSummary(base), false);
});
