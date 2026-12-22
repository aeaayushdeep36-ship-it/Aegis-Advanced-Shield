import test from 'node:test';
import assert from 'node:assert/strict';
import { uiResolverHandler } from '../src/resolvers/uiResolver.js';
import { __reset as resetApi, __on as onApi, __response as response } from './helpers/forge-api.mjs';
import { __reset as resetKvs, __store as kvsStore, __failKey as failKey } from './helpers/forge-kvs.mjs';
import { makeSeal } from './helpers/fixtures.mjs';
import { computeChainHash, CHAIN_GENESIS } from '../src/core/storage.js';
import { callResolver } from './helpers/forge-resolver.mjs';

/**
 * TIER-A RESOLVER OPERATIONS
 * --------------------------
 * getFreezePolicy / saveFreezePolicy / getApprovalAnomalies /
 * getMerkleCheckpoint are the four backend surfaces the Audit Vault's new
 * panels read. The tests pin the honesty properties each panel depends on:
 * a corrupt policy is reported, never hidden; demo seals never raise
 * anomalies; a Merkle pin that always "matches" would be decoration.
 */

function resetEnv() {
  resetApi();
  resetKvs();
}

/** Store a chained seal record at the given chain position. */
function storeChainedSeal(key, seq, prevHash, extra = {}) {
  const hash = computeChainHash({
    seq,
    prevHash,
    sealedHash: extra.sealedHash || 'a'.repeat(64),
    sealedAt: extra.sealedAt || '2026-03-01T00:00:00.000Z',
    issueKey: key
  });
  kvsStore.set(`seal:${key}`, makeSeal({
    ...extra,
    sealedHash: extra.sealedHash || 'a'.repeat(64),
    chain: { seq, prevHash, hash }
  }));
  const index = kvsStore.get('audit-index');
  kvsStore.set('audit-index', Array.isArray(index) ? [key, ...index] : [key]);
}

/** Store a plain seal record for the anomaly heuristics. */
function storeBehaviourSeal(key, { sealedBy, sealedAt, status = 'SEALED', isDemo = false }) {
  kvsStore.set(`seal:${key}`, makeSeal({
    issueKey: key,
    sealedBy,
    sealedAt,
    status,
    isDemo
  }));
  const index = kvsStore.get('audit-index');
  kvsStore.set('audit-index', Array.isArray(index) ? [key, ...index] : [key]);
}

// ---------------------------------------------------------------------------
// getFreezePolicy
// ---------------------------------------------------------------------------

test('getFreezePolicy reports an empty policy as OK, not as corrupt', async () => {
  resetEnv();
  const result = await callResolver(uiResolverHandler, 'getFreezePolicy');
  assert.equal(result.status, 'OK');
  assert.deepEqual(result.windows, []);
  assert.deepEqual(result.errors, []);
});

test('getFreezePolicy reports a corrupt record instead of hiding it', async () => {
  resetEnv();
  kvsStore.set('policy:freeze', 'not-a-list');
  const result = await callResolver(uiResolverHandler, 'getFreezePolicy');
  assert.equal(result.status, 'CORRUPT');
  assert.ok(result.errors.length > 0);
});

test('getFreezePolicy reports ERROR when the store cannot be read', async () => {
  resetEnv();
  failKey('policy:freeze');
  const result = await callResolver(uiResolverHandler, 'getFreezePolicy');
  assert.equal(result.status, 'ERROR');
  failKey(null);
});

// ---------------------------------------------------------------------------
// saveFreezePolicy
// ---------------------------------------------------------------------------

test('saveFreezePolicy stores a valid window list and reads back identically', async () => {
  resetEnv();
  const saved = await callResolver(uiResolverHandler, 'saveFreezePolicy', {
    payload: { windows: [{ start: '2026-03-15T00:00:00.000Z', end: '2026-03-16T00:00:00.000Z', label: 'Month-end' }] }
  });
  assert.equal(saved.status, 'OK');
  assert.equal(saved.windows.length, 1);

  const readBack = await callResolver(uiResolverHandler, 'getFreezePolicy');
  assert.equal(readBack.status, 'OK');
  assert.deepEqual(readBack.windows, saved.windows);
});

test('saveFreezePolicy rejects a malformed window and stores nothing', async () => {
  resetEnv();
  const saved = await callResolver(uiResolverHandler, 'saveFreezePolicy', {
    payload: { windows: [{ start: 'nope', end: '2026-03-16T00:00:00.000Z' }] }
  });
  assert.equal(saved.status, 'ERROR');
  assert.ok(saved.errors.length > 0);
  const readBack = await callResolver(uiResolverHandler, 'getFreezePolicy');
  assert.deepEqual(readBack.windows, []);
});

test('saveFreezePolicy refuses an absent windows list rather than clearing the policy', async () => {
  resetEnv();
  await callResolver(uiResolverHandler, 'saveFreezePolicy', {
    payload: { windows: [{ start: '2026-03-15T00:00:00.000Z', end: '2026-03-16T00:00:00.000Z' }] }
  });
  const refused = await callResolver(uiResolverHandler, 'saveFreezePolicy', { payload: {} });
  assert.equal(refused.status, 'ERROR');
  // The previously stored policy survives the refused call.
  const readBack = await callResolver(uiResolverHandler, 'getFreezePolicy');
  assert.equal(readBack.windows.length, 1);
});

test('saveFreezePolicy clears the policy on an explicit empty list', async () => {
  resetEnv();
  await callResolver(uiResolverHandler, 'saveFreezePolicy', {
    payload: { windows: [{ start: '2026-03-15T00:00:00.000Z', end: '2026-03-16T00:00:00.000Z' }] }
  });
  const cleared = await callResolver(uiResolverHandler, 'saveFreezePolicy', { payload: { windows: [] } });
  assert.equal(cleared.status, 'OK');
  const readBack = await callResolver(uiResolverHandler, 'getFreezePolicy');
  assert.deepEqual(readBack.windows, []);
});

// ---------------------------------------------------------------------------
// getApprovalAnomalies
// ---------------------------------------------------------------------------

test('getApprovalAnomalies returns an empty observation set for an empty register', async () => {
  resetEnv();
  const result = await callResolver(uiResolverHandler, 'getApprovalAnomalies');
  assert.equal(result.status, 'OK');
  assert.deepEqual(result.anomalies, []);
  assert.equal(result.populationCount, 0);
  assert.equal(result.interpretation, 'OBSERVATION');
});

test('getApprovalAnomalies raises a burst signal and excludes demo seals', async () => {
  resetEnv();
  const t0 = Date.parse('2026-03-02T10:00:00.000Z');
  for (let i = 0; i < 5; i += 1) {
    storeBehaviourSeal(`PAY-${10 + i}`, {
      sealedBy: 'acct-burst',
      sealedAt: new Date(t0 + i * 60_000).toISOString()
    });
  }
  // A sixth burst-shaped seal that is DEMO content must not count.
  storeBehaviourSeal('PAY-99', {
    sealedBy: 'acct-demo',
    sealedAt: new Date(t0 + 60_000).toISOString(),
    isDemo: true
  });

  const result = await callResolver(uiResolverHandler, 'getApprovalAnomalies');
  assert.equal(result.status, 'OK');
  const bursts = result.anomalies.filter((a) => a.signal === 'approver_burst');
  assert.equal(bursts.length, 1);
  assert.equal(bursts[0].approver, 'acct-burst');
  // Population counts the audited (non-demo) seals only.
  assert.equal(result.populationCount, 5);
});

test('getApprovalAnomalies never raises signals from demo-only content', async () => {
  resetEnv();
  const t0 = Date.parse('2026-03-02T10:00:00.000Z');
  for (let i = 0; i < 5; i += 1) {
    storeBehaviourSeal(`PAY-${10 + i}`, {
      sealedBy: 'acct-demo',
      sealedAt: new Date(t0 + i * 60_000).toISOString(),
      isDemo: true
    });
  }
  const result = await callResolver(uiResolverHandler, 'getApprovalAnomalies');
  assert.deepEqual(result.anomalies, []);
  assert.equal(result.populationCount, 0);
});

// ---------------------------------------------------------------------------
// getMerkleCheckpoint
// ---------------------------------------------------------------------------

test('getMerkleCheckpoint reports no root for an empty register', async () => {
  resetEnv();
  const result = await callResolver(uiResolverHandler, 'getMerkleCheckpoint');
  assert.equal(result.status, 'OK');
  assert.equal(result.freshRoot, null);
  assert.equal(result.checkpoint, null);
  assert.equal(result.matchesStored, false);
});

test('getMerkleCheckpoint recomputes the root and only matches after a pin', async () => {
  resetEnv();
  storeChainedSeal('PAY-42', 1, CHAIN_GENESIS);

  const before = await callResolver(uiResolverHandler, 'getMerkleCheckpoint');
  assert.equal(before.status, 'OK');
  assert.equal(typeof before.freshRoot, 'string');
  assert.equal(before.checkpoint, null);
  assert.equal(before.matchesStored, false, 'an unpinned register cannot "match" a pin');

  const pinned = await callResolver(uiResolverHandler, 'getMerkleCheckpoint', { payload: { pin: true } });
  assert.equal(pinned.pinned, true);
  assert.equal(pinned.checkpoint.root, before.freshRoot);
  assert.equal(pinned.checkpoint.leafCount, 1);

  const after = await callResolver(uiResolverHandler, 'getMerkleCheckpoint');
  assert.equal(after.matchesStored, true);
});

test('a register change after the pin makes matchesStored false', async () => {
  resetEnv();
  storeChainedSeal('PAY-42', 1, CHAIN_GENESIS);
  await callResolver(uiResolverHandler, 'getMerkleCheckpoint', { payload: { pin: true } });

  // A second seal joins the register after the pin.
  storeChainedSeal('PAY-43', 2, kvsStore.get('seal:PAY-42').chain.hash);

  const after = await callResolver(uiResolverHandler, 'getMerkleCheckpoint');
  assert.equal(after.matchesStored, false);
  assert.equal(after.checkpoint.leafCount, 1);
  assert.equal(after.freshLeafCount, 2);
});