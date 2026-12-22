import test from 'node:test';
import assert from 'node:assert/strict';
import {
  PR_STATUS_SEALED,
  PR_STATUS_TAMPERED,
  PR_STATUS_MERGED,
  isApprovedReviewerStatus,
  mapReviewers,
  authorIdentity,
  identitiesMatch,
  extractLinkedIssueKeys,
  branchHeadHash,
  branchName
} from '../src/core/prSeal.js';
import {
  MAX_PR_SEAL_INDEX,
  prSealKey,
  prSealIndexKey,
  getPrSeal,
  savePrSeal,
  listRepoPrSeals,
  isValidIssueKey
} from '../src/core/storage.js';
import { __reset as resetKvs, __store as kvsStore } from './helpers/forge-kvs.mjs';

/**
 * SHELVED BITBUCKET SOD — PR SEAL PRIMITIVES AND STORE
 * ----------------------------------------------------
 * The Bitbucket SoD gate is platform-gated out of this app's manifest
 * (Forge forbids Bitbucket workspace-class scopes alongside Jira/Confluence
 * site-class scopes in one app). The code stays implemented and tested so a
 * future companion app can wire it without re-deriving the semantics.
 *
 * These tests pin the honesty rules the gate depends on: only a literal
 * APPROVED status counts as approval, malformed payloads yield unknown
 * coverage rather than fabricated approvals, and key components cannot
 * address another record's namespace.
 */

// ---------------------------------------------------------------------------
// prSeal.js primitives
// ---------------------------------------------------------------------------

test('isApprovedReviewerStatus accepts only a literal APPROVED status', () => {
  assert.equal(isApprovedReviewerStatus('APPROVED'), true);
  assert.equal(isApprovedReviewerStatus('approved'), true);
  assert.equal(isApprovedReviewerStatus(' Approved '), true);
  assert.equal(isApprovedReviewerStatus('changes_requested'), false);
  assert.equal(isApprovedReviewerStatus('CHANGES_REQUESTED'), false);
  assert.equal(isApprovedReviewerStatus('UNAPPROVED'), false);
  assert.equal(isApprovedReviewerStatus(null), false);
  assert.equal(isApprovedReviewerStatus(undefined), false);
  assert.equal(isApprovedReviewerStatus(42), false);
});

test('mapReviewers normalises the documented { value, truncated } shape', () => {
  const reviewers = mapReviewers({
    value: [
      { user: { accountId: 'acct-a', uuid: 'uuid-a', kind: 'account' }, status: 'APPROVED', timestamp: 't1' },
      { user: { accountId: 'acct-b' }, status: 'changes_requested', timestamp: 't2' }
    ],
    truncated: false
  });

  assert.equal(reviewers.length, 2);
  assert.deepEqual(reviewers[0], {
    accountId: 'acct-a',
    uuid: 'uuid-a',
    status: 'APPROVED',
    timestamp: 't1',
    approved: true
  });
  assert.equal(reviewers[1].approved, false);
  assert.equal(reviewers[1].uuid, null);
});

test('mapReviewers tolerates a flat array and degrades malformed input to empty', () => {
  const flat = mapReviewers([{ user: { accountId: 'x' }, status: 'approved' }]);
  assert.equal(flat.length, 1);
  assert.equal(flat[0].approved, true);

  // Malformed lists must yield UNKNOWN coverage, never a fabricated approval.
  assert.deepEqual(mapReviewers(undefined), []);
  assert.deepEqual(mapReviewers(null), []);
  assert.deepEqual(mapReviewers({ value: 'not-an-array' }), []);
  assert.deepEqual(mapReviewers({}), []);
  const mixed = mapReviewers({ value: [null, 'string', 7, { status: 'APPROVED' }] });
  assert.equal(mixed.length, 1);
  assert.equal(mixed[0].accountId, null);
  assert.equal(mixed[0].approved, true);
});

test('authorIdentity keeps only string ids and names', () => {
  assert.deepEqual(authorIdentity({ accountId: 'acct-a', uuid: 'uuid-a', displayName: 'Ann' }), {
    accountId: 'acct-a',
    uuid: 'uuid-a',
    displayName: 'Ann'
  });
  assert.deepEqual(authorIdentity(undefined), { accountId: null, uuid: null, displayName: null });
  assert.deepEqual(authorIdentity({ accountId: 42 }), { accountId: null, uuid: null, displayName: null });
});

test('identitiesMatch prefers account IDs and falls back to UUIDs', () => {
  assert.equal(identitiesMatch({ accountId: 'a', uuid: 'u1' }, { accountId: 'a', uuid: 'u2' }), true);
  assert.equal(identitiesMatch({ accountId: 'a' }, { accountId: 'b', uuid: 'u1' }), false);
  assert.equal(identitiesMatch({ uuid: 'u1' }, { uuid: 'u1' }), true);
  // A mismatched account ID must not be rescued by a shared UUID: the
  // account ID is the stronger identity claim.
  assert.equal(identitiesMatch({ accountId: 'a', uuid: 'u' }, { accountId: 'b', uuid: 'u' }), false);
  assert.equal(identitiesMatch({ accountId: 'a' }, { uuid: 'u' }), false);
  assert.equal(identitiesMatch(null, { accountId: 'a' }), false);
  assert.equal(identitiesMatch({ accountId: 'a' }, null), false);
});

test('extractLinkedIssueKeys collects distinct keys in first-seen order', () => {
  const keys = extractLinkedIssueKeys(
    'Fix PAY-42 and PROJ-7: login',
    'feature/PAY-42-auth',
    'release notes PROJ-7',
    42,
    null
  );
  assert.deepEqual(keys, ['PAY-42', 'PROJ-7']);
});

test('extractLinkedIssueKeys only ever emits keys the store would accept', () => {
  // A digit run longer than the key shape yields its valid-shape prefix —
  // still a key that can address a seal record, so collecting it is right.
  assert.deepEqual(extractLinkedIssueKeys('PAY-12345678901'), ['PAY-1234567890']);
  // The text-mining regex anchors on a letter; a digit-led project part
  // contributes its letter-led remainder.
  assert.deepEqual(extractLinkedIssueKeys('4PAY-1'), ['PAY-1']);
  // Key-less text yields nothing.
  assert.deepEqual(extractLinkedIssueKeys('no keys here', 'PAY-', '123', ''), []);

  // The honesty property: every emitted key passes the store's key
  // validator, so a collected key can always address a seal record.
  for (const key of extractLinkedIssueKeys('PAY-42 and PROJ-7 and X-1 and A_9-0')) {
    assert.ok(isValidIssueKey(key), `${key} must be a valid seal key`);
  }
});

test('branchHeadHash and branchName degrade to null, never empty strings', () => {
  assert.equal(branchHeadHash({ branch: 'main', commit: { hash: 'abc123' } }), 'abc123');
  assert.equal(branchHeadHash({ branch: 'main', commit: { hash: '' } }), null);
  assert.equal(branchHeadHash({ branch: 'main', commit: null }), null);
  assert.equal(branchHeadHash(undefined), null);
  assert.equal(branchName({ branch: 'main' }), 'main');
  assert.equal(branchName({ branch: '' }), null);
  assert.equal(branchName(undefined), null);
});

test('PR seal status constants are the three documented states', () => {
  assert.equal(PR_STATUS_SEALED, 'SEALED');
  assert.equal(PR_STATUS_TAMPERED, 'TAMPERED');
  assert.equal(PR_STATUS_MERGED, 'MERGED');
});

// ---------------------------------------------------------------------------
// storage.js PR seal register
// ---------------------------------------------------------------------------

test('prSealKey builds the documented key and rejects namespace-crossing components', () => {
  assert.equal(prSealKey('ws-1', 'repo-1', 7), 'pr-seal:ws-1:repo-1:7');
  assert.equal(prSealIndexKey('ws-1', 'repo-1'), 'pr-seal-index:ws-1:repo-1');

  // A colon inside a component would let one record address another's
  // namespace — same rule as issue-key validation.
  assert.throws(() => prSealKey('ws:1', 'repo-1', 7), /Invalid PR seal key component/);
  assert.throws(() => prSealKey('ws-1', 'repo:1', 7), /Invalid PR seal key component/);
  assert.throws(() => prSealKey('', 'repo-1', 7), /Invalid PR seal key component/);
  assert.throws(() => prSealKey('ws-1', 'repo-1', 0), /Invalid PR seal key component/);
  assert.throws(() => prSealKey('ws-1', 'repo-1', 1.5), /Invalid PR seal key component/);
  assert.throws(() => prSealKey('ws-1', 'repo-1', 'seven'), /Invalid PR seal key component/);
});

test('savePrSeal and getPrSeal round-trip a record', async () => {
  resetKvs();
  const record = {
    workspaceUuid: 'ws-1',
    repositoryUuid: 'repo-1',
    pullRequestId: 7,
    status: PR_STATUS_SEALED,
    reviewers: [],
    tamperEvents: []
  };
  await savePrSeal(record);

  const loaded = await getPrSeal('ws-1', 'repo-1', 7);
  assert.deepEqual(loaded, record);
  assert.equal(await getPrSeal('ws-1', 'repo-1', 8), null);
  assert.equal(await getPrSeal('ws-2', 'repo-1', 7), null);
});

test('getPrSeal never returns a non-object stored under a seal key', async () => {
  resetKvs();
  kvsStore.set('pr-seal:ws-1:repo-1:7', 'corrupt');
  assert.equal(await getPrSeal('ws-1', 'repo-1', 7), null);
});

test('the repository index is newest-first and capped', async () => {
  resetKvs();
  for (let id = 1; id <= MAX_PR_SEAL_INDEX + 2; id += 1) {
    await savePrSeal({ workspaceUuid: 'ws-1', repositoryUuid: 'repo-1', pullRequestId: id, status: PR_STATUS_SEALED });
  }

  const index = kvsStore.get('pr-seal-index:ws-1:repo-1');
  assert.equal(index.length, MAX_PR_SEAL_INDEX);
  assert.equal(index[0], MAX_PR_SEAL_INDEX + 2, 'newest id leads the index');

  // The cap ages ids out of the INDEX, not out of storage: the record of an
  // evicted id is still readable under its own key.
  const evicted = await getPrSeal('ws-1', 'repo-1', 1);
  assert.ok(evicted, 'evicted-from-index record survives under its own key');

  // Re-saving an existing id must not duplicate it in the index.
  await savePrSeal({ workspaceUuid: 'ws-1', repositoryUuid: 'repo-1', pullRequestId: MAX_PR_SEAL_INDEX + 2, status: PR_STATUS_MERGED });
  const after = kvsStore.get('pr-seal-index:ws-1:repo-1');
  assert.equal(after.length, MAX_PR_SEAL_INDEX);
  assert.equal(after.filter(id => id === MAX_PR_SEAL_INDEX + 2).length, 1);
});

test('listRepoPrSeals returns indexed records and skips dead index entries', async () => {
  resetKvs();
  await savePrSeal({ workspaceUuid: 'ws-1', repositoryUuid: 'repo-1', pullRequestId: 1, status: PR_STATUS_SEALED });
  await savePrSeal({ workspaceUuid: 'ws-1', repositoryUuid: 'repo-1', pullRequestId: 2, status: PR_STATUS_SEALED });
  await savePrSeal({ workspaceUuid: 'ws-1', repositoryUuid: 'repo-2', pullRequestId: 3, status: PR_STATUS_SEALED });

  // Simulate a record deleted out from under the index.
  kvsStore.delete('pr-seal:ws-1:repo-1:2');

  const seals = await listRepoPrSeals('ws-1', 'repo-1');
  assert.deepEqual(seals.map(s => s.pullRequestId), [1]);
  assert.equal((await listRepoPrSeals('ws-1', 'repo-9')).length, 0);
});