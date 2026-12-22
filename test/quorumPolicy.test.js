import test from 'node:test';
import assert from 'node:assert/strict';
import {
  MAX_QUORUM,
  MAX_QUORUM_APPROVALS,
  normaliseQuorumPolicy,
  evaluateQuorumPolicy,
  partitionApprovalsByStaleness,
  distinctApprovers,
  recordQuorumApproval,
  checkQuorumForSeal,
  getQuorumStatus,
  buildQuorumBlockMessage
} from '../src/core/quorumPolicy.js';
import { __reset as resetApi, __on as onApi, __response as response } from './helpers/forge-api.mjs';
import { __reset as resetKvs, __store as kvsStore, __failKey as failKey } from './helpers/forge-kvs.mjs';
import { makeIssue, makePage, makeComment, makeRemoteLink } from './helpers/fixtures.mjs';

/**
 * C1 — N-eye quorum policy (unit level).
 *
 * Pins the policy normalisation, the approval register, the staleness
 * rule, the seal-time decision and the block-message discipline of
 * core/quorumPolicy.js. The resolver wiring is covered in
 * uiResolver.test.js.
 */

// ---------------------------------------------------------------------------
// Shared environment (same healthy baseline as sodEngine.test.js)
// ---------------------------------------------------------------------------

function setupHappyPath(overrides = {}) {
  resetApi();
  resetKvs();

  const issue = overrides.issue || makeIssue();
  const comments = overrides.comments || [makeComment('acct-commenter', 'Cody Commenter')];
  const remoteLinks = overrides.remoteLinks || [
    makeRemoteLink('https://acme.atlassian.net/wiki/spaces/SPACE/pages/101', 'Runbook'),
    makeRemoteLink('https://github.com/acme/pay/pull/42', 'PR #42')
  ];
  const pages = overrides.pages || { '101': makePage({ id: '101', title: 'Runbook', version: 3 }) };
  const pageHistory = overrides.pageHistory || { '101': ['acct-spec-editor'] };

  onApi('/rest/api/3/issue/PAY-42/comment', () => response({ json: { comments } }));
  onApi('/rest/api/3/issue/PAY-42/remotelink', () => response({ json: remoteLinks }));
  onApi('/rest/api/3/issue/PAY-42', () => response({ json: issue }));
  onApi('/wiki/api/v2/pages/', ({ url }) => {
    const id = url.match(/pages\/(\d+)/)?.[1];
    const page = pages[id];
    return page ? response({ json: page }) : response({ status: 404, text: 'not found' });
  });
  onApi('/wiki/rest/api/content/', ({ url }) => {
    const id = url.match(/content\/(\d+)/)?.[1];
    return response({ json: { createdBy: { accountId: 'acct-page-creator' }, results: [{ contributors: { publishers: { users: (pageHistory[id] || []).map(a => ({ accountId: a })) } } }] } });
  });
  onApi('aegis_getCrossProductContext', () => response({ json: { data: { devOps: { issueWorkspaceAssociations: { nodes: [] } } } } }));
  onApi('aegis_getIssueTeams', () => response({ json: { data: { jira: { issue: { assignee: { teams: { nodes: [] } } } } } } }));
  onApi('aegis_getTeamMembers', () => response({ json: { data: { team: { members: { nodes: [] } } } } }));
  onApi('/rest/api/3/user?', () => response({ json: { displayName: 'Resolved Name', avatarUrls: { '24x24': 'https://a/x.png' } } }));
  onApi('/rest/api/3/project/search', () => response({ json: { values: [{ key: 'PAY', id: '1', name: 'Payments' }] } }));
  onApi('/rest/api/3/user/assignable/search', () => response({ json: [] }));
  onApi('/rest/api/3/serverInfo', () => response({ json: { baseUrl: 'https://acme.atlassian.net' } }));

  return { issue, comments, remoteLinks, pages, pageHistory };
}

const ISSUE_UPDATED = '2026-11-25T12:00:00.000+0000';

function issueDataWith(updated = ISSUE_UPDATED) {
  return { key: 'PAY-42', fields: { updated } };
}

function approvalEntry(accountId, issueUpdated = ISSUE_UPDATED) {
  return {
    accountId,
    displayName: null,
    recordedAt: '2026-11-25T10:00:00.000Z',
    issueUpdated,
    clearanceVerdict: 'CLEARED'
  };
}

function setRegister(approvals) {
  kvsStore.set('quorum-approvals:PAY-42', { issueKey: 'PAY-42', approvals, updatedAt: '2026-11-25T10:00:00.000Z' });
}

// ---------------------------------------------------------------------------
// Policy normalisation
// ---------------------------------------------------------------------------

test('no record → the legacy single-approver model, disclosed not assumed', () => {
  const policy = normaliseQuorumPolicy(undefined);
  assert.equal(policy.requiredApprovers, null);
  assert.equal(policy.configured, false);
  assert.deepEqual(policy.errors, []);
});

test('a non-object record is CORRUPT, never silently defaulted', () => {
  for (const raw of ['nope', 42, [3]]) {
    const policy = normaliseQuorumPolicy(raw);
    assert.ok(policy.errors.length > 0, `expected errors for ${JSON.stringify(raw)}`);
    assert.equal(policy.configured, false);
  }
});

test('bounds are enforced: only integers 1..' + MAX_QUORUM + ' are valid', () => {
  for (const bad of [0, -1, MAX_QUORUM + 1, 1.5, '3', null, NaN, true]) {
    const policy = normaliseQuorumPolicy({ requiredApprovers: bad });
    assert.ok(policy.errors.length > 0, `expected errors for requiredApprovers=${String(bad)}`);
  }
  assert.equal(normaliseQuorumPolicy({ requiredApprovers: 1 }).configured, true);
  assert.equal(normaliseQuorumPolicy({ requiredApprovers: MAX_QUORUM }).configured, true);
});

test('evaluateQuorumPolicy reports CORRUPT for a malformed record', async () => {
  resetKvs();
  kvsStore.set('policy:quorum', { requiredApprovers: 99 });
  const policy = await evaluateQuorumPolicy();
  assert.equal(policy.status, 'CORRUPT');
  assert.equal(policy.configured, false);
});

test('a KVS failure on the policy record propagates — the caller fails closed', async () => {
  resetKvs();
  failKey('policy:quorum');
  await assert.rejects(() => evaluateQuorumPolicy(), /policy:quorum/);
});

// ---------------------------------------------------------------------------
// Staleness partition + dedup
// ---------------------------------------------------------------------------

test('partition splits approvals by exact match of the issue updated stamp', () => {
  const approvals = [
    approvalEntry('acct-a', ISSUE_UPDATED),
    approvalEntry('acct-b', '2026-01-01T00:00:00.000+0000')
  ];
  const { fresh, stale } = partitionApprovalsByStaleness(approvals, ISSUE_UPDATED);
  assert.deepEqual(fresh.map(a => a.accountId), ['acct-a']);
  assert.deepEqual(stale.map(a => a.accountId), ['acct-b']);
});

test('an unreadable current updated stamp makes EVERY approval not-current (fail-closed)', () => {
  const approvals = [approvalEntry('acct-a'), approvalEntry('acct-b')];
  const { fresh, stale } = partitionApprovalsByStaleness(approvals, null);
  assert.equal(fresh.length, 0);
  assert.equal(stale.length, 2);
});

test('distinctApprovers dedupes by accountId and skips malformed entries', () => {
  const approvals = [
    approvalEntry('acct-a'),
    approvalEntry('acct-a'),
    approvalEntry('acct-b'),
    null,
    { noAccountId: true },
    'garbage'
  ];
  assert.deepEqual(distinctApprovers(approvals).map(a => a.accountId), ['acct-a', 'acct-b']);
});

// ---------------------------------------------------------------------------
// recordQuorumApproval — fail-closed recording
// ---------------------------------------------------------------------------

test('a corrupt policy blocks recording and nothing is written', async () => {
  setupHappyPath();
  kvsStore.set('policy:quorum', 'nope');
  const result = await recordQuorumApproval('PAY-42', 'acct-clean-1');
  assert.equal(result.status, 'CORRUPT');
  assert.equal(kvsStore.get('quorum-approvals:PAY-42'), undefined);
});

test('a missing actor is refused — approvals of nobody are never recorded', async () => {
  setupHappyPath();
  kvsStore.set('policy:quorum', { requiredApprovers: 2 });
  const result = await recordQuorumApproval('PAY-42', null);
  assert.equal(result.status, 'BLOCKED');
  assert.equal(result.reason, 'NO_ACTOR');
});

test('a contributor cannot join the quorum — CONFLICT blocks recording', async () => {
  setupHappyPath();
  kvsStore.set('policy:quorum', { requiredApprovers: 2 });
  // acct-reporter is the Jira reporter → demonstrated conflict.
  const result = await recordQuorumApproval('PAY-42', 'acct-reporter');
  assert.equal(result.status, 'BLOCKED');
  assert.equal(result.reason, 'CONFLICT');
  assert.ok(result.conflicts.length > 0);
  assert.equal(kvsStore.get('quorum-approvals:PAY-42'), undefined);
});

test('unreadable independence is not a clean one — INDETERMINATE blocks recording', async () => {
  setupHappyPath();
  kvsStore.set('policy:quorum', { requiredApprovers: 2 });
  onApi('/wiki/rest/api/content/', () => response({ status: 500, text: 'boom' }));
  const result = await recordQuorumApproval('PAY-42', 'acct-clean-1');
  assert.equal(result.status, 'BLOCKED');
  assert.equal(result.reason, 'INDETERMINATE');
  assert.ok(result.failedSources.some(s => s.startsWith('confluence:history')));
  assert.equal(kvsStore.get('quorum-approvals:PAY-42'), undefined);
});

test('a cleared independent approver is recorded with the current-state stamp', async () => {
  setupHappyPath();
  kvsStore.set('policy:quorum', { requiredApprovers: 2 });
  const result = await recordQuorumApproval('PAY-42', 'acct-clean-1', { displayName: 'Nina Neutral' });

  assert.equal(result.status, 'RECORDED');
  assert.equal(result.required, 2);
  assert.equal(result.recorded, 1);

  const register = kvsStore.get('quorum-approvals:PAY-42');
  assert.equal(register.approvals.length, 1);
  const entry = register.approvals[0];
  assert.equal(entry.accountId, 'acct-clean-1');
  assert.equal(entry.displayName, 'Nina Neutral');
  assert.equal(entry.issueUpdated, ISSUE_UPDATED);
  assert.equal(entry.clearanceVerdict, 'CLEARED');
});

test('re-recording REFRESHES the entry instead of duplicating it', async () => {
  setupHappyPath();
  kvsStore.set('policy:quorum', { requiredApprovers: 2 });
  await recordQuorumApproval('PAY-42', 'acct-clean-1');
  await recordQuorumApproval('PAY-42', 'acct-clean-1');

  const register = kvsStore.get('quorum-approvals:PAY-42');
  assert.equal(register.approvals.length, 1, 'one approver = one register entry');
});

test('distinct approvers accumulate on the register', async () => {
  setupHappyPath();
  kvsStore.set('policy:quorum', { requiredApprovers: 2 });
  await recordQuorumApproval('PAY-42', 'acct-clean-1');
  await recordQuorumApproval('PAY-42', 'acct-clean-2');

  const register = kvsStore.get('quorum-approvals:PAY-42');
  assert.equal(register.approvals.length, 2);
  assert.deepEqual(register.approvals.map(a => a.accountId).sort(), ['acct-clean-1', 'acct-clean-2']);
});

test('a full register refuses new approvers and never evicts recorded evidence', async () => {
  setupHappyPath();
  kvsStore.set('policy:quorum', { requiredApprovers: 2 });

  const full = [];
  for (let i = 0; i < MAX_QUORUM_APPROVALS; i++) {
    full.push(approvalEntry(`acct-fill-${i}`));
  }
  setRegister(full);

  const result = await recordQuorumApproval('PAY-42', 'acct-clean-1');
  assert.equal(result.status, 'BLOCKED');
  assert.equal(result.reason, 'REGISTER_FULL');

  const register = kvsStore.get('quorum-approvals:PAY-42');
  assert.equal(register.approvals.length, MAX_QUORUM_APPROVALS, 'nothing was evicted');
  assert.ok(!register.approvals.some(a => a.accountId === 'acct-clean-1'));
});

test('an issue-read failure propagates — never a silent record', async () => {
  setupHappyPath();
  kvsStore.set('policy:quorum', { requiredApprovers: 2 });
  onApi('/rest/api/3/issue/PAY-42', () => { throw new Error('simulated Jira outage'); });
  await assert.rejects(() => recordQuorumApproval('PAY-42', 'acct-clean-1'));
});

// ---------------------------------------------------------------------------
// checkQuorumForSeal — the seal-time decision
// ---------------------------------------------------------------------------

test('no policy → the legacy model is disclosed, quorum not applied', async () => {
  resetKvs();
  const quorum = await checkQuorumForSeal('PAY-42', 'acct-clean-1', issueDataWith());
  assert.equal(quorum.status, 'OK');
  assert.equal(quorum.quorumApplied, false);
  assert.equal(quorum.reason, 'NO_POLICY');
});

test('a corrupt policy blocks the seal decision as CORRUPT', async () => {
  resetKvs();
  kvsStore.set('policy:quorum', { requiredApprovers: 'three' });
  const quorum = await checkQuorumForSeal('PAY-42', 'acct-clean-1', issueDataWith());
  assert.equal(quorum.status, 'CORRUPT');
});

test('fewer current approvals than required → unsatisfied', async () => {
  resetKvs();
  kvsStore.set('policy:quorum', { requiredApprovers: 2 });
  setRegister([approvalEntry('acct-clean-1')]);

  const quorum = await checkQuorumForSeal('PAY-42', 'acct-clean-1', issueDataWith());
  assert.equal(quorum.quorumApplied, true);
  assert.equal(quorum.satisfied, false);
  assert.equal(quorum.current, 1);
  assert.equal(quorum.actorRecorded, true);
});

test('the required number of current approvals INCLUDING the sealing actor → satisfied', async () => {
  resetKvs();
  kvsStore.set('policy:quorum', { requiredApprovers: 2 });
  setRegister([approvalEntry('acct-clean-1'), approvalEntry('acct-clean-2')]);

  const quorum = await checkQuorumForSeal('PAY-42', 'acct-clean-2', issueDataWith());
  assert.equal(quorum.satisfied, true);
  assert.equal(quorum.current, 2);
  assert.equal(quorum.actorRecorded, true);
});

test('enough approvals but the sealing actor is NOT one of them → unsatisfied', async () => {
  resetKvs();
  kvsStore.set('policy:quorum', { requiredApprovers: 2 });
  setRegister([approvalEntry('acct-clean-1'), approvalEntry('acct-clean-2')]);

  const quorum = await checkQuorumForSeal('PAY-42', 'acct-outsider', issueDataWith());
  assert.equal(quorum.satisfied, false);
  assert.equal(quorum.actorRecorded, false);
});

test('stale approvals (issue changed since) do not count toward the quorum', async () => {
  resetKvs();
  kvsStore.set('policy:quorum', { requiredApprovers: 2 });
  setRegister([
    approvalEntry('acct-clean-1', '2026-01-01T00:00:00.000+0000'), // stale
    approvalEntry('acct-clean-2', '2026-01-01T00:00:00.000+0000')  // stale
  ]);

  const quorum = await checkQuorumForSeal('PAY-42', 'acct-clean-1', issueDataWith());
  assert.equal(quorum.current, 0);
  assert.equal(quorum.staleCount, 2);
  assert.equal(quorum.satisfied, false);
});

test('an unreadable current updated stamp counts NOTHING (fail-closed)', async () => {
  resetKvs();
  kvsStore.set('policy:quorum', { requiredApprovers: 1 });
  setRegister([approvalEntry('acct-clean-1')]);

  const quorum = await checkQuorumForSeal('PAY-42', 'acct-clean-1', issueDataWith(null));
  assert.equal(quorum.current, 0);
  assert.equal(quorum.satisfied, false);
  assert.equal(quorum.staleCount, 1);
});

test('a duplicated account in stored bytes cannot inflate the quorum', async () => {
  resetKvs();
  kvsStore.set('policy:quorum', { requiredApprovers: 2 });
  setRegister([approvalEntry('acct-clean-1'), approvalEntry('acct-clean-1')]);

  const quorum = await checkQuorumForSeal('PAY-42', 'acct-clean-1', issueDataWith());
  assert.equal(quorum.current, 1, 'one account = one approver, however many entries');
  assert.equal(quorum.satisfied, false);
});

// ---------------------------------------------------------------------------
// getQuorumStatus — read-only UI status
// ---------------------------------------------------------------------------

test('getQuorumStatus with no policy discloses configured:false and a null satisfied', async () => {
  setupHappyPath();
  const status = await getQuorumStatus('PAY-42');
  assert.equal(status.status, 'OK');
  assert.equal(status.configured, false);
  assert.equal(status.satisfied, null);
  assert.equal(status.required, null);
});

test('getQuorumStatus flags stale entries and counts current ones', async () => {
  setupHappyPath();
  kvsStore.set('policy:quorum', { requiredApprovers: 2 });
  setRegister([
    approvalEntry('acct-clean-1', ISSUE_UPDATED),
    approvalEntry('acct-clean-2', '2026-01-01T00:00:00.000+0000')
  ]);

  const status = await getQuorumStatus('PAY-42');
  assert.equal(status.status, 'OK');
  assert.equal(status.configured, true);
  assert.equal(status.current, 1);
  assert.equal(status.staleCount, 1);
  assert.equal(status.satisfied, false);

  const byId = Object.fromEntries(status.approvals.map(a => [a.accountId, a]));
  assert.equal(byId['acct-clean-1'].stale, false);
  assert.equal(byId['acct-clean-2'].stale, true);
});

test('getQuorumStatus is CORRUPT on a malformed policy and reads no issue', async () => {
  setupHappyPath();
  kvsStore.set('policy:quorum', 42);
  const status = await getQuorumStatus('PAY-42');
  assert.equal(status.status, 'CORRUPT');
  assert.equal(status.required, null);
});

// ---------------------------------------------------------------------------
// buildQuorumBlockMessage — the operator-facing block message
// ---------------------------------------------------------------------------

test('the block message states counts, staleness and the actor requirement', () => {
  const message = buildQuorumBlockMessage('PAY-42', {
    required: 3,
    recorded: 2,
    current: 1,
    staleCount: 1,
    actorRecorded: false
  });
  assert.match(message, /PAY-42/);
  assert.match(message, /3 distinct independent approver/);
  assert.match(message, /recorded approvals:\s+2/);
  assert.match(message, /current \(not stale\):\s+1/);
  assert.match(message, /stale \(issue changed since\):\s+1/);
  assert.match(message, /you are among the current approvers: NO/);
  // Both remediation notes fire: staleness AND the missing actor.
  assert.match(message, /stale approval was recorded BEFORE/i);
  assert.match(message, /not among the current recorded approvers/);
  assert.match(message, /SOX Section 404/);
});

test('the block message asks for more approvers only when the actor is recorded and none are stale', () => {
  const message = buildQuorumBlockMessage('PAY-42', {
    required: 3,
    recorded: 1,
    current: 1,
    staleCount: 0,
    actorRecorded: true
  });
  assert.match(message, /Ask 2 more independent team member/);
  assert.doesNotMatch(message, /stale approval was recorded BEFORE/i);
  assert.doesNotMatch(message, /not among the current recorded approvers/);
});