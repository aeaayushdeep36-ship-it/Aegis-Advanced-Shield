import test from 'node:test';
import assert from 'node:assert/strict';
import { bitbucketMergeCheckHandler, MAX_LINKED_ISSUES_CHECKED } from '../src/validators/bitbucketMergeCheck.js';
import { __reset as resetApi, __on as onApi, __response as response } from './helpers/forge-api.mjs';
import { __reset as resetKvs, __store as kvsStore, __failKey as failKey } from './helpers/forge-kvs.mjs';
import { makeIssue, makeSeal, withLinkedPages } from './helpers/fixtures.mjs';
import { computeHash, buildIssueSnapshot, extractPRLinks } from '../src/core/hasher.js';
import { extractLinkedPageIds } from '../src/core/confluenceLinks.js';
import { savePrSeal } from '../src/core/storage.js';
import { PR_STATUS_SEALED, PR_STATUS_TAMPERED } from '../src/core/prSeal.js';

/**
 * SHELVED BITBUCKET SOD — CUSTOM MERGE CHECK GATES
 * ------------------------------------------------
 * The merge check answers "may this code merge?" from RECORDED evidence
 * (the PR seal written by the watcher) plus a re-verification of any
 * linked Jira seals through the existing engine. Every block message must
 * name the control that blocked; every unreadable input must fail closed
 * with an availability message, never a silent pass.
 */

const WS = 'ws-uuid-1';
const REPO = 'repo-uuid-1';
const PR_ID = 42;
const HEAD = 'a'.repeat(40);

const PAYLOAD = {
  workspace: { uuid: WS },
  repository: { uuid: REPO },
  pullrequest: { id: PR_ID },
  trigger: { type: 'on-merge' }
};

function baseRecord(overrides = {}) {
  return {
    workspaceUuid: WS,
    repositoryUuid: REPO,
    pullRequestId: PR_ID,
    sourceBranch: 'feature/PAY-42',
    destinationBranch: 'main',
    headCommit: HEAD,
    author: { accountId: 'acct-author', uuid: null, displayName: 'Ann Author' },
    reviewers: [
      { accountId: 'acct-rev-1', uuid: null, status: 'APPROVED', timestamp: 't', approved: true },
      { accountId: 'acct-rev-2', uuid: null, status: 'changes_requested', timestamp: 't', approved: false }
    ],
    linkedIssueKeys: [],
    status: PR_STATUS_SEALED,
    sealedAt: '2026-12-20T10:00:00Z',
    updatedAt: '2026-12-20T10:00:00Z',
    tamperEvents: [],
    ...overrides
  };
}

/** Register the Jira routes for one issue key, mirroring the sweep tests. */
function routeIssue(key, { issue = makeIssue({ key }), remoteLinks = [] } = {}) {
  const links = withLinkedPages(remoteLinks, {});
  onApi(`/rest/api/3/issue/${key}/comment`, () => response({ json: { comments: [] } }));
  onApi(`/rest/api/3/issue/${key}/remotelink`, () => response({ json: links }));
  onApi(`/rest/api/3/issue/${key}`, () => response({ json: issue }));
  return links;
}

function routeShared() {
  onApi('/wiki/api/v2/pages/', () => response({ status: 404, text: 'not found' }));
  onApi('/wiki/rest/api/content/', () => response({ json: { createdBy: { accountId: 'acct-creator' }, results: [] } }));
  onApi('aegis_getCrossProductContext', () => response({ json: { data: { devOps: { issueWorkspaceAssociations: { nodes: [] } } } } }));
}

function resetEnv() {
  resetApi();
  resetKvs();
  routeShared();
}

/** Store a Jira seal whose digest matches the live state served for `key`. */
function storeIntactSeal(key) {
  const issue = makeIssue({ key });
  const links = withLinkedPages([], {});
  const snapshot = buildIssueSnapshot(issue, [], extractPRLinks(links), extractLinkedPageIds(links));
  kvsStore.set(`seal:${key}`, makeSeal({ issueKey: key, sealedHash: computeHash(snapshot), snapshot, linkedPageIds: [] }));
}

/** Store a Jira seal whose digest will NOT match the live state. */
function storeTamperedSeal(key) {
  const issue = makeIssue({ key });
  const links = withLinkedPages([], {});
  const snapshot = buildIssueSnapshot(issue, [], extractPRLinks(links), extractLinkedPageIds(links));
  kvsStore.set(`seal:${key}`, makeSeal({ issueKey: key, sealedHash: 'f'.repeat(64), snapshot, linkedPageIds: [] }));
}

// ---------------------------------------------------------------------------
// Gate 0 / 1: payload and record presence
// ---------------------------------------------------------------------------

test('a payload without usable ids fails closed with an availability message', async () => {
  resetEnv();
  for (const payload of [
    undefined,
    {},
    { workspace: { uuid: WS }, repository: { uuid: REPO }, pullrequest: { id: 'nope' } }
  ]) {
    const result = await bitbucketMergeCheckHandler(payload);
    assert.equal(result.success, false);
    assert.match(result.message, /evaluation incomplete/i);
    assert.match(result.message, /did not receive usable/);
  }
});

test('a merge with no PR seal record passes with an explicit coverage disclosure', async () => {
  resetEnv();
  const result = await bitbucketMergeCheckHandler(PAYLOAD);
  assert.equal(result.success, true);
  assert.match(result.message, /no pull-request seal record/);
  assert.match(result.message, /NOT evaluated/);
  assert.match(result.message, /coverage disclosure, not a pass/);
});

// ---------------------------------------------------------------------------
// Gates 2-4: seal integrity, dual control, author independence
// ---------------------------------------------------------------------------

test('a TAMPERED seal blocks the merge and names the recorded events', async () => {
  resetEnv();
  await savePrSeal(baseRecord({
    status: PR_STATUS_TAMPERED,
    tamperEvents: [{
      field: 'bitbucket_push',
      before: HEAD,
      after: 'b'.repeat(40),
      actor: 'acct-author',
      timestamp: '2026-12-20T11:00:00Z',
      diff: ['push to source branch feature/PAY-42 (head bbbb) after approval']
    }]
  }));

  const result = await bitbucketMergeCheckHandler(PAYLOAD);
  assert.equal(result.success, false);
  assert.match(result.message, /MERGE BLOCKED/);
  assert.match(result.message, /TAMPERED/);
  assert.match(result.message, /bitbucket_push/);
});

test('zero recorded approvals blocks the merge (dual control)', async () => {
  resetEnv();
  await savePrSeal(baseRecord({
    reviewers: [
      { accountId: 'acct-rev-1', uuid: null, status: 'changes_requested', timestamp: 't', approved: false }
    ]
  }));

  const result = await bitbucketMergeCheckHandler(PAYLOAD);
  assert.equal(result.success, false);
  assert.match(result.message, /No recorded approvals/);
  assert.match(result.message, /dual control/i);
});

test('an empty reviewer list blocks the merge', async () => {
  resetEnv();
  await savePrSeal(baseRecord({ reviewers: [] }));
  const result = await bitbucketMergeCheckHandler(PAYLOAD);
  assert.equal(result.success, false);
  assert.match(result.message, /No recorded approvals/);
});

test('author self-approval blocks the merge on account ID', async () => {
  resetEnv();
  await savePrSeal(baseRecord({
    reviewers: [
      { accountId: 'acct-author', uuid: null, status: 'APPROVED', timestamp: 't', approved: true }
    ]
  }));

  const result = await bitbucketMergeCheckHandler(PAYLOAD);
  assert.equal(result.success, false);
  assert.match(result.message, /author is also recorded as an approver/);
  assert.match(result.message, /SOX Section 404/);
});

test('author self-approval blocks on UUID when account IDs are absent', async () => {
  resetEnv();
  await savePrSeal(baseRecord({
    author: { accountId: null, uuid: 'uuid-author', displayName: 'Ann Author' },
    reviewers: [
      { accountId: null, uuid: 'uuid-author', status: 'APPROVED', timestamp: 't', approved: true }
    ]
  }));

  const result = await bitbucketMergeCheckHandler(PAYLOAD);
  assert.equal(result.success, false);
  assert.match(result.message, /author is also recorded as an approver/);
});

test('a clean recorded seal passes and states exactly what was verified', async () => {
  resetEnv();
  await savePrSeal(baseRecord());
  const result = await bitbucketMergeCheckHandler(PAYLOAD);
  assert.equal(result.success, true);
  assert.match(result.message, /merge check passed/);
  assert.match(result.message, /1 recorded approval\(s\)/);
  assert.match(result.message, /no linked Jira issues/);
});

// ---------------------------------------------------------------------------
// Gate 5: linked Jira seal integrity
// ---------------------------------------------------------------------------

test('a linked issue with no Jira seal passes and is disclosed as unsealed', async () => {
  resetEnv();
  await savePrSeal(baseRecord({ linkedIssueKeys: ['PAY-42'] }));
  const result = await bitbucketMergeCheckHandler(PAYLOAD);
  assert.equal(result.success, true);
  assert.match(result.message, /carry no Jira seal \(nothing to re-verify\)/);
  assert.doesNotMatch(result.message, /re-verified intact/);
});

test('an intact linked Jira seal passes and is counted as re-verified', async () => {
  resetEnv();
  storeIntactSeal('PAY-42');
  routeIssue('PAY-42');
  await savePrSeal(baseRecord({ linkedIssueKeys: ['PAY-42'] }));
  const result = await bitbucketMergeCheckHandler(PAYLOAD);
  assert.equal(result.success, true);
  assert.match(result.message, /1 linked Jira seal\(s\) re-verified intact/);
});

test('a TAMPERED linked Jira seal blocks the merge', async () => {
  resetEnv();
  storeTamperedSeal('PAY-42');
  routeIssue('PAY-42');
  await savePrSeal(baseRecord({ linkedIssueKeys: ['PAY-42'] }));

  const result = await bitbucketMergeCheckHandler(PAYLOAD);
  assert.equal(result.success, false);
  assert.match(result.message, /MERGE BLOCKED/);
  assert.match(result.message, /TAMPERED seal/);
  assert.match(result.message, /PAY-42/);
});

test('an unverifiable linked Jira seal fails closed with an availability message', async () => {
  resetEnv();
  storeIntactSeal('PAY-42');
  onApi('/rest/api/3/issue/PAY-42', () => { throw new Error('boom'); });
  await savePrSeal(baseRecord({ linkedIssueKeys: ['PAY-42'] }));

  const result = await bitbucketMergeCheckHandler(PAYLOAD);
  assert.equal(result.success, false);
  assert.match(result.message, /evaluation incomplete/i);
  assert.match(result.message, /could not be fully re-verified/);
  // An availability failure is not a violation claim.
  assert.doesNotMatch(result.message, /Segregation of Duties Violation/);
});

test('the linked-issue cap is disclosed in the pass message', async () => {
  resetEnv();
  const keys = Array.from({ length: MAX_LINKED_ISSUES_CHECKED + 1 }, (_, i) => `PAY-${100 + i}`);
  await savePrSeal(baseRecord({ linkedIssueKeys: keys }));

  const result = await bitbucketMergeCheckHandler(PAYLOAD);
  assert.equal(result.success, true);
  assert.match(result.message, new RegExp(`1 further linked issue\\(s\\) not checked — cap of ${MAX_LINKED_ISSUES_CHECKED}`));
  assert.match(result.message, new RegExp(`${MAX_LINKED_ISSUES_CHECKED} linked issue\\(s\\) carry no Jira seal`));
});

// ---------------------------------------------------------------------------
// Fail-closed posture
// ---------------------------------------------------------------------------

test('an unreadable PR seal record blocks the merge instead of passing', async () => {
  resetEnv();
  await savePrSeal(baseRecord());
  failKey(`pr-seal:${WS}:${REPO}:${PR_ID}`);

  const result = await bitbucketMergeCheckHandler(PAYLOAD);
  assert.equal(result.success, false);
  assert.match(result.message, /evaluation incomplete/i);
});

test('an outage while re-verifying a linked seal fails closed as unavailable', async () => {
  resetEnv();
  await savePrSeal(baseRecord({ linkedIssueKeys: ['PAY-42'] }));
  storeIntactSeal('PAY-42');
  // The remote-link source of the linked seal is down: the seal can be
  // neither proven intact nor proven tampered, so the merge must not
  // proceed on a guess. Registered AFTER routeIssue: the fake's handler
  // map is keyed by pattern, so this overwrites routeIssue's remotelink
  // entry while leaving its issue and comment entries in place.
  routeIssue('PAY-42');
  onApi('/rest/api/3/issue/PAY-42/remotelink', () => { throw new Error('outage'); });

  const result = await bitbucketMergeCheckHandler(PAYLOAD);
  assert.equal(result.success, false);
  assert.match(result.message, /evaluation incomplete/i);
  assert.match(result.message, /could not be fully re-verified/);
});