import test from 'node:test';
import assert from 'node:assert/strict';
import { bitbucketWatcherHandler } from '../src/triggers/bitbucketWatcher.js';
import { __reset as resetKvs, __store as kvsStore } from './helpers/forge-kvs.mjs';
import { getPrSeal } from '../src/core/storage.js';

/**
 * SHELVED BITBUCKET SOD — PR SEAL WATCHER TRIGGER
 * -----------------------------------------------
 * The watcher is the evidence recorder for the merge check: reviewer-status
 * events open/update a PR seal, push events void seals whose approved code
 * changed, fulfilled events close the seal — and a merge that happens while
 * the seal was TAMPERED stays a finding instead of being rewritten as clean.
 *
 * No Bitbucket REST fake is needed: the watcher makes no REST calls at all.
 */

const WS = 'ws-uuid-1';
const REPO = 'repo-uuid-1';
const PR_ID = 42;
const HEAD_A = 'a'.repeat(40);
const HEAD_B = 'b'.repeat(40);

function reviewerStatusEvent(overrides = {}) {
  return {
    eventType: 'avi:bitbucket:updated:pullrequest-reviewer-status',
    workspace: { uuid: WS },
    repository: { uuid: REPO },
    pullrequest: {
      id: PR_ID,
      state: 'OPEN',
      title: 'Fix PAY-42 login redirect',
      source: { branch: 'feature/PAY-42', commit: { hash: HEAD_A } },
      destination: { branch: 'main' },
      author: { accountId: 'acct-author', displayName: 'Ann Author' }
    },
    reviewers: {
      value: [
        { user: { accountId: 'acct-rev-1' }, status: 'APPROVED', timestamp: '2026-12-20T10:00:00Z' },
        { user: { accountId: 'acct-rev-2' }, status: 'changes_requested', timestamp: '2026-12-20T10:05:00Z' }
      ],
      truncated: false
    },
    actor: { accountId: 'acct-rev-1' },
    ...overrides
  };
}

function pushEvent(overrides = {}) {
  return {
    eventType: 'avi:bitbucket:push:repository',
    workspace: { uuid: WS },
    repository: { uuid: REPO },
    push: {
      ref: 'refs/heads/feature/PAY-42',
      after: HEAD_B,
      commits: [{ hash: HEAD_B }],
      created: false,
      closed: false,
      forced: false,
      truncated: false
    },
    actor: { accountId: 'acct-author' },
    timestamp: '2026-12-20T11:00:00Z',
    ...overrides
  };
}

function fulfilledEvent(overrides = {}) {
  return {
    eventType: 'avi:bitbucket:fulfilled:pullrequest',
    workspace: { uuid: WS },
    repository: { uuid: REPO },
    pullrequest: { id: PR_ID, state: 'MERGED', mergeCommit: { hash: 'c'.repeat(40) } },
    actor: { accountId: 'acct-rev-1' },
    timestamp: '2026-12-20T12:00:00Z',
    ...overrides
  };
}

function resetEnv() {
  resetKvs();
}

// ---------------------------------------------------------------------------
// Reviewer status → create / update
// ---------------------------------------------------------------------------

test('the first reviewer-status event opens a SEALED seal with full evidence', async () => {
  resetEnv();
  await bitbucketWatcherHandler(reviewerStatusEvent());

  const seal = await getPrSeal(WS, REPO, PR_ID);
  assert.equal(seal.status, 'SEALED');
  assert.equal(seal.sourceBranch, 'feature/PAY-42');
  assert.equal(seal.destinationBranch, 'main');
  assert.equal(seal.headCommit, HEAD_A);
  assert.equal(seal.author.accountId, 'acct-author');
  assert.equal(seal.linkedIssueKeys.includes('PAY-42'), true);
  const approved = seal.reviewers.filter(r => r.approved);
  assert.equal(approved.length, 1);
  assert.equal(approved[0].accountId, 'acct-rev-1');
  assert.ok(seal.sealedAt);

  // The repository index must carry the id so the push handler can find it.
  assert.deepEqual(kvsStore.get(`pr-seal-index:${WS}:${REPO}`), [PR_ID]);
});

test('a later reviewer-status event refreshes the approver list while SEALED', async () => {
  resetEnv();
  await bitbucketWatcherHandler(reviewerStatusEvent());

  const updated = reviewerStatusEvent({
    reviewers: {
      value: [
        { user: { accountId: 'acct-rev-1' }, status: 'APPROVED', timestamp: '2026-12-20T10:00:00Z' },
        { user: { accountId: 'acct-rev-2' }, status: 'APPROVED', timestamp: '2026-12-20T10:30:00Z' }
      ]
    }
  });
  await bitbucketWatcherHandler(updated);

  const seal = await getPrSeal(WS, REPO, PR_ID);
  assert.equal(seal.status, 'SEALED');
  assert.equal(seal.reviewers.filter(r => r.approved).length, 2);
  assert.deepEqual(seal.tamperEvents, []);
});

test('a moved source-branch head between observations voids the seal', async () => {
  resetEnv();
  await bitbucketWatcherHandler(reviewerStatusEvent());

  const moved = reviewerStatusEvent({
    pullrequest: {
      id: PR_ID,
      title: 'Fix PAY-42 login redirect',
      source: { branch: 'feature/PAY-42', commit: { hash: HEAD_B } },
      destination: { branch: 'main' },
      author: { accountId: 'acct-author' }
    }
  });
  await bitbucketWatcherHandler(moved);

  const seal = await getPrSeal(WS, REPO, PR_ID);
  assert.equal(seal.status, 'TAMPERED');
  assert.equal(seal.headCommit, HEAD_B);
  assert.equal(seal.tamperEvents.length, 1);
  assert.equal(seal.tamperEvents[0].field, 'bitbucket_source_branch_moved');
  assert.equal(seal.tamperEvents[0].before, HEAD_A);
  assert.equal(seal.tamperEvents[0].after, HEAD_B);
});

test('reviewer noise after a merge never rewrites a MERGED seal', async () => {
  resetEnv();
  await bitbucketWatcherHandler(reviewerStatusEvent());
  await bitbucketWatcherHandler(fulfilledEvent());
  const merged = await getPrSeal(WS, REPO, PR_ID);
  assert.equal(merged.status, 'MERGED');

  await bitbucketWatcherHandler(reviewerStatusEvent({
    pullrequest: {
      id: PR_ID,
      source: { branch: 'feature/PAY-42', commit: { hash: HEAD_B } },
      destination: { branch: 'main' },
      author: { accountId: 'acct-author' }
    }
  }));

  const after = await getPrSeal(WS, REPO, PR_ID);
  assert.equal(after.status, 'MERGED');
  assert.equal(after.headCommit, merged.headCommit);
});

// ---------------------------------------------------------------------------
// Push → void seals whose source branch received the push
// ---------------------------------------------------------------------------

test('a push to the source branch voids the SEALED seal and only that seal', async () => {
  resetEnv();
  await bitbucketWatcherHandler(reviewerStatusEvent());
  // A second PR on a different branch must be untouched.
  await bitbucketWatcherHandler(reviewerStatusEvent({
    pullrequest: {
      id: PR_ID + 1,
      title: 'Other change',
      source: { branch: 'feature/other', commit: { hash: HEAD_A } },
      destination: { branch: 'main' },
      author: { accountId: 'acct-author' }
    }
  }));

  await bitbucketWatcherHandler(pushEvent());

  const voided = await getPrSeal(WS, REPO, PR_ID);
  assert.equal(voided.status, 'TAMPERED');
  assert.equal(voided.tamperEvents[0].field, 'bitbucket_push');
  assert.equal(voided.tamperEvents[0].after, HEAD_B);

  const untouched = await getPrSeal(WS, REPO, PR_ID + 1);
  assert.equal(untouched.status, 'SEALED');
});

test('a push to an unrelated branch and to tags void nothing', async () => {
  resetEnv();
  await bitbucketWatcherHandler(reviewerStatusEvent());

  await bitbucketWatcherHandler(pushEvent({
    push: { ref: 'refs/heads/main', after: HEAD_B, commits: [] }
  }));
  assert.equal((await getPrSeal(WS, REPO, PR_ID)).status, 'SEALED');

  await bitbucketWatcherHandler(pushEvent({
    push: { ref: 'refs/tags/v1.0', after: HEAD_B, commits: [] }
  }));
  assert.equal((await getPrSeal(WS, REPO, PR_ID)).status, 'SEALED');
});

test('a push without a usable ref or ids is a silent no-op', async () => {
  resetEnv();
  await bitbucketWatcherHandler(reviewerStatusEvent());
  await bitbucketWatcherHandler(pushEvent({ push: { commits: [] } }));
  await bitbucketWatcherHandler(pushEvent({ workspace: {} }));
  assert.equal((await getPrSeal(WS, REPO, PR_ID)).status, 'SEALED');
});

// ---------------------------------------------------------------------------
// Fulfilled (merged) → close the seal
// ---------------------------------------------------------------------------

test('a fulfilled event closes a clean seal as MERGED', async () => {
  resetEnv();
  await bitbucketWatcherHandler(reviewerStatusEvent());
  await bitbucketWatcherHandler(fulfilledEvent());

  const seal = await getPrSeal(WS, REPO, PR_ID);
  assert.equal(seal.status, 'MERGED');
  assert.equal(seal.mergeCommit, 'c'.repeat(40));
  assert.ok(seal.mergedAt);
});

test('a fulfilled event on a TAMPERED seal keeps TAMPERED and records the merge', async () => {
  resetEnv();
  await bitbucketWatcherHandler(reviewerStatusEvent());
  await bitbucketWatcherHandler(pushEvent());
  await bitbucketWatcherHandler(fulfilledEvent());

  const seal = await getPrSeal(WS, REPO, PR_ID);
  assert.equal(seal.status, 'TAMPERED');
  assert.ok(seal.mergedAt);
  assert.equal(seal.mergeCommit, 'c'.repeat(40));
  const last = seal.tamperEvents[seal.tamperEvents.length - 1];
  assert.equal(last.field, 'merged_while_tampered');
});

test('a fulfilled event for an unrecorded PR is a silent no-op', async () => {
  resetEnv();
  await bitbucketWatcherHandler(fulfilledEvent());
  assert.equal(await getPrSeal(WS, REPO, PR_ID), null);
});

// ---------------------------------------------------------------------------
// Robustness — the trigger must never throw into the platform retry loop
// ---------------------------------------------------------------------------

test('the watcher never throws on malformed or unknown events', async () => {
  resetEnv();
  await assert.doesNotReject(bitbucketWatcherHandler(undefined));
  await assert.doesNotReject(bitbucketWatcherHandler(null));
  await assert.doesNotReject(bitbucketWatcherHandler({ eventType: 'avi:bitbucket:unknown:thing' }));
  await assert.doesNotReject(bitbucketWatcherHandler({ eventType: 'avi:bitbucket:updated:pullrequest-reviewer-status' }));
  await assert.doesNotReject(bitbucketWatcherHandler({
    eventType: 'avi:bitbucket:updated:pullrequest-reviewer-status',
    workspace: { uuid: WS },
    repository: { uuid: REPO },
    pullrequest: { id: 'not-a-number' }
  }));
  assert.equal(await getPrSeal(WS, REPO, PR_ID), null);
});

test('a malformed reviewer list yields unknown coverage, not a fabricated approval', async () => {
  resetEnv();
  await bitbucketWatcherHandler(reviewerStatusEvent({ reviewers: 'garbage' }));

  const seal = await getPrSeal(WS, REPO, PR_ID);
  assert.equal(seal.status, 'SEALED');
  assert.deepEqual(seal.reviewers, []);
});