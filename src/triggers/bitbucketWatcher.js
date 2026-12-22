/**
 * bitbucketWatcher.js — Aegis Shield Bitbucket PR-Seal Trigger
 *
 * This Forge trigger keeps the pull-request seal register (storage.js,
 * `pr-seal:<workspace>:<repository>:<prId>`) in step with three documented
 * Bitbucket events:
 *
 *   avi:bitbucket:updated:pullrequest-reviewer-status
 *       → the approval state of a PR changed. Creates or updates the seal:
 *         author, approver list, source-branch head, linked Jira keys.
 *   avi:bitbucket:push:repository
 *       → code landed on a branch. Any SEALED seal whose source branch
 *       matches the pushed ref becomes TAMPERED: the code that was approved
 *       is no longer the code that will merge.
 *   avi:bitbucket:fulfilled:pullrequest
 *       → the PR merged. A TAMPERED seal stays TAMPERED and gains a
 *       `merged_while_tampered` event (the merge happened anyway — that is
 *       a finding, not a status reset); a clean seal becomes MERGED.
 *
 * TRIGGER EXECUTION IDENTITY
 * --------------------------
 * Like every Forge trigger this handler has no user context. It makes no
 * REST calls at all — it only reads and writes KVS — so identity is moot
 * here; the Jira-side re-verification lives in the merge check, which runs
 * as the app explicitly.
 *
 * SHAPE TOLERANCE
 * ---------------
 * Trigger payload versions drift. Every field is read defensively (see
 * core/prSeal.js): a malformed reviewer list yields unknown coverage, never
 * a fabricated approval; a missing head is null, never ''. An event we
 * cannot act on is logged and dropped — it must never throw into the
 * platform's retry loop.
 */

import { getPrSeal, savePrSeal, listRepoPrSeals } from '../core/storage.js';
import {
  PR_STATUS_SEALED,
  PR_STATUS_TAMPERED,
  PR_STATUS_MERGED,
  mapReviewers,
  authorIdentity,
  extractLinkedIssueKeys,
  branchHeadHash,
  branchName
} from '../core/prSeal.js';

/**
 * bitbucketWatcherHandler(event)
 *
 * @param {object} event - Forge trigger payload
 */
export const bitbucketWatcherHandler = async (event) => {
  if (!event) return;

  const eventType = event.eventType || event.type || '';

  try {
    if (eventType === 'avi:bitbucket:updated:pullrequest-reviewer-status') {
      await handleReviewerStatus(event);
    } else if (eventType === 'avi:bitbucket:push:repository') {
      await handlePush(event);
    } else if (eventType === 'avi:bitbucket:fulfilled:pullrequest') {
      await handleFulfilled(event);
    } else {
      console.warn(`[Aegis Bitbucket Watcher] Ignoring unrecognised event type: ${eventType}`);
    }
  } catch (err) {
    // A trigger that throws is retried by Forge, which can amplify load.
    console.error('[Aegis Bitbucket Watcher] Unhandled error:', err?.message);
  }
};

/**
 * idsFromEvent(event) — the (workspace, repository, prId) triple, or null.
 *
 * @param {object} event
 * @returns {{workspaceUuid: string, repositoryUuid: string, pullRequestId: number}|null}
 */
function idsFromEvent(event) {
  const workspaceUuid = event?.workspace?.uuid;
  const repositoryUuid = event?.repository?.uuid;
  const pullRequestId = Number(event?.pullrequest?.id);
  if (typeof workspaceUuid !== 'string' || !workspaceUuid) return null;
  if (typeof repositoryUuid !== 'string' || !repositoryUuid) return null;
  if (!Number.isInteger(pullRequestId) || pullRequestId <= 0) return null;
  return { workspaceUuid, repositoryUuid, pullRequestId };
}

// ---------------------------------------------------------------------------
// Reviewer status → create / update the seal
// ---------------------------------------------------------------------------

async function handleReviewerStatus(event) {
  const ids = idsFromEvent(event);
  if (!ids) {
    console.warn('[Aegis Bitbucket Watcher] reviewer-status event without usable ids; ignored');
    return;
  }

  const pr = event.pullrequest || {};
  const now = new Date().toISOString();
  const actorId = event?.actor?.accountId || null;

  const reviewers = mapReviewers(event.reviewers);
  const author = authorIdentity(pr.author);
  const sourceBranch = branchName(pr.source);
  const destinationBranch = branchName(pr.destination);
  const head = branchHeadHash(pr.source);
  const linked = extractLinkedIssueKeys(pr.title, sourceBranch, destinationBranch);

  const existing = await getPrSeal(ids.workspaceUuid, ids.repositoryUuid, ids.pullRequestId);

  // ---- First observation: open the seal ----
  if (!existing) {
    await savePrSeal({
      workspaceUuid: ids.workspaceUuid,
      repositoryUuid: ids.repositoryUuid,
      pullRequestId: ids.pullRequestId,
      sourceBranch,
      destinationBranch,
      headCommit: head,
      author,
      reviewers,
      linkedIssueKeys: linked,
      status: PR_STATUS_SEALED,
      sealedAt: now,
      updatedAt: now,
      reviewerStatusObserved: true,
      tamperEvents: []
    });
    return;
  }

  // A merged PR is terminal: later reviewer noise must not rewrite history.
  if (existing.status === PR_STATUS_MERGED) return;

  const nextReviewers = reviewers;
  const nextLinked = [...new Set([...(existing.linkedIssueKeys || []), ...linked])];

  // The approved head moved between two observations: the code that was
  // approved is no longer the code on the branch. Same finding as a push.
  let status = existing.status;
  const tamperEvents = Array.isArray(existing.tamperEvents) ? [...existing.tamperEvents] : [];
  if (status === PR_STATUS_SEALED && head && existing.headCommit && head !== existing.headCommit) {
    status = PR_STATUS_TAMPERED;
    tamperEvents.push({
      field: 'bitbucket_source_branch_moved',
      before: existing.headCommit,
      after: head,
      actor: actorId,
      timestamp: now,
      diff: [`source branch head moved ${existing.headCommit} → ${head}`]
    });
  }

  await savePrSeal({
    ...existing,
    reviewers: nextReviewers,
    linkedIssueKeys: nextLinked,
    headCommit: head || existing.headCommit,
    status,
    updatedAt: now,
    reviewerStatusObserved: true,
    tamperEvents
  });
}

// ---------------------------------------------------------------------------
// Push → void seals whose source branch received the push
// ---------------------------------------------------------------------------

async function handlePush(event) {
  const workspaceUuid = event?.workspace?.uuid;
  const repositoryUuid = event?.repository?.uuid;
  if (typeof workspaceUuid !== 'string' || !workspaceUuid) return;
  if (typeof repositoryUuid !== 'string' || !repositoryUuid) return;

  const push = event?.push;
  const ref = push?.ref;
  if (typeof ref !== 'string' || !ref) return;

  // refs/heads/<branch> for commit pushes; tag pushes carry refs/tags/...
  // and simply never match a source branch.
  const branch = ref.startsWith('refs/heads/') ? ref.slice('refs/heads/'.length) : ref;

  const seals = await listRepoPrSeals(workspaceUuid, repositoryUuid);
  const now = event.timestamp || new Date().toISOString();
  const actorId = event?.actor?.accountId || null;

  for (const seal of seals) {
    // Isolate failures: one unreachable seal must not skip the others.
    try {
      if (seal.status !== PR_STATUS_SEALED) continue;
      if (seal.sourceBranch !== branch) continue;

      const commits = Array.isArray(push.commits) ? push.commits : [];
      const after = typeof push.after === 'string' && push.after
        ? push.after
        : (commits.length ? commits[commits.length - 1]?.hash : null);

      await savePrSeal({
        ...seal,
        status: PR_STATUS_TAMPERED,
        updatedAt: now,
        tamperEvents: [
          ...(Array.isArray(seal.tamperEvents) ? seal.tamperEvents : []),
          {
            field: 'bitbucket_push',
            before: seal.headCommit,
            after,
            actor: actorId,
            timestamp: now,
            diff: [`push to source branch ${branch}${after ? ` (head ${after})` : ''} after approval`]
          }
        ]
      });
    } catch (err) {
      console.error(
        `[Aegis Bitbucket Watcher] Error voiding PR seal ${seal.pullRequestId} on push:`,
        err?.message
      );
    }
  }
}

// ---------------------------------------------------------------------------
// Fulfilled (merged) → close the seal, recording a tampered merge as a finding
// ---------------------------------------------------------------------------

async function handleFulfilled(event) {
  const ids = idsFromEvent(event);
  if (!ids) return;

  const existing = await getPrSeal(ids.workspaceUuid, ids.repositoryUuid, ids.pullRequestId);
  if (!existing) return;
  if (existing.status === PR_STATUS_MERGED) return;

  const pr = event.pullrequest || {};
  const mergeCommit = pr.mergeCommit && typeof pr.mergeCommit === 'object' ? pr.mergeCommit.hash : null;
  const now = event.timestamp || new Date().toISOString();
  const actorId = event?.actor?.accountId || null;

  const next = { ...existing, mergedAt: now, mergeCommit, updatedAt: now };

  if (existing.status === PR_STATUS_TAMPERED) {
    // The seal was voided and the code merged anyway. Resetting the status
    // to MERGED would bury that finding; the record keeps TAMPERED and
    // gains the event.
    next.tamperEvents = [
      ...(Array.isArray(existing.tamperEvents) ? existing.tamperEvents : []),
      {
        field: 'merged_while_tampered',
        before: existing.headCommit,
        after: mergeCommit,
        actor: actorId,
        timestamp: now,
        diff: ['pull request merged while its seal was TAMPERED']
      }
    ];
  } else {
    next.status = PR_STATUS_MERGED;
  }

  await savePrSeal(next);
}