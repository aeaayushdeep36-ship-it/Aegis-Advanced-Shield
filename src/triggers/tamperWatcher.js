/**
 * tamperWatcher.js — Aegis Shield Event-Driven Tamper Detection Trigger
 *
 * This Forge trigger handler fires on two events:
 *   - avi:jira:updated:issue       → A Jira issue was modified
 *   - avi:confluence:updated:page  → A Confluence page was modified
 *
 * For each event, it checks whether the modified resource is part of
 * an active Aegis cryptographic seal. If so, it recomputes the SHA-256
 * hash and compares against the stored sealed hash.
 *
 * On mismatch: marks the seal as TAMPERED and posts a warning comment
 * on the linked Jira issue.
 *
 * TRIGGER EXECUTION IDENTITY
 * --------------------------
 * A Forge trigger has NO user context. Every REST call made from this
 * handler therefore runs as the APP (api.asApp()), not as a user. The
 * previous implementation called the shared clients with their default
 * asUser() behaviour, which means the underlying requests either failed
 * outright or were evaluated against a nonexistent user — in practice
 * the tamper check could never read the issue it was supposed to verify.
 * The engine now takes an explicit `as: 'app'` option and this handler
 * always uses it.
 *
 * ANTI-LOOP GUARD
 * ---------------
 * When Aegis posts a comment, that triggers avi:jira:updated:issue again.
 * Two mechanisms prevent the loop:
 *
 *   1. Comment-only updates are skipped — a comment does not change the
 *      sealed snapshot (the snapshot deliberately excludes comments), so
 *      re-evaluating on a comment can only ever produce a false alarm.
 *   2. App-originated updates are skipped — Aegis writes comments via
 *      asApp(), and the resulting event carries the app's identity rather
 *      than a human account ID.
 *
 * We additionally keep a 60-second debounce window ("last tamper alert
 * timestamp") so a burst of edits cannot produce an alert storm. The
 * debounce is stored on the seal record itself, so it survives across
 * separate trigger invocations.
 */

import { getSeal, updateSealStatus, getWatchingIssues } from '../core/storage.js';
import { evaluateTamper } from '../core/sodEngine.js';
import { addIssueComment } from '../services/jiraClient.js';

// Debounce window in milliseconds — prevents alert storms on rapid edits
const DEBOUNCE_MS = 60_000;

/**
 * Marker embedded in every Aegis-generated comment. The anti-loop guard
 * uses it to recognise Aegis's own writes with certainty, instead of
 * guessing from the absence of an actor ID (which also matches legitimate
 * anonymous or system-generated changes).
 */
export const AEGIS_COMMENT_MARKER = 'AEGIS-SHIELD-AUTOMATED-ALERT';

/**
 * tamperWatcherHandler(event)
 *
 * Main Forge trigger handler. Routes to the appropriate sub-handler
 * based on the event type.
 *
 * @param {object} event - Forge event payload
 */
export const tamperWatcherHandler = async (event) => {
  if (!event) return;

  const eventType = event.eventType || event.type || '';

  try {
    if (eventType === 'avi:jira:updated:issue') {
      await handleJiraIssueUpdate(event);
    } else if (eventType === 'avi:confluence:updated:page') {
      await handleConfluencePageUpdate(event);
    } else {
      console.warn(`[Aegis Tamper Watcher] Ignoring unrecognised event type: ${eventType}`);
    }
  } catch (err) {
    // A trigger that throws is retried by Forge, which can amplify load.
    // We catch at the top level so one bad event cannot cascade.
    console.error('[Aegis Tamper Watcher] Unhandled error:', err?.message);
  }
};

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

/**
 * isWithinDebounce(seal) — True when an alert was already raised inside the
 * debounce window.
 *
 * The window is measured from the LAST ALERT, not from the last check, so
 * a continuous stream of edits produces one alert per minute rather than
 * one per event.
 *
 * @param {object} seal
 * @returns {boolean}
 *
 * EXPORTED: the scheduled verification sweep raises alerts through the same
 * debounce window, so both detectors share one implementation and cannot
 * drift apart into an alert storm.
 */
export function isWithinDebounce(seal) {
  const lastAlert = seal?.lastTamperAlertAt;
  if (!lastAlert) return false;
  const lastAlertMs = new Date(lastAlert).getTime();
  // An unparseable timestamp must not permanently suppress alerts.
  if (!Number.isFinite(lastAlertMs)) return false;
  return Date.now() - lastAlertMs < DEBOUNCE_MS;
}

/**
 * extractChangelogItems(event) — Pull the changelog entries from an
 * avi:jira:updated:issue payload, tolerating the shape differences
 * between Atlassian trigger payload versions.
 *
 * @param {object} event
 * @returns {Array<object>}
 */
function extractChangelogItems(event) {
  const candidates = [
    event?.changelog?.items,
    event?.issue?.changelog?.histories,
    event?.issue?.fields?.changelog?.histories
  ];
  for (const candidate of candidates) {
    if (Array.isArray(candidate) && candidate.length > 0) return candidate;
  }
  return [];
}

/**
 * isCommentOnlyUpdate(event) — True when the update consists solely of
 * comment additions/edits.
 *
 * A comment does not alter the sealed snapshot (comments are deliberately
 * excluded from the attestation set), so re-evaluating on a comment-only
 * update can only produce noise.
 *
 * @param {object} event
 * @returns {boolean}
 */
function isCommentOnlyUpdate(event) {
  const items = extractChangelogItems(event);
  if (items.length === 0) return false;
  return items.every(item => item?.field === 'comment' || item?.fieldId === 'comment');
}

// ---------------------------------------------------------------------------
// Jira Issue Update Handler
// ---------------------------------------------------------------------------

/**
 * handleJiraIssueUpdate(event)
 *
 * Fires when any Jira issue is updated.
 * Only acts on issues that have an active Aegis seal.
 *
 * @param {object} event - avi:jira:updated:issue payload
 */
async function handleJiraIssueUpdate(event) {
  const issueKey = event?.issue?.key || event?.issueKey;
  if (!issueKey) return;

  // ---- Anti-loop guard 1: comment-only updates ----
  // Comments are excluded from the sealed snapshot by design, so a comment
  // change can never constitute tamper.
  if (isCommentOnlyUpdate(event)) return;

  // ---- Anti-loop guard 2: app-originated updates ----
  // Aegis posts its alerts with asApp(). Those events carry no human actor
  // and/or carry our own comment marker. Recognising them precisely avoids
  // the old behaviour of skipping EVERY update that lacked an actor ID,
  // which also silently ignored legitimate system-generated changes.
  const actorId = event?.actor?.accountId || event?.actorId || event?.user?.accountId;
  const actorType = event?.actor?.type || event?.actorType;

  if (actorType === 'app' || actorType === 'system') return;

  if (event?.issue?.fields?.comment?.comments?.some(c => String(c?.body?.text || '').includes(AEGIS_COMMENT_MARKER))) {
    return;
  }

  // ---- Check if this issue has an active seal ----
  const seal = await getSeal(issueKey);
  if (!seal) return; // Not sealed — nothing to check

  // ---- Debounce: skip if we already raised a tamper alert recently ----
  if (isWithinDebounce(seal)) return;

  // ---- Recompute and compare hashes ----
  try {
    // Triggers run without a user context: every API call must be made
    // as the app.
    const tamperResult = await evaluateTamper(issueKey, { as: 'app' });

    // An indeterminate result means we could not read a source. It is NOT
    // evidence of tampering, so we do not alert and do not void the seal —
    // but we must not silently mark it clean either. The seal keeps its
    // previous status and will be re-evaluated on the next event or on
    // demand via the reverify action.
    if (tamperResult.indeterminate) {
      console.warn(
        `[Aegis Tamper Watcher] Verification indeterminate for ${issueKey}: ${(tamperResult.failedSources || []).join(', ')}`
      );
      return;
    }

    if (!tamperResult.tampered) return; // Hashes match — no tamper

    // ---- TAMPERED: Update seal status and post alert ----
    const tamperDetail = {
      field: 'issue_snapshot',
      before: tamperResult.sealedHash,
      after: tamperResult.liveHash,
      actor: actorId || 'unknown',
      timestamp: new Date().toISOString(),
      diff: tamperResult.diff
    };

    // Persist the TAMPERED state BEFORE alerting. updateSealStatus stamps
    // lastTamperAlertAt, which starts the debounce window — doing it first
    // means a failure to post the comment cannot cause an alert storm.
    await updateSealStatus(issueKey, 'TAMPERED', tamperDetail);

    // Post tamper alert comment on the issue
    const diffText = tamperResult.diff.slice(0, 4).join('\n');
    const alertText = `POST-APPROVAL TAMPER DETECTED on ${issueKey}!

This issue was cryptographically sealed at ${tamperResult.sealedAt} and has since been modified.

Changes detected:
${diffText}

Sealed Hash:  ${tamperResult.sealedHash}
Live Hash:    ${tamperResult.liveHash}

The approval seal has been VOIDED. A compliance officer must investigate before this change can proceed to production.

— Aegis Shield Automated Compliance Monitor
[${AEGIS_COMMENT_MARKER}]`;

    await addIssueComment(issueKey, alertText);

  } catch (err) {
    console.error(`[Aegis Tamper Watcher] Error processing ${issueKey}:`, err?.message);
  }
}

// ---------------------------------------------------------------------------
// Confluence Page Update Handler
// ---------------------------------------------------------------------------

/**
 * handleConfluencePageUpdate(event)
 *
 * Fires when any Confluence page is updated.
 * Looks up all Jira issues that have sealed this page as a linked spec.
 * For each watching issue, re-evaluates tamper status.
 *
 * @param {object} event - avi:confluence:updated:page payload
 */
async function handleConfluencePageUpdate(event) {
  const pageId = event?.page?.id || event?.content?.id || event?.pageId;
  if (!pageId) return;

  // Find all Jira issues watching this page
  const watchingIssues = await getWatchingIssues(String(pageId));
  if (!watchingIssues || watchingIssues.length === 0) return;

  const editorId = event?.actor?.accountId || event?.updatedBy?.accountId || event?.actorId;

  // Check each watching issue for tamper.
  // Failures are isolated per issue so one unreachable seal cannot prevent
  // the others from being checked.
  for (const issueKey of watchingIssues) {
    let seal;
    try {
      seal = await getSeal(issueKey);
    } catch (err) {
      console.error(`[Aegis Tamper Watcher] Could not read seal for ${issueKey}:`, err?.message);
      continue;
    }
    if (!seal) continue;

    // Debounce
    if (isWithinDebounce(seal)) continue;

    try {
      // Triggers run without a user context: every API call must be made
      // as the app.
      const tamperResult = await evaluateTamper(issueKey, { as: 'app' });

      if (tamperResult.indeterminate) {
        console.warn(
          `[Aegis Tamper Watcher] Verification indeterminate for ${issueKey} (page ${pageId}): ${(tamperResult.failedSources || []).join(', ')}`
        );
        continue;
      }

      if (!tamperResult.tampered) continue;

      const tamperDetail = {
        field: 'confluence_spec',
        pageId: String(pageId),
        before: tamperResult.sealedHash,
        after: tamperResult.liveHash,
        actor: editorId || 'unknown',
        timestamp: new Date().toISOString(),
        diff: tamperResult.diff
      };

      // Persist the TAMPERED state BEFORE alerting so the debounce window
      // starts even if the comment fails to post.
      await updateSealStatus(issueKey, 'TAMPERED', tamperDetail);

      const alertText = `SPEC DRIFT DETECTED on ${issueKey} — Confluence Page Modified Post-Approval!

The linked Confluence specification (page ID: ${pageId}) was modified after this issue's seal was applied. The SHA-256 digest of the attested content no longer matches the digest recorded at seal time.

Sealed Hash:  ${tamperResult.sealedHash}
Live Hash:    ${tamperResult.liveHash}

The approval seal has been VOIDED and any Jira transition on this issue is blocked pending review. A compliance officer must review the page changes and re-seal this issue.

— Aegis Shield Automated Compliance Monitor
[${AEGIS_COMMENT_MARKER}]`;

      await addIssueComment(issueKey, alertText);

    } catch (err) {
      // One failing issue must not stop the remaining watchers from being
      // evaluated, and must never propagate out of the trigger.
      console.error(`[Aegis Tamper Watcher] Error checking ${issueKey} for page ${pageId}:`, err?.message);
    }
  }
}
