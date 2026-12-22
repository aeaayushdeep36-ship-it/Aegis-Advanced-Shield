/**
 * verificationSweep.js — Aegis Shield Scheduled Verification Sweep
 *
 * WHY THIS EXISTS
 * ---------------
 * The tamper watcher (tamperWatcher.js) is EVENT-driven: it catches drift
 * the moment a Jira issue or a watched Confluence page changes. That
 * covers everything the platform tells us about — but it cannot cover a
 * change we were never told about: an edit delivered while the app was
 * uninstalled, an event lost in transit, a seal created before a trigger
 * was registered, or a resource whose update never produces a Forge event.
 * A register whose integrity depends on events alone has a blind spot.
 *
 * This module closes it with a SCHEDULED sweep (Forge `scheduledTrigger`,
 * hourly). Each run re-verifies a bounded batch of sealed issues —
 * SWEEP_BATCH_SIZE at a time, round-robin via a persisted cursor — and
 * voids any seal whose live hash no longer matches, exactly as the watcher
 * would. It is a safety net, not a replacement: the watcher still reacts
 * in milliseconds, the sweep guarantees eventual coverage.
 *
 * DISCIPLINE CARRIED OVER FROM THE WATCHER
 * ---------------------------------------
 *  - Runs as the APP (no user context in a scheduled trigger).
 *  - An INDETERMINATE result is a coverage gap, not a tamper finding: the
 *    seal keeps its status, no alert is posted, and the run counts it.
 *  - Alerts share the watcher's debounce window (isWithinDebounce), so a
 *    seal the watcher already alerted on cannot be re-alerted by the sweep.
 *  - The seal is voided BEFORE the comment is posted, so a failed comment
 *    cannot cause an alert storm.
 *  - A throw anywhere is caught at the top level: a scheduled function that
 *    throws is retried by the platform and can amplify load.
 *
 * COUNTERS (per run, describing what the run DID)
 * -----------------------------------------------
 *   verified     — seals confirmed intact
 *   indeterminate— seals whose verification could not be completed
 *   tampered     — seals newly voided by this run
 *   failed       — seals that could not be checked at all
 * They need not sum to the population: the batch is a slice, and the
 * cursor means the rest is due on a later run.
 */

import {
  listAllSeals,
  getSweepState,
  saveSweepState,
  updateSealStatus,
  AUDIT_INDEX_CAP
} from '../core/storage.js';
import { evaluateTamper } from '../core/sodEngine.js';
import { addIssueComment } from '../services/jiraClient.js';
import { AEGIS_COMMENT_MARKER, isWithinDebounce } from './tamperWatcher.js';

/**
 * How many seals one sweep run re-verifies.
 *
 * Bounded so a single run stays inside the platform's function budget:
 * the full register is covered across successive runs by the cursor.
 */
const SWEEP_BATCH_SIZE = 50;

/**
 * verificationSweepHandler()
 *
 * Main entry for the scheduled trigger. Takes no payload: the run state
 * (cursor + counters) lives in KVS under `sweep:last`.
 */
export const verificationSweepHandler = async () => {
  const startedAt = new Date().toISOString();

  // The previous run's cursor makes the sweep round-robin. A missing or
  // corrupt record simply restarts at 0 — losing a cursor costs coverage
  // time, never correctness.
  let previousState = null;
  try {
    previousState = await getSweepState();
  } catch (err) {
    console.warn('[Aegis Sweep] Could not read previous sweep state:', err?.message);
  }

  try {
    const { seals } = await listAllSeals(AUDIT_INDEX_CAP, 0);

    // Demo artefacts are sandbox content: verifying them proves nothing
    // about a production change and would burn budget on fake evidence.
    const audited = seals.filter((seal) => seal.isDemo !== true);

    if (audited.length === 0) {
      await saveSweepState({
        cursor: 0,
        lastRunAt: startedAt,
        verified: 0,
        indeterminate: 0,
        tampered: 0,
        failed: 0,
        population: 0
      });
      return;
    }

    const population = audited.length;
    const rawCursor = Number(previousState?.cursor);
    const cursor = Number.isFinite(rawCursor)
      ? ((rawCursor % population) + population) % population
      : 0;

    // Round-robin window: SWEEP_BATCH_SIZE entries starting at the cursor,
    // wrapping past the end of the index.
    const batch = [];
    for (let i = 0; i < Math.min(SWEEP_BATCH_SIZE, population); i += 1) {
      batch.push(audited[(cursor + i) % population]);
    }
    const nextCursor = (cursor + batch.length) % population;

    let verified = 0;
    let indeterminate = 0;
    let tampered = 0;
    let failed = 0;

    for (const entry of batch) {
      const issueKey = entry.issueKey;
      try {
        // Scheduled triggers have no user context: every API call is asApp.
        const result = await evaluateTamper(issueKey, { as: 'app' });

        if (result.indeterminate) {
          // A coverage gap is not a finding. The seal keeps its status and
          // the next run will try again.
          indeterminate += 1;
          continue;
        }

        if (!result.tampered) {
          verified += 1;
          continue;
        }

        // ---- Drift found: void the seal, then alert ----
        const alreadyTampered = entry.status === 'TAMPERED';

        // The debounce check must use the PRE-update record: updateSealStatus
        // stamps lastTamperAlertAt, so checking afterwards would always land
        // inside the window and silently swallow genuine first alerts.
        const shouldAlert = !alreadyTampered && !isWithinDebounce(entry);

        if (!alreadyTampered) {
          await updateSealStatus(issueKey, 'TAMPERED', {
            field: 'scheduled_sweep',
            before: result.sealedHash,
            after: result.liveHash,
            actor: 'aegis-scheduled-sweep',
            timestamp: new Date().toISOString(),
            diff: result.diff
          });
          tampered += 1;
        }

        if (shouldAlert) {
          const diffText = (result.diff || []).slice(0, 4).join('\n');
          const alertText = `SCHEDULED SWEEP: post-approval drift detected on ${issueKey}.

This issue was sealed at ${result.sealedAt} and the scheduled verification sweep found that its live state no longer matches the sealed digest. The watcher trigger did not report this change, which is exactly the blind spot the sweep exists to close.

Changes detected:
${diffText}

Sealed Hash:  ${result.sealedHash}
Live Hash:    ${result.liveHash}

The approval seal has been VOIDED. A compliance officer must investigate before this change can proceed.

— Aegis Shield Scheduled Verification Sweep
[${AEGIS_COMMENT_MARKER}]`;
          await addIssueComment(issueKey, alertText);
        }
      } catch (err) {
        // One unreachable seal must not abort the batch.
        failed += 1;
        console.error(`[Aegis Sweep] Error verifying ${issueKey}:`, err?.message);
      }
    }

    await saveSweepState({
      cursor: nextCursor,
      lastRunAt: startedAt,
      verified,
      indeterminate,
      tampered,
      failed,
      population
    });
  } catch (err) {
    // Top-level catch: a scheduled function that throws is retried by the
    // platform, which can amplify load. The stale sweep:last record remains
    // so the dashboard can disclose that the sweep has not run.
    console.error('[Aegis Sweep] Unhandled error:', err?.message);
  }
};