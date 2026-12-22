/**
 * freezePolicy.js — Aegis Shield Change Freeze Window Policy
 *
 * WHAT THIS MODULE IS
 * -------------------
 * A change freeze window is a tenant-configured black-out period (month-end
 * close, a CAB freeze, a release hold) during which workflow transitions are
 * blocked. The policy is stored in KVS under `policy:freeze` as an array of
 *   { start: ISO-8601, end: ISO-8601, label?: string }
 * windows. This module owns the SEMANTICS: parsing, boundary rules and the
 * fail-closed handling of a record it cannot understand. storage.js owns the
 * bytes; the workflow validator owns the decision.
 *
 * BOUNDARY RULE
 * ------------
 * A window is active for `start <= now < end` (half-open). The end instant
 * is exclusive so that back-to-back windows ("freeze until 00:00", "freeze
 * from 00:00") neither overlap nor leave a millisecond of ambiguity.
 *
 * FAIL-CLOSED POSTURE
 * ------------------
 * A freeze window is an additional control, and an unreadable or corrupt
 * policy must not become a silent "no freeze configured":
 *   - KVS read failure propagates to the caller's catch-all (the validator
 *     blocks with its evaluation-failure message).
 *   - A record that is not a list, or that contains a malformed window, is
 *     reported as CORRUPT and the validator blocks. A control that cannot
 *     read its own policy does not get to wave transitions through.
 * No policy at all (record absent) is a legitimate state: not frozen.
 */

import { getFreezePolicyRecord } from './storage.js';

/**
 * parseFreezeWindow(entry) — normalise one raw entry to epoch-ms bounds.
 *
 * @param {any} entry
 * @returns {{startMs: number, endMs: number, startISO: string, endISO: string, label: string|null}|null}
 *          null when the entry is malformed
 */
function parseFreezeWindow(entry) {
  if (!entry || typeof entry !== 'object' || Array.isArray(entry)) return null;

  const startMs = new Date(entry.start).getTime();
  const endMs = new Date(entry.end).getTime();
  if (!Number.isFinite(startMs) || !Number.isFinite(endMs)) return null;
  if (startMs >= endMs) return null; // empty or inverted window: not a freeze

  return {
    startMs,
    endMs,
    startISO: new Date(startMs).toISOString(),
    endISO: new Date(endMs).toISOString(),
    label: typeof entry.label === 'string' && entry.label.trim() ? entry.label.trim() : null
  };
}

/**
 * normaliseFreezeWindows(raw) — validate a raw KVS record into windows.
 *
 * @param {any} raw - value read from KVS (may be undefined/null)
 * @returns {{windows: object[], errors: string[]}}
 */
export function normaliseFreezeWindows(raw) {
  if (raw === undefined || raw === null) return { windows: [], errors: [] };

  if (!Array.isArray(raw)) {
    return {
      windows: [],
      errors: [
        'the stored freeze policy record is not a list; an administrator must repair or remove it'
      ]
    };
  }

  const windows = [];
  const errors = [];
  raw.forEach((entry, index) => {
    const parsed = parseFreezeWindow(entry);
    if (!parsed) {
      errors.push(
        `freeze window #${index + 1} is malformed (expected { start, end, label? } with parseable ` +
        'ISO timestamps and start before end)'
      );
      return;
    }
    windows.push(parsed);
  });

  return { windows, errors };
}

/**
 * findActiveFreezeWindow(windows, nowMs) — the window covering now, if any.
 *
 * Half-open interval [start, end): the end instant belongs to no window.
 *
 * @param {object[]} windows - normalised windows
 * @param {number} nowMs - epoch milliseconds
 * @returns {object|null}
 */
export function findActiveFreezeWindow(windows, nowMs) {
  if (!Array.isArray(windows)) return null;
  for (const window of windows) {
    if (window.startMs <= nowMs && nowMs < window.endMs) return window;
  }
  return null;
}

/**
 * evaluateFreezeGate(nowMs) — read the policy and decide the gate.
 *
 * @param {number} [nowMs] - epoch milliseconds (defaults to now)
 * @returns {Promise<{status: 'OK'|'CORRUPT', frozen: boolean, window: object|null, errors: string[]}>}
 * @throws {Error} when the KVS read itself fails (caller fails closed)
 */
export async function evaluateFreezeGate(nowMs = Date.now()) {
  const raw = await getFreezePolicyRecord();
  const { windows, errors } = normaliseFreezeWindows(raw);
  if (errors.length > 0) {
    return { status: 'CORRUPT', frozen: false, window: null, errors };
  }
  const window = findActiveFreezeWindow(windows, nowMs);
  return { status: 'OK', frozen: window !== null, window, errors: [] };
}

/**
 * buildFreezeBlockMessage(issueKey, window) — the validator's BLOCK message.
 *
 * Deliberately distinct from a compliance violation: a freeze block is a
 * POLICY block. Saying otherwise would tell the operator they did something
 * wrong when the register is fine and the calendar is not.
 *
 * @param {string} issueKey
 * @param {object} window - normalised active window
 * @returns {string}
 */
export function buildFreezeBlockMessage(issueKey, window) {
  return `🛡️ Aegis Shield: TRANSITION BLOCKED — Change Freeze Window Active for ${issueKey}.

This transition falls inside an active change freeze window:
  Window: ${window.label || '(unlabelled freeze window)'}
  From:   ${window.startISO}
  Until:  ${window.endISO}

While a freeze window is active, Aegis Shield blocks workflow transitions.
This is a POLICY block, not a compliance finding: your segregation-of-duties
and tamper checks are not what this message is about.

Action required:
  • Complete this change after the window closes, or
  • Ask your Jira administrator to adjust the freeze policy in the Aegis
    Audit Vault if this change genuinely must proceed during the freeze.`;
}