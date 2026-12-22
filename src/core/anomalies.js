/**
 * anomalies.js — Aegis Shield Approval-Behaviour Observations
 *
 * WHAT THIS MODULE IS
 * -------------------
 * Structural Segregation of Duties asks: "may this PERSON approve this
 * change?" The heuristics here ask a different, behavioural question:
 * "does this approver's PATTERN of approvals look like a control being
 * worked around?" Concentration bursts, out-of-hours approvals, an
 * approver whose seals keep getting tampered with, and issues that get
 * re-sealed over and over are all ways a dual-control environment
 * degrades without anyone violating the letter of the rule.
 *
 * WHAT THIS MODULE IS NOT
 * -----------------------
 * These are OBSERVATIONS, not verdicts. A burst is not a conflict; an
 * out-of-hours approval is not a violation. Nothing here blocks a
 * transition, voids a seal, or names a wrongdoer. Every signal is
 * reported with its evidence keys so a human can look, and the result
 * carries an explicit OBSERVATION label so no surface can present a
 * heuristic as an accusation. This mirrors the app's three-state
 * discipline: a signal that cannot be substantiated is never turned
 * into a finding.
 *
 * INPUT CONTRACT
 * --------------
 * detectAnomalies(seals, options) takes seal RECORDS as returned by
 * storage.listAllSeals (plain objects with issueKey, sealedBy, sealedAt,
 * status, resealHistory). Demo artefacts are the CALLER's job to filter
 * out (listAllSeals includeDemo:false), so this module stays pure and
 * testable. Records missing an attributable approver are counted in
 * `unattributedCount` rather than silently dropped.
 */

/**
 * Default signal thresholds.
 *
 * These are deliberately blunt: a heuristic that cries wolf destroys
 * trust in the panel it lives in. Every threshold is overridable via
 * options.thresholds so a tenant can tune to its own cadence without a
 * code change.
 */
export const DEFAULT_THRESHOLDS = Object.freeze({
  /** Seals by one approver inside the burst window that raise a burst signal. */
  burstCount: 5,
  /** Sliding window for the burst signal, in milliseconds (1 hour). */
  burstWindowMs: 60 * 60 * 1000,
  /** Business hours in UTC, half-open [start, end). Outside = off-hours. */
  businessHoursStartUtc: 8,
  businessHoursEndUtc: 18,
  /** Off-hours seals by one approver that raise the off-hours signal. */
  offHoursMinSeals: 2,
  /** Tampered share of an approver's seals that raises the rate signal. */
  tamperRateMin: 0.5,
  /** Minimum seals per approver before the tamper-rate signal applies. */
  tamperRateMinSeals: 2,
  /** Reseal events on one issue that raise the churn signal. */
  churnMinReseals: 2
});

/**
 * toEpochMs(value) — parse an ISO timestamp to epoch ms, or null.
 *
 * An unparseable timestamp cannot support any time-based signal, so the
 * record is skipped rather than treated as "now" or "never".
 *
 * @param {any} value
 * @returns {number|null}
 */
function toEpochMs(value) {
  const ms = new Date(value).getTime();
  return Number.isFinite(ms) ? ms : null;
}

/**
 * sanitiseThresholds(options) — merge caller thresholds over the defaults,
 * discarding any non-finite or non-positive numeric override.
 *
 * A garbage threshold (NaN, 0, a string) would either disable a signal
 * or make it fire on everything; both are worse than the default.
 *
 * @param {object} options
 * @returns {object} resolved thresholds
 */
function sanitiseThresholds(options = {}) {
  const resolved = { ...DEFAULT_THRESHOLDS };
  const supplied = options && typeof options.thresholds === 'object' && options.thresholds !== null
    ? options.thresholds
    : {};
  for (const key of Object.keys(DEFAULT_THRESHOLDS)) {
    const value = supplied[key];
    if (typeof value === 'number' && Number.isFinite(value) && value > 0) {
      resolved[key] = value;
    }
  }
  return resolved;
}

/**
 * detectAnomalies(seals, options)
 *
 * Run the four behavioural signals over the supplied seal records.
 *
 * @param {object[]} seals - seal records (listAllSeals shape)
 * @param {object} [options]
 * @param {object} [options.thresholds] - threshold overrides
 * @returns {{
 *   anomalies: object[],
 *   populationCount: number,
 *   unattributedCount: number,
 *   thresholds: object,
 *   interpretation: string
 * }}
 */
export function detectAnomalies(seals, options = {}) {
  const thresholds = sanitiseThresholds(options);
  const records = Array.isArray(seals) ? seals.filter((s) => s && typeof s === 'object') : [];

  /** approver accountId -> [{ issueKey, atMs, seal }] */
  const byApprover = new Map();
  let unattributedCount = 0;

  for (const seal of records) {
    const atMs = toEpochMs(seal.sealedAt);
    const approver = typeof seal.sealedBy === 'string' && seal.sealedBy ? seal.sealedBy : null;
    if (atMs === null || approver === null) {
      unattributedCount += 1;
      continue;
    }
    if (!byApprover.has(approver)) byApprover.set(approver, []);
    byApprover.get(approver).push({ issueKey: seal.issueKey || null, atMs, seal });
  }

  const anomalies = [];

  // ---- Signal 1: approval burst ------------------------------------------
  // Sliding window: for each start index, count every approval within
  // burstWindowMs. The first window that reaches burstCount is reported
  // once per approver; a persistent burst is one observation, not fifty.
  for (const [approver, entries] of byApprover) {
    const sorted = [...entries].sort((a, b) => a.atMs - b.atMs);
    let start = 0;
    for (let end = 0; end < sorted.length; end += 1) {
      while (sorted[end].atMs - sorted[start].atMs > thresholds.burstWindowMs) start += 1;
      const windowSize = end - start + 1;
      if (windowSize >= thresholds.burstCount) {
        const windowEntries = sorted.slice(start, end + 1);
        anomalies.push({
          signal: 'approver_burst',
          approver,
          issueKey: null,
          count: windowSize,
          detail:
            `${approver} sealed ${windowSize} issues inside ` +
            `${Math.round(thresholds.burstWindowMs / 60000)} minutes.`,
          evidenceKeys: windowEntries.map((e) => e.issueKey).filter(Boolean)
        });
        break;
      }
    }
  }

  // ---- Signal 2: out-of-hours approvals ----------------------------------
  for (const [approver, entries] of byApprover) {
    const offHours = entries.filter((e) => {
      const hour = new Date(e.atMs).getUTCHours();
      return hour < thresholds.businessHoursStartUtc || hour >= thresholds.businessHoursEndUtc;
    });
    if (offHours.length >= thresholds.offHoursMinSeals) {
      anomalies.push({
        signal: 'off_hours_approvals',
        approver,
        issueKey: null,
        count: offHours.length,
        detail:
          `${approver} sealed ${offHours.length} issue(s) outside business hours ` +
          `(${thresholds.businessHoursStartUtc}:00-${thresholds.businessHoursEndUtc}:00 UTC).`,
        evidenceKeys: offHours.map((e) => e.issueKey).filter(Boolean)
      });
    }
  }

  // ---- Signal 3: tamper rate per approver --------------------------------
  // An approver whose sealed changes keep drifting after approval is not
  // evidence of misconduct; it is evidence that their approvals are not
  // sticking, which is exactly what a compliance officer wants to see.
  for (const [approver, entries] of byApprover) {
    const total = entries.length;
    const tampered = entries.filter((e) => e.seal.status === 'TAMPERED').length;
    if (total >= thresholds.tamperRateMinSeals && tampered / total >= thresholds.tamperRateMin) {
      anomalies.push({
        signal: 'approver_tamper_rate',
        approver,
        issueKey: null,
        count: tampered,
        detail:
          `${tampered} of ${approver}'s ${total} seals are TAMPERED ` +
          `(${Math.round((tampered / total) * 100)}%).`,
        evidenceKeys: entries.filter((e) => e.seal.status === 'TAMPERED').map((e) => e.issueKey).filter(Boolean)
      });
    }
  }

  // ---- Signal 4: re-seal churn per issue ---------------------------------
  // resealHistory is the documented remediation path for a TAMPERED seal.
  // An issue re-sealed repeatedly is a change that keeps failing its own
  // integrity check — a process signal, not a person signal.
  for (const seal of records) {
    const reseals = Array.isArray(seal.resealHistory) ? seal.resealHistory.length : 0;
    if (reseals >= thresholds.churnMinReseals) {
      anomalies.push({
        signal: 'issue_reseal_churn',
        approver: typeof seal.sealedBy === 'string' ? seal.sealedBy : null,
        issueKey: seal.issueKey || null,
        count: reseals,
        detail: `${seal.issueKey || 'unknown issue'} has been re-sealed ${reseals} times.`,
        evidenceKeys: seal.issueKey ? [seal.issueKey] : []
      });
    }
  }

  return {
    anomalies,
    populationCount: records.length,
    unattributedCount,
    thresholds,
    // The label every surface must carry: a heuristic observation over the
    // recorded register, never a verdict and never an accusation.
    interpretation: 'OBSERVATION'
  };
}