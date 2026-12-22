/**
 * quorumPolicy.js — Aegis Shield N-Eye Quorum Policy (C1)
 *
 * WHAT THIS MODULE IS
 * -------------------
 * The N-eye ("n eyes") control requires that MORE THAN ONE independent
 * person approves a change before it may be sealed — each approval is
 * recorded separately, and the seal attests to the recorded quorum. This
 * module owns the policy SEMANTICS: bounds, the approval register, the
 * staleness rule and the seal-time decision. storage.js owns the bytes;
 * the approveAndSeal resolver owns the enforcement point.
 *
 * THE POLICY
 * ----------
 * KVS record `policy:quorum` = { requiredApprovers: N }, an integer in
 * [1, MAX_QUORUM]. Three states, all disclosed:
 *
 *   - NO RECORD  → the legacy model: the sealing actor's own clearance is
 *     the whole control. The gate is a disclosed no-op, never a silent
 *     one, and the seal records that quorum was not applied.
 *   - RECORD OK  → sealing requires N distinct recorded approvals, none
 *     stale, AND the sealing actor must be one of them (see below).
 *   - RECORD CORRUPT → fail closed: a seal is never created against a
 *     policy the app cannot understand.
 *
 * THE APPROVAL REGISTER
 * ---------------------
 * KVS record `quorum-approvals:<issueKey>` = { issueKey, approvals: [...],
 * updatedAt }, where each entry is:
 *
 *   { accountId, displayName, recordedAt, issueUpdated, clearanceVerdict }
 *
 * An approval is only recorded after a FULL evaluateClearance of that
 * approver returns CLEARED — a contributor, or an approver whose
 * contributor history could not be read, cannot join the quorum
 * (fail-closed on both CONFLICT and INDETERMINATE). Re-recording by the
 * same approver REFRESHES their entry: the clearance is re-evaluated
 * against the current issue state, so the refresh attests to the state as
 * it stands now, not to a stale memory.
 *
 * THE STALENESS RULE
 * ------------------
 * Jira's `fields.updated` changes on ANY edit to the issue — a new
 * comment, a reassignment, a changed description. An approval stamped
 * with an older `updated` value approved a state that no longer exists,
 * so it does NOT count toward the quorum. When the current `updated`
 * cannot be read, freshness cannot be proven: every approval is treated
 * as not-current (fail-closed, disclosed as staleCount).
 *
 * WHY THE SEALING ACTOR MUST BE ONE OF THE N
 * ------------------------------------------
 * The seal's `sealedBy` is the person who ATTESTS the approval happened.
 * If the sealer were outside the recorded quorum, the seal would attest
 * to approvals performed by people other than the attester — the record
 * would not be self-consistent. Keeping sealedBy ∈ approvals makes the
 * evidence one coherent statement: "I, one of the N recorded independent
 * approvers, seal this issue." This is deliberately the stricter choice.
 *
 * WHAT THIS MODULE DOES NOT DO
 * ----------------------------
 * It does not gate workflow TRANSITIONS — quorum is a sealing-time
 * control, enforced where the compliance evidence is created
 * (approveAndSeal). The workflow validator's gates (tamper, freeze,
 * coverage, JSM requester independence, SoD clearance) are orthogonal
 * and unchanged.
 */

import {
  getQuorumPolicyRecord,
  getQuorumApprovalRecord,
  saveQuorumApprovalRecord
} from './storage.js';
import { evaluateClearance, CLEARANCE_CLEARED, CLEARANCE_CONFLICT } from './sodEngine.js';
import { getIssue } from '../services/jiraClient.js';

/**
 * Hard upper bound on the configured quorum. A tenant requiring more
 * distinct independent approvers than this is a configuration error, not
 * a policy: the bound keeps the register and the block message sane.
 */
export const MAX_QUORUM = 10;

/**
 * Hard upper bound on distinct approvals held in one issue's register.
 * Beyond the cap, NEW approvers are refused rather than silently evicting
 * recorded evidence — a compliance register must not drop entries to make
 * room.
 */
export const MAX_QUORUM_APPROVALS = 50;

/**
 * normaliseQuorumPolicy(raw) — validate a raw KVS record.
 *
 * @param {any} raw - value read from KVS (may be undefined/null)
 * @returns {{ requiredApprovers: number|null, configured: boolean, errors: string[] }}
 */
export function normaliseQuorumPolicy(raw) {
  if (raw === undefined || raw === null) {
    // No policy configured: the legacy single-independent-approver model.
    // A legitimate state — the gate discloses it, it does not assume it.
    return { requiredApprovers: null, configured: false, errors: [] };
  }

  if (typeof raw !== 'object' || Array.isArray(raw)) {
    return {
      requiredApprovers: null,
      configured: false,
      errors: [
        'the stored quorum policy record is not an object; an administrator must repair or remove it'
      ]
    };
  }

  const n = raw.requiredApprovers;
  if (typeof n !== 'number' || !Number.isInteger(n) || n < 1 || n > MAX_QUORUM) {
    return {
      requiredApprovers: null,
      configured: false,
      errors: [
        `the quorum policy record must carry requiredApprovers as an integer between 1 and ${MAX_QUORUM}`
      ]
    };
  }

  return { requiredApprovers: n, configured: true, errors: [] };
}

/**
 * evaluateQuorumPolicy() — read the policy and decide its state.
 *
 * @returns {Promise<{status: 'OK'|'CORRUPT', requiredApprovers: number|null, configured: boolean, errors: string[]}>}
 * @throws {Error} when the KVS read itself fails (caller fails closed)
 */
export async function evaluateQuorumPolicy() {
  const raw = await getQuorumPolicyRecord();
  const policy = normaliseQuorumPolicy(raw);
  if (policy.errors.length > 0) {
    return { status: 'CORRUPT', ...policy };
  }
  return { status: 'OK', ...policy };
}

/**
 * partitionApprovalsByStaleness(approvals, issueUpdated)
 *
 * Split a register's approvals into CURRENT (stamped with exactly the
 * issue's present `updated` value) and NOT-CURRENT. A missing current
 * `updated` means freshness cannot be proven, so EVERY entry lands in
 * not-current — fail-closed, and disclosed through staleCount.
 *
 * @param {object[]} approvals
 * @param {string|null} issueUpdated - the issue's present fields.updated
 * @returns {{ fresh: object[], stale: object[] }}
 */
export function partitionApprovalsByStaleness(approvals, issueUpdated) {
  const fresh = [];
  const stale = [];
  for (const entry of approvals || []) {
    if (!entry || typeof entry !== 'object' || !entry.accountId) continue;
    if (!issueUpdated || entry.issueUpdated !== issueUpdated) {
      stale.push(entry);
    } else {
      fresh.push(entry);
    }
  }
  return { fresh, stale };
}

/**
 * distinctApprovers(approvals) — deduplicate entries by accountId.
 *
 * The register should never hold two entries for one account (recording
 * refreshes in place), but the seal-time gate must not trust stored bytes
 * to be well-formed: a duplicated account would otherwise inflate the
 * quorum count.
 *
 * @param {object[]} approvals
 * @returns {object[]}
 */
export function distinctApprovers(approvals) {
  const seen = new Set();
  return (approvals || []).filter(entry => {
    if (!entry || typeof entry !== 'object' || !entry.accountId) return false;
    if (seen.has(entry.accountId)) return false;
    seen.add(entry.accountId);
    return true;
  });
}

/**
 * recordQuorumApproval(issueKey, actorId, options)
 *
 * Record one approver's approval of the issue's CURRENT state.
 *
 * Fail-closed on every path that cannot substantiate independence:
 *   - corrupt policy      → CORRUPT (nothing is recorded)
 *   - no actor            → BLOCKED/NO_ACTOR
 *   - clearance CONFLICT  → BLOCKED/CONFLICT (the approver contributed)
 *   - clearance INDETERMINATE → BLOCKED/INDETERMINATE (independence
 *     could not be verified — an unreadable contributor record is not a
 *     clean one)
 *   - register full       → BLOCKED/REGISTER_FULL (evidence is never
 *     evicted to make room)
 *
 * @param {string} issueKey
 * @param {string} actorId
 * @param {object} [options]
 * @param {'app'|'user'} [options.as]
 * @param {string} [options.displayName] - cosmetic; never affects the verdict
 * @returns {Promise<object>} see the per-status shapes in the module header
 * @throws {Error} when the issue or KVS read fails (caller reports availability)
 */
export async function recordQuorumApproval(issueKey, actorId, options = {}) {
  const as = options.as === 'app' ? 'app' : 'user';

  const policy = await evaluateQuorumPolicy();
  if (policy.status === 'CORRUPT') {
    return { status: 'CORRUPT', errors: policy.errors, issueKey };
  }
  if (!actorId) {
    return {
      status: 'BLOCKED',
      reason: 'NO_ACTOR',
      issueKey,
      message: 'A quorum approval requires an identified approver. Aegis Shield does not record approvals of nobody.'
    };
  }

  // The issue read is shared between the clearance evaluation and the
  // staleness stamp — one read, one state, exactly as the sealing path.
  const issue = await getIssue(issueKey, { as });
  const issueUpdated = typeof issue?.fields?.updated === 'string' && issue.fields.updated
    ? issue.fields.updated
    : null;

  const clearance = await evaluateClearance(issueKey, actorId, { issue, as });
  if (clearance.verdict === CLEARANCE_CONFLICT) {
    return {
      status: 'BLOCKED',
      reason: 'CONFLICT',
      conflicts: clearance.conflicts || [],
      issueKey,
      message: 'A contributor to this issue cannot join its approval quorum.'
    };
  }
  if (clearance.verdict !== CLEARANCE_CLEARED) {
    return {
      status: 'BLOCKED',
      reason: 'INDETERMINATE',
      failedSources: clearance.failedSources || [],
      issueKey,
      message: 'Independence could not be verified for this approver, so no approval was recorded. An unreadable contributor record is not a clean one.'
    };
  }

  const register = (await getQuorumApprovalRecord(issueKey)) || { issueKey, approvals: [] };
  const approvals = Array.isArray(register.approvals) ? [...register.approvals] : [];

  const entry = {
    accountId: actorId,
    displayName: typeof options.displayName === 'string' && options.displayName.trim()
      ? options.displayName.trim()
      : null,
    recordedAt: new Date().toISOString(),
    issueUpdated,
    clearanceVerdict: CLEARANCE_CLEARED
  };

  const existingIndex = approvals.findIndex(a => a && a.accountId === actorId);
  if (existingIndex >= 0) {
    // Re-recording REFRESHES the entry: clearance was just re-evaluated
    // against the current issue state, so the refreshed stamp attests to
    // the state as it stands now.
    approvals[existingIndex] = entry;
  } else {
    if (approvals.length >= MAX_QUORUM_APPROVALS) {
      return {
        status: 'BLOCKED',
        reason: 'REGISTER_FULL',
        issueKey,
        message: `The approval register for ${issueKey} already holds ${approvals.length} entries (cap ${MAX_QUORUM_APPROVALS}). Recorded approvals are never evicted to make room.`
      };
    }
    approvals.push(entry);
  }

  await saveQuorumApprovalRecord(issueKey, {
    issueKey,
    approvals,
    updatedAt: new Date().toISOString()
  });

  return {
    status: 'RECORDED',
    issueKey,
    required: policy.requiredApprovers,
    recorded: approvals.length,
    approval: entry
  };
}

/**
 * checkQuorumForSeal(issueKey, actorId, issueData)
 *
 * The seal-time decision. `issueData` is the SAME issue read the sealing
 * path already holds, so the quorum decision and the sealed snapshot
 * describe one state.
 *
 * @param {string} issueKey
 * @param {string} actorId - the sealing actor
 * @param {object} issueData - pre-fetched issue object
 * @returns {Promise<object>} {
 *   status: 'OK'|'CORRUPT',
 *   quorumApplied: boolean,
 *   required, recorded, current, staleCount, actorRecorded, satisfied,
 *   issueUpdated, approvers, errors?
 * }
 */
export async function checkQuorumForSeal(issueKey, actorId, issueData) {
  const policy = await evaluateQuorumPolicy();
  if (policy.status === 'CORRUPT') {
    return { status: 'CORRUPT', errors: policy.errors };
  }

  if (!policy.configured) {
    // Legacy model — disclosed, not silent. The seal records that quorum
    // was not applied and why.
    return { status: 'OK', quorumApplied: false, reason: 'NO_POLICY' };
  }

  const register = await getQuorumApprovalRecord(issueKey);
  const approvals = Array.isArray(register?.approvals) ? register.approvals : [];
  const issueUpdated = typeof issueData?.fields?.updated === 'string' && issueData.fields.updated
    ? issueData.fields.updated
    : null;

  const { fresh, stale } = partitionApprovalsByStaleness(approvals, issueUpdated);
  const current = distinctApprovers(fresh);

  const satisfied = current.length >= policy.requiredApprovers
    && current.some(a => a.accountId === actorId);

  return {
    status: 'OK',
    quorumApplied: true,
    required: policy.requiredApprovers,
    recorded: approvals.length,
    current: current.length,
    staleCount: stale.length,
    actorRecorded: current.some(a => a.accountId === actorId),
    satisfied,
    issueUpdated,
    approvers: current.map(a => ({
      accountId: a.accountId,
      displayName: a.displayName || null,
      recordedAt: a.recordedAt || null
    }))
  };
}

/**
 * getQuorumStatus(issueKey, options)
 *
 * Read-only status for the UI: the policy, the register, and which
 * entries are current against the issue's present state.
 *
 * @param {string} issueKey
 * @param {object} [options]
 * @param {'app'|'user'} [options.as]
 * @returns {Promise<object>}
 */
export async function getQuorumStatus(issueKey, options = {}) {
  const as = options.as === 'app' ? 'app' : 'user';

  const policy = await evaluateQuorumPolicy();
  if (policy.status === 'CORRUPT') {
    return { status: 'CORRUPT', errors: policy.errors, required: null, approvals: [] };
  }

  const issue = await getIssue(issueKey, { as });
  const issueUpdated = typeof issue?.fields?.updated === 'string' && issue.fields.updated
    ? issue.fields.updated
    : null;

  const register = await getQuorumApprovalRecord(issueKey);
  const approvals = Array.isArray(register?.approvals) ? register.approvals : [];
  const { fresh, stale } = partitionApprovalsByStaleness(approvals, issueUpdated);
  const current = distinctApprovers(fresh);
  const staleIds = new Set(stale.map(a => a.accountId));

  return {
    status: 'OK',
    configured: policy.configured,
    required: policy.requiredApprovers,
    recorded: approvals.length,
    current: current.length,
    staleCount: stale.length,
    satisfied: policy.configured ? current.length >= policy.requiredApprovers : null,
    issueUpdated,
    approvals: approvals
      .filter(a => a && typeof a === 'object' && a.accountId)
      .map(a => ({
        accountId: a.accountId,
        displayName: a.displayName || null,
        recordedAt: a.recordedAt || null,
        issueUpdated: a.issueUpdated || null,
        stale: staleIds.has(a.accountId)
      }))
  };
}

/**
 * buildQuorumBlockMessage(issueKey, quorum) — the seal-block message.
 *
 * States exactly which part of the quorum is missing (count, staleness,
 * the actor's own absence) so the operator can fix the RIGHT thing.
 *
 * @param {string} issueKey
 * @param {object} quorum - the checkQuorumForSeal result
 * @returns {string}
 */
export function buildQuorumBlockMessage(issueKey, quorum) {
  const lines = [
    `🛡️ Aegis Shield: SEAL BLOCKED — N-eye quorum not satisfied for ${issueKey}.`,
    '',
    `The configured quorum requires ${quorum.required} distinct independent approver(s) to have recorded approval of the issue's CURRENT state.`,
    '',
    `  • recorded approvals:        ${quorum.recorded}`,
    `  • current (not stale):       ${quorum.current}`,
    `  • stale (issue changed since): ${quorum.staleCount}`,
    `  • you are among the current approvers: ${quorum.actorRecorded ? 'yes' : 'NO'}`
  ];

  if (quorum.staleCount > 0) {
    lines.push(
      '',
      'A stale approval was recorded BEFORE the issue last changed — it approved a state that no longer exists and does not count. The approver must re-record after reviewing the current state.'
    );
  }
  if (!quorum.actorRecorded) {
    lines.push(
      '',
      'The sealing actor is not among the current recorded approvers. The person who seals must be one of the N recorded approvers: the seal attests that "I, one of the recorded independent approvers, sealed this issue."'
    );
  }
  if (quorum.current < quorum.required && quorum.staleCount === 0 && quorum.actorRecorded) {
    lines.push(
      '',
      `Ask ${quorum.required - quorum.current} more independent team member(s) to record their approval (Aegis Shield Issue Panel → Record quorum approval), then seal again.`
    );
  }

  lines.push(
    '',
    'Regulatory basis: SOX Section 404 (Dual Control), extended to N-eye quorum approval.'
  );

  return lines.join('\n');
}