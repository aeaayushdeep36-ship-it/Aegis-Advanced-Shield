/**
 * jsmPolicy.js — Aegis Shield JSM Requester Independence Gate (C4)
 *
 * WHAT THIS MODULE IS
 * -------------------
 * In Jira Service Management, the person who RAISED a request must not be
 * the person who APPROVES it — the requester is the subject of the request,
 * so their approval is not independent by definition. The generic SoD
 * clearance engine already treats the issue's reporter as a contributor
 * (which blocks a reporter's approval indirectly), but that path:
 *
 *   - never names the requester relationship or the service-request rule,
 *   - and silently waves through ANONYMOUS requests: a request with no
 *     identifiable reporter contributes no reporter contributor, so any
 *     actor can "clear" — the control fails open exactly where the
 *     requester is least knowable.
 *
 * This module closes both gaps for issues whose type identifies them as
 * service-desk requests:
 *
 *   1. REQUESTER_IS_ACTOR — an explicit, named violation: the requester
 *      cannot approve their own request.
 *   2. REQUESTER_UNKNOWN — a fail-closed availability block: when the
 *      requester cannot be identified, independence cannot be verified,
 *      and a control that cannot verify must not silently approve.
 *
 * REQUESTER IDENTITY — DISCLOSED LIMITATION
 * ------------------------------------------
 * The requester is read from the issue's `reporter` field — the only
 * requester identity this app can read under its declared scopes
 * (read:jira-work). JSM's native request-participants API
 * (/rest/servicedeskapi/...) would expose the full requester set but
 * requires JSM product scopes this app deliberately does not declare.
 * For portal-created requests the reporter IS the requester; for
 * email-created or API-created requests the reporter may be a forwarding
 * address or an integration account. The gate is honest about what it
 * read: it attests REPORTER independence, not full participant
 * independence.
 *
 * DETECTION — CONFIGURABLE, DISCLOSED DEFAULT
 * --------------------------------------------
 * An issue is treated as a service request when its issue type name
 * matches the configured list (`policy:jsm` KVS record:
 * { requestIssueTypes: string[] }, matched case-insensitively after
 * trimming). With no record the default is ['Service Request'] — the
 * standard JSM issue type — and every gate result discloses that the
 * default is in force (isDefault). An EMPTY list is a legitimate
 * explicit state: it disables the gate and says so (policyDisabled), the
 * same way an empty freeze-window list means "no freeze configured".
 *
 * FAIL-CLOSED POSTURE
 * ------------------
 * A corrupt policy record is reported as CORRUPT and the validator blocks.
 * A KVS read failure or an issue-read failure PROPAGATES to the caller's
 * catch-all (the validator blocks with its evaluation-failure message).
 * Nothing in this module turns an unreadable input into a pass.
 */

import { getJsmPolicyRecord } from './storage.js';
import { getIssue } from '../services/jiraClient.js';

/**
 * The disclosed default: the standard Jira Service Management issue type.
 * Applied when no policy record has ever been configured, and reported as
 * `isDefault: true` on every gate result so a caller can always say which
 * list decided.
 */
export const DEFAULT_JSM_ISSUE_TYPES = ['Service Request'];

/**
 * normaliseJsmPolicy(raw) — validate a raw KVS record into a usable policy.
 *
 * @param {any} raw - value read from KVS (may be undefined/null)
 * @returns {{ requestIssueTypes: string[], isDefault: boolean, errors: string[] }}
 *          `errors` non-empty means CORRUPT: the caller must block, never
 *          fall back to the default (a control that cannot read its own
 *          policy does not get to wave transitions through).
 */
export function normaliseJsmPolicy(raw) {
  if (raw === undefined || raw === null) {
    return { requestIssueTypes: [...DEFAULT_JSM_ISSUE_TYPES], isDefault: true, errors: [] };
  }

  if (typeof raw !== 'object' || Array.isArray(raw)) {
    return {
      requestIssueTypes: [],
      isDefault: false,
      errors: [
        'the stored JSM policy record is not an object; an administrator must repair or remove it'
      ]
    };
  }

  if (!Array.isArray(raw.requestIssueTypes)) {
    return {
      requestIssueTypes: [],
      isDefault: false,
      errors: [
        'the JSM policy record is missing its requestIssueTypes list; an administrator must repair or remove it'
      ]
    };
  }

  const errors = [];
  const requestIssueTypes = [];
  raw.requestIssueTypes.forEach((entry, index) => {
    if (typeof entry !== 'string' || !entry.trim()) {
      errors.push(`JSM policy entry #${index + 1} is not a non-empty string`);
      return;
    }
    const trimmed = entry.trim();
    // Case-insensitive dedupe: "service request" and "Service Request" are
    // the same gate, and keeping both would only duplicate the match.
    if (!requestIssueTypes.some(t => t.toLowerCase() === trimmed.toLowerCase())) {
      requestIssueTypes.push(trimmed);
    }
  });

  return { requestIssueTypes, isDefault: false, errors };
}

/**
 * evaluateJsmRequesterGate(issueKey, actorId, options)
 *
 * Decide the requester-independence gate for one transition.
 *
 * The issue is read HERE and returned on the result (`issue`), so the
 * caller can hand the SAME read to the clearance evaluation instead of
 * fetching the issue twice: the JSM decision and the contributor decision
 * then describe one state of the issue, not two reads moments apart.
 *
 * @param {string} issueKey
 * @param {string} actorId - the acting user's accountId
 * @param {object} [options]
 * @param {'app'|'user'} [options.as] - Forge execution identity
 * @returns {Promise<{
 *   status: 'OK'|'BLOCKED'|'CORRUPT',
 *   isJsmRequest: boolean,
 *   reason?: 'REQUESTER_IS_ACTOR'|'REQUESTER_UNKNOWN'|'ACTOR_UNKNOWN',
 *   requesterAccountId?: string|null,
 *   policyDisabled?: boolean,
 *   isDefault?: boolean,
 *   requestIssueTypes: string[],
 *   errors?: string[],
 *   issue?: object
 * }>}
 * @throws {Error} when the KVS or the issue read itself fails — the caller
 *         fails closed on its catch-all. An unreadable input is never a pass.
 */
export async function evaluateJsmRequesterGate(issueKey, actorId, options = {}) {
  const raw = await getJsmPolicyRecord();
  const policy = normaliseJsmPolicy(raw);

  if (policy.errors.length > 0) {
    return {
      status: 'CORRUPT',
      isJsmRequest: false,
      requestIssueTypes: [],
      errors: policy.errors
    };
  }

  // An explicit empty list disables the gate — disclosed, not silent, and
  // the same contract as an empty freeze list meaning "no freeze".
  if (policy.requestIssueTypes.length === 0) {
    return {
      status: 'OK',
      isJsmRequest: false,
      policyDisabled: true,
      requestIssueTypes: []
    };
  }

  const issue = await getIssue(issueKey, { as: options.as });

  const issueTypeName = issue?.fields?.issuetype?.name;
  const isJsmRequest = typeof issueTypeName === 'string'
    && policy.requestIssueTypes.some(t => t.toLowerCase() === issueTypeName.trim().toLowerCase());

  const base = {
    isJsmRequest,
    requestIssueTypes: policy.requestIssueTypes,
    isDefault: policy.isDefault,
    issue
  };

  if (!isJsmRequest) {
    return { status: 'OK', ...base };
  }

  if (!actorId) {
    // Independence cannot be assessed without an identified actor. The
    // validator pre-checks this before any gate runs; the gate stays strict
    // when it is called directly.
    return { status: 'BLOCKED', reason: 'ACTOR_UNKNOWN', ...base };
  }

  const reporter = issue?.fields?.reporter;
  const requesterAccountId = typeof reporter?.accountId === 'string' && reporter.accountId
    ? reporter.accountId
    : null;

  if (!requesterAccountId) {
    // Anonymous or reporter-less service request: the requester cannot be
    // identified, so independence cannot be verified. This is the gap the
    // generic contributor path leaves open — fail closed, disclosed.
    return { status: 'BLOCKED', reason: 'REQUESTER_UNKNOWN', ...base };
  }

  if (requesterAccountId === actorId) {
    return { status: 'BLOCKED', reason: 'REQUESTER_IS_ACTOR', requesterAccountId, ...base };
  }

  return { status: 'OK', requesterAccountId, ...base };
}

/**
 * buildJsmRequesterBlockMessage(issueKey, requesterAccountId)
 *
 * The VIOLATION message: the requester is demonstrably the approver.
 * Distinct from an availability failure — this one names a rule that was
 * broken, not a check that could not run.
 *
 * @param {string} issueKey
 * @param {string} requesterAccountId
 * @returns {string}
 */
export function buildJsmRequesterBlockMessage(issueKey, requesterAccountId) {
  return `🛡️ Aegis Shield: TRANSITION BLOCKED — Service Request Independence on ${issueKey}.

This issue is a Jira Service Management request, and the acting user is its REQUESTER:
  • requester: ${requesterAccountId}

The person who raised a service request cannot be the person who approves it — the
requester is the subject of the request, so their approval is not independent. Aegis
Shield blocks this transition to enforce requester independence.

Action required: ask a team member who did not raise this request to perform the approval.

Regulatory basis: SOX Section 404 (Dual Control), applied to service-request handling.

Note: requester identity is read from the issue's reporter field — the only requester
identity this app can read under its declared scopes.`;
}

/**
 * buildJsmUnknownRequesterMessage(issueKey)
 *
 * The AVAILABILITY message: the requester cannot be identified, so the
 * control could not run. Deliberately distinct from a violation — saying
 * otherwise would accuse the operator of breaking a rule that was never
 * evaluated.
 *
 * @param {string} issueKey
 * @returns {string}
 */
export function buildJsmUnknownRequesterMessage(issueKey) {
  return `🛡️ Aegis Shield: TRANSITION BLOCKED — Service Request requester could not be identified on ${issueKey}.

This issue matches a configured Jira Service Management issue type, but its requester
cannot be identified (anonymous request, or no reporter on the issue). Aegis Shield
cannot verify that the acting user is independent of the request, so it does not grant
the approval.

This is a control coverage failure, NOT an assertion that you violated policy.

Action required:
  • Have the request's requester identified on the issue (a reporter), then retry.
  • If these issue types should not be gated as service requests, a Jira administrator
    can adjust the JSM issue-type policy in the Aegis Audit Vault.`;
}