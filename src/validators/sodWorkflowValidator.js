/**
 * sodWorkflowValidator.js — Aegis Shield Jira Workflow Transition Validator
 *
 * This module implements the jira:workflowValidator Forge module handler.
 * It is invoked by Jira BEFORE allowing a workflow transition (e.g. "In Review" → "Done").
 *
 * It performs five hard gates:
 *   1. Integrity Gate — If the issue has been sealed, its current SHA-256
 *      hash must match the stored sealed hash. Any post-seal modification blocks
 *      the transition until the tamper is investigated.
 *   2. Change Freeze Gate — If a configured freeze window is active at the
 *      moment of the transition, the transition is blocked. A freeze is a
 *      POLICY block, not a compliance finding, and says exactly that.
 *   3. Coverage Gate — The clearance evaluation must have been able to read
 *      every authoritative source. An incomplete evaluation means we cannot
 *      assert the approver is independent, so the transition is blocked.
 *   4. JSM Requester Independence Gate — For issues whose type identifies
 *      them as service-desk requests (core/jsmPolicy.js), the requester
 *      must not be the approver, and an unidentifiable requester (anonymous
 *      request) is a fail-closed availability block: independence cannot
 *      be verified, so the transition is blocked.
 *   5. SoD Clearance Gate — The person clicking "Transition" must not be a
 *      contributor to this issue's Jira fields, Confluence specs, or linked PRs.
 *
 * Return values:
 *   { result: true }                              → Transition ALLOWED
 *   { result: false, errorMessage: "..." }        → Transition BLOCKED
 *
 * The errorMessage is shown directly to the user in the Jira transition dialog.
 *
 * FAIL-CLOSED POSTURE
 * -------------------
 * The previous implementation allowed the transition when the issue key or
 * actor ID was missing, and also allowed it when the evaluation threw an
 * unexpected error ("to prevent blocking ALL transitions"). For a
 * segregation-of-duties control that is a bypass: anyone able to induce a
 * fault (or exploit a payload-shape mismatch) could route a self-approval
 * past the control.
 *
 * A compliance control that cannot evaluate must not silently approve. The
 * handler now fails closed and says exactly why, so the operator can fix the
 * underlying problem instead of being left with a false sense of assurance.
 * The failure message is deliberately distinct from a genuine violation so
 * users can tell "Aegis could not check" from "you are not allowed".
 */

import { evaluateClearance, evaluateTamper } from '../core/sodEngine.js';
import { evaluateFreezeGate, buildFreezeBlockMessage } from '../core/freezePolicy.js';
import {
  evaluateJsmRequesterGate,
  buildJsmRequesterBlockMessage,
  buildJsmUnknownRequesterMessage
} from '../core/jsmPolicy.js';

/**
 * Build the "we could not evaluate" block message.
 *
 * @param {string} issueKey
 * @param {string} reason
 * @returns {string}
 */
function buildEvaluationFailureMessage(issueKey, reason) {
  return `🛡️ Aegis Shield: TRANSITION BLOCKED — Compliance check could not be completed on ${issueKey}.

Aegis Shield could not verify the approval controls for this transition, so it
did not grant the approval. This is a control availability failure, NOT an
assertion that you violated policy.

Reason: ${reason}

Action required:
  • Retry the transition — transient API failures are common.
  • If this persists, ask a Jira administrator to check that Aegis Shield has
    working read access to this issue, its comments, its remote links and any
    linked Confluence specifications.
  • Do not approve your own change under any circumstance. Aegis Shield exists
    to enforce independent dual control (SOX 404 / DORA Art. 9); a manual
    override would defeat the control it provides.`;
}

/**
 * workflowValidatorHandler(payload)
 *
 * Forge invokes this with:
 *   payload.issue.key      — the Jira issue being transitioned
 *   payload.context.accountId — the user clicking the transition button
 *   payload.transition.name   — the transition name (e.g. "Approve for Production")
 *
 * @param {object} payload - Forge workflow validator payload
 * @returns {{ result: boolean, errorMessage?: string }}
 */
export const workflowValidatorHandler = async (payload) => {
  const issueKey = payload?.issue?.key || payload?.issueKey;
  const actorId = payload?.context?.accountId || payload?.accountId;

  // Safety check — if we can't identify the issue or actor we CANNOT make a
  // compliant decision. Fail closed with an actionable message.
  if (!issueKey || !actorId) {
    console.warn('[Aegis Validator] Missing issueKey or actorId — blocking transition');
    return {
      result: false,
      errorMessage: buildEvaluationFailureMessage(
        issueKey || 'this issue',
        !issueKey
          ? 'The workflow validator did not receive an issue key.'
          : 'The workflow validator did not receive the acting user’s account ID.'
      )
    };
  }

  try {
    // ---- Gate 1: Check post-approval tamper status ----
    const tamperResult = await evaluateTamper(issueKey);

    if (tamperResult.sealed && tamperResult.tampered) {
      const diffSummary = tamperResult.diff.slice(0, 4).join('\n');
      return {
        result: false,
        errorMessage: `🛡️ Aegis Shield: TRANSITION BLOCKED — Post-Approval Tamper Detected on ${issueKey}.

This issue was sealed at ${tamperResult.sealedAt} but has since been modified.

${diffSummary}

This issue's seal has been voided. A compliance officer must investigate the tamper event and re-seal the issue before this transition can proceed.

Sealed Hash:  ${tamperResult.sealedHash?.slice(0, 32)}...
Live Hash:    ${tamperResult.liveHash?.slice(0, 32)}...`
      };
    }

    // ---- Gate 2: Change freeze window ----
    // A configured freeze window blocks transitions while it is active. A
    // corrupt policy record is a control-availability failure and fails closed
    // like every other unreadable input: Aegis will not evaluate transitions
    // against a policy it cannot understand, and the operator is told to
    // repair it. No policy at all is a legitimate state (not frozen).
    const freezeGate = await evaluateFreezeGate(Date.now());
    if (freezeGate.status === 'CORRUPT') {
      console.warn(
        `[Aegis Validator] Freeze policy record is corrupt: ${freezeGate.errors.join(' ')}`
      );
      return {
        result: false,
        errorMessage: buildEvaluationFailureMessage(
          issueKey,
          `The change freeze policy record could not be read (${freezeGate.errors[0]}). Aegis Shield will not evaluate transitions against a policy it cannot understand.`
        )
      };
    }
    if (freezeGate.frozen) {
      return { result: false, errorMessage: buildFreezeBlockMessage(issueKey, freezeGate.window) };
    }

    // ---- Gate 3: The integrity check must have been conclusive ----
    // An INDETERMINATE result means Aegis could not read every source it
    // needs to re-verify the seal. That is not proof of tampering, but it is
    // also not proof of integrity, so the transition must not proceed.
    if (tamperResult.sealed && tamperResult.indeterminate) {
      console.warn(`[Aegis Validator] Tamper verification indeterminate for ${issueKey}`);
      return {
        result: false,
        errorMessage: buildEvaluationFailureMessage(
          issueKey,
          `The cryptographic seal could not be fully re-verified (unavailable: ${(tamperResult.failedSources || []).join(', ') || 'unknown source'}).`
        )
      };
    }

    // ---- Gate 4: JSM service-request requester independence ----
    // For issues whose type identifies them as service-desk requests, the
    // requester must not be the approver. The generic clearance gate below
    // already blocks a reporter indirectly (the reporter is a contributor),
    // but it never names the rule and — the real gap — it waves through
    // ANONYMOUS requests, which contribute no reporter at all. This gate
    // closes both: a named violation for requester-is-actor, and a
    // fail-closed availability block when the requester cannot be
    // identified. The issue read here is SHARED with the clearance
    // evaluation below, so both decisions describe the same read.
    const jsmGate = await evaluateJsmRequesterGate(issueKey, actorId);

    if (jsmGate.status === 'CORRUPT') {
      console.warn(
        `[Aegis Validator] JSM policy record is corrupt: ${jsmGate.errors.join(' ')}`
      );
      return {
        result: false,
        errorMessage: buildEvaluationFailureMessage(
          issueKey,
          `The JSM issue-type policy record could not be read (${jsmGate.errors[0]}). Aegis Shield will not evaluate transitions against a policy it cannot understand.`
        )
      };
    }
    if (jsmGate.status === 'BLOCKED') {
      if (jsmGate.reason === 'REQUESTER_IS_ACTOR') {
        // A demonstrated violation — not an availability failure.
        return {
          result: false,
          errorMessage: buildJsmRequesterBlockMessage(issueKey, jsmGate.requesterAccountId)
        };
      }
      // REQUESTER_UNKNOWN / ACTOR_UNKNOWN: the control could not run.
      // Availability, never accusation.
      return {
        result: false,
        errorMessage: buildJsmUnknownRequesterMessage(issueKey)
      };
    }

    // ---- Gate 5: Check Segregation of Duties clearance ----
    // The issue read from Gate 4 is passed in so the clearance decision
    // and the JSM decision describe the SAME read of a changing issue.
    const clearanceResult = await evaluateClearance(issueKey, actorId, { issue: jsmGate.issue });

    if (!clearanceResult.cleared) {
      // The conflict list is scoped to the ACTING user. The engine keys
      // contributors by account ID and folds every role one person held
      // into a single entry, so this list is one entry long in practice
      // and its `role` string already carries every role that person
      // held. It is therefore listed in full: a cap here would silently
      // under-report a contribution, which is the one thing a conflict
      // message must never do.
      const allConflicts = clearanceResult.conflicts || [];
      const conflictSummary = allConflicts
        .map(c => `  • ${c.role} via ${c.source}`)
        .join('\n');

      // Distinguish a demonstrated conflict from an incomplete evaluation —
      // both block, but the remediation is completely different.
      if (clearanceResult.verdict === 'INDETERMINATE') {
        const unavailable = (clearanceResult.failedSources || []).join(', ') || 'unknown source';
        // An unresolved Confluence link needs different advice from an
        // outage: the operator has to repair the LINK, not wait for a
        // service to come back.
        const unresolvedNote = (clearanceResult.failedSources || []).includes('confluence:unresolvedLinks')
          ? ' One or more linked Confluence pages could not be resolved to a page ID, so their editors were never checked. ' +
            'Replace the link with one that carries the numeric page ID, or the "viewpage.action?pageId=" form.'
          : '';

        return {
          result: false,
          errorMessage: buildEvaluationFailureMessage(
            issueKey,
            `The contributor history could not be fully retrieved (unavailable: ${unavailable}). Aegis Shield will not grant an approval it cannot substantiate.${unresolvedNote}`
          )
        };
      }

      return {
        result: false,
        errorMessage: `🛡️ Aegis Shield: TRANSITION BLOCKED — Segregation of Duties Violation on ${issueKey}.

You cannot approve a change you contributed to.

Your contribution(s) detected:
${conflictSummary}

Action required: Ask a team member with no contribution to this change to perform this approval.
Use the Aegis Shield Issue Panel to find a qualified independent approver.

Regulatory basis: SOX Section 404 (Dual Control).`
      };
    }

    // ---- All gates passed — allow transition ----
    return { result: true };

  } catch (err) {
    // Fail CLOSED. An unexpected error must not become a silent approval.
    console.error('[Aegis Validator] Unexpected error:', err?.message);
    return {
      result: false,
      errorMessage: buildEvaluationFailureMessage(
        issueKey,
        `Aegis Shield encountered an unexpected error while evaluating this transition (${err?.message || 'unknown error'}).`
      )
    };
  }
};
