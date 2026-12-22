/**
 * bitbucketMergeCheck.js — Aegis Shield Bitbucket Custom Merge Check
 *
 * This module implements the `bitbucket:mergeCheck` Forge module handler.
 * Bitbucket invokes it as a merge check on a pull request; the response
 * shape is `{ success: boolean, message?: string }`. THROWING is treated
 * as a check failure, so this handler never throws: every failure path
 * returns an explicit `{ success: false }` with a message that says
 * exactly what happened.
 *
 * WHAT IT CHECKS (all from the recorded PR seal, core/prSeal.js)
 * ---------------------------------------------------------------
 *   1. Seal presence        — no record means the controls were never
 *                             evaluated for this merge. That is a coverage
 *                             gap and is disclosed as such; it is not
 *                             presented as a pass of the controls.
 *   2. Seal integrity       — a TAMPERED seal (code pushed after approval,
 *                             or branch head moved) blocks the merge.
 *   3. Dual control         — zero recorded approvals blocks the merge.
 *                             An empty approver list is not an approval.
 *   4. Author independence  — the PR author approving their own PR blocks
 *                             the merge (same rule as the Jira workflow
 *                             validator).
 *   5. Linked Jira integrity— for every Jira issue key the PR claims to
 *                             implement, the existing seal engine must
 *                             report the seal INTACT. A TAMPERED or
 *                             INDETERMINATE linked seal blocks the merge.
 *
 * WHY THERE ARE NO LIVE BITBUCKET REST CALLS
 * ------------------------------------------
 * The merge-check payload carries only ids. The evidence (author,
 * approvers, approved head, linked issues) is RECORDED by the Bitbucket
 * watcher trigger (avi:bitbucket:* events) into KVS, and the Jira-side
 * evidence is re-verified through the existing sodEngine with `as: 'app'`.
 * This keeps the merge check fast, dependency-light, and identical in
 * evidence semantics to the Jira-side gates.
 *
 * EXECUTION IDENTITY
 * ------------------
 * A merge check has no user context. Every Jira call below is explicit
 * `{ as: 'app' }`, per AGENTS.md.
 *
 * HONESTY RULES
 * -------------
 *  - A block message states WHICH control blocked and why, and separates
 *    "you violated policy" from "Aegis could not evaluate".
 *  - Linked-issue checks are capped (MAX_LINKED_ISSUES_CHECKED); when the
 *    cap truncates the list, the pass message says how many were skipped
 *    rather than implying full coverage.
 */

import { getSeal, getPrSeal } from '../core/storage.js';
import { evaluateTamper } from '../core/sodEngine.js';
import { PR_STATUS_TAMPERED, identitiesMatch } from '../core/prSeal.js';

/** Upper bound on linked Jira seals re-verified per merge check. */
export const MAX_LINKED_ISSUES_CHECKED = 5;

/**
 * buildMergeBlockMessage(reasonLines) — the standard block envelope.
 *
 * @param {string[]} reasonLines
 * @returns {{ success: boolean, message: string }}
 */
function buildMergeBlockMessage(reasonLines) {
  return {
    success: false,
    message: `🛡️ Aegis Shield: MERGE BLOCKED\n\n${reasonLines.join('\n')}\n\nIf you believe this block is wrong, investigate the seal record in the Aegis Shield Audit Vault (Bitbucket PR seals) before re-attempting the merge. Do not bypass a compliance control by re-pushing or re-approving without addressing the finding above.`
  };
}

/**
 * buildEvaluationFailureMessage(reason) — "Aegis could not evaluate".
 *
 * Deliberately distinct from a violation message: the operator must be
 * able to tell a control-availability failure from a real finding.
 *
 * @param {string} reason
 * @returns {{ success: boolean, message: string }}
 */
function buildEvaluationFailureMessage(reason) {
  return {
    success: false,
    message: `🛡️ Aegis Shield: MERGE BLOCKED — evaluation incomplete\n\n${reason}\n\nThis is a control availability failure, NOT an assertion that you violated policy. Retry the merge; if it persists, ask a Jira administrator to check Aegis Shield's read access to the linked issues.`
  };
}

/**
 * bitbucketMergeCheckHandler(payload)
 *
 * Forge invokes this with:
 *   payload.workspace.uuid    — Bitbucket workspace UUID
 *   payload.repository.uuid   — repository UUID
 *   payload.pullrequest.id    — pull request id
 *   payload.trigger.type      — why the check ran (on-merge, ...)
 *
 * @param {object} payload
 * @returns {Promise<{ success: boolean, message?: string }>}
 */
export const bitbucketMergeCheckHandler = async (payload) => {
  try {
    // ---- Gate 0: usable ids ----
    // Without ids there is nothing to look up; failing closed here costs
    // nothing because a well-formed platform payload always carries them.
    const workspaceUuid = payload?.workspace?.uuid;
    const repositoryUuid = payload?.repository?.uuid;
    const pullRequestId = Number(payload?.pullrequest?.id);
    if (
      typeof workspaceUuid !== 'string' || !workspaceUuid ||
      typeof repositoryUuid !== 'string' || !repositoryUuid ||
      !Number.isInteger(pullRequestId) || pullRequestId <= 0
    ) {
      console.warn('[Aegis Merge Check] Payload without usable ids; blocking');
      return buildEvaluationFailureMessage(
        'The merge check did not receive usable workspace, repository or pull request ids.'
      );
    }

    // ---- Gate 1: seal record presence ----
    const record = await getPrSeal(workspaceUuid, repositoryUuid, pullRequestId);
    if (!record) {
      // Coverage gap, disclosed — never dressed up as a pass. The watcher
      // creates the record on the first reviewer-status event; a PR the
      // platform never reported a status change for has no recorded
      // approvals to evaluate.
      return {
        success: true,
        message: '🛡️ Aegis Shield: no pull-request seal record exists for this merge, so segregation of duties and post-approval integrity were NOT evaluated for it. This is a coverage disclosure, not a pass of the controls.'
      };
    }

    // ---- Gate 2: seal integrity ----
    if (record.status === PR_STATUS_TAMPERED) {
      const events = Array.isArray(record.tamperEvents) ? record.tamperEvents : [];
      const detail = events.length
        ? events
            .slice(-3)
            .map(e => `  • ${e.field}: ${(e.diff || []).join('; ') || 'no detail recorded'} (${e.timestamp || 'unknown time'})`)
            .join('\n')
        : '  • no tamper event detail was recorded';
      return buildMergeBlockMessage([
        'The approved code changed after approval — this pull request seal is TAMPERED.',
        '',
        detail,
        '',
        'The code that will merge is not the code that was approved. A compliance officer must review the change and a fresh approval must be recorded before this merge can proceed.'
      ]);
    }

    // ---- Gate 3: dual control — recorded approvals ----
    const reviewers = Array.isArray(record.reviewers) ? record.reviewers : [];
    const approvers = reviewers.filter(r => r && r.approved === true);
    if (approvers.length === 0) {
      return buildMergeBlockMessage([
        'No recorded approvals exist for this pull request.',
        '',
        'An empty approver list is not an approval. Aegis Shield enforces dual control (SOX 404): at least one reviewer must have a recorded APPROVED status before this merge can proceed.'
      ]);
    }

    // ---- Gate 4: author independence ----
    const author = record.author || {};
    const selfApproval = approvers.find(a => identitiesMatch(a, author));
    if (selfApproval) {
      const who = selfApproval.accountId || selfApproval.uuid || 'unknown identity';
      return buildMergeBlockMessage([
        'The pull request author is also recorded as an approver of this pull request.',
        '',
        `  • author:   ${author.accountId || author.uuid || 'unknown'}${author.displayName ? ` (${author.displayName})` : ''}`,
        `  • approver: ${who}`,
        '',
        'You cannot approve your own change. Ask a team member with no contribution to this change to record an approval, then re-attempt the merge.',
        '',
        'Regulatory basis: SOX Section 404 (Dual Control).'
      ]);
    }

    // ---- Gate 5: linked Jira seal integrity ----
    const linkedKeys = Array.isArray(record.linkedIssueKeys) ? record.linkedIssueKeys : [];
    const checked = linkedKeys.slice(0, MAX_LINKED_ISSUES_CHECKED);
    const skipped = linkedKeys.length - checked.length;
    let unsealedCount = 0;
    let verifiedCount = 0;

    for (const issueKey of checked) {
      const seal = await getSeal(issueKey);
      // The Jira side was never sealed; there is nothing to re-verify, and
      // claiming otherwise would overstate coverage.
      if (!seal) {
        unsealedCount += 1;
        continue;
      }

      const result = await evaluateTamper(issueKey, { as: 'app' });
      verifiedCount += 1;

      if (result.sealed && result.tampered) {
        const diffSummary = (result.diff || []).slice(0, 4).join('\n');
        return buildMergeBlockMessage([
          `A Jira issue linked to this pull request (${issueKey}) has a TAMPERED seal.`,
          '',
          diffSummary,
          '',
          'The specification this code implements was modified after it was sealed. The Jira seal must be investigated and re-sealed before the code that implements it merges.'
        ]);
      }

      if (result.sealed && result.indeterminate) {
        return buildEvaluationFailureMessage(
          `The cryptographic seal on linked issue ${issueKey} could not be fully re-verified (unavailable: ${(result.failedSources || []).join(', ') || 'unknown source'}). Aegis Shield will not merge against unverifiable evidence.`
        );
      }
    }

    // ---- All gates passed ----
    // Every clause states exactly what was verified; unsealed linked issues
    // are disclosed as unsealed rather than folded into "re-verified".
    const linkedParts = [];
    if (verifiedCount > 0) linkedParts.push(`${verifiedCount} linked Jira seal(s) re-verified intact`);
    if (unsealedCount > 0) linkedParts.push(`${unsealedCount} linked issue(s) carry no Jira seal (nothing to re-verify)`);
    if (skipped > 0) linkedParts.push(`${skipped} further linked issue(s) not checked — cap of ${MAX_LINKED_ISSUES_CHECKED}`);
    const linkedSummary = linkedParts.length > 0 ? linkedParts.join(', ') : 'no linked Jira issues';

    return {
      success: true,
      message: `🛡️ Aegis Shield: merge check passed — ${approvers.length} recorded approval(s), approved head unchanged since seal, ${linkedSummary}.`
    };
  } catch (err) {
    // Fail CLOSED. A merge check that throws is a failed check; returning
    // an explicit failure with the reason is the same outcome, but the
    // operator sees why.
    console.error('[Aegis Merge Check] Unexpected error:', err?.message);
    return buildEvaluationFailureMessage(
      `Aegis Shield encountered an unexpected error while evaluating this merge (${err?.message || 'unknown error'}).`
    );
  }
};