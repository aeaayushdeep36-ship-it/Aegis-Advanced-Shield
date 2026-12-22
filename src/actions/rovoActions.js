/**
 * rovoActions.js — Aegis Shield Rovo Agent & MCP Action Handlers
 *
 * These 4 functions are the shared implementation for BOTH:
 *   - rovo:agent actions (invoked when the Aegis Auditor conversational agent calls a tool)
 *   - rovo:mcp tools (invoked when an external MCP client calls the Aegis MCP server)
 *
 * Each handler receives a payload object and returns structured JSON.
 * Responses are designed to be both machine-readable (for MCP clients)
 * and human-readable (for the Rovo Agent to narrate back to users).
 *
 * Actions exposed:
 *   1. verifyClearanceAction      → verify-clearance
 *   2. detectTamperDriftAction    → detect-tamper-drift
 *   3. findCleanApproversAction   → find-clean-approvers
 *   4. exportAuditPacketAction    → export-audit-packet
 *
 * DATA MINIMISATION
 * -----------------
 * These actions are reachable from an MCP client that may be operated by
 * a third party. The previous implementation returned `emailAddress` for
 * every suggested approver — personal data that is not needed to make a
 * control decision and is not required by any of the claimed frameworks.
 * Identifiers and display names are sufficient, so email addresses are no
 * longer returned.
 *
 * HONESTY OF VERDICTS
 * -------------------
 * Every action distinguishes CLEARED from INDETERMINATE. An MCP client
 * that only checks a boolean `cleared` field would treat an incomplete
 * evaluation as an approval, so the boolean is kept for compatibility but
 * the verdict string and the failedSources list carry the nuance, and the
 * human-readable message says plainly when the result is not conclusive.
 *
 * REGULATORY WORDING
 * ------------------
 * The `regulatoryBasis` block reports what this application MEASURED. It
 * does not assert that an organisation is compliant with SOX 404, DORA
 * Article 9 or 21 CFR Part 11 — those are audit opinions that depend on the
 * whole control environment, the entity's risk assessment and the auditor's
 * judgement, none of which a Forge app can observe. The previous wording
 * returned "COMPLIANT", which read as an opinion the tool has no standing
 * to give. The values now describe the control outcome for the evaluated
 * population, and say so.
 */

import { evaluateClearance, evaluateTamper, findCleanApprovers } from '../core/sodEngine.js';
import { getSeal, computeRegisterMerkleRoot } from '../core/storage.js';
import { buildAuditReportHtml, createAuditPage, getFirstSpace } from '../services/confluenceClient.js';
import { getSiteBaseUrl } from '../services/jiraClient.js';
import { archiveAuditPacket, buildArchiveFooterHtml } from '../core/exportArchive.js';

// ---------------------------------------------------------------------------
// Action 1: verify-clearance
// ---------------------------------------------------------------------------

/**
 * verifyClearanceAction(payload, context)
 *
 * Check whether a proposed approver has any SoD conflict with the
 * contributors of the specified Jira issue, its linked Confluence specs,
 * or its linked PRs.
 *
 * @param {object} payload
 * @param {string} payload.issueKey            - Jira issue key (required)
 * @param {string} [payload.approverAccountId] - Atlassian accountId (optional — defaults to current user)
 * @param {object} context                     - Forge invocation context
 * @returns {object} Structured clearance result
 */
export const verifyClearanceAction = async (payload, context) => {
  const issueKey = payload?.issueKey;
  if (!issueKey) {
    return { error: 'issueKey is required', status: 'ERROR' };
  }

  // Use provided accountId or fall back to current user from context
  const candidateAccountId = payload?.approverAccountId || context?.accountId;
  if (!candidateAccountId) {
    return { error: 'Could not determine candidate account ID', status: 'ERROR' };
  }

  try {
    const result = await evaluateClearance(issueKey, candidateAccountId);

    // A partial evaluation must NOT be reported as a clearance.
    const status = result.verdict === 'CLEARED'
      ? 'CLEARED'
      : (result.verdict === 'CONFLICT' ? 'SOD_VIOLATION' : 'INDETERMINATE');

    let message;
    if (result.verdict === 'CLEARED') {
      message = `Clearance GRANTED. ${candidateAccountId} has no contribution conflicts with ${issueKey}.`;
    } else if (result.verdict === 'CONFLICT') {
      message = `Clearance DENIED. ${candidateAccountId} has ${result.conflicts.length} contribution conflict(s) with ${issueKey}. Use find-clean-approvers to identify eligible approvers.`;
    } else {
      // An unresolved Confluence link needs different advice from an
      // outage: the operator has to repair the LINK, not wait for a
      // service to come back.
      const unresolvedNote = (result.failedSources || []).includes('confluence:unresolvedLinks')
        ? ' One or more linked Confluence pages could not be resolved to a page ID, so their editors were never checked. ' +
          'Replace the link with one that carries the numeric page ID, or the "viewpage.action?pageId=" form.'
        : '';

      message = `Clearance INDETERMINATE. Contributor history for ${issueKey} could not be fully retrieved (unavailable: ${(result.failedSources || []).join(', ') || 'unknown source'}). Clearance cannot be granted until the sources are reachable — treat this as NOT cleared.${unresolvedNote}`;
    }

    return {
      status,
      issueKey,
      candidateAccountId,
      cleared: result.cleared,
      verdict: result.verdict,
      conflictCount: result.conflicts.length,
      conflicts: result.conflicts,
      contributors: result.contributors,
      partialCoverage: result.partialCoverage,
      failedSources: result.failedSources,
      // The links that point at a Confluence page but carry no page ID.
      // They are named so the reader can repair them.
      unresolvedConfluenceLinks: result.unresolvedConfluenceLinks || [],
      regulatoryBasis: {
        // Describes the control outcome for this evaluation. It is not an
        // audit opinion on the organisation's compliance.
        //
        // § 404(a) is the MANAGEMENT obligation (internal control report
        // and assessment) and § 404(b) is the AUDITOR attestation
        // obligation. Aegis Shield is neither: it measures contributor
        // overlap, so the key names the objective it supports rather
        // than the section it claims to satisfy.
        sox404_dualControlObjective: result.verdict === 'CLEARED'
          ? 'CONTROL_EFFECTIVE — no contributor conflict detected for this issue'
          : (result.verdict === 'CONFLICT'
              ? 'CONTROL_TRIGGERED — approver conflict detected'
              : 'NOT_EVIDENCED — contributor history incomplete, independence not established'),
        doraArticle9_4_e_changeVerification: 'NOT_ASSESSED — use detect-tamper-drift for the integrity check',
        // This evaluation measures CONTRIBUTOR OVERLAP. Part 11 concerns
        // electronic records and electronic signatures, and Aegis Shield
        // produces no signature of any kind — so a clearance verdict is
        // not evidence about a Part 11 control. Saying "CONTROL_EFFECTIVE"
        // under this key would let a downstream consumer read a
        // contributor-overlap result as a signature-manifestation opinion.
        fda21cfrPart11: 'NOT_ASSESSED — this evaluation measures contributor overlap, not electronic records or signatures; Aegis Shield produces no digital signature and validates no signature'
      },
      message
    };
  } catch (err) {
    return { status: 'ERROR', error: err?.message || 'Unknown error', issueKey, candidateAccountId };
  }
};

// ---------------------------------------------------------------------------
// Action 2: detect-tamper-drift
// ---------------------------------------------------------------------------

/**
 * detectTamperDriftAction(payload)
 *
 * Recompute the live SHA-256 hash of a sealed Jira issue and all its
 * linked Confluence specs, then compare against the stored sealed hash.
 *
 * @param {object} payload
 * @param {string} payload.issueKey - Jira issue key (required)
 * @returns {object} Tamper evaluation result
 */
export const detectTamperDriftAction = async (payload) => {
  const issueKey = payload?.issueKey;
  if (!issueKey) {
    return { error: 'issueKey is required', status: 'ERROR' };
  }

  try {
    const result = await evaluateTamper(issueKey);

    // "INTACT" may only be claimed when the verification was conclusive.
    const status = result.tampered
      ? 'TAMPERED'
      : (result.sealed
          ? (result.indeterminate ? 'INDETERMINATE' : 'INTACT')
          : 'UNSEALED');

    let message;
    if (!result.sealed) {
      message = `${issueKey} has not been sealed yet. Use the Issue Panel to apply a cryptographic seal.`;
    } else if (result.tampered) {
      message = `TAMPER DETECTED on ${issueKey}! The issue or linked specs were modified after the seal was applied. ${result.diff.length} change(s) detected.`;
    } else if (result.indeterminate) {
      message = `Verification INDETERMINATE on ${issueKey}. Aegis Shield could not read: ${(result.failedSources || []).join(', ') || 'unknown source'}. The seal has NOT been shown to be intact — re-run once the sources are reachable.`;
    } else {
      message = `${issueKey} seal is INTACT. Live hash matches the sealed hash. No post-approval tampering detected.`;
    }

    // Sandbox demo content is excluded from the audited population, so a
    // clean result on a demo issue must not be narrated as production
    // assurance. The flag travels with the result.
    const isDemo = result.isDemo === true;
    if (isDemo) {
      message = `SANDBOX DEMO — ${message} This issue is seeded demo content; it is excluded from the audited population and from the SOX ledger.`;
    }

    return {
      status,
      issueKey,
      sealed: result.sealed,
      tampered: result.tampered,
      indeterminate: result.indeterminate,
      isDemo,
      failedSources: result.failedSources,
      sealedHash: result.sealedHash,
      liveHash: result.liveHash,
      sealedAt: result.sealedAt,
      sealedBy: result.sealedBy,
      diffCount: result.diff.length,
      diff: result.diff,
      regulatoryBasis: {
        // The keys name the SPECIFIC provision each value speaks to, not
        // the whole article. "DORA Article 9" as a key invites a reader
        // to treat a digest-and-reverify result as a DORA Article 9
        // outcome; Article 9 contains no cryptographic-integrity
        // requirement, and it is 9(4)(e) — changes verified in a
        // controlled manner — that this control speaks to.
        doraArticle9_4_e_changeVerification: result.tampered
          ? 'POST_SEAL_CHANGE_DETECTED — attested content no longer matches the seal'
          : (result.indeterminate
              ? 'NOT_EVIDENCED — the seal could not be fully re-verified'
              : 'NO_DRIFT_DETECTED — attested content matches the seal'),
        // § 11.10(e) is the audit-trail provision; § 11.50 and § 11.70
        // are signature provisions and are NOT addressed here, because
        // Aegis Shield produces no signature and validates none.
        //
        // The key names what this result actually IS: a DRIFT observation
        // about the attested record. It is not an audit-trail record in
        // the § 11.10(e) sense — Aegis Shield does not produce the
        // independent, time-stamped, operator-action audit trail the
        // provision requires — so filing a drift result under an
        // audit-trail key would misattribute it.
        fda21cfrPart11_11_10_e_adjacentDriftObservation: result.tampered
          ? 'CHANGE_DETECTED — the attested record shows an alteration after approval'
          : (result.indeterminate
              ? 'NOT_EVIDENCED — verification was incomplete'
              : 'NO_CHANGE_DETECTED — the sealed record still matches')
      },
      message
    };
  } catch (err) {
    return { status: 'ERROR', error: err?.message || 'Unknown error', issueKey };
  }
};

// ---------------------------------------------------------------------------
// Action 3: find-clean-approvers
// ---------------------------------------------------------------------------

/**
 * findCleanApproversAction(payload)
 *
 * Identify project team members who have no contribution to the
 * specified Jira issue — eligible to be independent approvers.
 *
 * @param {object} payload
 * @param {string} payload.issueKey - Jira issue key (required)
 * @returns {object} List of clean approvers
 */
export const findCleanApproversAction = async (payload) => {
  const issueKey = payload?.issueKey;
  if (!issueKey) {
    return { error: 'issueKey is required', status: 'ERROR' };
  }

  try {
    const { cleanApprovers, partialCoverage, failedSources, verdict } = await findCleanApprovers(issueKey, 5);

    // A suggestion offered from an incomplete contributor set may actually
    // be conflicted. We still return the names (they are useful starting
    // points) but the status and message make the uncertainty explicit.
    //
    // Coverage is checked FIRST. An empty list produced by an unreadable
    // project is not the same finding as an empty list produced by a
    // complete contributor record, and reporting the former as "the entire
    // project team contributed" would state a conclusion the tool never
    // reached.
    const status = partialCoverage
      ? (cleanApprovers.length === 0
          ? 'NONE_FOUND_WITH_INCOMPLETE_EVIDENCE'
          : 'FOUND_WITH_INCOMPLETE_EVIDENCE')
      : (cleanApprovers.length === 0 ? 'NONE_FOUND' : 'FOUND');

    let message;
    if (cleanApprovers.length === 0 && partialCoverage) {
      message = `No independent approvers could be listed for ${issueKey} because the candidate pool could not be fully retrieved (unavailable: ${(failedSources || []).join(', ') || 'unknown source'}). This is NOT a finding that the project has no eligible approvers — retry once the sources are reachable.`;
    } else if (cleanApprovers.length === 0) {
      message = `No conflict-free approvers found for ${issueKey}. This may indicate the entire project team contributed to this change. Consider escalating to an external reviewer.`;
    } else if (partialCoverage) {
      message = `Found ${cleanApprovers.length} candidate independent approver(s) for ${issueKey}: ${cleanApprovers.map(a => a.displayName || a.accountId).join(', ')}. WARNING: the contributor history could not be fully retrieved (unavailable: ${(failedSources || []).join(', ') || 'unknown source'}), so a listed person may still have contributed. Confirm before granting approval.`;
    } else {
      message = `Found ${cleanApprovers.length} eligible independent approver(s) for ${issueKey}: ${cleanApprovers.map(a => a.displayName || a.accountId).join(', ')}.`;
    }

    return {
      status,
      issueKey,
      cleanApproverCount: cleanApprovers.length,
      cleanApprovers: cleanApprovers.map(a => ({
        accountId: a.accountId,
        displayName: a.displayName || null
      })),
      partialCoverage,
      failedSources: failedSources || [],
      verdict,
      message
    };
  } catch (err) {
    return { status: 'ERROR', error: err?.message || 'Unknown error', issueKey };
  }
};

// ---------------------------------------------------------------------------
// Action 4: export-audit-packet
// ---------------------------------------------------------------------------

/**
 * exportAuditPacketAction(payload)
 *
 * Generate a formal compliance audit packet as a Confluence page.
 * Includes: SHA-256 seal details, contributor matrix, tamper history,
 * and regulatory compliance mapping.
 *
 * @param {object} payload
 * @param {string} payload.issueKey   - Jira issue key (required)
 * @param {string} [payload.spaceId]  - Target Confluence space (optional)
 * @returns {object} Audit packet result with Confluence page URL
 */
export const exportAuditPacketAction = async (payload) => {
  const issueKey = payload?.issueKey;
  if (!issueKey) {
    return { error: 'issueKey is required', status: 'ERROR' };
  }

  try {
    // Get the seal record
    const seal = await getSeal(issueKey);
    const tamperResult = await evaluateTamper(issueKey);
    // The contributor matrix is what the packet is for; a placeholder
    // candidate yields the full contributor list rather than one person's.
    const clearanceResult = await evaluateClearance(issueKey, '__AUDIT_EXPORT__');

    // Determine target space
    let spaceId = payload?.spaceId;
    if (!spaceId) {
      const space = await getFirstSpace();
      spaceId = space?.id;
    }

    if (!spaceId) {
      return {
        status: 'ERROR',
        error: 'No Confluence space available for audit export',
        issueKey
      };
    }

    // Build the report content. The verification block carries everything
    // the report must state as MEASURED rather than assumed: the integrity
    // verdict, the segregation-of-duties verdict, and the sources that
    // could not be read. The report derives every compliance line from
    // these values, so a missing or partial evaluation degrades to "no
    // conclusion asserted" instead of to a clean-looking assurance.
    const isDemo = seal?.isDemo === true || tamperResult.isDemo === true;

    // The integrity verdict, derived from the tamper evaluation. "No seal"
    // is a distinct state from "a seal that still verifies".
    let tamperStatus;
    if (!seal) {
      tamperStatus = 'UNSEALED';
    } else if (tamperResult.tampered) {
      tamperStatus = 'TAMPERED';
    } else if (tamperResult.indeterminate) {
      tamperStatus = 'INDETERMINATE';
    } else {
      tamperStatus = seal.status || 'SEALED';
    }

    // The SoD verdict that applies to the APPROVER is the one RECORDED
    // ON THE SEAL at sealing time. The live clearance evaluation above
    // uses a placeholder candidate to build the contributor matrix, so
    // its verdict says nothing about any person — reporting it as the
    // approver's independence result would attribute a clearance to
    // nobody and imply it was a clearance of somebody.
    //
    // When the seal carries no recorded verdict, no clearance conclusion
    // is asserted.
    const sealSodVerdict = typeof seal?.sodVerdict === 'string' ? seal.sodVerdict : null;
    const clearanceVerdict = sealSodVerdict || 'INDETERMINATE';

    const failedSources = [
      ...(clearanceResult.failedSources || []),
      ...(tamperResult.failedSources || [])
    ];

    // The register-integrity root is RECOMPUTED at export time and never
    // pinned by the export: the packet states what the register looked like
    // at this moment, not what an earlier pin claimed. A store failure is
    // reported as an availability failure, never as an empty register.
    let registerIntegrity = null;
    let registerIntegrityError = null;
    try {
      registerIntegrity = await computeRegisterMerkleRoot();
    } catch (err) {
      registerIntegrityError = err?.message || 'unknown error';
    }

    let reportHtml = buildAuditReportHtml(seal, issueKey, clearanceResult.contributors, {
      tamperStatus,
      registerIntegrity,
      registerIntegrityError,
      // The segregation-of-duties verdict is deliberately NOT passed here.
      // The report reads it from the seal record, because the live
      // evaluation it is derived from uses a placeholder candidate.
      failedSources,
      sealedAt: seal?.sealedAt || null,
      sealedBy: seal?.sealedBy || null,
      isDemo
    });
    // B4: oversized packets are archived to the object store BEFORE the
    // page is written, so the page footer can state exactly what happened
    // to the archive — including when the archive did not happen. An
    // archive failure never fails the export: the packet is a reporting
    // artefact and the report itself is the primary output.
    const archiveResult = await archiveAuditPacket({ issueKey, html: reportHtml });
    reportHtml = `${reportHtml}${buildArchiveFooterHtml(archiveResult)}`;

    const pageTitle = `Aegis Audit Report — ${issueKey} — ${new Date().toISOString().slice(0, 10)}${isDemo ? ' — SANDBOX DEMO' : ''}`;

    const page = await createAuditPage(spaceId, pageTitle, reportHtml);
    const serverBase = (page._links?.base && !page._links.base.includes('api.atlassian.com'))
      ? page._links.base.replace(/\/+$/, '')
      : await getSiteBaseUrl();

    let pageUrl = '';
    if (serverBase && page._links?.webui && page._links.webui.includes('/spaces/')) {
      pageUrl = `${serverBase}${page._links.webui.startsWith('/wiki') ? '' : '/wiki'}${page._links.webui}`;
    } else if (serverBase) {
      pageUrl = `${serverBase}/wiki/pages/viewpage.action?pageId=${page.id}`;
    } else {
      pageUrl = `/wiki/pages/viewpage.action?pageId=${page.id}`;
    }

    // The packet's own status must reflect what was actually measured.
    // This is the same verdict the report body states — one derivation,
    // two surfaces, so they cannot disagree.
    const sealStatus = tamperStatus;

    return {
      status: 'EXPORTED',
      issueKey,
      pageId: page.id,
      pageUrl,
      pageTitle,
      sealStatus,
      sodVerdict: clearanceVerdict,
      // Where the verdict came from, so a reader can tell a recorded
      // finding from a default.
      sodVerdictSource: sealSodVerdict ? 'recorded-on-seal' : 'not-recorded',
      sodVerdictRecordedAt: seal?.sodEvidence?.evaluatedAt || null,
      isDemo,
      sealedHash: seal?.sealedHash || null,
      sealedAt: seal?.sealedAt || null,
      contributorCount: clearanceResult.contributors.length,
      tamperEventCount: seal?.tamperEvents?.length || 0,
      partialCoverage: clearanceResult.partialCoverage || tamperResult.indeterminate === true,
      failedSources,
      // B4: what happened to the object store archive of this packet.
      // `archived: false` with a reason/error is a complete, honest answer
      // — the page footer carries the same statement for page readers.
      exportArchive: {
        archived: archiveResult.archived,
        objectKey: archiveResult.objectKey || null,
        checksum: archiveResult.checksum || null,
        size: archiveResult.size,
        reason: archiveResult.reason || null,
        error: archiveResult.error || null
      },
      message: `Audit packet exported to Confluence: "${pageTitle}". View at: ${pageUrl}` +
        (isDemo ? ' NOTE: this is sandbox demo content — the packet demonstrates the control and is not evidence of a controlled production change.' : '')
    };
  } catch (err) {
    return { status: 'ERROR', error: err?.message || 'Unknown error', issueKey };
  }
};
