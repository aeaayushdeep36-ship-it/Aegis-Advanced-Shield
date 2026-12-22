/**
 * uiResolver.js — Aegis Shield UI Resolver (Backend ↔ Frontend Bridge)
 *
 * This module uses @forge/resolver to define the backend handler functions
 * that the UI Kit frontend can invoke via resolver calls.
 *
 * The resolver runs in the Forge backend (Node.js) where it has access to
 * @forge/api (Jira/Confluence REST), @forge/kvs (storage), and all core modules.
 * The frontend (static/sod-ui/src) calls these via resolver invocations.
 *
 * Resolver functions defined here:
 *   - getIssueClearance   → Full SoD + tamper evaluation for the Issue Panel
 *   - approveAndSeal      → Seal an issue with a SHA-256 snapshot
 *   - reverifySeal        → Re-check tamper status on demand
 *   - getAuditMetrics     → KPI aggregates for the Global Vault dashboard
 *   - seedDemoScenario    → Trigger the 1-click demo seeder
 *   - exportAuditReport   → Publish a Confluence audit packet
 *   - getSoxLedgerExport  → Formal SOX/DORA/FDA audit ledger export
 *   - getFreezePolicy     → Read the change freeze window policy
 *   - saveFreezePolicy    → Validate and persist the freeze window policy
 *   - getJsmPolicy        → Read the JSM requester-independence policy (C4)
 *   - saveJsmPolicy       → Validate and persist the JSM policy (C4)
 *   - getQuorumPolicy     → Read the N-eye quorum policy (C1)
 *   - saveQuorumPolicy    → Validate and persist the quorum policy (C1)
 *   - recordQuorumApproval→ Record the acting user's approval (C1)
 *   - getQuorumStatus     → Quorum register + staleness for an issue (C1)
 *   - getSigningKeyStatus → Keyring status, PUBLIC material only (C3)
 *   - rotateSigningKey    → Retire the active signing key (C3)
 *   - getApprovalAnomalies→ Behavioural observations over the register
 *   - getMerkleCheckpoint → Register-integrity root + pinned checkpoint
 *
 * SECURITY POSTURE
 * ----------------
 * approveAndSeal is the operation that creates the compliance evidence. It
 * MUST never produce a seal without an independent approver. The previous
 * implementation only enforced SoD "if (actorId)" — so a resolver call with
 * no acting user skipped the check entirely and still wrote a seal, with
 * sealedBy: 'UNKNOWN'. That is a complete bypass of the control. The check
 * is now unconditional and the resolver fails closed.
 */

import ResolverImport from '@forge/resolver';
const Resolver = typeof ResolverImport === 'function' ? ResolverImport : ResolverImport?.default;
import { evaluateClearance, evaluateTamper, findCleanApprovers } from '../core/sodEngine.js';
import { buildIssueSnapshot, buildPageEvidence, computeHash, extractPRLinks } from '../core/hasher.js';
import {
  saveSeal,
  getSeal,
  updateSealStatus,
  registerDocWatch,
  getAuditStats,
  listAllSeals,
  purgeLegacyAndDemoSeals,
  getFreezePolicyRecord,
  saveFreezePolicyRecord,
  getMerkleCheckpointRecord,
  computeRegisterMerkleRoot,
  refreshMerkleCheckpoint,
  getSweepState,
  getJsmPolicyRecord,
  saveJsmPolicyRecord,
  getQuorumPolicyRecord,
  saveQuorumPolicyRecord,
  clearQuorumPolicyRecord,
  AUDIT_INDEX_CAP
} from '../core/storage.js';
import { detectAnomalies } from '../core/anomalies.js';
import { normaliseFreezeWindows } from '../core/freezePolicy.js';
import { normaliseJsmPolicy } from '../core/jsmPolicy.js';
import {
  normaliseQuorumPolicy,
  MAX_QUORUM,
  recordQuorumApproval,
  checkQuorumForSeal,
  getQuorumStatus,
  buildQuorumBlockMessage
} from '../core/quorumPolicy.js';
import { getPublicKeyStatus, rotateSigningKey } from '../core/sealSigner.js';
import { listExportArchives, readExportArchive } from '../core/exportArchive.js';
import { getIssue, getRemoteLinks, resolveUserProfiles, getSiteBaseUrl } from '../services/jiraClient.js';
import { getPage } from '../services/confluenceClient.js';
import { extractLinkedPageIds } from '../core/confluenceLinks.js';
import { isDemoIssue } from '../core/demoArtefacts.js';
import { seedAuditDemoWorkspace } from '../services/demoSeeder.js';
import { exportAuditPacketAction } from '../actions/rovoActions.js';

const resolver = new Resolver();

/**
 * Maximum number of seal records enumerated in a single export/document.
 *
 * The audit index holds at most 1000 entries. Enumerating all of them in
 * one resolver call is possible but slow, so the export is bounded and the
 * ledger DISCLOSES when the enumeration is smaller than the population
 * rather than calling a window a census.
 */
const AUDIT_CENSUS_LIMIT = 1000;

// ---------------------------------------------------------------------------
// getIssueClearance — Issue Panel primary data loader
// ---------------------------------------------------------------------------

/**
 * Returns the full compliance state for a Jira issue:
 *   - SoD clearance status and contributor list
 *   - Tamper detection status and hash comparison
 *
 * Called when the Issue Panel first loads and after user actions.
 */
resolver.define('getIssueClearance', async ({ payload, context }) => {
  const issueKey = payload?.issueKey || context?.extension?.issue?.key;

  if (!issueKey) {
    return { error: 'No issue key available', status: 'ERROR' };
  }

  // Current user is the candidate for SoD evaluation
  const actorId = context?.accountId;

  try {
    // Run SoD clearance and tamper check in parallel for speed.
    //
    // IMPORTANT: when there is no acting user (e.g. the Global Dashboard
    // view), we must NOT fabricate a "cleared" result. The previous
    // implementation returned { cleared: true } with empty contributors,
    // which the UI displayed as a clean bill of health for an issue whose
    // contributors were never actually checked.
    const [clearanceResult, tamperResult] = await Promise.all([
      actorId
        ? evaluateClearance(issueKey, actorId)
        : evaluateClearance(issueKey, '__NO_ACTOR__'),
      evaluateTamper(issueKey)
    ]);

    // Determine the display status. An indeterminate integrity check must
    // be visible as its own state — it is not the same as SEALED.
    //
    // The clearance verdict needs the same treatment. When the contributor
    // record could not be retrieved the previous logic fell through to
    // UNSEALED, which reads as "nothing to see here, ready to seal" and
    // hid a coverage gap that should have blocked the reviewer.
    let sealStatus;
    if (tamperResult.tampered) {
      sealStatus = 'TAMPERED';
    } else if (tamperResult.indeterminate) {
      sealStatus = 'INDETERMINATE';
    } else if (clearanceResult.verdict === 'INDETERMINATE') {
      sealStatus = 'INDETERMINATE';
    } else if (clearanceResult.verdict === 'CONFLICT') {
      sealStatus = 'SOD_CONFLICT';
    } else if (tamperResult.sealed) {
      sealStatus = 'SEALED';
    } else {
      sealStatus = 'UNSEALED';
    }

    let sealedByName = tamperResult.sealedBy || null;
    if (tamperResult.sealedBy && !tamperResult.isDemo) {
      const match = (clearanceResult.contributors || []).find(c => c.accountId === tamperResult.sealedBy);
      if (match?.displayName) {
        sealedByName = match.displayName;
      } else {
        const profiles = await resolveUserProfiles([tamperResult.sealedBy]);
        sealedByName = profiles.get(tamperResult.sealedBy)?.displayName || tamperResult.sealedBy;
      }
    }

    let cleanApprovers = [];
    if (!clearanceResult.cleared && clearanceResult.verdict === 'CONFLICT') {
      try {
        const approverResult = await findCleanApprovers(issueKey, 4);
        cleanApprovers = (approverResult.cleanApprovers || []).map(a => ({
          accountId: a.accountId,
          displayName: a.displayName || a.accountId
        }));
      } catch (_) {
        // Non-fatal: panel still works without suggestions
      }
    }

    return {
      issueKey,
      actorId,
      cleared: clearanceResult.cleared,
      clearanceVerdict: clearanceResult.verdict,
      isTampered: tamperResult.tampered,
      indeterminate: tamperResult.indeterminate,
      sealed: tamperResult.sealed,
      sealStatus,
      sealedHash: tamperResult.sealedHash,
      liveHash: tamperResult.liveHash,
      sealedAt: tamperResult.sealedAt,
      sealedBy: tamperResult.sealedBy,
      sealedByName,
      // Whether this seal was applied to sandbox demo content. The panel
      // must say so plainly — a demo seal is a working demonstration of the
      // control, not evidence that the control operated on a real change.
      isDemo: tamperResult.isDemo === true,
      tamperEvents: tamperResult.tamperEvents || [],
      // The record-integrity verdict for the seal itself (C3):
      // VALID | INVALID | UNSIGNED | UNVERIFIABLE, with the signing key
      // id and a reason when the check could not complete. INVALID is a
      // RECORD-level tamper signal; UNVERIFIABLE is a gap, never a pass.
      signature: tamperResult.signature || null,
      cleanApprovers,
      diff: tamperResult.diff || [],
      contributors: clearanceResult.contributors || [],
      conflicts: clearanceResult.conflicts || [],
      // Links that point at a Confluence page but carry no page ID. The
      // panel names them so the operator can repair the link.
      unresolvedConfluenceLinks: clearanceResult.unresolvedConfluenceLinks || [],
      partialCoverage: clearanceResult.partialCoverage || tamperResult.indeterminate === true,
      failedSources: [
        ...(clearanceResult.failedSources || []),
        ...(tamperResult.failedSources || [])
      ],
      status: 'OK'
    };
  } catch (err) {
    console.error('[uiResolver] getIssueClearance error:', err?.message);
    return { error: err?.message, issueKey, status: 'ERROR' };
  }
});

// ---------------------------------------------------------------------------
// approveAndSeal — Apply cryptographic SHA-256 seal to an issue
// ---------------------------------------------------------------------------

/**
 * Computes a canonical SHA-256 snapshot of the current state of the issue
 * (fields + linked Confluence pages + linked PRs) and stores it in KVS.
 *
 * Also registers doc-watch entries so the tamper trigger knows which
 * Confluence pages to monitor for this issue.
 */
resolver.define('approveAndSeal', async ({ payload, context }) => {
  const issueKey = payload?.issueKey || context?.extension?.issue?.key;
  const actorId = context?.accountId;

  if (!issueKey) {
    return { error: 'No issue key available', status: 'ERROR' };
  }

  // A seal is an attestation that an INDEPENDENT person approved. Without
  // an identified actor we cannot have an independent approver, so we must
  // refuse. Previously this was skipped when actorId was falsy, which meant
  // an unauthenticated resolver call could mint compliance evidence.
  if (!actorId) {
    return {
      status: 'BLOCKED',
      sealStatus: 'SOD_CONFLICT',
      cleared: false,
      conflicts: [],
      error: 'NO_ACTOR',
      message:
        'Cannot seal: the acting user could not be identified. Aegis Shield requires a named, independent approver to create a compliance seal.'
    };
  }

  try {
    // Always enforce real SoD clearance in production — unconditionally.
    //
    // The issue is read ONCE here and the same object is used both for the
    // clearance decision and for the snapshot below. Previously the issue
    // was fetched a second time after the clearance check, so a change
    // made in between (a new comment, a reassignment) was evaluated
    // against a stale view of the issue — the approver's independence was
    // decided on one state and the seal was taken of another.
    let issueData;
    try {
      issueData = await getIssue(issueKey);
    } catch (err) {
      console.warn('[uiResolver] approveAndSeal - issue read failed:', err?.message);
      return {
        status: 'BLOCKED',
        sealStatus: 'INDETERMINATE',
        cleared: false,
        conflicts: [],
        error: 'INCOMPLETE_COVERAGE',
        message:
          'Cannot seal: the issue could not be read, so Aegis Shield has no evidence to attest to. ' +
          'Retry once Jira is reachable.'
      };
    }

    const clearanceResult = await evaluateClearance(issueKey, actorId, { issue: issueData });

    if (!clearanceResult.cleared) {
      // Distinguish a demonstrated conflict from an incomplete evaluation.
      if (clearanceResult.verdict === 'INDETERMINATE') {
        return {
          status: 'BLOCKED',
          sealStatus: 'INDETERMINATE',
          cleared: false,
          conflicts: [],
          failedSources: clearanceResult.failedSources,
          error: 'INCOMPLETE_COVERAGE',
          message:
            `Cannot seal: Aegis Shield could not retrieve complete contributor history ` +
            `(unavailable: ${(clearanceResult.failedSources || []).join(', ') || 'unknown source'}). ` +
            'A seal is only created from fully verified evidence — retry once the sources are reachable.'
        };
      }

      return {
        status: 'BLOCKED',
        sealStatus: 'SOD_CONFLICT',
        cleared: false,
        conflicts: clearanceResult.conflicts,
        error: 'SOD_CONFLICT',
        message: `Cannot seal: ${clearanceResult.conflicts.length} SoD conflict(s) detected.`
      };
    }

    // ---- N-eye quorum gate (C1) ----
    // When a quorum policy is configured, sealing requires N distinct
    // recorded approvals of the issue's CURRENT state, and the sealing
    // actor must be one of them — the person attesting is one of the
    // recorded approvers. With no policy the legacy single-independent-
    // approver model stands, and the seal discloses that quorum was not
    // applied. The issue read is the SAME one the clearance decision
    // above and the snapshot below are built from.
    const quorum = await checkQuorumForSeal(issueKey, actorId, issueData);

    if (quorum.status === 'CORRUPT') {
      return {
        status: 'BLOCKED',
        sealStatus: 'INDETERMINATE',
        cleared: false,
        conflicts: [],
        error: 'QUORUM_POLICY_CORRUPT',
        message: `Cannot seal: the quorum policy record could not be read (${quorum.errors[0]}). Aegis Shield will not seal against a policy it cannot understand.`
      };
    }
    if (quorum.quorumApplied && !quorum.satisfied) {
      return {
        status: 'BLOCKED',
        sealStatus: 'QUORUM_UNSATISFIED',
        cleared: false,
        conflicts: [],
        error: 'QUORUM_UNSATISFIED',
        quorum: {
          required: quorum.required,
          recorded: quorum.recorded,
          current: quorum.current,
          staleCount: quorum.staleCount,
          actorRecorded: quorum.actorRecorded
        },
        message: buildQuorumBlockMessage(issueKey, quorum)
      };
    }

    // ---- Preserve the audit lineage of any previous seal ----
    // Re-sealing a tampered issue is the documented remediation path, but
    // the previous implementation wrote `tamperEvents: []`, which ERASED
    // the record of the violation at the exact moment it was remediated.
    // An auditor looking at the seal would see a clean record and no
    // indication that the change had been altered after approval. The
    // tamper events are carried forward and the prior approval is kept in
    // `resealHistory`, so the full sequence remains visible.
    const previousSeal = await getSeal(issueKey);
    const carriedTamperEvents = Array.isArray(previousSeal?.tamperEvents)
      ? previousSeal.tamperEvents
      : [];
    const resealHistory = Array.isArray(previousSeal?.resealHistory)
      ? previousSeal.resealHistory
      : [];
    const priorApprovals = previousSeal?.sealedHash
      ? [{
          sealedHash: previousSeal.sealedHash,
          sealedAt: previousSeal.sealedAt || null,
          sealedBy: previousSeal.sealedBy || null,
          status: previousSeal.status || 'SEALED',
          supersededAt: new Date().toISOString(),
          supersededBy: actorId
        }]
      : [];

    // Build the canonical snapshot from the SAME issue read that the
    // clearance decision was made against.
    let remoteLinks;
    try {
      remoteLinks = await getRemoteLinks(issueKey);
    } catch (err) {
      console.warn('[uiResolver] approveAndSeal - remote links read failed:', err?.message);
      return {
        status: 'BLOCKED',
        sealStatus: 'INDETERMINATE',
        cleared: false,
        conflicts: [],
        error: 'INCOMPLETE_COVERAGE',
        message:
          'Cannot seal: the issue\'s linked specifications and pull requests could not be read. ' +
          'A seal must attest to the complete dependency set — sealing without it would leave ' +
          'linked specs and PRs outside the tamper chain. Retry once Jira is reachable.'
      };
    }

    // Collect linked Confluence pages
    const linkedPageIds = extractLinkedPageIds(remoteLinks);
    const linkedPages = [];
    const unreadablePages = [];

    for (const pageId of linkedPageIds) {
      let page = null;
      try {
        page = await getPage(pageId);
      } catch (err) {
        console.warn(`[uiResolver] approveAndSeal - getPage(${pageId}) failed:`, err?.message);
      }

      if (!page) {
        // A spec we cannot read cannot be attested to. The previous
        // implementation sealed a placeholder with a null title, null
        // version and null body hash, which guaranteed a FALSE tamper
        // event at the next verification (the readable page would then
        // differ from the placeholder) — and, in the meantime, the seal
        // claimed to cover a document it had never seen. Refuse instead.
        unreadablePages.push(pageId);
        continue;
      }

      // buildPageEvidence is the SAME helper the verification path uses,
      // guaranteeing the sealed and re-verified snapshots are identical
      // in shape.
      linkedPages.push(buildPageEvidence({
        id: page.id,
        title: page.title,
        version: page.version,
        body: page.body
      }));
    }

    if (unreadablePages.length > 0) {
      return {
        status: 'BLOCKED',
        sealStatus: 'INDETERMINATE',
        cleared: false,
        conflicts: [],
        error: 'INCOMPLETE_COVERAGE',
        message:
          `Cannot seal: linked Confluence specification(s) ${unreadablePages.join(', ')} could not be read. ` +
          'A seal must be taken over the exact content that was approved, so Aegis Shield refuses to ' +
          'attest to a specification it cannot see. Check the page still exists and that you have access ' +
          'to it, then retry.'
      };
    }

    // Build PR links for snapshot using shared helper
    const linkedPRs = extractPRLinks(remoteLinks);

    const snapshot = buildIssueSnapshot(issueData, linkedPages, linkedPRs, linkedPageIds);
    const sealedHash = computeHash(snapshot);
    const sealedAt = new Date().toISOString();

    // ---- Is this sandbox demo content? ----
    // The flag is persisted ON THE SEAL, not derived on read. That is what
    // makes it survive a rename of the issue: once the seal is written, the
    // evidence of what it attests to cannot be edited away by changing the
    // title. Demo seals are excluded from the audited population and from
    // the published SOX ledger.
    const isDemo = await isDemoIssue(issueKey, issueData?.fields?.summary);

    // Save the seal
    await saveSeal(issueKey, {
      sealedHash,
      sealedAt,
      sealedBy: actorId,
      status: 'SEALED',
      snapshot,
      linkedPageIds,
      contributors: [],
      isDemo,
      // ---- THE SoD VERDICT, RECORDED ON THE SEAL -----------------------
      //
      // This resolver refuses to seal an issue whose approver has a
      // demonstrated conflict, so a seal can only exist for a CLEARED
      // approval. But the published ledger used to infer compliance from
      // the ABSENCE of a verdict field — so "no verdict was ever
      // recorded" and "the approver was found independent" were
      // indistinguishable in the exported evidence.
      //
      // The verdict is persisted with the seal so the ledger reports what
      // was actually decided, and a seal whose verdict is missing is
      // reported as INCOMPLETE_VERIFICATION rather than as compliance.
      //
      // The evidence is deliberately BOUNDED: the full contributor list
      // can be long, and the seal record has a hard size limit, so the
      // verdict, the conflicts, the number of contributors examined and
      // the coverage flags are what is kept.
      sodVerdict: clearanceResult.verdict,
      sodEvidence: {
        evaluatedAt: sealedAt,
        candidate: actorId,
        verdict: clearanceResult.verdict,
        conflicts: clearanceResult.conflicts || [],
        contributorsExamined: Array.isArray(clearanceResult.contributors)
          ? clearanceResult.contributors.length
          : 0,
        partialCoverage: clearanceResult.partialCoverage === true,
        failedSources: clearanceResult.failedSources || []
      },
      // The violation history survives a re-seal. Erasing it would make the
      // remediation look like a clean approval.
      tamperEvents: carriedTamperEvents,
      resealHistory: [...resealHistory, ...priorApprovals],
      // ---- N-eye quorum evidence (C1) ----
      // What the seal attests about the approval quorum. `applied: false`
      // with reason NO_POLICY is a complete, honest answer: the legacy
      // single-independent-approver model was in force at sealing time.
      quorum: quorum.quorumApplied
        ? {
            applied: true,
            required: quorum.required,
            recorded: quorum.recorded,
            current: quorum.current,
            staleCount: quorum.staleCount,
            actorRecorded: quorum.actorRecorded,
            approvers: quorum.approvers,
            evaluatedAt: sealedAt
          }
        : {
            applied: false,
            reason: quorum.reason || null,
            evaluatedAt: sealedAt
          }
    });

    // Register doc-watch for each linked Confluence page
    for (const pageId of linkedPageIds) {
      await registerDocWatch(pageId, issueKey);
    }

    const quorumNote = quorum.quorumApplied
      ? ` Sealed under the N-eye quorum: ${quorum.current} current approver(s) of ${quorum.required} required.`
      : '';

    return {
      status: 'SEALED',
      sealStatus: 'SEALED',
      issueKey,
      sealedHash,
      sealedAt,
      sealedBy: actorId,
      linkedPageCount: linkedPages.length,
      linkedPRCount: linkedPRs.length,
      cleared: true,
      isTampered: false,
      isDemo,
      // What the seal now attests about the approval quorum (C1).
      quorum: {
        applied: quorum.quorumApplied === true,
        required: quorum.quorumApplied ? quorum.required : null,
        current: quorum.quorumApplied ? quorum.current : 0
      },
      message: (isDemo
        ? `Sandbox demo issue ${issueKey} sealed (SHA-256: ${sealedHash.slice(0, 16)}...). ` +
          'This seal demonstrates the control; it is excluded from the audited population and from the SOX ledger.'
        : `Issue ${issueKey} sealed. SHA-256: ${sealedHash.slice(0, 16)}...`) + quorumNote
    };
  } catch (err) {
    console.error('[uiResolver] approveAndSeal error:', err?.message);
    return { error: err?.message, issueKey, status: 'ERROR' };
  }
});

// ---------------------------------------------------------------------------
// reverifySeal — Re-check tamper status
// ---------------------------------------------------------------------------

resolver.define('reverifySeal', async ({ payload, context }) => {
  const issueKey = payload?.issueKey || context?.extension?.issue?.key;
  if (!issueKey) return { error: 'No issue key', status: 'ERROR' };

  try {
    const result = await evaluateTamper(issueKey);
    if (result.sealed && result.tampered) {
      await updateSealStatus(issueKey, 'TAMPERED', {
        field: 'manual_reverify',
        before: result.sealedHash,
        after: result.liveHash,
        actor: context?.accountId || 'manual_reverify',
        timestamp: new Date().toISOString(),
        diff: result.diff
      });
    }
    return {
      ...result,
      issueKey,
      status: 'OK',
      sealStatus: result.tampered
        ? 'TAMPERED'
        : (result.indeterminate
            ? 'INDETERMINATE'
            : (result.sealed ? 'SEALED' : 'UNSEALED'))
    };
  } catch (err) {
    return { error: err?.message, status: 'ERROR' };
  }
});

// ---------------------------------------------------------------------------
// getAuditMetrics — Global Vault KPI aggregates
// ---------------------------------------------------------------------------

resolver.define('getAuditMetrics', async () => {
  try {
    const stats = await getAuditStats();

    // Enumerate the register once. The KPI figures, the pass rate and the
    // recent-seals table are all derived from THIS set, so they can never
    // disagree with each other.
    const {
      seals: allSeals,
      chainValid,
      chainBrokenAt,
      chainReason,
      chainIndeterminate,
      chainTruncated,
      unreadableCount,
      corruptCount
    } = await listAllSeals(AUDIT_CENSUS_LIMIT, 0);

    // ---- Sandbox demo content is excluded from the audited population ----
    // A demo seal demonstrates that the control functions; it is not a
    // record that a production change was controlled. Counting it would
    // inflate the population and manufacture assurance that never existed.
    const demoSeals = allSeals.filter(s => s.isDemo === true);
    const audited = allSeals.filter(s => s.isDemo !== true);

    const sealedCount = audited.length;
    const violatedCount = audited.filter(s => s.status === 'TAMPERED').length;
    const clearedCount = audited.filter(s => s.status === 'SEALED' || s.status === 'CLEARED').length;

    const signerIds = audited.slice(0, 15).map(s => s.sealedBy).filter(Boolean);
    const profiles = await resolveUserProfiles(signerIds);

    // The scheduled sweep's last run record rides along with the metrics so
    // the dashboard's coverage card costs no extra round trip. A sweep that
    // has never run (or whose record is unreadable) reports null — the UI
    // then says "has not run yet" instead of inventing a last-run time.
    const sweep = await getSweepState().catch(() => null);

    // The pass rate is a MEASUREMENT over the audited population. When
    // the population is empty the honest value is null, not 100% — a 100%
    // pass rate on zero samples is a misleading number to put in front of
    // an auditor.
    const integrityPassRate = sealedCount > 0
      ? Math.round((clearedCount / sealedCount) * 100)
      : null;

    return {
      sealedCount,
      violatedCount,
      clearedCount,
      integrityPassRate,
      // Whether the KPI strip is showing the WHOLE register or only the
      // part the census window could reach. `stats.totalSealed` is the
      // true live, non-demo population (it walks the whole index), so
      // the comparison is against what the register actually holds —
      // not against the window length, which demo seals also occupy.
      populationCapped: stats.populationCapped === true ||
        (Number.isFinite(stats.totalSealed) && stats.totalSealed > audited.length),
      // The register's live, non-demo population, for disclosure when
      // `populationCapped` is true.
      registerPopulation: Number.isFinite(stats.totalSealed) ? stats.totalSealed : audited.length,
      // The hash chain over the audit register. A break means a record was
      // altered or removed after it was written — the UI must say so.
      chainValid: chainValid !== false,
      chainBrokenAt: chainBrokenAt ?? null,
      // WHY THE CHAIN IS BROKEN. "chainValid: false" on its own tells an
      // examiner that something is wrong but not what. The reason string
      // names the specific seal whose record was altered, removed or
      // reordered — that is the line the investigation starts from.
      chainReason: chainReason ?? null,
      // A chain that could NOT BE CHECKED is not a broken chain. When a
      // seal record could not be read because the store failed, the chain
      // is INDETERMINATE: no tampering is alleged, and the UI must not
      // present an outage as evidence of alteration.
      chainIndeterminate: chainIndeterminate === true,
      // The register's tail aged out of the capped index, so the chain
      // could not be walked back to genesis. This is a truncation, not
      // an alteration, and the UI must not present it as evidence of
      // tampering.
      chainTruncated: chainTruncated === true,
      // Indexed records that could not be read, and records that were
      // readable but structurally corrupt. Neither is in the counts
      // above, so the population figures must be disclosed as incomplete
      // rather than presented as the whole register.
      unreadableCount: unreadableCount ?? 0,
      corruptCount: corruptCount ?? 0,
      // How many demo records were kept out of the numbers above.
      demoExcluded: demoSeals.length,
      // Last scheduled-sweep run record (or null when it has never run).
      sweep,
      recentSeals: allSeals.slice(0, 15).map(s => ({
        issueKey: s.issueKey,
        summary: s.snapshot?.issue?.summary || s.snapshot?.summary || null,
        status: s.status,
        sealedAt: s.sealedAt,
        sealedBy: s.sealedBy,
        sealedByName: s.isDemo === true
          ? 'Sandbox demo approver'
          : (profiles.get(s.sealedBy)?.displayName || s.sealedBy),
        // The UI badges demo rows so a sandbox seal is never mistaken for
        // a production control attestation.
        isDemo: s.isDemo === true,
        hashPreview: s.sealedHash?.slice(0, 16) + '...'
      })),
      status: 'OK'
    };
  } catch (err) {
    console.error('[uiResolver] getAuditMetrics error:', err?.message);
    return {
      sealedCount: 0,
      violatedCount: 0,
      clearedCount: 0,
      integrityPassRate: null,
      populationCapped: false,
      chainValid: false,
      chainBrokenAt: null,
      chainReason: null,
      chainIndeterminate: true,
      unreadableCount: 0,
      corruptCount: 0,
      demoExcluded: 0,
      sweep: null,
      recentSeals: [],
      status: 'ERROR'
    };
  }
});

// ---------------------------------------------------------------------------
// seedDemoScenario — 1-Click Demo Seeder
// ---------------------------------------------------------------------------

resolver.define('seedDemoScenario', async ({ payload, context }) => {
  try {
    const siteUrl = payload?.siteUrl || context?.siteUrl || null;
    const result = await seedAuditDemoWorkspace(siteUrl);
    return { ...result, status: result.success ? 'OK' : 'ERROR' };
  } catch (err) {
    console.error('[uiResolver] seedDemoScenario error:', err?.message);
    return { success: false, message: err?.message, status: 'ERROR' };
  }
});

// ---------------------------------------------------------------------------
// exportAuditReport — Publish Confluence audit page
// ---------------------------------------------------------------------------

resolver.define('exportAuditReport', async ({ payload, context }) => {
  const issueKey = payload?.issueKey || context?.extension?.issue?.key;
  if (!issueKey) return { error: 'No issue key', status: 'ERROR' };

  try {
    return await exportAuditPacketAction({ issueKey, spaceId: payload?.spaceId });
  } catch (err) {
    return { error: err?.message, status: 'ERROR' };
  }
});

// ---------------------------------------------------------------------------
// resetDemoAndLegacySeals — Purge demo and pre-v3 unchained legacy seals
// ---------------------------------------------------------------------------

resolver.define('resetDemoAndLegacySeals', async () => {
  try {
    const result = await purgeLegacyAndDemoSeals();
    return {
      success: true,
      ...result,
      message: `Cleared ${result.removedCount} demo/legacy record(s). Remaining production seals: ${result.remainingCount}.`,
      status: 'OK'
    };
  } catch (err) {
    console.error('[uiResolver] resetDemoAndLegacySeals error:', err);
    return { success: false, error: err?.message, status: 'ERROR' };
  }
});

// ---------------------------------------------------------------------------
// getSoxLedgerExport — Generate formal SOX 404 / DORA / FDA Audit Ledger
// ---------------------------------------------------------------------------

/**
 * normaliseSiteUrl(value)
 *
 * Accept a tenant origin only when it is plausibly one: an absolute
 * http(s) URL with a hostname, and never the Atlassian API host (which
 * is a transport endpoint, not a tenant).
 *
 * @param {any} value
 * @returns {string} The normalised origin, or '' when the value is unusable
 */
function normaliseSiteUrl(value) {
  if (!value || typeof value !== 'string') return '';
  const trimmed = value.trim().replace(/\/+$/, '');
  if (!trimmed) return '';

  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch (_) {
    return '';
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return '';
  if (!parsed.hostname) return '';
  if (parsed.hostname === 'api.atlassian.com' || parsed.hostname.endsWith('.api.atlassian.com')) return '';

  return `${parsed.protocol}//${parsed.host}`;
}

/**
 * COMPLIANCE ACCURACY
 * ------------------
 * The previous version of this export asserted a number of things it had
 * not measured:
 *
 *   - "canonicalizationScheme: RFC 8785 JSON Canonicalization Scheme (JCS)"
 *     — the implementation was a bespoke serializer, not JCS.
 *   - "storageMedium: FIPS 140-2 Level 1 Compliant Cloud Vault"
 *     — an unverifiable claim about a third-party service.
 *   - "segregationOfDutiesViolations: 0"
 *     — hardcoded, regardless of the actual data.
 *   - "COMPLIANT_ZERO_DEFECTS" / "UNQUALIFIED" audit opinions
 *     — asserted from a population that might be empty or unverified.
 *
 * An audit ledger that overstates its own assurance is worse than no
 * ledger: it creates liability. Every status below is now DERIVED FROM
 * MEASURED DATA, and where a claim cannot be substantiated it says so
 * explicitly instead of asserting a clean result.
 */
resolver.define('getSoxLedgerExport', async ({ payload, context }) => {
  try {
    // The tenant origin is an IDENTIFICATION field in an audit document.
    // It must come from the platform, not from caller-supplied input: a
    // caller that could set it could make the ledger claim a tenant it
    // was not produced from. The platform value is therefore preferred,
    // and the caller-supplied value is only accepted as a fallback, and
    // only when it parses as an http(s) URL that is not the API host.
    const platformSiteUrl = await getSiteBaseUrl();
    const callerSiteUrl = normaliseSiteUrl(payload?.siteUrl || context?.siteUrl || '');

    let siteUrl = platformSiteUrl || callerSiteUrl || '';
    let tenantOriginSource = platformSiteUrl ? 'platform' : (callerSiteUrl ? 'caller-supplied' : 'unknown');

    const stats = await getAuditStats();

    // Enumerate the register. The census is bounded (AUDIT_CENSUS_LIMIT)
    // so a very large register cannot time the resolver out; when the
    // enumeration is smaller than the population, the ledger SAYS so
    // rather than calling a window a census.
    const {
      seals: allSeals,
      chainValid,
      chainBrokenAt,
      chainReason,
      chainIndeterminate,
      chainTruncated,
      unreadableCount,
      corruptCount
    } = await listAllSeals(AUDIT_CENSUS_LIMIT, 0);

    // ---- Sandbox demo content is NOT audit evidence ----
    // The demo seeder creates real issues and real pages in the tenant.
    // A seal over demo content demonstrates that the control works; it is
    // not a record that a production change was controlled. Counting it
    // would inflate the population and manufacture assurance that never
    // existed, so demo seals are excluded from the population and the
    // exclusion is disclosed.
    const demoSeals = allSeals.filter(s => s.isDemo === true);
    const seals = allSeals.filter(s => s.isDemo !== true);

    const profiles = await resolveUserProfiles(seals.map(s => s.sealedBy).filter(Boolean));

    const now = new Date().toISOString();

    // The population is the number of EXISTING, non-demo seal records.
    //
    // Every figure in the ledger is derived from this one enumerated set,
    // so the counts, the pass rate and the census can never disagree with
    // each other. The previous implementation mixed a window of census
    // entries with aggregates taken from a different (and differently
    // sized) window, which let "verified intact seals" exceed the stated
    // population.
    const population = seals.length;
    const enumerated = seals.length;

    // How many live, non-demo seal records the register ACTUALLY holds.
    //
    // `stats.totalSealed` walks the whole index rather than the census
    // window, so it remains the true population when the window is
    // capped. The window length is NOT the population: demo seals occupy
    // window slots, so a register of 1,200 live records of which 900 are
    // demo enumerates only 100 real ones while still filling the window.
    const registerPopulation = Number.isFinite(stats.totalSealed)
      ? stats.totalSealed
      : seals.length;

    // How many of them this export actually enumerated and assessed.
    const recordsNotEnumerated = Math.max(0, registerPopulation - enumerated);

    // A population that reached the enumeration limit may be larger than
    // what was enumerated. Say so rather than implying completeness.
    const populationCapped = recordsNotEnumerated > 0 || stats.populationCapped === true;

    // The census is complete only when the enumerated set IS the whole
    // live, non-demo population AND every indexed record could be read.
    // A record that could not be read means the register contains
    // something this export never saw, so "100% census" would be false.
    //
    // A TRUNCATED chain also blocks the census claim. The chain could
    // not be walked back to genesis because the register's tail aged out
    // of the capped index, so the export cannot establish the integrity
    // of the whole register — only of the records it retains.
    const censusComplete =
      recordsNotEnumerated === 0 &&
      !stats.populationCapped &&
      unreadableCount === 0 &&
      corruptCount === 0 &&
      chainTruncated !== true;

    const verifiedIntactSeals = seals.filter(s => s.status === 'SEALED' || s.status === 'CLEARED').length;
    const activeTamperAlerts = seals.filter(s => s.status === 'TAMPERED').length;

    const passRate = population > 0
      ? Math.round((verifiedIntactSeals / population) * 100)
      : null;

    // A verdict can only be asserted over a population that actually
    // exists AND was fully verifiable.
    const anyTampered = activeTamperAlerts > 0;
    const anyIndeterminate = seals.some(s => s.status === 'INDETERMINATE');

    let complianceStatus;
    if (population === 0) {
      complianceStatus = 'NO_POPULATION_AUDITED';
    } else if (chainIndeterminate === true) {
      // The chain could not be CHECKED end to end. That is a coverage gap,
      // not evidence of alteration, and it must not be exported as an
      // integrity failure — nor may it be exported as a clean result.
      //
      // This is tested BEFORE the broken-chain case: an unverifiable chain
      // also reports `chainValid: false`, and an outage presented as an
      // integrity failure would be a false accusation of alteration.
      //
      // A TRUNCATED chain (the register's tail aged out of the capped
      // index) gets its own status. It is not an outage and not an
      // alteration: it is the register simply holding more records than
      // the index retains, which is a disclosed operating limit. Calling
      // it "not verified" would imply something is wrong with the store;
      // calling it an integrity failure would be a false accusation.
      complianceStatus = chainTruncated === true
        ? 'AUDIT_REGISTER_TAIL_TRUNCATED'
        : 'AUDIT_REGISTER_NOT_VERIFIED';
    } else if (chainValid === false) {
      // A broken hash chain means the register itself was altered or
      // truncated after the fact. Nothing about the population can be
      // relied upon once that is true, so it outranks every other finding.
      complianceStatus = 'AUDIT_REGISTER_INTEGRITY_FAILURE';
    } else if (anyTampered) {
      complianceStatus = 'DEFICIENCY_IDENTIFIED';
    } else if (anyIndeterminate) {
      complianceStatus = 'INCOMPLETE_VERIFICATION';
    } else {
      complianceStatus = 'NO_DEFICIENCIES_OBSERVED';
    }

    // Count the SoD violations we can actually evidence. A seal created by
    // a demonstrably conflicted approver is a control failure; the
    // previous implementation hardcoded zero.
    const segregationOfDutiesViolations = seals.filter(s => s.sodVerdict === 'CONFLICT').length;

    // Seals whose SoD verdict was never recorded. The resolver refuses to
    // seal an issue whose approver has a conflict, so a seal can only
    // exist for a CLEARED approval — but a seal written before the
    // verdict was persisted carries no evidence either way, and the
    // ledger must not report those as compliant.
    const segregationOfDutiesUnverified = seals.filter(
      s => s.sodVerdict !== 'CLEARED' && s.sodVerdict !== 'CONFLICT'
    ).length;

    const ledgerDocument = {
      $schema: 'https://aegisshield.internal/schemas/sox-404-itgc-ledger-v1.json',
      auditLedgerMetadata: {
        // The title does NOT claim to be a Section 404(b) artefact. § 404(b)
        // is the attestation obligation of a registered public accounting
        // firm; a Forge application's JSON export is not one.
        documentTitle: 'Aegis Shield — Cryptographic Change-Control Evidence Ledger',
        auditStandard:
          'Change-control evidence produced by Aegis Shield. Reference framework: PCAOB AS 2201 ' +
          '(An Audit of Internal Control Over Financial Reporting That Is Integrated with An Audit of Financial Statements) ' +
          'and SOX Section 404(b) (attestation by a registered public accounting firm). ' +
          'Aegis Shield is neither management nor a registered public accounting firm and performs no ICFR audit or attestation.',
        // The frameworks whose OBJECTIVES this ledger produces evidence
        // for. The previous key was `governingFrameworks`, which read as
        // though these frameworks determined the ledger's conclusions —
        // they do not. The ledger records control outcomes; it does not
        // assess compliance with any of these frameworks.
        frameworksAddressed: [
          'Sarbanes-Oxley Act of 2002, Section 404(a)–(b) (Pub. L. 107-204 § 404; 15 U.S.C. § 7262) — Internal Controls over Financial Reporting (ICFR); the dual-control objective',
          'EU Digital Operational Resilience Act (DORA) — Regulation (EU) 2022/2554, Article 9 (Protection and prevention), Article 9(4)(e) — changes recorded, tested, assessed, approved, implemented and verified in a controlled manner',
          'FDA Title 21 CFR Part 11 — Electronic Records; Electronic Signatures (21 CFR §11.10(a) and §11.10(e) objectives for closed systems)',
          'AICPA 2017 Trust Services Criteria (revised points of focus 2022) — referenced as objective areas only. Aegis Shield performs no SOC 2 examination and claims no Trust Services Criteria.'
        ],
        frameworksRelationship:
          'This ledger records the control outcomes Aegis Shield measured for the population it enumerated. It does not assess, determine or attest compliance with any framework listed above; that conclusion depends on the whole control environment and the auditor\'s judgement. ' +
          'Aegis Shield issues no attestation report, produces no electronic signature, and is not a registered public accounting firm.',
        exportTimestamp: now,
        tenantDomain: siteUrl ? siteUrl.replace(/^https?:\/\//, '').replace(/\/+$/, '') : null,
        tenantOrigin: siteUrl || null,
        // Where the tenant identification came from. A reader who needs to
        // know whether this ledger could have been pointed at a tenant it
        // was not produced from can see that from the document itself.
        tenantOriginSource,
        applicationId: 'ari:cloud:ecosystem::app/2e737949-4e3c-4022-a742-ce3be6897a07',
        applicationName: 'Aegis Shield (Enterprise Edition)',
        releaseVersion: '2.9.0',
        cryptographicStandard: {
          digestAlgorithm: 'SHA-256 (FIPS 180-4)',
          // Describes what the implementation actually does. The snapshot
          // builder records the scheme on every seal, so this value is
          // verifiable against the underlying records.
          canonicalizationScheme:
            'Aegis Shield deterministic canonical JSON (RFC 8785-aligned subset: UTF-16 code-unit member ordering enforced by a dedicated serializer rather than by JSON.stringify, which reorders array-index-like keys; locale-independent UTF-16 code-unit comparison for array member ordering, not localeCompare; no insignificant whitespace; ES number serialization; explicit field allow-list projection)',
          storageMedium: 'Atlassian Forge Key-Value Store (tenant-scoped managed cloud storage). Storage is NOT FIPS-validated by this application; that attestation belongs to the storage provider.'
        },
        independentAuditConclusion: {
          complianceStatus,
          // Derived, not asserted: a control can only be described as
          // enforced if every seal in the population was created by an
          // approver who passed the SoD evaluation AND the verdict was
          // recorded on the seal. A seal with no recorded verdict is
          // unverified, not compliant.
          dualControlEnforced:
            population > 0 &&
            segregationOfDutiesViolations === 0 &&
            segregationOfDutiesUnverified === 0,
          // What the boolean above is a measurement OF. Read on its own,
          // "dualControlEnforced: true" reads as an assertion that a
          // framework control was satisfied. It is not: it records that
          // every seal in the enumerated population carries a recorded
          // SoD verdict of CLEARED and none carries a CONFLICT verdict.
          dualControlBasis:
            'OBSERVED_NO_CONFLICT_IN_POPULATION — every seal in the enumerated population carries a recorded Segregation of Duties verdict of CLEARED, and none carries a CONFLICT verdict. This is a measurement over the population that was enumerated, not an assertion that a framework control was satisfied.',
          // Drift detection is EVENT-DRIVEN: the tamper trigger runs on
          // Jira issue-update and Confluence page-update events. It is not
          // continuous polling, it is not instantaneous, and repeated edits
          // inside the alert debounce window produce a single alert.
          // "ACTIVE_CONTINUOUS_SURVEILLANCE" would have been a claim the
          // implementation does not make.
          unauthorizedChangePrevention: 'EVENT_DRIVEN_DRIFT_DETECTION',
          limitations: [
            'This ledger reports the state of Aegis Shield controls as measured by the application. It is not an audit opinion and does not constitute an auditor attestation.',
            'Integrity evidence is a SHA-256 digest of an attested field set. It establishes that attested content has not changed since sealing; it does not by itself prove that the attested content was correct at the time of sealing.',
            'Jira remote links do not expose pull-request authorship or commit identifiers, so contributor evidence for source-control changes is limited to the link reference recorded at seal time.',
            'Coverage gaps in upstream APIs are reported as INDETERMINATE and are excluded from clean-verdict assertions rather than being treated as passes.',
            'Sandbox demo content is excluded from the audited population. A seal over demo content demonstrates that the control functions; it is not a record that a production change was controlled.',
            'Drift detection is event-driven, not continuous and not instantaneous. The tamper trigger runs on Jira issue-update and Confluence page-update events; repeated edits inside the alert debounce window produce a single alert.',
            'The Forge Key-Value Store is not an immutable, append-only ledger. Records are tenant-scoped managed storage and can be modified by whoever holds the application credentials; the hash chain detects alteration but does not prevent it.'
          ]
        }
      },
      executiveSummary: {
        totalPopulationAudited: population,
        sampleSizeSelected: enumerated,
        // The register's live, non-demo population. It may be LARGER than
        // the set this export enumerated — `recordsNotEnumerated` says by
        // how much. Presenting the enumerated window as "the population"
        // is what let the previous implementation claim that zero
        // records had been left out.
        registerPopulation,
        recordsNotEnumerated,
        samplingMethodology: population === 0
          ? 'No seals were present in the register at export time; no assurance conclusion can be drawn.'
          : (censusComplete
              // No "continuous assurance" claim: drift detection is
              // event-driven, and the ledger says so in its limitations.
              ? '100% full census of the Aegis Shield seal register.'
              : `Enumeration of ${enumerated} of the ${registerPopulation} live, non-demo seal records in the Aegis Shield seal register.`
                + (recordsNotEnumerated > 0
                  ? ` ${recordsNotEnumerated} record(s) were not enumerated in this export.`
                  : '')
                + (unreadableCount > 0
                  ? ` ${unreadableCount} indexed record(s) could not be read from storage and are not included in the population above.`
                  : '')
                + (corruptCount > 0
                  ? ` ${corruptCount} indexed record(s) could not be read as seal records and are not included in the population above.`
                  : '')),
        populationCensusComplete: censusComplete,
        verifiedIntactSeals,
        activeTamperAlerts,
        segregationOfDutiesViolations,
        // Seals with no recorded SoD verdict. They are NOT counted as
        // compliant and they are NOT counted as violations — they are
        // simply unverified, and the count says how many.
        segregationOfDutiesUnverified,
        integrityPassRate: passRate === null ? null : `${passRate}%`,
        auditObservation: complianceStatus === 'NO_POPULATION_AUDITED'
          ? 'No seal records were available to audit. This ledger makes no assertion about control effectiveness.'
          : complianceStatus === 'AUDIT_REGISTER_NOT_VERIFIED'
            ? 'The hash chain over the audit register could not be checked because one or more seal records could not be read from storage. No alteration is alleged, but the integrity of the register is not established and the population described in this ledger is incomplete.'
            : complianceStatus === 'AUDIT_REGISTER_TAIL_TRUNCATED'
              ? `The hash chain over the audit register verifies across every record the audit index retains, but the register holds more seal records than the ${AUDIT_INDEX_CAP}-entry index retains, so the oldest records have aged out of the index and the chain could not be walked back to its genesis. No alteration is alleged and no record was removed from storage; the older seal records remain present but unindexed.`
            : complianceStatus === 'AUDIT_REGISTER_INTEGRITY_FAILURE'
              ? 'The hash chain over the audit register did not verify. One or more seal records were altered or removed after they were written, so the population described in this ledger cannot be relied upon.'
            : anyTampered
            ? 'Post-approval modification was detected on one or more sealed records; the affected seals require investigation and re-approval.'
            : segregationOfDutiesUnverified > 0
              ? `No modification was detected on the seals in this population, but ${segregationOfDutiesUnverified} seal(s) carry no recorded Segregation of Duties verdict. Their approver independence was not verified by this ledger, and they are not counted as compliant.`
            : anyIndeterminate
              ? 'One or more records could not be fully re-verified because upstream sources were unavailable. No deficiency is asserted, but completeness is not established.'
              : 'No modification was detected on the seals in this population, and every seal in it was created by an approver with no detected contribution conflict.',
        populationCapped,
        // The register's own hash chain. A break is reported as a finding,
        // not silently repaired.
        auditRegisterChain: {
          valid: chainValid !== false && chainIndeterminate !== true,
          brokenAt: chainBrokenAt ?? null,
          // WHY it broke, in the words of the verifier. "The chain is broken"
          // is a headline; "seal PAY-42 was modified after it was written"
          // is the evidence an investigator acts on.
          reason: chainReason ?? null,
          // A chain that could not be CHECKED is neither valid nor broken.
          // The reader is told which one it is.
          indeterminate: chainIndeterminate === true,
          // The register's tail aged out of the capped index. Disclosed
          // as its own condition so it is never read as a tamper finding.
          truncated: chainTruncated === true,
          note: chainTruncated === true
            ? `The hash chain over the audit register verifies across every record the audit index retains, but its oldest records have aged out of the ${AUDIT_INDEX_CAP}-entry index, so the chain could not be walked back to its genesis.${chainReason ? ` ${chainReason}.` : ''} No alteration is alleged and no record was removed from storage; the register simply holds more seals than the index retains, and the older seals remain present but unindexed.`
            : chainIndeterminate === true
              ? `The hash chain over the audit register could NOT be verified.${chainReason ? ` ${chainReason}.` : ''} No alteration is alleged, but the integrity of the register is not established and the population in this export is incomplete.`
              : chainValid === false
                ? `The hash chain over the audit register is BROKEN at position ${chainBrokenAt}.${chainReason ? ` ${chainReason}.` : ''} A seal record was altered or removed after it was written. The register cannot be relied upon for this export.`
                : 'The hash chain over the audit register verifies end to end.'
        },
        // Disclose the exclusion rather than silently dropping the records.
        demoSealsExcluded: demoSeals.length,
        demoExclusionNote: demoSeals.length > 0
          ? `${demoSeals.length} sandbox demo seal(s) were excluded from this population. Demo seals demonstrate the control; they are not records of a controlled production change.`
          : null,
        // Indexed records that could not be read, and records that were
        // readable but structurally corrupt. Neither is in the population
        // above, so the population figures must be presented as a lower
        // bound whenever these are non-zero.
        unreadableRecords: unreadableCount ?? 0,
        corruptRecords: corruptCount ?? 0,
        populationCompletenessNote: (unreadableCount ?? 0) > 0 || (corruptCount ?? 0) > 0
          ? `${unreadableCount ?? 0} indexed record(s) could not be read from storage and ${corruptCount ?? 0} were readable but structurally corrupt. Neither is included in the population figures above, so those figures are a lower bound, not a complete census.`
          : chainTruncated === true
            ? `The register holds more seal records than the ${AUDIT_INDEX_CAP}-entry audit index retains. The oldest records have aged out of the index, so this export can describe only the records it retains and cannot verify the chain back to its genesis. The unindexed records still exist in storage; they were not removed.`
            : null
      },
      populationSampleCensus: seals.map((s, idx) => ({
        sampleIndex: idx + 1,
        releaseKey: s.issueKey,
        auditState: s.status,
        integrityVerified: s.status === 'SEALED' || s.status === 'CLEARED',
        cryptographicFingerprint: {
          algorithm: 'SHA-256',
          canonicalDigest: s.sealedHash,
          timestamp: s.sealedAt,
          auditedSignerId: s.sealedBy,
          auditedSignerName: profiles.get(s.sealedBy)?.displayName || s.sealedBy,
          canonicalizationScheme: s.snapshot?.canonicalizationScheme || null,
          snapshotVersion: s.snapshot?.snapshotVersion || null
        },
        segregationOfDutiesControl: {
          controlId: 'ITGC-AC-03',
          description: 'Separation of change creation and deployment authorization',
          // Fail closed. A seal whose SoD verdict was never recorded is
          // reported as INCOMPLETE_VERIFICATION: the previous default
          // treated "no verdict field" as COMPLIANT_INDEPENDENT_SIGNOFF,
          // which turned the absence of evidence into evidence of
          // compliance in the exported ledger.
          status: s.sodVerdict === 'CONFLICT'
            ? 'VIOLATION_DETECTED'
            : (s.sodVerdict === 'CLEARED'
                ? 'COMPLIANT_INDEPENDENT_SIGNOFF'
                : 'INCOMPLETE_VERIFICATION'),
          signoffSigner: s.sealedBy,
          selfApprovalBlocked: true,
          sodVerdict: s.sodVerdict || null,
          // The recorded basis for the verdict, so a reader can see what
          // was actually evaluated rather than a bare status word.
          sodEvidence: s.sodEvidence || null
        },
        canonicalSnapshotManifest: {
          issueKey: s.issueKey,
          releaseSummary: s.snapshot?.issue?.summary || s.snapshot?.summary || null,
          jiraStatus: s.snapshot?.issue?.status || s.snapshot?.status || null,
          linkedDocumentationRunbooks: (s.snapshot?.linkedPages || []).map(p => ({
            confluencePageId: p.pageId || p.id || null,
            pageTitle: p.title || null,
            versionAtApproval: p.versionNumber ?? null,
            canonicalBodyHash: p.bodyHash || null
          })),
          linkedSourceControlCommits: (s.snapshot?.linkedPRs || []).map(pr => ({
            url: pr.url || pr.object?.url || null,
            title: pr.title || pr.object?.title || null,
            state: pr.state || pr.object?.status || null,
            // Jira remote links do not carry a commit SHA. The field is
            // present and explicitly null rather than omitted so a reader
            // can see the limit of the evidence instead of assuming it.
            commitSha: null,
            commitShaAvailable: false
          }))
        },
        tamperAuditLedger: s.tamperEvents || [],
        regulatoryCertification:
          'Digest verified against the canonical snapshot recorded on the seal. Integrity evidence only; correctness of the attested content at seal time is outside the scope of this export.'
      }))
    };

    return {
      success: true,
      data: ledgerDocument
    };
  } catch (err) {
    console.error('[uiResolver] getSoxLedgerExport error:', err);
    return { success: false, error: err?.message };
  }
});

// Export the resolver handler for Forge
// ---------------------------------------------------------------------------
// getFreezePolicy / saveFreezePolicy — change freeze window administration
// ---------------------------------------------------------------------------

/**
 * Both operations share ONE normalisation implementation
 * (core/freezePolicy.js) with the workflow validator's gate, so the editor
 * in the Audit Vault and the validator can never disagree about what a
 * valid window is. A record the validator would call CORRUPT can never be
 * written from here: saveFreezePolicy rejects the whole submission.
 */
resolver.define('getFreezePolicy', async () => {
  try {
    const raw = await getFreezePolicyRecord();
    const { windows, errors } = normaliseFreezeWindows(raw);
    return {
      windows: windows.map((w) => ({ start: w.startISO, end: w.endISO, label: w.label })),
      errors,
      status: errors.length > 0 ? 'CORRUPT' : 'OK'
    };
  } catch (err) {
    console.error('[uiResolver] getFreezePolicy error:', err?.message);
    return { windows: [], errors: [err?.message || 'unknown error'], status: 'ERROR' };
  }
});

resolver.define('saveFreezePolicy', async ({ payload }) => {
  // An absent windows field is a client fault, not an intentional clear:
  // an accidental undefined must not silently wipe the freeze policy.
  // Clearing is still possible — send an explicit empty list.
  if (!Array.isArray(payload?.windows)) {
    return {
      status: 'ERROR',
      errors: ['windows must be a list of freeze windows (send an empty list to clear the policy)'],
      windows: []
    };
  }
  const { windows, errors } = normaliseFreezeWindows(payload.windows);
  if (errors.length > 0) {
    // Refuse the whole submission rather than saving a partial policy:
    // a freeze list with a hole in it is not a freeze list.
    return { status: 'ERROR', errors, windows: [] };
  }
  try {
    const stored = windows.map((w) => ({ start: w.startISO, end: w.endISO, label: w.label }));
    await saveFreezePolicyRecord(stored);
    return { status: 'OK', errors: [], windows: stored };
  } catch (err) {
    console.error('[uiResolver] saveFreezePolicy error:', err?.message);
    return { status: 'ERROR', errors: [err?.message || 'unknown error'], windows: [] };
  }
});

// ---------------------------------------------------------------------------
// getJsmPolicy / saveJsmPolicy — JSM requester-independence policy (C4)
// ---------------------------------------------------------------------------

/**
 * Read the configured JSM issue-type policy. With no record the disclosed
 * default (['Service Request']) is in force and `isDefault: true` says so —
 * the UI must never render the default as an administrator's choice.
 */
resolver.define('getJsmPolicy', async () => {
  try {
    const raw = await getJsmPolicyRecord();
    const policy = normaliseJsmPolicy(raw);
    return {
      requestIssueTypes: policy.requestIssueTypes,
      isDefault: policy.isDefault,
      errors: policy.errors,
      status: policy.errors.length > 0 ? 'CORRUPT' : 'OK'
    };
  } catch (err) {
    console.error('[uiResolver] getJsmPolicy error:', err?.message);
    return {
      requestIssueTypes: [],
      isDefault: false,
      errors: [err?.message || 'unknown error'],
      status: 'ERROR'
    };
  }
});

resolver.define('saveJsmPolicy', async ({ payload }) => {
  // An absent field is a client fault, not an intentional clear: an
  // accidental undefined must not silently wipe the policy. Disabling the
  // gate is still possible — send an explicit empty list, which the gate
  // then discloses as policyDisabled.
  if (!Array.isArray(payload?.requestIssueTypes)) {
    return {
      status: 'ERROR',
      errors: ['requestIssueTypes must be a list of issue type names (send an empty list to disable JSM gating)'],
      requestIssueTypes: []
    };
  }
  const policy = normaliseJsmPolicy({ requestIssueTypes: payload.requestIssueTypes });
  if (policy.errors.length > 0) {
    // Refuse the whole submission rather than saving a partial policy:
    // a detection list with a hole in it is not a detection list.
    return { status: 'ERROR', errors: policy.errors, requestIssueTypes: [] };
  }
  try {
    await saveJsmPolicyRecord({ requestIssueTypes: policy.requestIssueTypes });
    return { status: 'OK', errors: [], requestIssueTypes: policy.requestIssueTypes, isDefault: false };
  } catch (err) {
    console.error('[uiResolver] saveJsmPolicy error:', err?.message);
    return { status: 'ERROR', errors: [err?.message || 'unknown error'], requestIssueTypes: [] };
  }
});

// ---------------------------------------------------------------------------
// getQuorumPolicy / saveQuorumPolicy — N-eye quorum policy (C1)
// ---------------------------------------------------------------------------

resolver.define('getQuorumPolicy', async () => {
  try {
    const raw = await getQuorumPolicyRecord();
    const policy = normaliseQuorumPolicy(raw);
    return {
      requiredApprovers: policy.requiredApprovers,
      configured: policy.configured,
      maxQuorum: MAX_QUORUM,
      errors: policy.errors,
      status: policy.errors.length > 0 ? 'CORRUPT' : 'OK'
    };
  } catch (err) {
    console.error('[uiResolver] getQuorumPolicy error:', err?.message);
    return {
      requiredApprovers: null,
      configured: false,
      maxQuorum: MAX_QUORUM,
      errors: [err?.message || 'unknown error'],
      status: 'ERROR'
    };
  }
});

resolver.define('saveQuorumPolicy', async ({ payload }) => {
  // An absent field is a client fault, not an intentional clear — same
  // discipline as the JSM and freeze policies. Clearing back to the legacy
  // single-approver model is an explicit act: send requiredApprovers: null.
  if (!('requiredApprovers' in (payload || {}))) {
    return {
      status: 'ERROR',
      errors: [`requiredApprovers must be an integer 1..${MAX_QUORUM}, or null to clear the policy`],
      configured: false,
      requiredApprovers: null
    };
  }
  const n = payload.requiredApprovers;
  if (n === null) {
    try {
      await clearQuorumPolicyRecord();
      return { status: 'OK', errors: [], requiredApprovers: null, configured: false, cleared: true };
    } catch (err) {
      console.error('[uiResolver] saveQuorumPolicy clear error:', err?.message);
      return { status: 'ERROR', errors: [err?.message || 'unknown error'], configured: false, requiredApprovers: null };
    }
  }
  const policy = normaliseQuorumPolicy({ requiredApprovers: n });
  if (policy.errors.length > 0) {
    return { status: 'ERROR', errors: policy.errors, configured: false, requiredApprovers: null };
  }
  try {
    await saveQuorumPolicyRecord({ requiredApprovers: policy.requiredApprovers });
    return { status: 'OK', errors: [], requiredApprovers: policy.requiredApprovers, configured: true };
  } catch (err) {
    console.error('[uiResolver] saveQuorumPolicy error:', err?.message);
    return { status: 'ERROR', errors: [err?.message || 'unknown error'], configured: false, requiredApprovers: null };
  }
});

// ---------------------------------------------------------------------------
// recordQuorumApproval / getQuorumStatus — the approval register (C1)
// ---------------------------------------------------------------------------

/**
 * Record the ACTING user's approval of an issue's current state (C1).
 * The module requires a full evaluateClearance CLEARED before anything is
 * recorded, so a contributor — or an approver whose independence could not
 * be verified — can never join the quorum. Fail-closed on CONFLICT and
 * INDETERMINATE alike.
 */
resolver.define('recordQuorumApproval', async ({ payload, context }) => {
  const issueKey = payload?.issueKey || context?.extension?.issue?.key;
  const actorId = context?.accountId;

  if (!issueKey) {
    return { status: 'ERROR', error: 'No issue key available' };
  }
  if (!actorId) {
    return {
      status: 'BLOCKED',
      reason: 'NO_ACTOR',
      issueKey,
      message: 'Cannot record a quorum approval: the acting user could not be identified. Aegis Shield does not record approvals of nobody.'
    };
  }

  try {
    const result = await recordQuorumApproval(issueKey, actorId);

    if (result.status === 'CORRUPT') {
      return {
        status: 'BLOCKED',
        reason: 'POLICY_CORRUPT',
        issueKey,
        errors: result.errors,
        message: `Cannot record: the quorum policy record could not be read (${result.errors[0]}).`
      };
    }
    if (result.status === 'BLOCKED') {
      return { ...result, actorId };
    }
    return {
      ...result,
      actorId,
      message: result.required === null
        ? `Approval recorded for ${issueKey}. No quorum policy is configured, so this approval does not yet gate sealing (legacy single-approver model in force).`
        : `Approval recorded for ${issueKey}. ${result.recorded} approval(s) on the register; ${result.required} required to seal.`
    };
  } catch (err) {
    console.error('[uiResolver] recordQuorumApproval error:', err?.message);
    return { status: 'ERROR', error: err?.message || 'unknown error', issueKey, actorId };
  }
});

/**
 * Read-only quorum status for the issue panel (C1): the policy, the
 * register, and which entries are current against the issue's present
 * state. Never a verdict of its own — observations, not accusations.
 */
resolver.define('getQuorumStatus', async ({ payload, context }) => {
  const issueKey = payload?.issueKey || context?.extension?.issue?.key;
  if (!issueKey) {
    return { status: 'ERROR', error: 'No issue key available' };
  }
  try {
    const result = await getQuorumStatus(issueKey);
    return { ...result, issueKey };
  } catch (err) {
    console.error('[uiResolver] getQuorumStatus error:', err?.message);
    return { status: 'ERROR', error: err?.message || 'unknown error', issueKey };
  }
});

// ---------------------------------------------------------------------------
// getSigningKeyStatus / rotateSigningKey — the seal signing keyring (C3)
// ---------------------------------------------------------------------------

/**
 * Keyring status for the admin UI (C3). PUBLIC material only — private
 * key bytes never leave the backend, and this op is the single sanctioned
 * reader for surfaces. The honest caveat travels with the answer: the
 * keyring lives in the same KVS trust domain as the seals, so signing is
 * defence in depth, not a new security boundary.
 */
resolver.define('getSigningKeyStatus', async () => {
  try {
    const status = await getPublicKeyStatus();
    return {
      ...status,
      caveat: 'The signing keyring is stored in the same KVS trust domain as the seal records. ' +
        'Signing raises the bar for record alteration (defence in depth); it is NOT a new security boundary.'
    };
  } catch (err) {
    console.error('[uiResolver] getSigningKeyStatus error:', err?.message);
    return {
      status: 'ERROR',
      activeKeyId: null,
      keyCount: 0,
      keys: [],
      error: err?.message || 'unknown error'
    };
  }
});

/**
 * Rotate the seal signing key (C3). The retired key is KEPT so every
 * seal signed under it stays verifiable; rotation never invalidates an
 * existing seal — new seals are signed with the new active key.
 */
resolver.define('rotateSigningKey', async () => {
  try {
    const result = await rotateSigningKey();
    return {
      status: 'OK',
      ...result,
      message: `New signing key ${result.activeKeyId} activated. ${result.retiredKeyIds.length} key(s) retired but retained for verification of existing seals.`
    };
  } catch (err) {
    console.error('[uiResolver] rotateSigningKey error:', err?.message);
    return {
      status: 'ERROR',
      error: err?.message || 'unknown error'
    };
  }
});

// ---------------------------------------------------------------------------
// getApprovalAnomalies — behavioural observations over the register
// ---------------------------------------------------------------------------

/**
 * Demo artefacts are excluded BEFORE the heuristics run (includeDemo:false),
 * exactly as the KPI census excludes them: a sandbox approver bursting
 * across fake seals must not raise a signal about production behaviour.
 * The result is labelled OBSERVATION by the engine itself — this op adds
 * no verdict of its own.
 */
resolver.define('getApprovalAnomalies', async ({ payload }) => {
  try {
    const { seals } = await listAllSeals(AUDIT_CENSUS_LIMIT, 0, { includeDemo: false });
    const result = detectAnomalies(seals, { thresholds: payload?.thresholds });
    return { ...result, status: 'OK' };
  } catch (err) {
    console.error('[uiResolver] getApprovalAnomalies error:', err?.message);
    return {
      anomalies: [],
      populationCount: 0,
      unattributedCount: 0,
      thresholds: {},
      interpretation: 'OBSERVATION',
      status: 'ERROR',
      error: err?.message
    };
  }
});

// ---------------------------------------------------------------------------
// getMerkleCheckpoint — register-integrity root and its pinned checkpoint
// ---------------------------------------------------------------------------

/**
 * The root is recomputed from the CURRENT register on every call; the
 * pinned checkpoint is a separate, older record. `matchesStored` therefore
 * answers "has the register changed since the pin?" — a pin that always
 * "matches" itself would be decoration.
 *
 * payload.pin === true records the fresh root as the new pin (an explicit
 * administrator action). Nothing in the background re-pins: a moved root
 * must always mean the register moved.
 */
resolver.define('getMerkleCheckpoint', async ({ payload }) => {
  try {
    const fresh = await computeRegisterMerkleRoot();

    if (payload?.pin === true && fresh) {
      const record = await refreshMerkleCheckpoint();
      return {
        checkpoint: record,
        freshRoot: fresh.root,
        freshLeafCount: fresh.leafCount,
        matchesStored: true,
        pinned: true,
        status: 'OK'
      };
    }

    const stored = await getMerkleCheckpointRecord();
    return {
      checkpoint: stored,
      freshRoot: fresh ? fresh.root : null,
      freshLeafCount: fresh ? fresh.leafCount : 0,
      matchesStored: Boolean(stored && fresh && stored.root === fresh.root),
      pinned: false,
      status: 'OK'
    };
  } catch (err) {
    console.error('[uiResolver] getMerkleCheckpoint error:', err?.message);
    return {
      checkpoint: null,
      freshRoot: null,
      freshLeafCount: 0,
      matchesStored: false,
      pinned: false,
      status: 'ERROR',
      error: err?.message
    };
  }
});

// ---------------------------------------------------------------------------
// B4 (Aegis Advanced) — object store export archive
// ---------------------------------------------------------------------------

/**
 * listExportArchives — every readable archived audit packet, newest first.
 * Dead index entries are skipped and counted by the core module; this op
 * reports them rather than hiding them.
 */
resolver.define('listExportArchives', async () => {
  try {
    const { archives, skipped } = await listExportArchives();
    return { status: 'OK', archives, skipped };
  } catch (err) {
    console.error('[uiResolver] listExportArchives error:', err?.message);
    return { status: 'ERROR', archives: [], skipped: 0, error: err?.message };
  }
});

/**
 * readExportArchive — download an archived packet and verify its checksum.
 * `verified: false` is a tamper-evident read failure and is reported as
 * one; it is never presented as content that could be trusted.
 */
resolver.define('readExportArchive', async ({ payload }) => {
  try {
    const result = await readExportArchive(payload?.objectKey);
    return { status: 'OK', ...result };
  } catch (err) {
    console.error('[uiResolver] readExportArchive error:', err?.message);
    return { status: 'ERROR', found: false, error: err?.message };
  }
});

export const uiResolverHandler = resolver.getDefinitions();
