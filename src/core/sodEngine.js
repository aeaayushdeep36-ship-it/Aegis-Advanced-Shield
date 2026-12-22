/**
 * sodEngine.js — Aegis Shield Segregation of Duties & Tamper Detection Engine
 *
 * This is the core deterministic evaluation engine. It answers two questions:
 *
 *   1. evaluateClearance(issueKey, candidateAccountId)
 *      → Is this person allowed to approve this change?
 *      → Did they touch the Jira issue, Confluence specs, or linked PRs?
 *
 *   2. evaluateTamper(issueKey)
 *      → Has anything changed since the cryptographic seal was applied?
 *      → Compare live SHA-256 hash against stored sealed hash.
 *
 * Both functions are DETERMINISTIC — same inputs always produce same outputs.
 * They fuse Teamwork Graph data with Jira/Confluence REST fallbacks to ensure
 * reliability even when graph indexing lags (e.g. freshly created demo content).
 *
 * FAIL-CLOSED DESIGN (security-critical)
 * --------------------------------------
 * A segregation-of-duties control is only meaningful if it cannot be
 * bypassed by making the data unavailable. The previous implementation
 * treated every upstream error the same way: log a warning, set
 * partialCoverage = true, and CONTINUE. The result was that if Confluence
 * was briefly unavailable, an approver who had edited the spec was
 * reported as CLEARED — the control silently failed open at exactly the
 * moment an attacker would want it to.
 *
 * Here, failures are handled with three explicit outcomes:
 *
 *   - CLEARED        — the candidate has zero conflicts across ALL sources
 *                      and every source was successfully queried.
 *   - CONFLICT       — the candidate demonstrably contributed.
 *   - INDETERMINATE  — at least one authoritative source could not be
 *                      queried, so we cannot assert the candidate is clean.
 *                      Callers in a security decision path MUST refuse to
 *                      grant clearance on INDETERMINATE.
 *
 * The same principle applies to tamper detection: if the live issue or a
 * sealed Confluence page cannot be fetched, the result is INDETERMINATE,
 * never "TAMPERED" (a false accusation) and never "clean" (a false pass).
 */

import {
  getIssue,
  getIssueComments,
  getRemoteLinks,
  getProjectMembers,
  resolveUserProfiles
} from '../services/jiraClient.js';
import { getPage, getPageContributors, getPageHistory } from '../services/confluenceClient.js';
import { getCrossProductContext, getTeamMembers, getIssueTeams } from '../services/teamworkGraph.js';
import { buildIssueSnapshot, buildPageEvidence, computeHash, extractPRLinks, SNAPSHOT_VERSION } from './hasher.js';
import { extractLinkedPageIds, extractUnresolvedConfluenceLinks } from './confluenceLinks.js';
import { isDemoIssue } from './demoArtefacts.js';
import { getSeal } from './storage.js';
import { verifySealSignature } from './sealSigner.js';

/**
 * The clearance verdict values. INDETERMINATE is a first-class outcome,
 * not an error — it means "we could not determine", which for a control
 * decision means "do not grant".
 */
export const CLEARANCE_CLEARED = 'CLEARED';
export const CLEARANCE_CONFLICT = 'CONFLICT';
export const CLEARANCE_INDETERMINATE = 'INDETERMINATE';

// ---------------------------------------------------------------------------
// SoD Clearance Evaluation
// ---------------------------------------------------------------------------

/**
 * evaluateClearance(issueKey, candidateAccountId, options)
 *
 * Full cross-product contributor check for a proposed approver.
 *
 * Sources checked (dual-engine: REST + Teamwork Graph):
 *   - Jira: reporter, assignee, creator, all commenters, comment editors
 *   - Confluence: page creator + all version publishers for linked specs
 *   - Remote Links: PR references (link evidence only — Jira remote links
 *     do not expose a PR author, see PR_LINK_LIMITATION below)
 *   - Teamwork Graph: cross-product contributor relationships
 *
 * @param {string} issueKey             - e.g. "PAY-42"
 * @param {string} candidateAccountId   - Atlassian account ID of proposed approver
 * @param {object} [options]
 * @param {'app'|'user'} [options.as]   - Forge execution identity. Triggers
 *        have no user context and must use 'app'; resolvers use 'user' so
 *        Jira enforces the acting user's own permissions.
 * @param {object} [options.issue]      - A pre-fetched issue object. When
 *        supplied, the issue is NOT re-read. This closes the read-skew
 *        window in the sealing path, where the clearance decision and the
 *        snapshot were taken from two separate reads of a changing issue.
 * @returns {{
 *   cleared: boolean,
 *   verdict: string,
 *   candidate: string,
 *   conflicts: Array<{ accountId, source, role }>,
 *   contributors: Array<{ accountId, source, role }>,
 *   partialCoverage: boolean,
 *   failedSources: string[],
 *   issueKey: string,
 *   linkedPageIds: string[]
 * }}
 */
export async function evaluateClearance(issueKey, candidateAccountId, options = {}) {
  // `as` selects the Forge execution identity. Triggers have no user
  // context, so they must run as the app; resolvers should run as the
  // acting user so Jira enforces that user's own permissions.
  const as = options.as === 'app' ? 'app' : 'user';

  // All contributors keyed by accountId to prevent duplicates
  const contributorMap = new Map();

  // Sources that could not be queried. Non-empty means the result cannot
  // be trusted to be exhaustive.
  const failedSources = [];

  // The issue read is kept in scope so the demo-artefact check below can
  // see the summary without a second fetch.
  let issueForDemoCheck = options.issue !== undefined && options.issue !== null
    ? options.issue
    : null;

  // ---- 1. Jira REST: core issue fields ----
  try {
    // A caller that already holds the issue (the sealing path) passes it
    // in, so the clearance decision and the sealed snapshot describe the
    // SAME read of the issue rather than two reads moments apart.
    const issue = options.issue !== undefined && options.issue !== null
      ? options.issue
      : await getIssue(issueKey, { as });
    issueForDemoCheck = issue;
    const fields = issue?.fields || {};

    if (fields.reporter?.accountId) {
      addContributor(contributorMap, fields.reporter.accountId, 'Jira', 'Reporter', fields.reporter.displayName, fields.reporter.avatarUrls?.['24x24']);
    }
    if (fields.assignee?.accountId) {
      addContributor(contributorMap, fields.assignee.accountId, 'Jira', 'Assignee', fields.assignee.displayName, fields.avatarUrls?.['24x24']);
    }
    if (fields.creator?.accountId) {
      addContributor(contributorMap, fields.creator.accountId, 'Jira', 'Creator', fields.creator.displayName, fields.creator.avatarUrls?.['24x24']);
    }
  } catch (err) {
    console.warn('[SoD Engine] getIssue failed:', err?.message);
    failedSources.push('jira:issue');
  }

  // ---- 2. Jira REST: comments ----
  try {
    const comments = await getIssueComments(issueKey, { as });
    for (const comment of comments || []) {
      // A malformed comment (null, or missing its author object) must not
      // abort the whole scan — one bad entry previously threw a TypeError
      // that was misread as "comments are unavailable", turning a data
      // quirk into an INDETERMINATE verdict.
      if (!comment || typeof comment !== 'object') continue;
      if (comment.author?.accountId) {
        addContributor(contributorMap, comment.author.accountId, 'Jira', 'Commenter', comment.author.displayName, comment.author.avatarUrls?.['24x24']);
      }
      if (comment.updateAuthor?.accountId && comment.updateAuthor.accountId !== comment.author?.accountId) {
        addContributor(contributorMap, comment.updateAuthor.accountId, 'Jira', 'Comment Editor', comment.updateAuthor.displayName, comment.updateAuthor.avatarUrls?.['24x24']);
      }
    }
  } catch (err) {
    console.warn('[SoD Engine] getIssueComments failed:', err?.message);
    failedSources.push('jira:comments');
  }

  // ---- 3. Remote Links → Confluence Pages & PRs ----
  const linkedPageIds = [];
  const unresolvedConfluenceLinks = [];
  try {
    const remoteLinks = await getRemoteLinks(issueKey, { as });
    // Uses the shared extractor so the SoD engine, the sealing path and
    // the verification path cannot disagree about which links are specs.
    linkedPageIds.push(...extractLinkedPageIds(remoteLinks));

    // A link that points at a Confluence page but carries no resolvable
    // page ID is a spec whose EDITORS ARE NEVER CHECKED. The contributor
    // set would then be incomplete, and an approver who edited that page
    // would still be reported as conflict-free. That is an authoritative
    // coverage gap, not a supplementary one, so it makes the evaluation
    // INDETERMINATE rather than silently shrinking the evidence.
    unresolvedConfluenceLinks.push(...extractUnresolvedConfluenceLinks(remoteLinks));
    if (unresolvedConfluenceLinks.length > 0) {
      failedSources.push('confluence:unresolvedLinks');
    }
  } catch (err) {
    console.warn('[SoD Engine] getRemoteLinks failed:', err?.message);
    failedSources.push('jira:remoteLinks');
  }

  // ---- 4. Confluence REST: page contributors for each linked spec ----
  for (const pageId of linkedPageIds) {
    try {
      // The read keeps the CAPACITY each person had on the page — the
      // creator, or a publisher of one of its versions. The version
      // NUMBER is not recorded anywhere, so the capacity is the finest
      // distinction the application can honestly make.
      const contributors = await getPageContributors(pageId, { as });
      for (const contributor of contributors || []) {
        const capacity = contributor.role === 'creator' ? 'creator' : 'publisher';
        addContributor(
          contributorMap,
          contributor.accountId,
          'Confluence',
          `Spec Editor (page ${pageId}, ${capacity})`
        );
      }
    } catch (err) {
      console.warn(`[SoD Engine] getPageContributors(${pageId}) failed:`, err?.message);
      failedSources.push(`confluence:history:${pageId}`);
    }
  }

  // ---- 5. Teamwork Graph: cross-product relationships ----
  try {
    const { users, linkedPageIds: graphPageIds, partialCoverage: graphPartial } =
      await getCrossProductContext(issueKey, { as });

    if (graphPartial) {
      // The graph returned partial data — it is a SUPPLEMENTARY source, so
      // this degrades coverage but does not on its own make the result
      // indeterminate (the REST sources remain authoritative).
      failedSources.push('teamworkGraph:crossProductContext');
    }

    for (const accountId of users || []) {
      addContributor(contributorMap, accountId, 'Teamwork Graph', 'Cross-Product Contributor');
    }

    // Add any additional Confluence pages the graph found
    for (const pageId of graphPageIds || []) {
      if (!linkedPageIds.includes(pageId)) {
        try {
          const contributors = await getPageContributors(pageId, { as });
          for (const contributor of contributors || []) {
            const capacity = contributor.role === 'creator' ? 'creator' : 'publisher';
            addContributor(
              contributorMap,
              contributor.accountId,
              'Confluence (via Graph)',
              `Spec Editor (page ${pageId}, ${capacity})`
            );
          }
        } catch (_) {
          failedSources.push(`confluence:history:${pageId}`);
        }
      }
    }
  } catch (err) {
    console.warn('[SoD Engine] Teamwork Graph failed:', err?.message);
    failedSources.push('teamworkGraph:crossProductContext');
  }

  // ---- 6. Resolve display names for any contributors missing one & evaluate ----
  const contributors = Array.from(contributorMap.values());
  const missingNameIds = contributors.filter(c => !c.displayName).map(c => c.accountId);
  if (missingNameIds.length > 0) {
    // Profile resolution is cosmetic — a failure here must never affect
    // the clearance verdict, so it is isolated from the critical path.
    try {
      const profiles = await resolveUserProfiles(missingNameIds);
      for (const c of contributors) {
        const profile = profiles.get(c.accountId);
        if (profile) {
          c.displayName = profile.displayName;
          if (!c.avatarUrl) c.avatarUrl = profile.avatarUrl;
        }
      }
    } catch (err) {
      console.warn('[SoD Engine] resolveUserProfiles failed (non-fatal):', err?.message);
    }
  }

  const conflicts = contributors.filter(c => c.accountId === candidateAccountId);

  // ---- 7. Derive the verdict ----
  // A conflict is decisive regardless of coverage: we KNOW this person
  // contributed, so clearance is refused.
  // Otherwise, clearance requires that every AUTHORITATIVE source was
  // successfully queried. Any failure yields INDETERMINATE, which callers
  // must treat as "not cleared".
  //
  // AUTHORITATIVE vs SUPPLEMENTARY
  // -----------------------------
  // Jira REST and Confluence REST are authoritative: they are the record
  // of who touched what, and every cross-product surface Aegis attests to
  // is visible through them. Teamwork Graph is a SUPPLEMENTARY index —
  // it can reveal relationships the REST surface does not expose, but it
  // is also allowed to lag behind (freshly created content is not indexed
  // immediately) and it is frequently unavailable due to scope gaps. A
  // graph outage therefore degrades coverage — reported through
  // partialCoverage/failedSources — but does not by itself make the
  // REST-derived clearance INDETERMINATE.
  //
  // The opposite would be worse than useless: making the graph a
  // blocking dependency means a missing scope disables the control for
  // every customer who has not been granted it, and pushes operators
  // toward approving outside the tool.
  const authoritativeFailures = failedSources.filter(isAuthoritativeFailure);

  let verdict;
  if (conflicts.length > 0) {
    verdict = CLEARANCE_CONFLICT;
  } else if (authoritativeFailures.length > 0) {
    verdict = CLEARANCE_INDETERMINATE;
  } else {
    verdict = CLEARANCE_CLEARED;
  }

  const cleared = verdict === CLEARANCE_CLEARED;

  // Is this sandbox demo content? A clearance on a demo issue is a valid
  // statement about the demo, but it is not evidence that a production
  // change was independently approved, so callers must be able to say so.
  let isDemo = false;
  try {
    isDemo = await isDemoIssue(issueKey, issueForDemoCheck?.fields?.summary);
  } catch (err) {
    console.warn('[SoD Engine] evaluateClearance - demo check failed:', err?.message);
  }

  return {
    cleared,
    verdict,
    candidate: candidateAccountId,
    conflicts,
    contributors,
    partialCoverage: failedSources.length > 0,
    failedSources,
    issueKey,
    linkedPageIds,
    unresolvedConfluenceLinks,
    isDemo
  };
}

// ---------------------------------------------------------------------------
// Tamper Detection
// ---------------------------------------------------------------------------

/**
 * evaluateTamper(issueKey, options)
 *
 * Recompute the live SHA-256 snapshot hash and compare against
 * the stored sealed hash. Any difference = TAMPERED.
 *
 * @param {string} issueKey
 * @param {object} [options]
 * @param {'app'|'user'} [options.as] - Forge execution identity. Triggers
 *        must use 'app' because no user context exists there.
 * @returns {{
 *   tampered: boolean,
 *   sealed: boolean,
 *   indeterminate: boolean,
 *   sealedHash: string|null,
 *   liveHash: string|null,
 *   diff: string[],
 *   sealedAt: string|null,
 *   sealedBy: string|null,
 *   status: string
 * }}
 */
export async function evaluateTamper(issueKey, options = {}) {
  const as = options.as === 'app' ? 'app' : 'user';

  // 1. Retrieve the stored seal
  const seal = await getSeal(issueKey);

  if (!seal) {
    return {
      tampered: false,
      sealed: false,
      indeterminate: false,
      sealedHash: null,
      liveHash: null,
      diff: [],
      sealedAt: null,
      sealedBy: null,
      // A demo artefact that has never been sealed cannot be demo evidence,
      // but the flag is surfaced so the UI has one consistent shape.
      isDemo: false,
      tamperEvents: [],
      // Shape-stable signature field: no record, nothing signed.
      signature: { status: 'UNSIGNED', keyId: null, reason: 'no seal record' },
      status: 'UNSEALED'
    };
  }

  // 2. Rebuild the live snapshot using the exact same sources as when it was sealed.
  //    Every fetch that fails is recorded — we must not compare a partially
  //    reconstructed snapshot against the sealed hash, because that produces
  //    a FALSE tamper verdict (and, before this fix, a false INDETERMINATE
  //    was impossible to distinguish from a real violation).
  const failedSources = [];

  let liveIssue = null;
  let livePages = [];
  let livePRs = [];
  // The set of Confluence pages linked from the issue RIGHT NOW. Tracked
  // separately from the page CONTENT so that unlinking a spec is detected
  // even though the verifier still re-reads the sealed page set.
  let liveLinkedPageIds = null;

  try {
    liveIssue = await getIssue(issueKey, { as });
    if (!liveIssue) failedSources.push('jira:issue');
  } catch (err) {
    console.warn('[SoD Engine] evaluateTamper - getIssue failed:', err?.message);
    failedSources.push('jira:issue');
  }

  try {
    const remoteLinks = await getRemoteLinks(issueKey, { as });
    livePRs = extractPRLinks(remoteLinks);
    liveLinkedPageIds = extractLinkedPageIds(remoteLinks);

    // A linked Confluence page whose ID could not be resolved is content
    // that was never hashed and never compared. The snapshot can still
    // match — but only because the unresolvable page is invisible to
    // BOTH sides. Calling that "intact" would be a false assurance, so
    // the comparison is reported as incomplete.
    const unresolvedLinks = extractUnresolvedConfluenceLinks(remoteLinks);
    if (unresolvedLinks.length > 0) {
      failedSources.push('confluence:unresolvedLinks');
    }
  } catch (err) {
    console.warn('[SoD Engine] evaluateTamper - getRemoteLinks failed:', err?.message);
    // Preserve sealed PRs if remote links temporarily fail to fetch so we
    // don't false-positive — but flag the source as failed so the overall
    // verdict becomes INDETERMINATE rather than a false "clean".
    livePRs = seal.snapshot?.linkedPRs || [];
    liveLinkedPageIds = null;
    failedSources.push('jira:remoteLinks');
  }

  // Fetch the same linked pages that were included in the original seal.
  // The set of page IDs comes from the SEAL, not from the current issue —
  // otherwise removing a remote link would silently drop a page from the
  // comparison and hide the very tamper we are looking for.
  const sealedPageIds = seal.linkedPageIds || (seal.snapshot?.linkedPages || []).map(p => p.pageId || p.id);

  // Pages that returned 404 on the v2 endpoint. A deleted specification is
  // real post-approval drift, but a 404 on its own is NOT proof of
  // deletion: Atlassian can return 404 for a resource the app may not see,
  // and the v2 pages endpoint can miss a page the v1 content endpoint
  // still finds. Each candidate is therefore CONFIRMED against the v1
  // content API before it is treated as drift.
  const deletionCandidates = [];

  for (const pageId of sealedPageIds) {
    try {
      const page = await getPage(pageId, { as });
      if (page) {
        // buildPageEvidence accepts both the raw API page and a flattened
        // evidence object, and both the sealing and verification paths use
        // it — guaranteeing byte-identical snapshots.
        livePages.push(buildPageEvidence({
          id: page.id,
          title: page.title,
          version: page.version,
          body: page.body
        }));
      } else {
        // Page missing or inaccessible. This may be a deletion (a genuine
        // tamper) or a permissions blip — we cannot tell which, so the
        // result is indeterminate rather than an accusation.
        failedSources.push(`confluence:page:${pageId}`);
      }
    } catch (err) {
      console.warn(`[SoD Engine] evaluateTamper - getPage(${pageId}) failed:`, err?.message);
      failedSources.push(`confluence:page:${pageId}`);
      if (err?.status === 404) {
        deletionCandidates.push(pageId);
      }
    }
  }

  // ---- Confirm deletion candidates against the v1 content API ----
  // The page is only treated as DELETED when BOTH APIs report it missing.
  // If the v1 endpoint still finds it, the v2 read failed for some other
  // reason and the verdict stays INDETERMINATE. If the v1 read fails for
  // any other reason (403, 5xx, network), the outcome is inconclusive and
  // also stays INDETERMINATE — a false "you deleted the spec" accusation
  // is far more damaging than an inconclusive result.
  const deletedPageIds = [];
  for (const pageId of deletionCandidates) {
    try {
      await getPageHistory(pageId, { as });
      // The v1 API still knows this page, so it was not deleted. The v2
      // read simply did not find it.
      console.warn(
        `[SoD Engine] evaluateTamper - page ${pageId} returned 404 on v2 but is still present on v1 — not treating it as deleted`
      );
    } catch (err) {
      if (err?.status === 404) {
        deletedPageIds.push(pageId);
      } else {
        console.warn(
          `[SoD Engine] evaluateTamper - could not confirm whether page ${pageId} was deleted:`,
          err?.message
        );
      }
    }
  }

  // 3. Build the live canonical snapshot
  //    When the remote links could not be read we fall back to the SEALED
  //    link set, so the snapshot is not spuriously different — the failed
  //    source is recorded separately and drives the INDETERMINATE verdict.
  const livePageIdsForSnapshot = liveLinkedPageIds !== null
    ? liveLinkedPageIds
    : (seal.snapshot?.linkedPageIds || sealedPageIds);

  const liveSnapshot = buildIssueSnapshot(
    liveIssue || { key: issueKey, fields: {} },
    livePages,
    livePRs,
    livePageIdsForSnapshot
  );
  const liveHash = computeHash(liveSnapshot);
  const sealedHash = seal.sealedHash;

  const hashesMatch = liveHash === sealedHash;

  // 4. Determine the verdict.
  //
  //    A hash mismatch is NOT by itself proof of tampering when some of
  //    the snapshot could not be read: the missing data itself changes the
  //    hash. For example, if a sealed Confluence page cannot be fetched,
  //    the page vanishes from the live snapshot and the digest changes —
  //    but the page may have been deleted (tamper) or merely be
  //    temporarily inaccessible (no conclusion).
  //
  //    So we separate two questions:
  //
  //      a) Did anything we COULD read actually change?  → positive
  //         evidence of tampering. Report TAMPERED.
  //      b) Otherwise, could we read everything?         → if not, the
  //         mismatch may be an artefact of the outage. Report
  //         INDETERMINATE, never a false accusation.
  //
  //    Only when every source was readable and the digest still differs
  //    do we have an unqualified TAMPERED verdict.
  const readableChanges = diffReadableComponents(seal.snapshot, liveSnapshot, failedSources);

  // A confirmed deletion is drift in its own right: the seal attests to a
  // specification, and that specification no longer exists. It is added to
  // the change list so the verdict is TAMPERED rather than INDETERMINATE —
  // but only for pages that BOTH Confluence APIs agree are gone.
  if (deletedPageIds.length > 0) {
    for (const pageId of deletedPageIds) {
      readableChanges.push(
        `Linked Confluence specification page ${pageId} no longer exists — it was deleted after sealing.`
      );
    }
  }

  // A seal issued under a different snapshot schema cannot be compared
  // field-by-field: the two versions attest to different sets of fields,
  // so the live digest can never equal the sealed one even when nothing
  // changed. Accusing the issue of tampering for a schema migration would
  // be a false accusation — the most damaging failure mode this engine can
  // have. The honest answer is INDETERMINATE with an explicit reason, and
  // the operator re-seals under the current schema.
  const sealedSchemaVersion = seal.snapshot?.snapshotVersion;
  const schemaMismatch = Boolean(sealedSchemaVersion) && sealedSchemaVersion !== SNAPSHOT_VERSION;

  let tampered = false;
  let indeterminate = false;
  let status;

  // ---- Seal record signature check (C3) --------------------------------
  // Independent of the live-vs-sealed comparison above: this checks the
  // STORED RECORD against its own signature. An INVALID signature is
  // positive evidence of RECORD alteration and outranks everything else
  // — a schema migration cannot explain an invalid signature, so it is
  // checked first. UNVERIFIABLE (keyring unreadable, key removed,
  // algorithm unknown) is a coverage gap: disclosed, never clean.
  const signature = await verifySealSignature(seal);
  const signatureInvalid = signature.status === 'INVALID';
  const signatureUnverifiable = signature.status === 'UNVERIFIABLE';

  if (signatureInvalid) {
    tampered = true;
    status = 'TAMPERED';
  } else if (schemaMismatch) {
    indeterminate = true;
    status = 'INDETERMINATE';
  } else if (readableChanges.length > 0) {
    // We read the affected surface and it differs from the sealed state.
    tampered = true;
    status = 'TAMPERED';
  } else if (!hashesMatch && failedSources.length > 0) {
    // The digest moved, but only in the parts we could not read.
    indeterminate = true;
    status = 'INDETERMINATE';
  } else if (!hashesMatch) {
    // Everything was readable and the digest still moved.
    tampered = true;
    status = 'TAMPERED';
  } else if (failedSources.length > 0) {
    // The readable parts match, but the verification was not complete.
    indeterminate = true;
    status = 'INDETERMINATE';
  } else if (signatureUnverifiable) {
    // Everything readable matches, but the record's own signature could
    // not be checked. That is a gap, not a clean result.
    indeterminate = true;
    status = 'INDETERMINATE';
  } else {
    status = seal.status || 'SEALED';
  }

  // 5. Build a clear diff description
  const diff = [];
  if (tampered) {
    diff.push(`Hash mismatch detected. Sealed: ${String(sealedHash).slice(0, 16)}... Live: ${liveHash.slice(0, 16)}...`);
    if (readableChanges.length > 0) {
      diff.push(...readableChanges);
    } else {
      // The digest moved but every readable surface matched — this can only
      // happen if a source changed shape. Report it plainly.
      diff.push('The attested state differs from the sealed state, but no specific field could be isolated as the cause.');
    }
  }

  if (signatureInvalid) {
    diff.push(
      `Seal record signature is INVALID — a field covered by the signature (issue identity, ` +
      `evidence digests, hash algorithm, timestamp, attesting actor, chain position) no longer ` +
      `matches what was signed${signature.keyId ? ` (key ${signature.keyId})` : ''}. ` +
      'This is a RECORD-level tamper signal, distinct from issue-content drift.'
    );
  }

  if (signatureUnverifiable) {
    diff.push(
      `Seal signature could not be verified: ${signature.reason}. ` +
      'This is a verification gap, NOT a clean result.'
    );
  }

  if (indeterminate) {
    if (schemaMismatch) {
      diff.push(
        `This seal was issued under snapshot schema ${sealedSchemaVersion}, but the current schema is ${SNAPSHOT_VERSION}. ` +
        'The two schemas attest to different fields, so the seal cannot be re-verified as-is. ' +
        'Re-seal the issue under the current schema.'
      );
    } else {
      diff.push(
        `Verification incomplete — could not read: ${failedSources.join(', ')}. ` +
        'This is NOT a clean result; the seal could not be fully re-verified.'
      );

      // Name the unresolved-link case in its own words. "Could not read"
      // is the wrong verb: the page was never found, because the link did
      // not carry a page ID to look it up by. The operator needs to know
      // that, because the fix is to repair the LINK, not to wait for an
      // outage to end.
      if (failedSources.includes('confluence:unresolvedLinks')) {
        diff.push(
          'One or more linked Confluence pages could not be resolved to a page ID, so their content was never hashed and their editors were never checked. ' +
          'Replace the link with one that carries the numeric page ID, or the "viewpage.action?pageId=" form.'
        );
      }
    }
  }

  return {
    tampered,
    sealed: true,
    indeterminate,
    failedSources,
    sealedHash,
    liveHash,
    diff,
    sealedAt: seal.sealedAt,
    sealedBy: seal.sealedBy,
    // Whether this seal was applied to a demo artefact. The flag is stored
    // ON the seal at creation time, so it survives a rename of the issue
    // and it travels with the seal everywhere it is read.
    isDemo: seal.isDemo === true,
    tamperEvents: seal.tamperEvents || [],
    // The record-integrity verdict for the seal itself (C3):
    // VALID | INVALID | UNSIGNED | UNVERIFIABLE.
    signature: {
      status: signature.status,
      keyId: signature.keyId || null,
      reason: signature.reason || null
    },
    status
  };
}

/**
 * diffReadableComponents(sealedSnapshot, liveSnapshot, failedSources)
 *
 * Compare only the surfaces that could actually be READ during this
 * evaluation, and return a description of every difference found.
 *
 * The point is to separate "we saw it change" from "we could not look".
 * A sealed Confluence page that could not be fetched must not be reported
 * as a detected content change — that is an outage, not an accusation —
 * whereas a Jira summary that we successfully read and found different IS
 * positive evidence of tampering.
 *
 * @param {object} sealedSnapshot
 * @param {object} liveSnapshot
 * @param {string[]} failedSources
 * @returns {string[]} Human-readable descriptions of confirmed changes
 */
function diffReadableComponents(sealedSnapshot, liveSnapshot, failedSources = []) {
  const changes = [];
  if (!sealedSnapshot) return changes;

  const issueReadable = !failedSources.includes('jira:issue');
  const linksReadable = !failedSources.includes('jira:remoteLinks');
  const pageFailures = failedSources.filter(s => s.startsWith('confluence:page:'));
  const failedPageIds = new Set(pageFailures.map(s => s.split(':').pop()));

  if (issueReadable) {
    const sealedIssue = sealedSnapshot.issue || {};
    const liveIssue = liveSnapshot.issue || {};
    const fields = [
      'summary',
      'descriptionText',
      'descriptionHash',
      'status',
      'statusCategory',
      'assignee',
      'reporter',
      'creator',
      'labels',
      'priority',
      'issuetype'
    ];
    for (const field of fields) {
      if (JSON.stringify(sealedIssue[field]) !== JSON.stringify(liveIssue[field])) {
        changes.push(`Field "${field}" changed: ${describeValue(sealedIssue[field])} → ${describeValue(liveIssue[field])}`);
      }
    }
  }

  if (linksReadable) {
    // The SET of linked specs is itself attested state. Without this check,
    // detaching an approved Confluence page was invisible to the tamper
    // chain, because the verifier keeps re-reading the sealed page set.
    for (const message of diffLinkedPageSets(sealedSnapshot.linkedPageIds, liveSnapshot.linkedPageIds)) {
      changes.push(message);
    }
    for (const message of diffPRs(sealedSnapshot.linkedPRs, liveSnapshot.linkedPRs)) {
      changes.push(message);
    }
  }

  // Pages: compare the ones we managed to read. A page we could not read
  // is excluded rather than reported as changed.
  const readableSealedPages = (sealedSnapshot.linkedPages || []).filter(p => !failedPageIds.has(String(p.pageId)));
  const readableLivePages = (liveSnapshot.linkedPages || []).filter(p => !failedPageIds.has(String(p.pageId)));
  for (const message of diffPages(readableSealedPages, readableLivePages)) {
    changes.push(message);
  }

  return changes;
}

/**
 * describeValue(value) — Render a field value compactly for a diff message.
 *
 * @param {any} value
 * @returns {string}
 */
function describeValue(value) {
  if (value === undefined) return '(absent)';
  if (value === null) return '(empty)';
  if (typeof value === 'string') {
    const trimmed = value.length > 60 ? `${value.slice(0, 60)}…` : value;
    return `"${trimmed}"`;
  }
  return JSON.stringify(value);
}

/**
 * diffLinkedPageSets(sealedPageIds, livePageIds) — Report changes to the
 * SET of Confluence specs linked from the issue.
 *
 * The page CONTENT comparison (diffPages) deliberately re-reads the sealed
 * page set, which means a page that is unlinked still gets verified — good,
 * because the spec was part of what was approved. But it also means the
 * unlink itself produces no content difference. This function closes that
 * gap by comparing the two link sets directly.
 *
 * @param {string[]} sealedPageIds
 * @param {string[]} livePageIds
 * @returns {string[]}
 */
function diffLinkedPageSets(sealedPageIds = [], livePageIds = []) {
  const messages = [];
  const sealed = new Set((sealedPageIds || []).map(String));
  const live = new Set((livePageIds || []).map(String));

  for (const id of sealed) {
    if (!live.has(id)) {
      messages.push(`Linked Confluence spec page ${id} was unlinked from the issue after sealing.`);
    }
  }
  for (const id of live) {
    if (!sealed.has(id)) {
      messages.push(`Confluence spec page ${id} was linked to the issue after sealing.`);
    }
  }

  return messages;
}

/**
 * diffPages(sealedPages, livePages) — Produce precise messages for Confluence
 * page changes, naming the page and the specific attribute that moved.
 *
 * @param {Array} sealedPages
 * @param {Array} livePages
 * @returns {string[]}
 */
function diffPages(sealedPages = [], livePages = []) {
  const messages = [];
  const liveById = new Map((livePages || []).map(p => [String(p.pageId), p]));

  for (const sealedPage of sealedPages || []) {
    const id = String(sealedPage.pageId);
    const livePage = liveById.get(id);

    if (!livePage) {
      messages.push(`Linked Confluence spec page ${id} ("${sealedPage.title || 'untitled'}") is no longer retrievable.`);
      continue;
    }

    if (sealedPage.title !== livePage.title) {
      messages.push(`Confluence page ${id} title changed: "${sealedPage.title || '(empty)'}" → "${livePage.title || '(empty)'}".`);
    }
    if (sealedPage.versionNumber !== livePage.versionNumber) {
      messages.push(`Confluence page ${id} version changed: ${sealedPage.versionNumber ?? '(none)'} → ${livePage.versionNumber ?? '(none)'}.`);
    }
    if (sealedPage.bodyHash !== livePage.bodyHash) {
      messages.push(`Confluence page ${id} body content changed (hash ${String(sealedPage.bodyHash).slice(0, 12)}… → ${String(livePage.bodyHash).slice(0, 12)}…).`);
    }
  }

  for (const livePage of livePages || []) {
    const id = String(livePage.pageId);
    if (!(sealedPages || []).some(p => String(p.pageId) === id)) {
      messages.push(`Confluence page ${id} ("${livePage.title || 'untitled'}") was added to the linked specification set after sealing.`);
    }
  }

  // NOTE: no "something changed" fallback here. An empty result means the
  // readable pages are identical to the sealed ones, and the caller uses
  // the digest comparison — not this function — to decide whether the
  // overall state moved. The previous version pushed a generic "content
  // changed" message when it found no difference, which meant EVERY
  // evaluation reported a change and every sealed issue was accused of
  // tampering.
  return messages;
}

/**
 * diffPRs(sealedPRs, livePRs) — Produce precise messages for linked PR changes.
 *
 * @param {Array} sealedPRs
 * @param {Array} livePRs
 * @returns {string[]}
 */
function diffPRs(sealedPRs = [], livePRs = []) {
  const messages = [];
  const liveByUrl = new Map((livePRs || []).map(p => [String(p.url), p]));

  for (const sealedPR of sealedPRs || []) {
    const url = String(sealedPR.url);
    const livePR = liveByUrl.get(url);

    if (!livePR) {
      messages.push(`Linked pull request ${sealedPR.title || url} was removed or no longer linked.`);
      continue;
    }
    if (sealedPR.title !== livePR.title) {
      messages.push(`Linked pull request ${url} title changed: "${sealedPR.title || '(empty)'}" → "${livePR.title || '(empty)'}".`);
    }
    if (sealedPR.state !== livePR.state) {
      messages.push(`Linked pull request ${url} state changed: ${sealedPR.state ?? '(unknown)'} → ${livePR.state ?? '(unknown)'}.`);
    }
  }

  for (const livePR of livePRs || []) {
    const url = String(livePR.url);
    if (!(sealedPRs || []).some(p => String(p.url) === url)) {
      messages.push(`Pull request ${livePR.title || url} was added to the linked set after sealing.`);
    }
  }

  // Same contract as diffPages: an empty result means "no readable
  // difference", NOT "something changed".
  return messages;
}

// ---------------------------------------------------------------------------
// Clean Approver Finder
// ---------------------------------------------------------------------------

/**
 * findCleanApprovers(issueKey, maxResults, options)
 *
 * Find project members who have zero contributor overlap with this issue.
 * Returns up to maxResults candidates sorted by displayName.
 *
 * @param {string} issueKey
 * @param {number} maxResults
 * @param {object} [options]
 * @param {'app'|'user'} [options.as]
 * @returns {{ cleanApprovers: object[], partialCoverage: boolean, verdict: string }}
 */
export async function findCleanApprovers(issueKey, maxResults = 3, options = {}) {
  const as = options.as === 'app' ? 'app' : 'user';

  // Get the full contributor set. A placeholder candidate is used so the
  // engine returns the complete contributor list rather than filtering to
  // one person.
  const clearanceResult = await evaluateClearance(issueKey, '__PLACEHOLDER__', { as });
  const contributorIds = new Set(clearanceResult.contributors.map(c => c.accountId));

  // Get the pool of potential approvers from the project
  let candidates = [];
  const failedSources = [...(clearanceResult.failedSources || [])];

  try {
    const issue = await getIssue(issueKey, { as });
    const projectKey = issue?.fields?.project?.key;
    if (projectKey) {
      candidates = await getProjectMembers(projectKey, { as });
    } else {
      failedSources.push('jira:projectKey');
    }
  } catch (err) {
    console.warn('[SoD Engine] findCleanApprovers - getProjectMembers failed:', err?.message);
    failedSources.push('jira:projectMembers');
  }

  // Also try Teamwork Graph for team members
  try {
    const { teamIds, partialCoverage: teamsPartial } = await getIssueTeams(issueKey, { as });
    if (teamsPartial) failedSources.push('teamworkGraph:issueTeams');

    for (const teamId of (teamIds || []).slice(0, 2)) {
      const { members, partialCoverage: membersPartial } = await getTeamMembers(teamId, { as });
      if (membersPartial) failedSources.push(`teamworkGraph:teamMembers:${teamId}`);
      candidates.push(...(members || []));
    }
  } catch (err) {
    console.warn('[SoD Engine] findCleanApprovers - graph teams failed:', err?.message);
    failedSources.push('teamworkGraph:issueTeams');
  }

  // Deduplicate candidates by accountId
  const seen = new Set();
  const uniqueCandidates = candidates.filter(c => {
    if (!c?.accountId || seen.has(c.accountId)) return false;
    seen.add(c.accountId);
    return true;
  });

  // Filter out contributors
  const cleanApprovers = uniqueCandidates
    .filter(c => !contributorIds.has(c.accountId))
    .sort((a, b) => String(a.displayName || a.accountId).localeCompare(String(b.displayName || b.accountId)))
    .slice(0, maxResults);

  // If the contributor set was incomplete, a returned "clean" approver may
  // actually have contributed via a source we could not read. We still
  // return them (the UI can show them as suggestions), but the verdict
  // makes the uncertainty explicit to every caller.
  const verdict = clearanceResult.verdict === CLEARANCE_INDETERMINATE
    ? CLEARANCE_INDETERMINATE
    : CLEARANCE_CLEARED;

  return {
    cleanApprovers,
    partialCoverage: failedSources.length > 0,
    failedSources,
    verdict
  };
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/**
 * isAuthoritativeFailure(source) — True when a failed source prevents us
 * from asserting that a candidate is independent.
 *
 * Jira REST and Confluence REST failures block clearance: they mean the
 * contributor record is incomplete, and an incomplete contributor record
 * cannot support a "you may approve this" answer. Teamwork Graph failures
 * are supplementary — they reduce coverage but the REST record remains
 * the authoritative one.
 *
 * @param {string} source
 * @returns {boolean}
 */
function isAuthoritativeFailure(source) {
  return !String(source).startsWith('teamworkGraph:');
}

/**
 * addContributor(map, accountId, source, role, displayName, avatarUrl)
 * Internal helper — adds a contributor entry to the map, skipping duplicates
 * but tracking all sources for a given accountId.
 *
 * Source and role are accumulated as ARRAYS rather than comma-joined
 * strings. The previous implementation joined them into a single string and
 * de-duplicated with `role.includes(role)`, which produced false matches:
 * the role "Commenter" is a substring of "Comment Editor", so a user who
 * both commented and edited a comment would silently lose one of the two
 * roles — and the audit report would understate their involvement.
 */
function addContributor(map, accountId, source, role, displayName = null, avatarUrl = null) {
  if (!accountId) return;
  if (map.has(accountId)) {
    // Append the additional source to existing entry
    const existing = map.get(accountId);
    if (!existing.roles.includes(role)) existing.roles.push(role);
    if (!existing.sources.includes(source)) existing.sources.push(source);
    if (!existing.displayName && displayName) existing.displayName = displayName;
    if (!existing.avatarUrl && avatarUrl) existing.avatarUrl = avatarUrl;
  } else {
    map.set(accountId, {
      accountId,
      displayName: displayName || null,
      avatarUrl: avatarUrl || null,
      sources: [source],
      roles: [role],
      // `source` and `role` remain as joined strings for backward
      // compatibility with existing consumers (UI, audit report, actions).
      get source() { return this.sources.join(', '); },
      get role() { return this.roles.join(', '); }
    });
  }
}
