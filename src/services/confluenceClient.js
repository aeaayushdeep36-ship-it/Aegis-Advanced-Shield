/**
 * confluenceClient.js — Aegis Shield Confluence REST API Client
 *
 * Wraps requestConfluence() from @forge/api with typed helpers for
 * all Confluence operations: reading pages/history for SoD evaluation,
 * creating audit report pages, and finding the first available space.
 *
 * Uses Confluence API v2 (/wiki/api/v2/) where available, falling
 * back to v1 (/wiki/rest/api/) for history/contributors which is
 * not yet in v2 at time of writing.
 */

import api, { route } from '@forge/api';
import { withRetry, HttpError } from './httpRetry.js';

/**
 * Page size used when walking the v1 content-history endpoint.
 *
 * The v1 history endpoint returns a paginated envelope:
 * `{ results: [...], start, limit, size, _links }`. We ask for a
 * reasonable page size and keep walking until the server stops
 * returning results.
 */
const HISTORY_PAGE_SIZE = 50;

/**
 * Hard cap on the number of page versions examined.
 *
 * A pathological page with thousands of versions would otherwise cost an
 * unbounded number of API calls inside a single Forge invocation. 1000
 * versions is far beyond any realistic spec page.
 */
const HISTORY_HARD_CAP = 1000;

/**
 * extractConfluencePageId
 *
 * Re-exported from `src/core/confluenceLinks.js`, which is the SINGLE
 * source of truth for Confluence URL parsing.
 *
 * It is re-exported here (rather than re-implemented) so that every
 * consumer of the Confluence client has the parser available without
 * having to know which module owns it — and, critically, so that there
 * is exactly ONE implementation. Two parsers would eventually disagree
 * about which links count as Confluence pages, and a disagreement there
 * means a linked spec is silently dropped from the tamper chain.
 */
export { extractConfluencePageId } from '../core/confluenceLinks.js';

/**
 * client(options) — Select the Forge execution identity for a request.
 *
 * A Forge trigger has no user context, so requests made from a trigger
 * must run as the app. Resolvers and actions keep the historical 'user'
 * identity so Confluence enforces the acting user's own permissions.
 *
 * @param {{ as?: 'app'|'user' }} [options]
 * @returns {object} An api.asUser() / api.asApp() facade
 */
function client(options = {}) {
  return options.as === 'app' ? api.asApp() : api.asUser();
}

/**
 * getPage(pageId, options)
 *
 * Fetch a Confluence page including its body content (storage format).
 * The body is used in the canonical hash to detect post-approval spec drift.
 *
 * FAIL-CLOSED: a failed read THROWS a typed `HttpError` carrying the
 * HTTP status in `.status`.
 *
 * Returning `null` made "the page is gone" and "we are not allowed to
 * read the page" indistinguishable, and both looked the same as "the
 * page is fine, there was just nothing to report". With the status
 * available the caller can tell:
 *
 *   404 — the page may have been deleted after sealing (drift), or was
 *         never visible to this app (a scope gap). Those two need
 *         separate confirmation before one of them is called drift.
 *   403 — the page exists but this identity cannot read it (an outage
 *         of knowledge, never an accusation).
 *   5xx / timeout — the service is unavailable; the page's state is
 *         simply unknown.
 *
 * @param {string} pageId - Confluence page ID (numeric string)
 * @param {object} [options]
 * @param {'app'|'user'} [options.as] - Forge execution identity
 * @returns {object} Page object with id, title, version, body
 * @throws {HttpError} when the page cannot be read
 */
export async function getPage(pageId, options = {}) {
  const res = await withRetry(
    () => client(options).requestConfluence(
      route`/wiki/api/v2/pages/${pageId}?body-format=storage`,
      { headers: { 'Accept': 'application/json' } }
    ),
    { label: `getPage(${pageId})` }
  );

  if (!res.ok) {
    const body = await res.text().catch(() => '');
    console.warn(`getPage(${pageId}): ${res.status}`);
    throw new HttpError(`getPage(${pageId}) failed: ${res.status} ${body}`, {
      status: res.status,
      body,
      operation: 'getPage'
    });
  }

  return res.json();
}

/**
 * getPageHistory(pageId, options)
 *
 * Fetch the version history of a Confluence page to extract all
 * user accounts who have ever edited it. These are "contributors"
 * for SoD purposes — anyone who touched the spec cannot approve the release.
 *
 * Uses v1 REST API because v2 does not expose contributors yet.
 *
 * RESPONSE SHAPE
 * --------------
 * GET /wiki/rest/api/content/{id}/history?expand=contributors.publishers.users
 * returns the version list under `results`, and the expanded publisher
 * list lives on EACH VERSION:
 *
 *   { "results": [ { "contributors": { "publishers": { "users": [...] } } } ] }
 *
 * The previous implementation looked for a top-level `contributors` key,
 * which the endpoint does not return. The result was that NO version
 * publisher was ever detected — a spec editor was reported as an
 * independent approver while the very evidence that would have stopped
 * them sat unread in the response body. We now read both the per-version
 * shape and a top-level shape, so the parser is correct regardless of
 * which expansion the site returns.
 *
 * FAIL-CLOSED: a failed read THROWS a typed `HttpError` carrying the
 * HTTP status in `.status`. Returning [] on an error made "the history
 * could not be read" indistinguishable from "nobody ever edited this
 * page", which silently cleared spec editors for approval.
 *
 * PAGINATION
 * ----------
 * The v1 history endpoint returns a paginated envelope and the server
 * caps how many versions it returns per request. The old implementation
 * made ONE request, so a page with more versions than the cap had its
 * earlier publishers silently dropped — and a publisher who edited the
 * spec is exactly the person the SoD check must catch. We now walk the
 * endpoint with `start` until it stops returning results.
 *
 * @param {string} pageId
 * @param {object} [options]
 * @param {'app'|'user'} [options.as] - Forge execution identity
 * @returns {string[]} Array of accountIds who contributed to this page
 * @throws {HttpError} when the history cannot be read
 */
export async function getPageHistory(pageId, options = {}) {
  const contributors = await getPageContributors(pageId, options);
  return Array.from(new Set(contributors.map(c => c.accountId)));
}

/**
 * getPageContributors(pageId, options)
 *
 * The same read as `getPageHistory`, but it keeps the CAPACITY each
 * person had on the page: the page's creator, or a publisher of one of
 * its versions.
 *
 * WHY THE DISTINCTION MATTERS
 * ---------------------------
 * The two are different facts and a report should not merge them. The
 * creator of a runbook wrote the spec; a publisher edited a later
 * version of it. An audit report that says only "spec editor" cannot
 * tell a reader which of the two it is describing, and the version
 * NUMBER is not recorded anywhere — so the capacity is the finest
 * distinction the application can honestly make.
 *
 * A person who was both the creator and a publisher is reported as the
 * creator, because that is the more specific fact.
 *
 * @param {string} pageId
 * @param {object} [options]
 * @param {'app'|'user'} [options.as] - Forge execution identity
 * @returns {Promise<Array<{ accountId: string, role: 'creator'|'publisher' }>>}
 * @throws {HttpError} when the history cannot be read
 */
export async function getPageContributors(pageId, options = {}) {
  // Extract all unique contributor accountIds, keeping the capacity each
  // person had on the page. `creator` wins over `publisher` for a person
  // who held both.
  const contributors = new Map();

  let start = 0;

  while (start < HISTORY_HARD_CAP) {
    const res = await withRetry(
      () => client(options).requestConfluence(
        route`/wiki/rest/api/content/${pageId}/history?expand=contributors.publishers.users&limit=${HISTORY_PAGE_SIZE}&start=${start}`,
        { headers: { 'Accept': 'application/json' } }
      ),
      { label: `getPageHistory(${pageId})` }
    );

    if (!res.ok) {
      const body = await res.text().catch(() => '');
      throw new HttpError(`getPageHistory(${pageId}) failed: ${res.status} ${body}`, {
        status: res.status,
        body,
        operation: 'getPageHistory'
      });
    }

    const data = await res.json();

    // Page creator
    if (data?.createdBy?.accountId) {
      contributors.set(data.createdBy.accountId, 'creator');
    }

    /**
     * Collect accountIds from a publisher container. The container may
     * be an array of user objects OR an object with a `users` array —
     * both shapes occur in the wild depending on the expansion and the
     * tenant's Confluence version.
     */
    const collectPublishers = (node) => {
      const publishers = node?.contributors?.publishers;
      const users = Array.isArray(publishers)
        ? publishers
        : (Array.isArray(publishers?.users) ? publishers.users : []);
      users.forEach(user => {
        if (user?.accountId && !contributors.has(user.accountId)) {
          contributors.set(user.accountId, 'publisher');
        }
      });
    };

    // Top-level expansion (some sites/sites configurations return this shape)
    collectPublishers(data);
    // `publishers` may also sit directly on the node without the
    // `contributors` wrapper.
    if (Array.isArray(data?.publishers)) {
      data.publishers.forEach(user => {
        if (user?.accountId && !contributors.has(user.accountId)) {
          contributors.set(user.accountId, 'publisher');
        }
      });
    } else if (Array.isArray(data?.publishers?.users)) {
      data.publishers.users.forEach(user => {
        if (user?.accountId && !contributors.has(user.accountId)) {
          contributors.set(user.accountId, 'publisher');
        }
      });
    }

    // Per-version expansion — the documented shape for this endpoint
    const versions = Array.isArray(data?.results) ? data.results : [];
    for (const version of versions) {
      collectPublishers(version);

      // Some expansions put the publisher list directly on the version.
      if (Array.isArray(version?.publishers)) {
        version.publishers.forEach(user => {
          if (user?.accountId && !contributors.has(user.accountId)) {
            contributors.set(user.accountId, 'publisher');
          }
        });
      } else if (Array.isArray(version?.publishers?.users)) {
        version.publishers.users.forEach(user => {
          if (user?.accountId && !contributors.has(user.accountId)) {
            contributors.set(user.accountId, 'publisher');
          }
        });
      }

      // Per-version creator.
      if (version?.contributors?.creator?.accountId) {
        contributors.set(version.contributors.creator.accountId, 'creator');
      }
      if (version?.createdBy?.accountId) {
        contributors.set(version.createdBy.accountId, 'creator');
      }
    }

    // End-of-data detection. The envelope reports its own size and the
    // server's `limit`; a short page means there is nothing more.
    const returned = versions.length;
    if (returned === 0) break;

    const total = Number.isFinite(data?.size) ? data.size : null;
    if (total !== null && start + returned >= total) break;
    if (returned < HISTORY_PAGE_SIZE) break;

    // Advance by the number of versions actually received so that a
    // server cap below our requested page size cannot make us skip
    // records.
    start += returned;
  }

  return Array.from(contributors, ([accountId, role]) => ({ accountId, role }));
}

/**
 * getPageVersions(pageId, limit, options)
 *
 * Fetch recent versions of a page for detailed diff analysis.
 * Used to build the tamper event diff when a post-seal update is detected.
 *
 * @param {string} pageId
 * @param {number} limit - Max versions to fetch (default 5)
 * @param {object} [options]
 * @param {'app'|'user'} [options.as] - Forge execution identity
 * @returns {object[]} Array of version objects
 */
export async function getPageVersions(pageId, limit = 5, options = {}) {
  const res = await withRetry(
    () => client(options).requestConfluence(
      route`/wiki/api/v2/pages/${pageId}/versions?limit=${limit}`,
      { headers: { 'Accept': 'application/json' } }
    ),
    { label: `getPageVersions(${pageId})` }
  );

  if (!res.ok) return [];

  const data = await res.json();
  return data.results || [];
}

/**
 * createAuditPage(spaceId, title, storageBody, parentId)
 *
 * Publish a new Confluence page containing the audit report.
 * Called by the export-audit-packet action.
 *
 * @param {string} spaceId     - Target Confluence space ID
 * @param {string} title       - Page title
 * @param {string} storageBody - XHTML storage-format content string
 * @param {string|null} parentId - Optional parent page ID
 * @returns {{ id: string, _links: { webui: string } }}
 */
export async function createAuditPage(spaceId, title, storageBody, parentId = null) {
  const body = {
    spaceId,
    status: 'current',
    title,
    parentId: parentId || undefined,
    body: {
      representation: 'storage',
      value: storageBody
    }
  };

  const res = await api.asUser().requestConfluence(
    route`/wiki/api/v2/pages`,
    {
      method: 'POST',
      headers: { 'Accept': 'application/json', 'Content-Type': 'application/json' },
      body: JSON.stringify(body)
    }
  );

  if (!res.ok) {
    const err = await res.text();
    // Auto-retry with unique timestamp if title collision occurs
    if (err.includes('already exists with the same TITLE') && !title.includes('(')) {
      const fallbackTitle = `${title} (${new Date().toLocaleTimeString().replace(/[: ]/g, '-')})`;
      return createAuditPage(spaceId, fallbackTitle, storageBody, parentId);
    }
    throw new Error(`createAuditPage failed: ${res.status} ${err}`);
  }

  return res.json();
}

/**
 * getFirstSpace()
 *
 * Find the first available Confluence space on this site.
 * Used by the demo seeder and audit packet export as the default target space.
 *
 * @returns {{ id: string, key: string, name: string } | null}
 */
export async function getFirstSpace() {
  const res = await api.asUser().requestConfluence(
    route`/wiki/api/v2/spaces?limit=10&sort=name&status=current`,
    { headers: { 'Accept': 'application/json' } }
  );

  if (!res.ok) return null;

  const data = await res.json();
  // Skip personal spaces (~username) — prefer team/project spaces
  const spaces = data.results || [];
  const teamSpace = spaces.find(s => !s.key?.startsWith('~'));
  return teamSpace || spaces[0] || null;
}

/**
 * createPage(spaceId, title, storageBody, parentId)
 *
 * Create a new Confluence page. Used by the demo seeder to create
 * the "Payment Gateway v2.4 Deployment Runbook" page.
 *
 * @param {string} spaceId
 * @param {string} title
 * @param {string} storageBody
 * @param {string|null} parentId
 * @returns {{ id: string, _links: object }}
 */
export async function createPage(spaceId, title, storageBody, parentId = null) {
  return createAuditPage(spaceId, title, storageBody, parentId);
}

/**
 * buildAuditReportHtml(sealRecord, issueKey, contributors, verification)
 *
 * Generate the XHTML storage-format body for the Confluence audit report page.
 * This is a deterministic, structured compliance evidence document.
 *
 * WHY THE VERIFICATION OBJECT EXISTS
 * ----------------------------------
 * The previous version of this report emitted UNCONDITIONAL compliance
 * claims:
 *
 *   "Segregation of Duties enforced — approver had zero contribution"
 *   "Cryptographic tamper detection active on all linked specifications"
 *   "Tamper-evident audit trail generated and stored immutably"
 *
 * Every one of those is a claim the app had not necessarily made:
 *
 *   - "zero contribution" is only true when the contributor record was
 *     read IN FULL. When a source could not be read the evaluation is
 *     INDETERMINATE — nobody established "zero contribution", so the
 *     report must not say so.
 *   - "tamper detection active on all linked specifications" was
 *     printed whether the seal was SEALED, TAMPERED, INDETERMINATE or
 *     simply absent.
 *   - "stored immutably" was never true. Forge KVS is a mutable store
 *     that this very app writes to. Immutability is not a property this
 *     application can honestly claim.
 *
 * This report is the artefact an auditor reads. It must state the
 * FINDING, not a boilerplate assurance. Every bullet below is derived
 * from the measured verification state.
 *
 * @param {object} sealRecord    - The KVS seal record (may be null)
 * @param {string} issueKey      - e.g. "PAY-42"
 * @param {object[]} contributors - Array of contributor objects
 * @param {object} [verification] - The measured state:
 *   {
 *     tamperStatus:      'SEALED' | 'TAMPERED' | 'INDETERMINATE' | 'UNSEALED',
 *     failedSources:     string[],   // sources that could not be read NOW
 *     sealedAt:          string|null,
 *     sealedBy:          string|null,
 *     registerIntegrity: { root: string, leafCount: number }|null,
 *                        // Merkle root over the register's chained leaves,
 *                        // recomputed at export time (never pinned by it)
 *     registerIntegrityError: string|null
 *                        // set when the root could not be computed: an
 *                        // availability failure, reported as such
 *   }
 *   OPTIONAL — a missing object degrades every statement to "not
 *   reported" rather than to a false claim.
 *
 *   The segregation-of-duties verdict is NOT taken from here. It comes
 *   from the SEAL RECORD (`sodVerdict` / `sodEvidence`), because the live
 *   evaluation is run against a placeholder candidate to build the
 *   contributor matrix and says nothing about any person.
 * @returns {string} XHTML storage format string
 */
export function buildAuditReportHtml(sealRecord, issueKey, contributors = [], verification = {}) {
  const generatedAt = new Date().toISOString();
  const status = sealRecord?.status || 'UNKNOWN';
  const sealedHash = sealRecord?.sealedHash || 'N/A';
  const sealedAt = verification.sealedAt || sealRecord?.sealedAt || 'N/A';
  const sealedBy = verification.sealedBy || sealRecord?.sealedBy || 'N/A';

  const tamperStatus = verification.tamperStatus || (sealRecord ? (sealRecord.status || 'UNKNOWN') : 'UNSEALED');
  const failedSources = Array.isArray(verification.failedSources) ? verification.failedSources : [];

  // ---- THE SEGREGATION-OF-DUTIES VERDICT ------------------------------
  //
  // The verdict that matters is the one RECORDED ON THE SEAL for the
  // named approver. The live evaluation run at export time to build the
  // contributor matrix uses a PLACEHOLDER candidate, so its verdict says
  // nothing about any person — presenting it as "the proposed approver
  // was found independent" would attribute a clearance to nobody and
  // imply it was a clearance of somebody.
  //
  // When the seal carries no recorded verdict, no clearance conclusion is
  // asserted at all.
  const sealSodVerdict = typeof sealRecord?.sodVerdict === 'string' ? sealRecord.sodVerdict : null;
  const sodEvidence = (sealRecord?.sodEvidence && typeof sealRecord.sodEvidence === 'object')
    ? sealRecord.sodEvidence
    : null;
  const clearanceVerdict = sealSodVerdict || 'INDETERMINATE';

  const contributorRows = (contributors || []).map(c =>
    `<tr><td>${escapeHtml(c.displayName || c.accountId || '')}</td><td>${escapeHtml(c.source || 'Jira')}</td><td>${escapeHtml(c.role || 'Contributor')}</td></tr>`
  ).join('');

  // ---- Status transition history ---------------------------------------
  //
  // The seal record's `status` field is mutable — a seal can go SEALED →
  // TAMPERED → CLEARED. Recording only the CURRENT value would obscure
  // the earlier states, so every transition is appended to
  // `statusHistory` and the whole sequence is printed here.
  const statusHistory = Array.isArray(sealRecord?.statusHistory) ? sealRecord.statusHistory : [];
  const statusHistoryRows = statusHistory.map(entry =>
    `<tr><td>${escapeHtml(entry.at || 'Unknown time')}</td><td>${escapeHtml(entry.from ?? '(none)')}</td><td>${escapeHtml(entry.to ?? 'Unknown')}</td></tr>`
  ).join('');

  // ---- Tamper event history ---------------------------------------------
  const tamperEvents = Array.isArray(sealRecord?.tamperEvents) ? sealRecord.tamperEvents : [];
  const tamperEventRows = tamperEvents.map(evt =>
    `<tr><td>${escapeHtml(evt.detectedAt || 'Unknown time')}</td><td>${escapeHtml(evt.sealedHash || evt.previousHash || 'N/A')}</td><td>${escapeHtml(evt.liveHash || evt.currentHash || 'N/A')}</td><td>${escapeHtml(Array.isArray(evt.diff) ? evt.diff.join(' | ') : (evt.reason || evt.detail || 'N/A'))}</td></tr>`
  ).join('');

  // ---- Integrity statement, derived from the measured tamper state ----
  const integrityStatement = buildIntegrityStatement(tamperStatus, failedSources, sealedAt, sealedBy);

  // ---- Segregation-of-Duties statement, derived from the verdict ----
  const sodStatement = buildSodStatement(clearanceVerdict, failedSources, {
    source: sealSodVerdict ? 'seal' : 'none',
    approver: sodEvidence?.candidate || sealedBy,
    evaluatedAt: sodEvidence?.evaluatedAt || null,
    // The coverage state AT SEAL TIME. The live `failedSources` describe
    // the export-time evaluation, which is a different evaluation and
    // must not be mixed into the seal-time finding.
    recordedFailedSources: Array.isArray(sodEvidence?.failedSources) ? sodEvidence.failedSources : []
  });

  // ---- Register integrity checkpoint section ----------------------------
  //
  // The Merkle root pins the SHAPE of the register at export time. It is
  // reported with its leaf count and with the explicit statement that a
  // digest verifies nothing by itself — quoting a root without saying what
  // it covers would be exactly the kind of number dressed as evidence this
  // report exists to avoid.
  const registerIntegrity = (verification.registerIntegrity && typeof verification.registerIntegrity === 'object')
    ? verification.registerIntegrity
    : null;
  const registerIntegrityError = typeof verification.registerIntegrityError === 'string'
    ? verification.registerIntegrityError
    : null;

  let registerCheckpointHtml;
  if (registerIntegrityError) {
    registerCheckpointHtml = `<p>The register-integrity root could NOT be computed at export time (${escapeHtml(registerIntegrityError)}). No root is reported. This is an availability failure, not a finding about the register.</p>`;
  } else if (registerIntegrity) {
    registerCheckpointHtml = `<table>
  <tbody>
    <tr><td><strong>Merkle Root (SHA-256)</strong></td><td><code>${escapeHtml(registerIntegrity.root)}</code></td></tr>
    <tr><td><strong>Leaves Covered</strong></td><td>${escapeHtml(String(registerIntegrity.leafCount))} chained seal record(s)</td></tr>
  </tbody>
</table>
<p>The root covers ONLY the chained leaves counted above — the retained register window — and is a digest for comparison, not a signature. It verifies nothing by itself: recompute it from the register and compare.</p>`;
  } else {
    registerCheckpointHtml = '<p>At export time the register held no chained seal records, so no root is reported.</p>';
  }

  // ---- Coverage statement: what could NOT be read ----
  const coverageStatement = failedSources.length > 0
    ? `<p><strong>Coverage gaps:</strong> the following sources could not be read during this evaluation: ${escapeHtml(failedSources.join(', '))}. The evaluation is therefore not a complete census of contributors.</p>`
    : '<p><strong>Coverage:</strong> every contributor source was read successfully for this evaluation.</p>';

  return `
<h1>Aegis Shield Compliance Audit Report</h1>
<p><strong>Issue:</strong> ${escapeHtml(issueKey)}</p>
<p><strong>Generated At:</strong> ${generatedAt}</p>
<p><strong>Seal Status:</strong> ${escapeHtml(status)}</p>
<p><strong>Integrity Verdict:</strong> ${escapeHtml(tamperStatus)}</p>
<p><strong>Segregation of Duties Verdict:</strong> ${escapeHtml(clearanceVerdict)}</p>
<hr/>
<h2>Cryptographic Seal Details</h2>
<table>
  <tbody>
    <tr><td><strong>Sealed Hash (SHA-256 digest)</strong></td><td><code>${escapeHtml(sealedHash)}</code></td></tr>
    <tr><td><strong>Sealed At</strong></td><td>${escapeHtml(sealedAt)}</td></tr>
    <tr><td><strong>Sealed By (Account ID)</strong></td><td>${escapeHtml(sealedBy)}</td></tr>
    <tr><td><strong>Current Status</strong></td><td>${escapeHtml(status)}</td></tr>
  </tbody>
</table>
<hr/>
<h2>Findings</h2>
<p><strong>Integrity (change-verification objective):</strong> ${integrityStatement}</p>
<p><strong>Segregation of Duties (dual-control objective):</strong> ${sodStatement}</p>
${coverageStatement}
<hr/>
<h2>Regulatory Framework Mapping</h2>
<ul>
  <li><strong>SOX Section 404:</strong> the Segregation of Duties verdict above is the result of this evaluation. It measures contributor overlap; it does not assess the effectiveness of internal control over financial reporting. See the verdict and any coverage gaps before relying on it.</li>
  <li><strong>EU DORA Article 9(4)(e):</strong> Article 9 (Regulation (EU) 2022/2554), "Protection and prevention", requires at Article 9(4)(e) that ICT changes are "recorded, tested, assessed, approved, implemented and verified in a controlled manner". The SHA-256 seal digest above detects post-approval modification of the attested content, which supports the verification limb of that objective. A digest of an attested field set is not itself a control Article 9 requires, and Aegis Shield implements none of Article 10 (Detection) or Article 19 (incident reporting).</li>
  <li><strong>FDA 21 CFR Part 11:</strong> the tamper-event history below records the alerts this application raised. It is an application-maintained record, not a regulated, immutable system of record. Aegis Shield produces no electronic signature and performs no signature validation, so it does not satisfy § 11.50 or § 11.70.</li>
</ul>
<hr/>
<h2>Contributor Matrix</h2>
<table>
  <thead><tr><th>Name / Account ID</th><th>Source</th><th>Role</th></tr></thead>
  <tbody>${contributorRows || '<tr><td colspan="3">No contributors were recorded for this evaluation.</td></tr>'}</tbody>
</table>
<hr/>
<h2>Status Transition History</h2>
<p>Every recorded change of the seal's status, in order. The current status is the last entry.</p>
<table>
  <thead><tr><th>When</th><th>From</th><th>To</th></tr></thead>
  <tbody>${statusHistoryRows || '<tr><td colspan="3">No status transitions were recorded.</td></tr>'}</tbody>
</table>
<hr/>
<h2>Tamper Event History</h2>
<p>Every post-approval change this application detected, with the digests before and after.</p>
<table>
  <thead><tr><th>Detected At</th><th>Sealed Digest</th><th>Live Digest</th><th>Difference</th></tr></thead>
  <tbody>${tamperEventRows || '<tr><td colspan="4">No tamper events were recorded for this seal.</td></tr>'}</tbody>
</table>
<hr/>
<h2>Register Integrity Checkpoint</h2>
${registerCheckpointHtml}
<hr/>
<h2>Storage Limitations</h2>
<p>Audit records are held in the tenant-scoped Atlassian Forge Key-Value Store, which is not an immutable or FIPS-validated repository; immutability of this ledger is not provided by this application.</p>
<p>The audit register is additionally protected by a SHA-256 hash chain over the sealed content and the order of the register. That chain covers the sealed content, the sealing time and the register order; it does NOT cover the mutable <code>status</code> field or its transition history. A party with write access to the key-value store could therefore alter a recorded status without breaking the chain, and the status and tamper-event logs are append-only by convention rather than by technical enforcement.</p>
<hr/>
<p><em>This report was automatically generated by Aegis Shield (Forge App ID: 2e737949-4e3c-4022-a742-ce3be6897a07). It is a generated statement of the application's findings at the time shown above; it is not a digitally signed attestation and carries no non-repudiation guarantee.</em></p>
  `.trim();
}

/**
 * buildIntegrityStatement(tamperStatus, failedSources, sealedAt, sealedBy)
 *
 * Derive the integrity finding from the measured tamper state. Never
 * asserts more than was established.
 *
 * @param {string} tamperStatus
 * @param {string[]} failedSources
 * @param {string} sealedAt
 * @param {string} sealedBy
 * @returns {string}
 */
function buildIntegrityStatement(tamperStatus, failedSources, sealedAt, sealedBy) {
  // EVERY interpolated value is escaped. `sealedBy` and `sealedAt` come
  // from the seal record and `failedSources` names an API source; all of
  // them are stored data, and a published audit page must not be a
  // markup-injection surface for whatever happens to be in the store.
  switch (tamperStatus) {
    case 'TAMPERED':
      return 'The seal was voided: the attested content changed after approval. See the tamper event ledger below.';
    case 'INDETERMINATE':
      return failedSources.length > 0
        ? `The seal could not be fully re-verified because these sources were unavailable: ${escapeHtml(failedSources.join(', '))}. No integrity conclusion is asserted.`
        : 'The seal could not be fully re-verified. No integrity conclusion is asserted.';
    case 'SEALED':
      return `The attested content still matches the SHA-256 seal applied at ${escapeHtml(sealedAt)} by ${escapeHtml(sealedBy)}.`;
    case 'UNSEALED':
      return 'No cryptographic seal has been applied to this issue. There is no integrity evidence to report.';
    default:
      return 'The integrity state of this issue was not determined by this evaluation. No integrity conclusion is asserted.';
  }
}

/**
 * buildSodStatement(clearanceVerdict, failedSources, context)
 *
 * Derive the segregation-of-duties finding from the measured verdict.
 *
 * The verdict that counts is the one recorded ON THE SEAL for a named
 * approver. The live evaluation run at export time to build the
 * contributor matrix uses a placeholder candidate, so its verdict says
 * nothing about any person and is not presented as an approver's
 * independence result.
 *
 * @param {string} clearanceVerdict
 * @param {string[]} failedSources - live evaluation coverage gaps
 * @param {object} [context]
 * @param {'seal'|'none'} [context.source] - where the verdict came from
 * @param {string|null} [context.approver] - the account ID the verdict applies to
 * @param {string|null} [context.evaluatedAt] - when the verdict was reached
 * @param {string[]} [context.recordedFailedSources] - coverage gaps AT SEAL TIME
 * @returns {string}
 */
function buildSodStatement(clearanceVerdict, failedSources, context = {}) {
  const {
    source = 'none',
    approver = null,
    evaluatedAt = null,
    recordedFailedSources = []
  } = context;

  if (source !== 'seal') {
    return 'No segregation-of-duties verdict was recorded on the seal for this change. The approver\'s '
      + 'independence was not verified by this report and no clearance conclusion is asserted.';
  }

  // Every interpolated value is escaped: the approver account ID, the
  // evaluation timestamp and the source names all come from stored data.
  const who = approver ? ` for approver ${escapeHtml(approver)}` : '';
  const when = evaluatedAt ? ` (evaluated at ${escapeHtml(evaluatedAt)})` : '';
  const gaps = recordedFailedSources.length > 0
    ? ` because these sources could not be read at the time: ${escapeHtml(recordedFailedSources.join(', '))}`
    : '';

  switch (clearanceVerdict) {
    case 'CLEARED':
      return recordedFailedSources.length > 0
        ? `The segregation-of-duties evaluation recorded on the seal${when}${who} returned CLEARED: no contributor conflict was found for that approver, but the contributor record was incomplete${gaps}. The clearance is therefore partial.`
        : `The segregation-of-duties evaluation recorded on the seal${when}${who} returned CLEARED: no contributor conflict was found for that approver, and every contributor source was read successfully.`;
    case 'CONFLICT':
      return `The segregation-of-duties evaluation recorded on the seal${when}${who} returned CONFLICT: that approver contributed to this change. The change is NOT independently approved and must not proceed on this basis.`;
    case 'INDETERMINATE':
      return `The segregation-of-duties evaluation recorded on the seal${when}${who} returned INDETERMINATE${gaps}. No clearance conclusion is asserted.`;
    default:
      return `The segregation-of-duties evaluation recorded on the seal${when}${who} returned an unrecognised verdict ("${escapeHtml(clearanceVerdict)}"). No clearance conclusion is asserted.`;
  }
}

/**
 * escapeHtml(value)
 *
 * Escape a value for safe inclusion in the storage-format XHTML.
 *
 * The report embeds account IDs, display names, summaries and diff
 * text — all of which can contain angle brackets. Without escaping, a
 * display name containing markup would corrupt the published page.
 *
 * @param {any} value
 * @returns {string}
 */
function escapeHtml(value) {
  if (value === null || value === undefined) return '';

  // The replacement strings are assembled from character codes rather than
  // written as literal entity text, so that no part of this file can be
  // mangled by an editor or transport layer that treats "&" specially.
  const AMP = String.fromCharCode(38);
  const entities = {
    amp: `${AMP}amp;`,
    lt: `${AMP}lt;`,
    gt: `${AMP}gt;`,
    quot: `${AMP}quot;`,
    apos: `${AMP}#39;`
  };

  return String(value)
    .replace(/&/g, entities.amp)
    .replace(/</g, entities.lt)
    .replace(/>/g, entities.gt)
    .replace(/"/g, entities.quot)
    .replace(/'/g, entities.apos);
}
