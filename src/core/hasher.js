/**
 * hasher.js — Aegis Shield Canonical JSON + SHA-256 Engine
 *
 * Deterministic hashing is the foundation of our tamper detection.
 * To ensure the same content always produces the same hash regardless
 * of field ordering or server-side timestamp noise, we:
 *   1. Project the payload down to the fields we actually attest to
 *      (an explicit ALLOW-LIST — never a blanket "strip these keys" rule).
 *   2. Serialize the projection canonically, per RFC 8785 (JSON
 *      Canonicalization Scheme) rules for the subset we rely on:
 *        - object members sorted by UTF-16 code unit order of the key
 *          (enforced by `canonicalStringify`, NOT by `JSON.stringify`,
 *          which reorders array-index-like keys)
 *        - no insignificant whitespace
 *        - strings escaped minimally per RFC 8259
 *        - numbers serialized per ECMAScript Number::toString
 *   3. Compute SHA-256 on the resulting canonical JSON string.
 *
 * WHY AN ALLOW-LIST INSTEAD OF A DENY-LIST
 * ----------------------------------------
 * The previous implementation removed a fixed set of "volatile" keys
 * (updated, version, self, _links, …) from EVERY object at EVERY depth.
 * That is unsafe for a tamper-evidence system:
 *
 *   - It removes keys from *meaningful* nested content too. A Confluence
 *     body, a Jira custom field, or a PR payload that legitimately
 *     contains a "version" or "updated" key would be silently ignored,
 *     so a real change could hash identically to the sealed state.
 *   - A deny-list can never be complete. Any field Jira or Confluence
 *     adds later is hashed by default (false-positive tamper alerts),
 *     while any field an attacker can nest under a denied name is
 *     invisible (false-negative, i.e. a missed tamper).
 *
 * The fix is to invert the responsibility: the snapshot builder decides
 * exactly which fields constitute the attested evidence, and those are
 * the only fields that reach the hash. Volatile server metadata is
 * therefore excluded BY CONSTRUCTION rather than by name-matching, and
 * meaningful content is never accidentally stripped.
 *
 * Node.js 'crypto' is a built-in module — zero external dependencies.
 */

import { createHash } from 'crypto';

/**
 * Version tag embedded in every snapshot.
 *
 * Bump this whenever the SET or SHAPE of attested fields changes.
 * Existing seals keep their own snapshotVersion, and the tamper engine
 * knows how to interpret each version — see SNAPSHOT_BUILDERS below.
 * This lets us evolve the attestation surface without invalidating
 * every seal that was already issued in production.
 */
export const SNAPSHOT_VERSION = '1.2';

/**
 * Canonicalization scheme identifier recorded on each snapshot, so an
 * auditor can see exactly which algorithm produced a given digest.
 */
export const CANONICALIZATION_SCHEME = 'RFC8785-SUBSET-v1';

/**
 * HASH ALGORITHM ALLOW-LIST (agility with a fence)
 * ------------------------------------------------
 * Seal records declare the algorithm that produced their digests
 * (`hashAlgorithm`), and the verification path dispatches on the RECORDED
 * value — so the evidence digest can move to a stronger algorithm in the
 * future without invalidating a single existing seal. That is hash
 * agility.
 *
 * The allow-list is the fence: an algorithm nobody vouches for cannot be
 * requested, and an UNRECOGNISED algorithm found in a stored record is
 * reported as UNVERIFIABLE (a verification gap, disclosed) rather than
 * silently treated as broken or silently trusted.
 */
export const HASH_ALGORITHMS = ['sha256', 'sha512'];

/**
 * DEFAULT_HASH_ALGORITHM — what new seals are written with. Changing this
 * is a deliberate, disclosed act: old seals keep verifying under their
 * own recorded algorithm.
 */
export const DEFAULT_HASH_ALGORITHM = 'sha256';

/**
 * isHashAlgorithm(name) — true when `name` is on the allow-list.
 *
 * @param {any} name
 * @returns {boolean}
 */
export function isHashAlgorithm(name) {
  return HASH_ALGORITHMS.includes(name);
}

// ---------------------------------------------------------------------------
// Canonical serialization
// ---------------------------------------------------------------------------

/**
 * canonicalize(value) — Recursively produce a deterministic representation.
 *
 * Rules (RFC 8785-aligned subset):
 *   - null → null (preserved, NOT dropped — a null field is distinct
 *     from an absent field, and conflating them would let an attacker
 *     blank a field without changing the hash)
 *   - undefined → omitted from objects, null inside arrays (matching
 *     JSON.stringify semantics)
 *   - Arrays → each element canonicalized, order preserved
 *   - Objects → keys sorted by UTF-16 code unit order, values canonicalized
 *   - Numbers → must be finite; NaN/Infinity are rejected because they
 *     have no JSON representation and would silently collide
 *
 * ORDERING CAVEAT
 * ---------------
 * The returned object is SORTED, but JavaScript enumerates array-index-like
 * keys ("0", "1", "10") FIRST and in ascending numeric order, so the sort
 * is not observable through `Object.keys()` for those keys. The canonical
 * ORDER is enforced when the structure is serialized — use
 * `canonicalStringify()`, which is what `computeHash()` does. Do NOT
 * serialize a canonicalized structure with `JSON.stringify()`.
 *
 * @param {any} value - The value to canonicalize
 * @returns {any} A new canonical structure
 */
export function canonicalize(value) {
  if (value === null) return null;

  if (value === undefined) return undefined;

  if (Array.isArray(value)) {
    return value.map(item => {
      const canonical = canonicalize(item);
      // JSON.stringify turns undefined array slots into null; do the same
      // explicitly so our canonical string matches what we actually hash.
      return canonical === undefined ? null : canonical;
    });
  }

  if (typeof value === 'number') {
    if (!Number.isFinite(value)) {
      throw new TypeError(
        `canonicalize: non-finite number (${value}) cannot be canonicalized deterministically`
      );
    }
    // Normalize -0 to 0 so that -0 and 0 hash identically (JSON does the
    // same: JSON.stringify(-0) === "0").
    return value === 0 ? 0 : value;
  }

  if (typeof value === 'object') {
    const sorted = {};
    // Sort by UTF-16 code unit order. Array.prototype.sort() with no
    // comparator compares strings by UTF-16 code units, which is exactly
    // what RFC 8785 requires.
    Object.keys(value)
      .sort()
      .forEach(key => {
        const canonical = canonicalize(value[key]);
        // undefined properties are omitted (JSON.stringify behaviour).
        // null IS preserved.
        if (canonical !== undefined) {
          sorted[key] = canonical;
        }
      });
    return sorted;
  }

  // Primitives: string, boolean
  return value;
}

/**
 * canonicalStringify(value) — Serialize a canonical structure to canonical JSON TEXT.
 *
 * WHY THIS EXISTS INSTEAD OF JSON.stringify(canonical)
 * -----------------------------------------------------
 * `canonicalize()` sorts an object's keys by UTF-16 code unit order, but
 * `JSON.stringify()` does NOT preserve that order when the object also
 * contains ARRAY-INDEX-LIKE keys.
 *
 * ECMAScript specifies that own property enumeration — and therefore
 * `JSON.stringify` — places keys that are canonical array indices ("0",
 * "1", "10", …) FIRST, in ascending numeric order, regardless of the
 * order in which they were inserted. RFC 8785 §3.2.3 requires the
 * opposite: members are sorted by their UTF-16 code unit values, so
 * "10" sorts BEFORE "2" and both sort AFTER a non-numeric key.
 *
 * The two orders disagree, which means `JSON.stringify(canonical)` does
 * not produce the canonical text the scheme identifier claims it does.
 * The current snapshot shape contains no integer-like keys, so the
 * divergence never fired — but the implementation and the recorded
 * scheme string would both have been wrong the moment one appeared.
 *
 * This serializer emits members in the order the canonicalizer computed,
 * so the bytes that are hashed are the bytes the scheme describes.
 *
 * The escaping and number rules are the same ones `JSON.stringify`
 * already applies and that RFC 8785 requires: minimal string escaping
 * per RFC 8259, and ECMAScript `Number::toString` for numbers.
 *
 * @param {any} value - A canonicalized value
 * @returns {string} Canonical JSON text
 */
export function canonicalStringify(value) {
  if (value === null || value === undefined) return 'null';

  if (typeof value === 'boolean') return value ? 'true' : 'false';

  if (typeof value === 'number') {
    if (!Number.isFinite(value)) {
      throw new TypeError(
        `canonicalStringify: non-finite number (${value}) cannot be canonicalized deterministically`
      );
    }
    // `JSON.stringify` already implements the ECMAScript Number::toString
    // algorithm that RFC 8785 §3.2.2.3 requires, and it renders -0 as
    // "0".
    return JSON.stringify(value);
  }

  if (typeof value === 'string') return JSON.stringify(value);

  if (Array.isArray(value)) {
    return `[${value.map(item => canonicalStringify(item === undefined ? null : item)).join(',')}]`;
  }

  if (typeof value === 'object') {
    // `Object.keys()` enumerates integer-like keys first, so the array is
    // re-sorted here rather than trusted to be in canonical order.
    const keys = Object.keys(value)
      .filter(key => value[key] !== undefined)
      .sort();
    const members = keys.map(key => `${JSON.stringify(key)}:${canonicalStringify(value[key])}`);
    return `{${members.join(',')}}`;
  }

  throw new TypeError(
    `canonicalStringify: value of type ${typeof value} cannot be canonicalized deterministically`
  );
}

/**
 * computeHash(payload, algorithm) — Compute the hex digest of a
 * canonicalized payload under an allow-listed algorithm.
 *
 * @param {any} payload - Any value. Will be canonicalized then serialized
 *        with the canonical serializer (NOT JSON.stringify — see
 *        canonicalStringify for why).
 * @param {string} [algorithm] - One of HASH_ALGORITHMS. Defaults to
 *        DEFAULT_HASH_ALGORITHM ('sha256'). An unlisted algorithm is a
 *        programming fault and throws — it must never silently fall back
 *        to a different digest than the caller asked for.
 * @returns {string} Hex-encoded digest (64 chars for sha256, 128 for sha512)
 */
export function computeHash(payload, algorithm = DEFAULT_HASH_ALGORITHM) {
  if (!isHashAlgorithm(algorithm)) {
    throw new Error(
      `computeHash: algorithm "${String(algorithm)}" is not on the allow-list (${HASH_ALGORITHMS.join(', ')})`
    );
  }
  const canonical = canonicalize(payload);
  const jsonStr = canonicalStringify(canonical);
  return createHash(algorithm).update(jsonStr, 'utf8').digest('hex');
}

// ---------------------------------------------------------------------------
// Field projection helpers
// ---------------------------------------------------------------------------

/**
 * textOf(value) — Normalize a possibly-missing scalar into a stable string.
 *
 * @param {any} value
 * @returns {string|null}
 */
function textOf(value) {
  if (value === undefined || value === null) return null;
  if (typeof value === 'string') return value;
  return String(value);
}

// ---------------------------------------------------------------------------
// Snapshot construction
// ---------------------------------------------------------------------------

/**
 * buildIssueSnapshot(issueData, linkedPages, linkedPRs) — Compose the
 * deterministic snapshot object used as the basis for the SHA-256 seal.
 *
 * We capture:
 *   - Core Jira fields (summary, description, status, reporter, assignee,
 *     labels, priority, issue type, creator)
 *   - Linked Confluence pages (page ID, title, version number, body hash)
 *   - Linked PRs (URL, title, state) from remote links
 *
 * This snapshot is what gets hashed and stored as the "sealed" state.
 * Any post-approval change to these surfaces will produce a different hash.
 *
 * PARITY CONTRACT (critical)
 * --------------------------
 * approveAndSeal() and evaluateTamper() MUST call this function with
 * identically-shaped inputs. Any divergence between the two produces a
 * false-positive tamper alert (or, worse, a missed one). The only
 * sanctioned way to build the page and PR inputs is via
 * buildPageEvidence() and buildPREvidence() below, which both call sites
 * use, so the two paths cannot drift.
 *
 * LINKED PAGE SET (v1.2)
 * ----------------------
 * The snapshot attests not just to the CONTENT of each linked spec, but to
 * the SET of specs that were linked. Without it, unlinking a Confluence
 * page was invisible: the verifier deliberately re-reads the SEALED page
 * set (so that removing a link cannot hide a changed page), which meant
 * the page evidence still matched and the digest never moved. A reviewer
 * could therefore detach the approved specification and the tamper chain
 * stayed silent — while removing a linked pull request WAS detected. The
 * two cases are the same class of change and are now treated the same way.
 *
 * @param {object} issueData - Jira issue object (fields)
 * @param {Array}  linkedPages - Array of Confluence page evidence objects
 * @param {Array}  linkedPRs - Array of PR evidence objects
 * @param {string[]|null} [linkedPageIds] - The set of Confluence page IDs
 *        linked from the issue AT THE TIME OF THE SNAPSHOT. Both the
 *        sealing and verification paths must pass the page IDs observed
 *        from THEIR OWN remote-links read. When omitted, the IDs are
 *        derived from `linkedPages` — which is correct only when the caller
 *        has no independent link set to report.
 * @returns {object} Canonical snapshot object
 */
export function buildIssueSnapshot(issueData, linkedPages = [], linkedPRs = [], linkedPageIds = null) {
  const fields = issueData?.fields || {};

  // Array members are sorted with a LOCALE-INDEPENDENT comparison.
  //
  // `localeCompare` is ICU-driven: its result depends on the collation
  // data and the default locale of the Node build that produced it. Two
  // Forge runtimes with different ICU data could order the same two
  // strings differently and therefore emit different bytes for the same
  // snapshot — which would make the same issue hash differently on two
  // workers and report a false tamper.
  //
  // RFC 8785 §3.2.3 requires "pure value comparisons, where code units
  // are treated as unsigned integers, independent of locale settings".
  // `compareCodeUnits` implements exactly that.
  const pages = (linkedPages || [])
    .map(page => buildPageEvidence(page))
    .sort((a, b) => compareCodeUnits(String(a.pageId), String(b.pageId)));

  const pageIds = (linkedPageIds === null || linkedPageIds === undefined)
    ? pages.map(p => p.pageId)
    : [...new Set((linkedPageIds || []).map(id => textOf(id)).filter(id => id !== null))]
        .sort(compareCodeUnits);

  return {
    snapshotVersion: SNAPSHOT_VERSION,
    canonicalizationScheme: CANONICALIZATION_SCHEME,
    issue: {
      key: textOf(issueData?.key),
      summary: textOf(fields.summary),
      // Description is an ADF object — we extract plain text representation for hashing
      descriptionText: extractAdfText(fields.description),
      // Structural fingerprint of the description. descriptionText alone is
      // blind to changes in formatting, marks, link targets and task states,
      // so a second digest over the ADF structure closes that gap. The
      // structural digest is also what makes single-character edits to
      // descriptionText reliably detectable — a text change always changes
      // the text, and therefore the digest.
      descriptionHash: computeHash(canonicalizeAdf(fields.description)),
      status: textOf(fields.status?.name),
      statusCategory: textOf(fields.status?.statusCategory?.name),
      reporter: textOf(fields.reporter?.accountId),
      assignee: textOf(fields.assignee?.accountId),
      creator: textOf(fields.creator?.accountId),
      labels: (fields.labels || []).slice().sort(),
      priority: textOf(fields.priority?.name),
      issuetype: textOf(fields.issuetype?.name)
    },
    linkedPageIds: pageIds,
    linkedPages: pages,
    linkedPRs: (linkedPRs || [])
      .map(pr => buildPREvidence(pr))
      .sort((a, b) => compareCodeUnits(String(a.url), String(b.url)))
  };
}

/**
 * compareCodeUnits(a, b)
 *
 * Compare two strings by their UTF-16 code units, treating each code unit
 * as an unsigned integer — the comparison RFC 8785 §3.2.3 specifies:
 *
 *   "Property name strings to be sorted are formatted as arrays of UTF-16
 *    [UNICODE] code units. The sorting is based on pure value comparisons,
 *    where code units are treated as unsigned integers, independent of
 *    locale settings."
 *
 * This is deliberately NOT `localeCompare`, which is ICU-driven and
 * therefore depends on the collation data and default locale of the Node
 * build. Two Forge workers with different ICU data could order the same
 * pair of strings differently, producing different bytes for the same
 * snapshot and reporting a false tamper.
 *
 * @param {string} a
 * @param {string} b
 * @returns {number} negative, zero or positive
 */
export function compareCodeUnits(a, b) {
  const left = String(a);
  const right = String(b);
  const shared = Math.min(left.length, right.length);

  for (let i = 0; i < shared; i++) {
    const l = left.charCodeAt(i);
    const r = right.charCodeAt(i);
    if (l !== r) return l < r ? -1 : 1;
  }

  // One string is a prefix of the other: the shorter one sorts first.
  if (left.length === right.length) return 0;
  return left.length < right.length ? -1 : 1;
}

/**
 * buildPageEvidence(page) — Project a Confluence page down to the fields
 * we attest to, normalizing the two shapes callers may hold:
 *
 *   - Raw API page:  { id, title, version: { number }, body: { storage: { value } } }
 *   - Evidence page: { id, title, versionNumber, bodyHash }
 *
 * Both the sealing path and the verification path funnel through this
 * function so they can never produce different shapes.
 *
 * @param {object} page
 * @returns {{ pageId: string|null, title: string|null, versionNumber: number|null, bodyHash: string|null }}
 */
export function buildPageEvidence(page) {
  if (!page) {
    return { pageId: null, title: null, versionNumber: null, bodyHash: null };
  }

  const pageId = textOf(page.pageId ?? page.id);
  const title = textOf(page.title);

  // Accept either the raw API `version.number` or a pre-flattened versionNumber.
  let versionNumber = null;
  if (page.versionNumber !== undefined && page.versionNumber !== null) {
    versionNumber = page.versionNumber;
  } else if (page.version?.number !== undefined && page.version?.number !== null) {
    versionNumber = page.version.number;
  }

  // Accept either a pre-computed bodyHash or the raw body from which we
  // derive one. Both paths hash the SAME string (the storage-format body),
  // so a seal and a later verification agree.
  let bodyHash = null;
  if (typeof page.bodyHash === 'string' && page.bodyHash.length > 0) {
    bodyHash = page.bodyHash;
  } else {
    const storageValue = page.body?.storage?.value;
    if (typeof storageValue === 'string' && storageValue.length > 0) {
      bodyHash = computeHash(storageValue);
    }
  }

  return { pageId, title, versionNumber, bodyHash };
}

/**
 * buildPREvidence(pr) — Project a Jira remote link (or an already-projected
 * PR object) down to the attested fields.
 *
 * @param {object} pr
 * @returns {{ url: string|null, title: string|null, state: string|null }}
 */
export function buildPREvidence(pr) {
  if (!pr) {
    return { url: null, title: null, state: null };
  }
  return {
    url: textOf(pr.url ?? pr.object?.url),
    title: textOf(pr.title ?? pr.object?.title),
    state: textOf(pr.state ?? pr.object?.status ?? null)
  };
}

/**
 * extractPRLinks(remoteLinks) — Filter Jira remote links to VCS Pull Requests.
 * Shared by both sealing and tamper verification to guarantee identical snapshots.
 *
 * Detection is host-agnostic: we look for a pull/merge-request path segment
 * OR a known forge host. This catches self-hosted GitHub Enterprise,
 * GitLab self-hosted, Bitbucket Data Center, and Azure DevOps, none of
 * which the previous github.com/gitlab.com/bitbucket.org substring check
 * would ever have detected.
 *
 * @param {Array} remoteLinks
 * @returns {Array}
 */
export function extractPRLinks(remoteLinks = []) {
  const links = Array.isArray(remoteLinks) ? remoteLinks : [];

  return links.filter(link => {
    const url = link?.object?.url || link?.url || '';
    if (!url) return false;

    // Known public forge hosts (kept for backwards compatibility and for
    // links that carry no recognizable PR path, e.g. "github.com/org/repo").
    if (/github\.com|gitlab\.com|bitbucket\.org/i.test(url)) return true;

    // Self-hosted / enterprise forges: identify by path shape rather than
    // host, because the host is customer-specific and unknowable.
    return /\/(pull|merge_requests?|pull-requests?|pullrequest)\/\d+/i.test(url);
  });
}

// ---------------------------------------------------------------------------
// Atlassian Document Format extraction
// ---------------------------------------------------------------------------

/**
 * ADF node types whose children are BLOCK-level (i.e. separated by a
 * paragraph break rather than run together inline). Everything else is an
 * inline container whose children concatenate directly.
 */
const ADF_BLOCK_CONTAINERS = new Set([
  'doc',
  'blockquote',
  'panel',
  'list',
  'listItem',
  'table',
  'tableRow',
  'expand',
  'nestedExpand',
  'taskList',
  'taskItem',
  'decisionList',
  'decisionItem',
  'mediaGroup'
]);

/**
 * ADF attributes that are VOLATILE — the editor regenerates them on every
 * keystroke without changing the document's meaning. They must be excluded
 * from the structural fingerprint or every save would look like a tamper.
 *
 * Everything else in `attrs` is treated as evidence (link hrefs, list types,
 * heading levels, panel types, task states, code languages, …).
 */
const VOLATILE_ADF_ATTRS = new Set([
  'localId',
  'id',
  'version',
  'revision',
  'created',
  'updated',
  'lastModified',
  'editor',
  '_links',
  'self',
  'collaborationVersion'
]);

/**
 * extractAdfText(adfNode) — Extract plain text from Atlassian Document Format.
 *
 * ADF is a JSON tree. We walk it and collect all 'text' node values.
 * This produces a human-readable rendering for the UI and the audit report.
 *
 * IMPORTANT: joining is structure-aware. Two DIFFERENT documents must never
 * collapse to the SAME string, otherwise a single-character edit could slip
 * through undetected. The previous implementation joined every fragment with
 * a bare space, which made ["a", "b"] and ["a b"] indistinguishable — exactly
 * the kind of blind spot a tamper seal must not have. Here, block-level
 * children are separated by a newline and inline children are concatenated
 * verbatim, so the text mirrors the document's real shape.
 *
 * NOTE: plain text alone cannot distinguish documents that differ only in
 * formatting or link targets. That is handled separately by
 * canonicalizeAdf() / descriptionHash below — this function is the
 * human-readable view, not the cryptographic one.
 *
 * @param {object|null} adfNode - ADF document root or null
 * @returns {string} Concatenated plain text
 */
export function extractAdfText(adfNode) {
  if (!adfNode) return '';
  if (typeof adfNode === 'string') return adfNode;

  // A text node contributes its literal content only.
  if (adfNode.type === 'text') {
    return typeof adfNode.text === 'string' ? adfNode.text : '';
  }

  const children = Array.isArray(adfNode.content)
    ? adfNode.content.map(extractAdfText).filter(text => text !== '')
    : [];

  if (children.length === 0) return '';
  if (children.length === 1) return children[0];

  // Block containers separate children with a paragraph break; inline
  // containers concatenate directly (so "Deploy " + "hotfix" stays intact).
  const separator = ADF_BLOCK_CONTAINERS.has(adfNode.type) ? '\n' : '';
  return children.join(separator);
}

/**
 * canonicalizeAdf(node) — Produce a deterministic structural fingerprint
 * string for an ADF tree.
 *
 * Plain-text extraction loses information that matters for compliance:
 *   - retargeting a hyperlink from one URL to another
 *   - changing bold to italic (or adding a strike-through / code mark)
 *   - promoting a paragraph to a heading, or changing a heading level
 *   - checking off a task item
 *   - changing a code block's language
 * All of those are real changes to an approved artifact, and all of them
 * are invisible to a text-only hash.
 *
 * This function encodes node type, text, marks, attributes and structure
 * into a stable string, so those changes alter the seal.
 *
 * @param {any} node - ADF node, array of nodes, or primitive
 * @returns {string} Deterministic structural representation
 */
export function canonicalizeAdf(node) {
  if (node === null || node === undefined) return 'null';
  if (typeof node === 'string') return JSON.stringify(node);
  if (typeof node === 'number' || typeof node === 'boolean') return JSON.stringify(node);
  if (Array.isArray(node)) {
    return `[${node.map(canonicalizeAdf).join(',')}]`;
  }
  if (typeof node !== 'object') return JSON.stringify(String(node));

  // A generic (non-ADF-node) object — e.g. an `attrs` bag — is emitted as a
  // sorted key/value list. Without this branch such objects would serialize
  // to "{}" and every attribute difference would vanish.
  const isAdfNode = node.type !== undefined || node.content !== undefined
    || node.text !== undefined || node.marks !== undefined || node.attrs !== undefined;

  if (!isAdfNode) {
    const entries = Object.keys(node)
      .sort()
      .map(key => `${key}=${canonicalizeAdf(node[key])}`);
    return `{${entries.join('|')}}`;
  }

  const parts = [];

  if (node.type !== undefined) parts.push(`type=${JSON.stringify(node.type)}`);
  if (typeof node.text === 'string') parts.push(`text=${JSON.stringify(node.text)}`);

  if (node.marks !== undefined) {
    parts.push(`marks=${canonicalizeAdf(node.marks)}`);
  }

  if (node.attrs !== undefined && node.attrs && typeof node.attrs === 'object') {
    // Sort attribute keys and drop volatile ones so that editor-generated
    // identifiers cannot manufacture phantom tamper events.
    const attrs = {};
    for (const key of Object.keys(node.attrs).sort()) {
      if (VOLATILE_ADF_ATTRS.has(key)) continue;
      attrs[key] = node.attrs[key];
    }
    parts.push(`attrs=${canonicalizeAdf(attrs)}`);
  }

  if (node.content !== undefined) {
    parts.push(`content=${canonicalizeAdf(node.content)}`);
  }

  return `{${parts.join('|')}}`;
}
