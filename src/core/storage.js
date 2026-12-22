/**
 * storage.js — Aegis Shield Forge KVS Cryptographic Vault
 *
 * This module wraps @forge/kvs to provide a typed, opinionated
 * key-value store for all Aegis seal records, doc-watch indices,
 * demo-artifact registry and audit logs.
 *
 * Key schema:
 *   seal:<issueKey>        → SealRecord (hash, status, contributors, timestamps)
 *   doc-watch:<pageId>     → string[] (list of Jira issue keys watching this page)
 *   audit-index            → string[] (ordered list of all sealed issueKeys)
 *   demo-artifacts         → { [issueKey]: DemoArtifactRecord }
 *
 * IMPORTANT: Forge KVS must only be called from backend functions
 * (resolvers, triggers, validators, actions). Never call from UI.
 *
 * ---------------------------------------------------------------------------
 * WHY THERE IS A HASH CHAIN
 * ---------------------------------------------------------------------------
 * A plain list of seals proves only that each seal is internally
 * consistent. It does NOT prove that the LIST is intact: an attacker (or
 * a buggy migration) who deletes a seal record, or reorders two entries,
 * leaves every remaining seal perfectly valid — and the dashboard would
 * happily report the reduced population as if it were the truth.
 *
 * To make that detectable, every seal carries:
 *
 *   chain: {
 *     seq:      number,   // 1-based position in the audit-index order
 *     prevHash: string,   // chain.hash of the PREVIOUS index entry
 *     hash:     string    // SHA-256 over (seq + prevHash + sealedHash +
 *                         //                   sealedAt + issueKey)
 *   }
 *
 * THE CHAIN ORDER
 * ---------------
 * The chain is CHRONOLOGICAL: `seq` 1 is the oldest seal, and each
 * seal's `prevHash` points at the seal that was sealed BEFORE it.
 *
 * The audit index is stored MOST-RECENT-FIRST (so the dashboard shows
 * the newest seals at the top). The two orders are therefore mirror
 * images of each other: reading the index BACKWARDS yields the
 * chronological chain order. `verifyChain()` walks the index backwards
 * for exactly that reason, and `listAllSeals()` returns seals in the
 * index order (newest first) so the dashboard and the ledger agree with
 * each other.
 *
 * A chain whose integrity is never checked is decoration. `verifyChain()`
 * is therefore called by every reader that reports on the population
 * (`getAuditStats`, `listAllSeals`) and its result is surfaced as
 * `chainValid` / `chainBrokenAt`. A break is REPORTED, never silently
 * repaired — a deleted or reordered seal IS the tamper signal.
 *
 * RE-SEALING
 * ----------
 * Re-sealing an issue (the documented remediation path for a TAMPERED
 * issue) overwrites the seal record. The seal KEEPS its original `seq`
 * and `prevHash` — its position in the chain is a fact about WHEN it was
 * first sealed — and only its own hash is recomputed. Every seal sealed
 * AFTER it then has its `prevHash` and hash re-linked, in ascending
 * `seq` order, so the chain stays intact. Re-sealing is therefore NOT
 * reported as tampering.
 *
 * KNOWN LIMITATION — STATUS IS NOT CHAIN-COVERED
 * ----------------------------------------------
 * The chain digest covers `seq`, `prevHash`, `sealedHash`, `sealedAt`
 * and `issueKey`. It deliberately does NOT cover `status`, because the
 * trigger legitimately mutates `status` (SEALED → TAMPERED) without
 * re-sealing, and covering it would make every alert look like a break.
 * The consequence must be stated rather than hidden: a party who can
 * write to KVS could flip `status` back from TAMPERED to SEALED without
 * breaking the chain. The chain protects the SEALED CONTENT and the
 * ORDER of the register; it does not protect the mutable status flag.
 * The tamper EVENT LOG (`tamperEvents`) is likewise append-only by
 * convention but is not itself chained.
 */

import { createHash } from 'crypto';
import { kvs as storage } from '@forge/kvs';
import { computeMerkleRoot } from './merkle.js';
import { signSealRecord } from './sealSigner.js';

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/**
 * Maximum number of entries kept in the audit index.
 *
 * The index is a convenience pointer, not the source of truth — each seal
 * is also stored under its own key. Capping the index bounds the cost of
 * a full-population scan, but it means the index can silently under-report
 * the TRUE population. Every statistic that depends on the population
 * therefore reports `populationCapped` so the UI can disclose the window
 * rather than presenting a truncated count as the whole truth.
 */
export const AUDIT_INDEX_CAP = 1000;

/**
 * Maximum size (in bytes) of a single seal record.
 *
 * Forge KVS rejects oversized values with an opaque error. We check the
 * size ourselves so the caller gets a clear, actionable message instead
 * of "storage failure" from the platform. 512 KiB leaves ample headroom
 * below the platform limit while still rejecting a runaway snapshot
 * (e.g. a page whose body was accidentally inlined wholesale).
 */
export const MAX_SEAL_BYTES = 512 * 1024;

/**
 * Maximum number of issue keys a single Confluence page may be watched by.
 * Bounds the size of the doc-watch list so one pathological page cannot
 * blow past the KVS value limit.
 */
export const MAX_DOC_WATCH_ENTRIES = 500;

/**
 * The seed value for the FIRST link in the chain. There is no previous
 * seal, so `prevHash` points at this constant. Any chain whose first
 * entry does not use it has been tampered with.
 */
export const CHAIN_GENESIS = '0'.repeat(64);

// ---------------------------------------------------------------------------
// Input validation
// ---------------------------------------------------------------------------

/**
 * isValidIssueKey(key)
 *
 * A Jira issue key looks like "PAY-42". We accept only that shape:
 * letters/digits/underscore for the project key, a dash, then digits.
 * This is deliberately strict because the value is interpolated into a
 * KVS KEY ("seal:<issueKey>"). A key containing a slash, a dot-dot
 * sequence or a control character would let a caller address another
 * record — or corrupt the key namespace.
 *
 * @param {any} key
 * @returns {boolean}
 */
export function isValidIssueKey(key) {
  return typeof key === 'string' && /^[A-Za-z0-9_]{1,64}-\d{1,10}$/.test(key);
}

/**
 * isValidPageId(pageId)
 *
 * Confluence page IDs are numeric. We accept a numeric string (or a
 * number, which is coerced) and nothing else.
 *
 * @param {any} pageId
 * @returns {boolean}
 */
export function isValidPageId(pageId) {
  if (typeof pageId === 'number' && Number.isInteger(pageId) && pageId > 0) return true;
  return typeof pageId === 'string' && /^\d{1,19}$/.test(pageId);
}

/**
 * assertIssueKey(key)
 *
 * @param {any} key
 * @returns {string} the validated key
 * @throws {Error} when the key is unusable
 */
function assertIssueKey(key) {
  if (!isValidIssueKey(key)) {
    throw new Error(`Invalid issue key: ${JSON.stringify(key)}`);
  }
  return key;
}

/**
 * assertPageId(pageId)
 *
 * @param {any} pageId
 * @returns {string} the validated page id
 * @throws {Error} when the page id is unusable
 */
function assertPageId(pageId) {
  if (!isValidPageId(pageId)) {
    throw new Error(`Invalid page id: ${JSON.stringify(pageId)}`);
  }
  return String(pageId);
}

// ---------------------------------------------------------------------------
// KVS access wrappers — every call is guarded so a KVS outage can never
// crash a resolver with an unhandled rejection.
// ---------------------------------------------------------------------------

/**
 * kvsGet(key)
 *
 * Read a value. Returns undefined when the key does not exist.
 * KVS failures are converted into a rejection with a clear message so
 * the caller can distinguish "no such key" from "the store is down".
 *
 * @param {string} key
 * @returns {Promise<any>}
 */
async function kvsGet(key) {
  try {
    return await storage.get(key);
  } catch (err) {
    throw new Error(`KVS read failed for "${key}": ${err?.message || err}`);
  }
}

/**
 * kvsSet(key, value)
 *
 * @param {string} key
 * @param {any} value
 * @returns {Promise<void>}
 */
async function kvsSet(key, value) {
  try {
    await storage.set(key, value);
  } catch (err) {
    throw new Error(`KVS write failed for "${key}": ${err?.message || err}`);
  }
}

// ---------------------------------------------------------------------------
// Seal Records  —  seal:<issueKey>
// ---------------------------------------------------------------------------

/**
 * computeChainHash({ seq, prevHash, sealedHash, sealedAt, issueKey })
 *
 * The digest that links one seal to the next. It covers the seal's own
 * identity (issueKey), its content (sealedHash), its time (sealedAt) and
 * its position in the chain (seq, prevHash).
 *
 * Changing ANY of those — including rewriting a seal's content after the
 * fact — invalidates the link, which is exactly what the chain is for.
 *
 * @param {object} params
 * @returns {string} 64-character hex digest
 */
export function computeChainHash({ seq, prevHash, sealedHash, sealedAt, issueKey }) {
  const payload = [
    String(seq),
    String(prevHash || ''),
    String(sealedHash || ''),
    String(sealedAt || ''),
    String(issueKey || '')
  ].join('|');

  return createHash('sha256').update(payload, 'utf8').digest('hex');
}

/**
 * computeChainHashV2({ seq, prevHash, sealedHash, sealedAt, issueKey, sealedBy, signatureValue })
 *
 * The chain digest for SIGNED (v2) seal records. It covers everything the
 * v1 formula covers, plus two bindings:
 *
 *   - `sealedBy`       — the attesting actor is part of the chain link,
 *                        so swapping the actor on a record breaks it;
 *   - `signatureValue` — the Ed25519 signature is part of the chain
 *                        link, so STRIPPING or REPLACING the signature
 *                        breaks the chain even if the attacker recomputes
 *                        nothing else.
 *
 * The `v2|` prefix makes the formula self-describing and collision-free
 * against v1: recomputing a v2 record with the v1 formula (a downgrade
 * attempt) can never match the stored v2 hash.
 *
 * VERIFICATION IS VERSION-DISPATCHED: a record with sealVersion 2 is
 * checked with this formula, every other record with computeChainHash.
 * Old seals keep verifying under the formula they were written with.
 *
 * @param {object} params
 * @returns {string} 64-character hex digest
 */
export function computeChainHashV2({ seq, prevHash, sealedHash, sealedAt, issueKey, sealedBy, signatureValue }) {
  const payload = [
    'v2',
    String(seq),
    String(prevHash || ''),
    String(sealedHash || ''),
    String(sealedAt || ''),
    String(issueKey || ''),
    String(sealedBy || ''),
    String(signatureValue || '')
  ].join('|');

  return createHash('sha256').update(payload, 'utf8').digest('hex');
}

/**
 * estimateRecordBytes(value)
 *
 * Approximate the serialized size of a record. Used for the KVS value
 * size guard.
 *
 * @param {any} value
 * @returns {number}
 */
function estimateRecordBytes(value) {
  try {
    return Buffer.byteLength(JSON.stringify(value) ?? '', 'utf8');
  } catch (_) {
    return 0;
  }
}

/**
 * saveSeal(issueKey, sealData)
 *
 * Persist a new cryptographic seal for the given Jira issue and register
 * it in the global audit index.
 *
 * The seal is written with a CHAIN LINK (see the module header). The
 * link is computed from the seal's own content and the current tail of
 * the chain, so a seal can never be silently altered or reordered
 * without the break becoming visible.
 *
 * Any additional top-level fields present on `sealData` are persisted
 * verbatim (the record is spread), which is how `isDemo` and other
 * caller-supplied annotations ride along with the seal.
 *
 * @param {string} issueKey   - e.g. "PAY-42"
 * @param {object} sealData   - Full seal payload:
 *   {
 *     sealedHash: string,       // SHA-256 hex of the canonical snapshot
 *     sealedAt: string,         // ISO 8601 timestamp
 *     sealedBy: string,         // Atlassian accountId of the approver
 *     status: string,           // "SEALED" | "TAMPERED" | "CLEARED"
 *     snapshot: object,         // The raw canonical snapshot object (for diff)
 *     contributors: string[],   // All accountIds who contributed
 *     linkedPageIds: string[],  // Confluence page IDs included in the seal
 *     tamperEvents: object[],   // Array of tamper event records (empty initially)
 *     isDemo: boolean           // Optional: true for demo artefacts
 *   }
 */
export async function saveSeal(issueKey, sealData) {
  assertIssueKey(issueKey);

  if (!sealData || typeof sealData !== 'object') {
    throw new Error(`saveSeal(${issueKey}) requires a seal payload object`);
  }

  const sealedAt = sealData.sealedAt || new Date().toISOString();

  // Determine whether this is a RE-SEAL of an issue that already has a
  // chain link.
  //
  // A re-seal keeps the seal's ORIGINAL seq and prevHash: its position
  // in the chain is a fact about WHEN it was first sealed, and that does
  // not change because the content was re-attested. Only its own hash is
  // recomputed — and every seal sealed AFTER it must then be re-linked,
  // because their prevHash referenced the old hash.
  //
  // Without this, a re-seal would look exactly like tampering: the
  // seal's link would point forward in time and the sequence numbers
  // would no longer line up with the index.
  const previous = await kvsGet(`seal:${issueKey}`).catch(() => null);
  const existingChain = previous?.chain;

  // ---- Chain POSITION (seq, prevHash) --------------------------------
  // Resolved first: the signature covers the seal's chain position, so
  // the position must be known before the record can be signed.
  let seq;
  let prevHash;
  let promoted = false;
  if (existingChain && Number.isFinite(existingChain.seq)) {
    // Re-seal: keep the ORIGINAL position (see the comment above).
    seq = existingChain.seq;
    prevHash = existingChain.prevHash;
  } else {
    const position = await buildChainPosition(issueKey);
    seq = position.seq;
    prevHash = position.prevHash;

    // A seal that already existed but carried NO chain link (data
    // written before the chain feature existed) is being given a brand
    // new chain position — the newest one. Its index position must then
    // be moved to the head to match, otherwise the index order and the
    // seq order would disagree.
    promoted = Boolean(previous);
  }

  // ---- v2 signing (C3) ------------------------------------------------
  //
  // EVERY seal written from now on is signed. Signing is part of the
  // write, not an optional decoration: a corrupt keyring or a KVS
  // failure blocks the seal (fail closed) rather than silently writing
  // an unsigned record that would later verify as UNSIGNED.
  const signed = await signSealRecord({ issueKey, sealData, sealedAt, seq });

  // The chain link covers the signature itself (chain v2), so stripping
  // or replacing the signature on a stored record breaks the chain.
  const chainInfo = {
    seq,
    prevHash,
    hash: computeChainHashV2({
      seq,
      prevHash,
      sealedHash: sealData.sealedHash,
      sealedAt,
      issueKey,
      sealedBy: sealData.sealedBy,
      signatureValue: signed.signature.value
    })
  };

  const record = {
    ...sealData,
    issueKey,
    sealedAt,
    createdAt: sealData.createdAt || sealedAt,
    tamperEvents: sealData.tamperEvents || [],
    // ---- STATUS HISTORY (21 CFR §11.10(e)) ----------------------------
    //
    // "Record changes shall not obscure previously recorded information."
    //
    // `status` is mutable: a seal can go SEALED -> TAMPERED -> CLEARED
    // as the incident is investigated and remediated. Overwriting the
    // field in place destroys the record that it EVER was TAMPERED, which
    // is exactly the "previously recorded information" the regulation
    // protects. The history is APPEND-ONLY: every transition is kept,
    // in order, with the timestamp at which it happened.
    //
    // The initial entry records the creation of the seal: the status
    // before it was null, and the status after it is the one the seal
    // was written with.
    //
    // NOTE: the status history is NOT covered by the hash chain. The
    // chain deliberately covers the immutable sealed content and the
    // order of the register, not the mutable status — otherwise every
    // legitimate status change would look like tampering. The history
    // is therefore append-only by construction and by convention, not
    // by cryptographic enforcement. That limitation is stated rather
    // than hidden.
    statusHistory: Array.isArray(sealData.statusHistory) && sealData.statusHistory.length > 0
      ? sealData.statusHistory
      : [{ from: null, to: sealData.status || 'SEALED', at: sealedAt }],
    // ---- v2 signing fields (C3) ---------------------------------------
    // Placed AFTER the spread so a caller-supplied stale value can never
    // shadow what was actually signed.
    sealVersion: signed.sealVersion,
    hashAlgorithm: signed.hashAlgorithm,
    snapshotHash: signed.snapshotHash,
    evidenceHash: signed.evidenceHash,
    signature: signed.signature,
    chain: chainInfo
  };

  // Size guard: a snapshot that grew past the platform limit would
  // otherwise fail with an opaque KVS error long after the user thinks
  // the seal succeeded.
  const bytes = estimateRecordBytes(record);
  if (bytes > MAX_SEAL_BYTES) {
    throw new Error(
      `saveSeal(${issueKey}) refused: the seal record is ${bytes} bytes, which exceeds ` +
      `the ${MAX_SEAL_BYTES}-byte limit. The snapshot is too large to store.`
    );
  }

  await kvsSet(`seal:${issueKey}`, record);

  // Also register in the global audit index (for the dashboard).
  // The index update happens AFTER the seal write so that a failure to
  // write the index cannot leave a seal that is invisible to the audit
  // trail — the seal exists and is discoverable by key either way.
  if (promoted) {
    await promoteToIndexHead(issueKey);
  } else {
    await addToAuditIndex(issueKey);
  }

  // Re-link the rest of the chain when a re-seal changed a hash that
  // other seals were pointing at.
  if (existingChain && Number.isFinite(existingChain.seq)) {
    await relinkChainAfter(existingChain.seq);
  }
}

/**
 * promoteToIndexHead(issueKey)
 *
 * Move an issue key to the HEAD of the audit index, keeping the rest of
 * the order intact.
 *
 * This is used only in the rare case where a pre-existing seal (one
 * written before the chain feature existed, so it carries no chain link)
 * is sealed for the first time under the chain. It receives the newest
 * chain position, so it must also sit at the head of the index for the
 * two orders to agree.
 *
 * @param {string} issueKey
 */
async function promoteToIndexHead(issueKey) {
  const index = await readAuditIndex();
  const without = index.filter((key) => key !== issueKey);
  await kvsSet('audit-index', [issueKey, ...without].slice(0, AUDIT_INDEX_CAP));
}

/**
 * relinkChainAfter(seq)
 *
 * Recompute the chain links for every seal with a seq GREATER than the
 * given one, in ascending seq order.
 *
 * This is the cascade that makes re-sealing safe. A re-seal changes the
 * hash of one seal; every seal sealed after it stores that hash as its
 * `prevHash`, so their links must be recomputed — and each recomputed
 * link changes their hash in turn, which is why the cascade runs in
 * ascending seq order.
 *
 * The cost is O(n) writes for the affected suffix. A re-seal is a rare,
 * deliberate remediation action, and correctness matters more here than
 * the write count.
 *
 * @param {number} seq - The seq of the seal whose hash just changed
 */
async function relinkChainAfter(seq) {
  const index = await readAuditIndex();

  // Read every seal once and keep the two things we need: the hash of
  // the seal immediately preceding the re-sealed one, and the list of
  // seals that come after it.
  const entries = [];
  for (const key of index) {
    const seal = await kvsGet(`seal:${key}`).catch(() => null);
    const chain = seal?.chain;
    if (!seal || !chain || !Number.isFinite(chain.seq)) continue;
    entries.push({ key, seal, chain });
  }

  // The predecessor of the affected range is the seal with the highest
  // seq at or below the re-sealed one. The re-sealed seal's record has
  // already been written with its NEW hash at this point, so this is
  // exactly the hash the successors must point at.
  let previousHash = CHAIN_GENESIS;
  let previousSeq = 0;
  for (const entry of entries) {
    if (entry.chain.seq <= seq && entry.chain.seq > previousSeq) {
      previousSeq = entry.chain.seq;
      previousHash = entry.chain.hash || previousHash;
    }
  }

  // Cascade forward through the successors in ascending seq order.
  const affected = entries
    .filter((entry) => entry.chain.seq > seq)
    .sort((a, b) => a.chain.seq - b.chain.seq);

  for (const entry of affected) {
    const prevHash = previousHash;
    // VERSION DISPATCH: a re-seal cascade re-links whatever mix of v1
    // (legacy, unsigned) and v2 (signed) records follows the re-sealed
    // one. A v2 record's chain hash covers its signature value, which
    // the cascade does NOT change — prevHash is deliberately not part
    // of the signature, so re-linking never requires re-signing and the
    // original signing key's attestation survives the cascade intact.
    const hash = entry.seal.sealVersion === 2
      ? computeChainHashV2({
          seq: entry.chain.seq,
          prevHash,
          sealedHash: entry.seal.sealedHash,
          sealedAt: entry.seal.sealedAt,
          issueKey: entry.seal.issueKey || entry.key,
          sealedBy: entry.seal.sealedBy,
          signatureValue: entry.seal.signature?.value
        })
      : computeChainHash({
          seq: entry.chain.seq,
          prevHash,
          sealedHash: entry.seal.sealedHash,
          sealedAt: entry.seal.sealedAt,
          issueKey: entry.seal.issueKey || entry.key
        });

    await kvsSet(`seal:${entry.key}`, {
      ...entry.seal,
      chain: { seq: entry.chain.seq, prevHash, hash }
    });

    previousHash = hash;
  }
}

/**
 * buildChainPosition(issueKey)
 *
 * Resolve the chain POSITION (seq, prevHash) for a NEW seal, given the
 * current chain state. The hash itself is NOT computed here: a v2 seal
 * cannot be hashed until it is signed, and the signature covers the
 * position — so position-first, sign-second, hash-third is the only
 * order that works for both seal versions.
 *
 * The chain is CHRONOLOGICAL: `seq` 1 is the oldest seal, and
 * `prevHash` points at the seal that was sealed BEFORE this one.
 *
 * The audit index is stored most-recent-first, so the CHAIN TAIL (the
 * newest seal) is at index position 0, and the CHAIN HEAD (the oldest
 * seal) is at the END of the index. To find the chronological
 * predecessor of a new seal we therefore need the seal with the
 * HIGHEST seq — which is the one at index position 0.
 *
 * The maximum seq is tracked by scanning the index for the highest
 * `chain.seq` already in use. Using the true maximum (rather than just
 * the head's seq) keeps `seq` monotonic even if the head was re-sealed.
 *
 * @param {string} issueKey
 * @returns {Promise<{ seq: number, prevHash: string }>}
 */
async function buildChainPosition(issueKey) {
  const index = await readAuditIndex();

  // The chronologically newest seal is the one with the HIGHEST seq.
  // Its hash is the `prevHash` of the seal we are writing now.
  let newestHash = null;
  let maxSeq = 0;

  for (const key of index) {
    const seal = await kvsGet(`seal:${key}`).catch(() => null);
    const chain = seal?.chain;
    if (!chain || !Number.isFinite(chain.seq)) continue;
    if (chain.seq > maxSeq) {
      maxSeq = chain.seq;
      newestHash = chain.hash || null;
    }
  }

  const prevHash = newestHash || CHAIN_GENESIS;
  const seq = maxSeq + 1;

  return { seq, prevHash };
}

/**
 * getSeal(issueKey)
 *
 * Retrieve the seal record for a Jira issue. Returns null if not sealed.
 *
 * CORRUPT RECORDS
 * ---------------
 * A record that exists but is not a seal record (a string, a number, an
 * array — anything that is not a plain object) is CORRUPT. It is
 * returned as null here on purpose:
 *
 *   - Returning the raw value would let a caller read `sealedHash` and
 *     `snapshot` off a string, which yields `undefined` for both. The
 *     tamper evaluator would then compare a live hash against
 *     `undefined` and report a TAMPERED verdict — a false accusation
 *     of evidence destruction produced by a corrupt record.
 *   - The corruption itself is NOT hidden: `verifyChain()` reports it
 *     as a chain break ("Seal X has no chain link"), which the
 *     dashboard and the SOX ledger surface.
 *
 * @param {string} issueKey
 * @returns {Promise<object|null>}
 */
export async function getSeal(issueKey) {
  if (!isValidIssueKey(issueKey)) return null;
  const value = await kvsGet(`seal:${issueKey}`);
  if (value === undefined || value === null) return null;
  if (!isSealRecord(value)) {
    console.warn(
      `[Aegis Storage] getSeal(${issueKey}) found a CORRUPT record (${typeof value}); ` +
      'it is reported as unsealed and the chain verification will flag the break.'
    );
    return null;
  }
  return value;
}

/**
 * updateSealStatus(issueKey, status, tamperDetail)
 *
 * Partially update an existing seal — changes the status field and
 * appends a tamper event record if provided.
 * Leaves all other seal fields (sealedHash, sealedBy, chain, etc.) intact.
 *
 * DEBOUNCE STAMPING
 * -----------------
 * `lastTamperAlertAt` is written on EVERY TAMPERED update, including
 * one with a null tamperDetail. The debounce window in the trigger is
 * measured from the LAST ALERT, so the stamp must be refreshed on every
 * alert that is actually raised. The previous implementation only wrote
 * it when a detail object was supplied, which meant a TAMPERED status
 * written without a detail left the old timestamp in place and the
 * debounce window could be re-entered repeatedly.
 *
 * @param {string} issueKey
 * @param {string} status         - "TAMPERED" | "CLEARED" | "SEALED"
 * @param {object|null} tamperDetail - Optional: { field, before, after, actor, timestamp }
 */
export async function updateSealStatus(issueKey, status, tamperDetail = null) {
  if (!isValidIssueKey(issueKey)) return;

  const existing = await getSeal(issueKey);
  if (!existing) return; // Nothing to update

  // A CORRUPT record (readable, but not a seal record) must not be
  // "updated". Spreading a non-object would write garbage over the
  // evidence and LAUNDER the corruption — the record would look like a
  // normal seal with a fresh status. The corrupt record is left exactly
  // as found so it can be investigated.
  if (!isSealRecord(existing)) {
    console.warn(
      `[Aegis Storage] updateSealStatus(${issueKey}) refused: the stored record is corrupt ` +
      'and was left untouched for investigation.'
    );
    return;
  }

  const now = new Date().toISOString();
  const tamperEvents = Array.isArray(existing.tamperEvents) ? [...existing.tamperEvents] : [];
  if (tamperDetail) {
    tamperEvents.push({
      ...tamperDetail,
      detectedAt: now
    });
  }

  // ---- Append to the status history -------------------------------------
  //
  // The previous status is captured BEFORE the field is overwritten, so
  // the history records the actual transition rather than just the new
  // value. A seal written before this field existed has no history; its
  // first entry is seeded from its current status so the history is
  // never empty and never invents a transition that did not happen.
  const previousStatus = typeof existing.status === 'string' ? existing.status : null;
  const statusHistory = Array.isArray(existing.statusHistory)
    ? [...existing.statusHistory]
    : [{ from: null, to: previousStatus, at: existing.lastCheckedAt || existing.sealedAt || now }];

  statusHistory.push({
    from: previousStatus,
    to: status,
    at: now,
    detail: tamperDetail || null
  });

  await kvsSet(`seal:${issueKey}`, {
    ...existing,
    status,
    tamperEvents,
    statusHistory,
    lastCheckedAt: now,
    // Always stamp a TAMPERED update, detail or not: the trigger uses
    // this to measure the window since the LAST ALERT.
    ...(status === 'TAMPERED' ? { lastTamperAlertAt: now } : {})
  });
}

// ---------------------------------------------------------------------------
// Doc-Watch Index  —  doc-watch:<pageId>
// ---------------------------------------------------------------------------

/**
 * registerDocWatch(pageId, issueKey)
 *
 * Register that a Jira issue's seal includes a specific Confluence page.
 * When that page is updated, Aegis can look up all watching issue keys
 * and re-evaluate their tamper status.
 *
 * Duplicate registrations are ignored, so the list never contains the
 * same issue key twice.
 *
 * @param {string} pageId    - Confluence page ID (numeric string)
 * @param {string} issueKey  - Jira issue key, e.g. "PAY-42"
 */
export async function registerDocWatch(pageId, issueKey) {
  const safePageId = assertPageId(pageId);
  assertIssueKey(issueKey);

  const existing = await kvsGet(`doc-watch:${safePageId}`) || [];
  if (!Array.isArray(existing)) return;

  if (!existing.includes(issueKey)) {
    const next = [...existing, issueKey].slice(-MAX_DOC_WATCH_ENTRIES);
    await kvsSet(`doc-watch:${safePageId}`, next);
  }
}

/**
 * getWatchingIssues(pageId)
 *
 * Retrieve all Jira issue keys that have sealed this Confluence page.
 *
 * @param {string} pageId
 * @returns {Promise<string[]>} Array of issueKeys, may be empty
 */
export async function getWatchingIssues(pageId) {
  if (!isValidPageId(pageId)) return [];
  const value = await kvsGet(`doc-watch:${String(pageId)}`);
  return Array.isArray(value) ? value : [];
}

// ---------------------------------------------------------------------------
// Audit Index  —  audit-index
// ---------------------------------------------------------------------------

/**
 * readAuditIndex()
 *
 * Read the audit index, always returning an array.
 *
 * @returns {Promise<string[]>}
 */
async function readAuditIndex() {
  const value = await kvsGet('audit-index');
  if (!Array.isArray(value)) return [];
  return value.filter((key) => typeof key === 'string' && key.length > 0);
}

/**
 * addToAuditIndex(issueKey)
 *
 * Add an issue key to the global ordered list of all sealed issues.
 * This powers the Global Audit Vault dashboard without requiring a
 * full KVS scan.
 *
 * The index is MOST-RECENT-FIRST. The chain is built in the same order,
 * so the index order and the chain order can never disagree.
 *
 * @param {string} issueKey
 */
export async function addToAuditIndex(issueKey) {
  assertIssueKey(issueKey);

  const index = await readAuditIndex();
  if (!index.includes(issueKey)) {
    index.unshift(issueKey); // Most recent first
    // Cap the index to prevent unbounded growth (1000 entries max)
    const capped = index.slice(0, AUDIT_INDEX_CAP);
    await kvsSet('audit-index', capped);
  }
}

// ---------------------------------------------------------------------------
// Demo Artefact Registry  —  demo-artifacts
// ---------------------------------------------------------------------------

/**
 * registerDemoArtifact(issueKey, meta)
 *
 * Record that an issue was created by the demo seeder.
 *
 * A demo issue is a REAL Jira issue in a REAL tenant. If it were later
 * approved, a REAL seal would be written to KVS, appended to the audit
 * index, and counted by the dashboard as genuine change-control
 * evidence — fabricated assurance in a compliance tool. The registry
 * lets the population statistics EXCLUDE demo artefacts while still
 * disclosing how many were excluded.
 *
 * Registration is idempotent: calling it twice for the same issue key
 * merges the metadata rather than duplicating or throwing.
 *
 * @param {string} issueKey
 * @param {object} [meta]
 * @param {string} [meta.pageId]    - The demo Confluence page
 * @param {string} [meta.createdAt] - ISO timestamp of creation
 * @param {string} [meta.reason]    - Why it is a demo artefact
 */
export async function registerDemoArtifact(issueKey, meta = {}) {
  assertIssueKey(issueKey);

  const registry = await readDemoRegistry();
  const existing = registry[issueKey] || {};

  registry[issueKey] = {
    ...existing,
    issueKey,
    pageId: meta.pageId ?? existing.pageId ?? null,
    createdAt: meta.createdAt ?? existing.createdAt ?? new Date().toISOString(),
    reason: meta.reason ?? existing.reason ?? 'aegis-demo-seeder'
  };

  await kvsSet('demo-artifacts', registry);
}

/**
 * isDemoArtifact(issueKey)
 *
 * @param {string} issueKey
 * @returns {Promise<boolean>}
 */
export async function isDemoArtifact(issueKey) {
  if (!isValidIssueKey(issueKey)) return false;
  const registry = await readDemoRegistry();
  return Object.prototype.hasOwnProperty.call(registry, issueKey);
}

/**
 * listDemoArtifacts()
 *
 * List every registered demo artefact.
 *
 * Tolerates a missing or corrupt KVS value by returning an empty array
 * rather than throwing — a corrupt registry must not take down the
 * dashboard.
 *
 * @returns {Promise<Array<{ issueKey, pageId, createdAt, reason }>>}
 */
export async function listDemoArtifacts() {
  const registry = await readDemoRegistry();
  return Object.values(registry).map((record) => ({
    issueKey: record.issueKey,
    pageId: record.pageId ?? null,
    createdAt: record.createdAt ?? null,
    reason: record.reason ?? 'aegis-demo-seeder'
  }));
}

/**
 * readDemoRegistry()
 *
 * @returns {Promise<Record<string, object>>}
 */
async function readDemoRegistry() {
  const value = await kvsGet('demo-artifacts');
  if (!value || typeof value !== 'object' || Array.isArray(value)) return {};
  return { ...value };
}

// ---------------------------------------------------------------------------
// Chain verification
// ---------------------------------------------------------------------------

/**
 * verifyChain(index, sealsByKey)
 *
 * Walk the audit index and verify every chain link.
 *
 * DIRECTION
 * ---------
 * The audit index is stored MOST-RECENT-FIRST, but the chain is
 * CHRONOLOGICAL: `seq` 1 is the oldest seal and `prevHash` points at
 * the seal sealed BEFORE the current one. The two orders are mirror
 * images, so this function walks the index BACKWARDS — from the oldest
 * seal (end of the array) to the newest (start of the array). Walking
 * forwards would compare every link against the WRONG neighbour and
 * report a false break on a completely untouched register.
 *
 * The checks are:
 *   1. Each seal has a chain object with a numeric seq and a hash.
 *   2. The OLDEST seal's prevHash is the genesis constant.
 *   3. Each seal's prevHash equals the previous (older) seal's hash.
 *   4. Each seal's seq is exactly one more than the older seal's.
 *   5. Each seal's hash still equals the digest recomputed from its own
 *      content — i.e. the seal was not edited after it was written.
 *
 * A break is REPORTED, never repaired: a deleted or reordered seal IS
 * the tamper signal.
 *
 * THREE STATES, NOT TWO
 * ---------------------
 * A chain verifier has to distinguish three outcomes, and collapsing two
 * of them is how a compliance tool ends up accusing a tenant of fraud:
 *
 *   VALID         — every seal was read and every link verified.
 *   BROKEN        — a seal WAS read and the chain is genuinely damaged
 *                   (the record was deleted, its content was altered, or
 *                   the index order was changed).
 *   INDETERMINATE — a seal could NOT be read because the store failed.
 *                   Nothing is known about that record. It may be
 *                   present, it may be gone, it may be intact.
 *
 * The distinction matters because a transient KVS read failure is an
 * INFRASTRUCTURE event, not a TAMPER event. Reporting it as "Missing
 * seal record for X" accuses the tenant of deleting an audit record when
 * the truth is that the storage backend briefly failed. A register that
 * cries wolf about deletions loses its credibility exactly when it is
 * needed.
 *
 * @param {string[]} index - Audit index, most-recent-first
 * @param {Map<string, object|null>} sealsByKey - Seal records keyed by issue key
 * @param {Set<string>} [unreadable] - Keys whose records could NOT be read
 *   because the store threw. A key that is merely ABSENT from the map is a
 *   genuinely deleted seal and is treated as a chain break.
 * @returns {{ chainValid: boolean, chainBrokenAt: number|null, chainLength: number, chainReason: string|null, chainIndeterminate: boolean }}
 */
export function verifyChain(index, sealsByKey, unreadable = new Set()) {
  const result = {
    chainValid: true,
    chainBrokenAt: null,
    chainLength: 0,
    chainReason: null,
    // True when at least one record could not be READ. The chain could
    // not be verified; it was not shown to be broken.
    chainIndeterminate: false,
    // True when the register's TAIL has aged out of the capped audit
    // index, so the chain could not be walked all the way back to
    // genesis. This is a truncation, not an alteration, and must never
    // be reported as a tamper finding.
    chainTruncated: false
  };

  // The unreadable set may arrive as a Set (production) or an array
  // (defensive) — normalise it so the membership test is uniform.
  const unreadableKeys = unreadable instanceof Set
    ? unreadable
    : new Set(Array.isArray(unreadable) ? unreadable : []);

  let previous = null;

  // Set when the register's tail has aged out of the capped index, so the
  // chain cannot be walked back to genesis. This is a LOCAL flag: it is
  // only applied to the result if the walk completes WITHOUT finding a
  // genuine break. A real alteration inside the retained window is a
  // stronger finding and must not be masked by a truncation.
  let truncated = false;
  let truncatedReason = null;

  // Walk BACKWARDS: oldest seal first.
  for (let position = index.length - 1; position >= 0; position--) {
    const key = index[position];

    // ---- An unreadable record: INDETERMINATE, never "deleted" ----
    //
    // The store threw for this key. We know nothing about the record
    // beyond its existence in the index, so we cannot say it was
    // deleted, and we cannot say the chain is intact either. The whole
    // verification is abandoned — the remaining links depend on this
    // one — and the result says so in words that cannot be mistaken for
    // a tamper finding.
    if (unreadableKeys.has(key)) {
      result.chainValid = false;
      result.chainIndeterminate = true;
      // The position of the unreadable seal is NOT known: the chain
      // cannot be walked through it, so no sequence number can be
      // attributed to the break.
      result.chainBrokenAt = null;
      result.chainReason =
        `Seal ${key} could not be read from storage; the chain could not be verified`;
      return result;
    }

    const seal = sealsByKey.get(key);

    // A missing seal is itself a chain break: the record was deleted.
    if (!seal) {
      result.chainValid = false;
      result.chainBrokenAt = previous ? previous.seq + 1 : 1;
      result.chainReason = `Missing seal record for ${key}`;
      return result;
    }

    const chain = seal.chain;
    if (!chain || !Number.isFinite(chain.seq) || typeof chain.hash !== 'string') {
      result.chainValid = false;
      result.chainBrokenAt = previous ? previous.seq + 1 : 1;
      result.chainReason = `Seal ${key} has no chain link`;
      return result;
    }

    result.chainLength += 1;

    if (previous === null) {
      if (chain.prevHash !== CHAIN_GENESIS) {
        // ---- The oldest indexed seal does not link to genesis ----
        //
        // There are two entirely different reasons this can happen, and
        // they must not be conflated:
        //
        //   (a) TRUNCATION. The register holds more seal records than
        //       the audit index retains. `addToAuditIndex` keeps the
        //       newest AUDIT_INDEX_CAP entries, so once the register
        //       grows past the cap the oldest indexed seal's
        //       predecessor has AGED OUT OF THE INDEX. Nothing was
        //       altered and nothing was deleted: the index is a window
        //       by design, and the seal records themselves are still in
        //       storage. The chain simply cannot be walked back to
        //       genesis through the window.
        //
        //   (b) A GENUINE BREAK. The seal's own link was altered, or
        //       entries were removed from a register that was NOT at
        //       its cap.
        //
        // Reporting (a) as (b) is a false accusation of evidence
        // destruction against a tenant whose register merely grew past
        // the cap — precisely the "cries wolf" failure this module
        // exists to avoid. (a) is therefore reported as a truncation:
        // the retained window is still verified link by link, and the
        // chain is marked as not-fully-verified rather than broken.
        //
        // The index only ever GROWS (`addToAuditIndex` unshifts; it
        // never removes) and loses entries only when the cap slices it.
        // So a register that is AT the cap has necessarily aged its
        // tail out, while a register BELOW the cap whose oldest seal
        // does not link to genesis has had entries removed.
        const tailAgedOut = chain.seq > 1 && index.length >= AUDIT_INDEX_CAP;

        if (tailAgedOut) {
          // Record the truncation LOCALLY. It is applied to the result
          // only if the rest of the walk finds no genuine break — a real
          // alteration inside the retained window is the stronger
          // finding and must be reported as such.
          truncated = true;
          truncatedReason =
            `The audit register holds more seal records than the audit index retains ` +
            `(cap ${AUDIT_INDEX_CAP}); the oldest indexed seal's predecessor has aged out ` +
            `of the index, so the chain could not be walked back to genesis. No alteration ` +
            `is alleged. The ${index.length} retained records are verified link by link below.`;
          // Do NOT return: the links WITHIN the retained window must
          // still be verified, and a genuine break among them must
          // still be reported.
        } else {
          result.chainValid = false;
          result.chainBrokenAt = chain.seq;
          result.chainReason = `Chain does not start at genesis (seal ${key})`;
          return result;
        }
      }
    } else {
      if (chain.prevHash !== previous.hash) {
        result.chainValid = false;
        result.chainBrokenAt = chain.seq;
        result.chainReason = `Chain link broken before seal ${key}`;
        return result;
      }
      if (chain.seq !== previous.seq + 1) {
        result.chainValid = false;
        result.chainBrokenAt = chain.seq;
        result.chainReason = `Chain sequence jumped at seal ${key} (expected ${previous.seq + 1}, got ${chain.seq})`;
        return result;
      }
    }

    // The seal's own content must still hash to the recorded value.
    // VERSION DISPATCH: v2 records are checked with the v2 formula,
    // which additionally covers sealedBy and the signature value — so
    // stripping or replacing a signature, or swapping the attesting
    // actor, breaks the chain. Downgrading a v2 record to look like a
    // v1 seal is caught too: the stored hash was produced by the v2
    // formula, and the v1 recomputation can never match it.
    const recomputed = seal.sealVersion === 2
      ? computeChainHashV2({
          seq: chain.seq,
          prevHash: chain.prevHash,
          sealedHash: seal.sealedHash,
          sealedAt: seal.sealedAt,
          issueKey: seal.issueKey || key,
          sealedBy: seal.sealedBy,
          signatureValue: seal.signature?.value
        })
      : computeChainHash({
          seq: chain.seq,
          prevHash: chain.prevHash,
          sealedHash: seal.sealedHash,
          sealedAt: seal.sealedAt,
          issueKey: seal.issueKey || key
        });

    if (recomputed !== chain.hash) {
      result.chainValid = false;
      result.chainBrokenAt = chain.seq;
      result.chainReason = `Seal ${key} was modified after it was written`;
      return result;
    }

    previous = chain;
  }

  // The index itself must be in DESCENDING seq order (newest first).
  // Reordering the index array is a tamper in its own right: it would
  // not change any seal's content, so the per-seal checks above would
  // all still pass, yet the register's presented order would no longer
  // be the order in which the seals were created.
  for (let position = 1; position < index.length; position++) {
    const newer = sealsByKey.get(index[position - 1]);
    const older = sealsByKey.get(index[position]);
    const newerSeq = newer?.chain?.seq;
    const olderSeq = older?.chain?.seq;
    if (!Number.isFinite(newerSeq) || !Number.isFinite(olderSeq)) continue;
    if (newerSeq <= olderSeq) {
      result.chainValid = false;
      result.chainBrokenAt = newerSeq;
      result.chainReason = `Audit index order was altered between ${index[position - 1]} and ${index[position]}`;
      return result;
    }
  }

  // The walk completed with no genuine break. If the register's tail had
  // aged out of the capped index, apply the truncation NOW: the retained
  // window verified link by link, but the chain could not be walked back
  // to genesis. This is an operating limit of the register, not evidence
  // of alteration, and it is reported as such.
  if (truncated) {
    result.chainValid = false;
    result.chainIndeterminate = true;
    result.chainTruncated = true;
    result.chainBrokenAt = null;
    result.chainReason = truncatedReason;
  }

  return result;
}

// ---------------------------------------------------------------------------
// Population listing
// ---------------------------------------------------------------------------

/**
 * readPopulation()
 *
 * Read the audit index and every seal it points at, in one pass.
 *
 * READ FAILURES ARE NOT DELETIONS
 * -------------------------------
 * A record that could not be READ and a record that was DELETED are
 * different facts, and the population reader must keep them apart:
 *
 *   - The read SUCCEEDED and the key was absent -> the record is gone.
 *     That is a real, reportable event about the register.
 *   - The read THREW -> the store failed. The record may well be there
 *     and perfectly intact. Calling that a deletion turns a momentary
 *     KVS outage into an accusation of evidence destruction, which is
 *     both false and, for a compliance product, self-defeating.
 *
 * `unreadable` therefore carries the keys whose records could not be
 * fetched. They are excluded from the live population (an unreadable
 * record cannot be displayed) and reported separately so the omission
 * is disclosed rather than silent.
 *
 * @returns {Promise<{
 *   index: string[],
 *   sealsByKey: Map<string, object|null>,
 *   demoKeys: Set<string>,
 *   unreadable: Set<string>,
 *   corrupt: Set<string>
 * }>}
 */
async function readPopulation() {
  const index = await readAuditIndex();

  const sealsByKey = new Map();
  const unreadable = new Set();
  const corrupt = new Set();

  await Promise.all(index.map(async (key) => {
    let value;
    try {
      value = await kvsGet(`seal:${key}`);
    } catch (_) {
      // The store threw. We know NOTHING about this record beyond its
      // presence in the index.
      unreadable.add(key);
      sealsByKey.set(key, null);
      return;
    }
    // The read succeeded. `undefined`/`null` means the key is genuinely
    // gone; anything that is not a plain object is a CORRUPT record —
    // present, readable, and unusable. Both are "not live", but for
    // different reasons.
    if (value !== undefined && value !== null && !isSealRecord(value)) {
      corrupt.add(key);
    }
    sealsByKey.set(key, value ?? null);
  }));

  const registry = await readDemoRegistry();
  const demoKeys = new Set(Object.keys(registry));

  return { index, sealsByKey, demoKeys, unreadable, corrupt };
}

/**
 * isSealRecord(value)
 *
 * True when the value read from KVS has the shape of a seal record.
 *
 * A seal record is always a plain object. A string, a number or an
 * array stored under a seal key is CORRUPT data: it cannot be rendered,
 * it cannot be counted, and it must never be spread into a dashboard
 * row (spreading a string yields an object of character codes, which
 * would surface as garbage in the UI).
 *
 * @param {any} value
 * @returns {boolean}
 */
function isSealRecord(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * listAllSeals(limit, offset, options)
 *
 * Paginate through the audit index and fetch each seal record.
 *
 * PAGINATION CORRECTNESS
 * ----------------------
 * The previous implementation sliced the index and then filtered out the
 * null seals. That produced TWO lies:
 *
 *   1. A page could come back SHORT — fewer records than `limit` —
 *      because some of the sliced entries pointed at deleted seals.
 *      A client paginating until it received a short page would stop
 *      early, silently skipping every later record.
 *   2. `total` was the index length, which includes entries whose seal
 *      no longer exists.
 *
 * This implementation over-fetches: it walks the index, skipping dead
 * entries, until it has collected `limit` LIVE seals (or reached the
 * end). The returned page therefore always contains exactly `limit` live
 * seals when that many exist, `total` is the true index population, and
 * `hasMore` tells the client whether another page exists.
 *
 * DEMO ARTEFACTS
 * --------------
 * Every returned seal carries an `isDemo` flag. `includeDemo: false`
 * filters them out of `seals`, but `demoCount` still reports how many
 * demo seals were present on the page, so a caller can always disclose
 * the exclusion rather than silently hiding it.
 *
 * @param {number} limit   - Max records to return (default 25)
 * @param {number} offset  - Start offset for pagination (default 0)
 * @param {object} [options]
 * @param {boolean} [options.includeDemo=true]
 * @returns {Promise<{
 *   seals: object[],
 *   total: number,
 *   hasMore: boolean,
 *   offset: number,
 *   limit: number,
 *   demoCount: number,
 *   chainValid: boolean,
 *   chainBrokenAt: number|null,
 *   chainReason: string|null,
 *   chainIndeterminate: boolean,
 *   unreadableCount: number,
 *   corruptCount: number
 * }>}
 */
export async function listAllSeals(limit = 25, offset = 0, options = {}) {
  const { includeDemo = true } = options;

  const safeLimit = Math.max(1, Math.min(Number(limit) || 25, AUDIT_INDEX_CAP));
  const safeOffset = Math.max(0, Number(offset) || 0);

  const { index, sealsByKey, demoKeys, unreadable, corrupt } = await readPopulation();

  // Determine the demo flag for each seal BEFORE filtering, so that
  // `demoCount` is reported regardless of `includeDemo`.
  const isDemoOf = (key, seal) => {
    if (seal && typeof seal.isDemo === 'boolean') return seal.isDemo;
    return demoKeys.has(key);
  };

  // Walk the index, skipping dead entries, to find the requested window.
  // `live` holds every live seal in index order (most-recent-first).
  //
  // A record that is unreadable (the store failed) or corrupt (readable
  // but not a seal record) is NOT live: neither can be displayed. Both
  // are excluded from the page, and both are disclosed through the
  // chain state rather than silently dropped.
  const live = [];
  for (const key of index) {
    const seal = sealsByKey.get(key);
    if (!seal) continue; // Deleted / missing / unreadable / corrupt.
    if (corrupt.has(key)) continue; // Readable, but not a usable record.
    live.push({ key, seal, isDemo: isDemoOf(key, seal) });
  }

  const window = live.slice(safeOffset, safeOffset + safeLimit);
  const demoCount = window.filter((entry) => entry.isDemo).length;

  const seals = window
    .filter((entry) => includeDemo || !entry.isDemo)
    .map((entry) => ({ ...entry.seal, isDemo: entry.isDemo }));

  const chain = verifyChain(index, sealsByKey, unreadable);

  return {
    seals,
    // The true population size is the index length. Dead entries do not
    // shrink it — they are reported through the chain break instead.
    total: index.length,
    hasMore: safeOffset + window.length < live.length,
    offset: safeOffset,
    limit: safeLimit,
    demoCount,
    chainValid: chain.chainValid,
    chainBrokenAt: chain.chainBrokenAt,
    // WHY the chain is broken. "chainValid: false" tells an examiner
    // that something is wrong but not what; this names the specific seal whose
    // record was altered, removed or reordered.
    chainReason: chain.chainReason ?? null,
    // The chain could not be VERIFIED because a record could not be read.
    // This is not a tamper finding and must not be presented as one.
    chainIndeterminate: chain.chainIndeterminate,
    // The register's tail aged out of the capped index, so the chain
    // could not be walked back to genesis. This is a truncation, not an
    // alteration, and it is disclosed separately from a genuine break.
    chainTruncated: chain.chainTruncated === true,
    // How many records the chain walk actually verified. For a truncated
    // register this is the size of the retained window — proof that the
    // window was verified link by link rather than abandoned.
    chainLength: chain.chainLength,
    // How many indexed records could not be read. Disclosed so the
    // population is never quietly smaller than the register.
    unreadableCount: unreadable.size,
    // How many indexed records are readable but structurally corrupt.
    corruptCount: corrupt.size
  };
}

/**
 * getAuditStats()
 *
 * Compute aggregate stats for the Global Dashboard KPI strip.
 *
 * The previous implementation read only the FIRST 100 seals, so the KPI
 * strip silently under-reported every total once the population passed
 * 100. This implementation walks the FULL indexed population.
 *
 * Demo artefacts are EXCLUDED from the counts. A demo issue is a real
 * issue in a real tenant; counting its seal as change-control evidence
 * would be fabricated assurance. The number excluded is reported as
 * `demoExcluded` so the exclusion is disclosed rather than hidden.
 *
 * `populationCapped` is true when the audit index has reached its
 * 1000-entry cap, which means the true population may be larger than
 * what is indexed. The UI must disclose the window in that case.
 *
 * @returns {Promise<{
 *   totalSealed: number,
 *   tampered: number,
 *   cleared: number,
 *   sealed: number,
 *   sealedOrCleared: number,
 *   populationCapped: boolean,
 *   demoExcluded: number,
 *   chainValid: boolean,
 *   chainBrokenAt: number|null,
 *   chainReason: string|null,
 *   chainIndeterminate: boolean,
 *   unreadableCount: number,
 *   corruptCount: number
 * }>}
 */
export async function getAuditStats() {
  const { index, sealsByKey, demoKeys, unreadable, corrupt } = await readPopulation();

  let totalSealed = 0;
  let tampered = 0;
  let cleared = 0;
  let sealed = 0;
  let demoExcluded = 0;

  for (const key of index) {
    const record = sealsByKey.get(key);
    if (!record) continue; // Deleted / missing / unreadable / corrupt.

    // A corrupt record is readable but structurally unusable. It is not
    // counted in any status tally — and it is not silently dropped
    // either: `corruptCount` discloses it.
    if (corrupt.has(key)) continue;

    const isDemo = typeof record.isDemo === 'boolean' ? record.isDemo : demoKeys.has(key);
    if (isDemo) {
      demoExcluded += 1;
      continue;
    }

    totalSealed += 1;
    if (record.status === 'TAMPERED') tampered += 1;
    if (record.status === 'CLEARED') cleared += 1;
    if (record.status === 'SEALED') sealed += 1;
  }

  const chain = verifyChain(index, sealsByKey, unreadable);

  return {
    totalSealed,
    tampered,
    cleared,
    // `cleared` above counts ONLY the explicit CLEARED status; the
    // historical grouping (CLEARED OR SEALED) is exposed separately as
    // `sealedOrCleared` so the UI does not have to guess which grouping
    // it is displaying.
    sealed,
    sealedOrCleared: cleared + sealed,
    populationCapped: index.length >= AUDIT_INDEX_CAP,
    demoExcluded,
    chainValid: chain.chainValid,
    chainBrokenAt: chain.chainBrokenAt,
    // WHY the chain is broken. See the note in listAllSeals().
    chainReason: chain.chainReason ?? null,
    // The chain could not be VERIFIED because a record could not be read.
    // This is an infrastructure condition, not a tamper finding.
    chainIndeterminate: chain.chainIndeterminate,
    // The register's tail aged out of the capped index, so the chain
    // could not be walked back to genesis. A truncation, not an
    // alteration, and disclosed separately from a genuine break.
    chainTruncated: chain.chainTruncated === true,
    // How many records the chain walk actually verified.
    chainLength: chain.chainLength,
    // Indexed records that could not be read. They are excluded from the
    // tallies above, so the population figures must be presented as
    // "at least N" whenever this is non-zero.
    unreadableCount: unreadable.size,
    // Indexed records that are readable but structurally corrupt.
    corruptCount: corrupt.size
  };
}

// ---------------------------------------------------------------------------
// Chain helpers
// ---------------------------------------------------------------------------

/**
 * listSealsByChain()
 *
 * Return every indexed seal record sorted by `chain.seq` ASCENDING —
 * that is, in the order the seals were created (oldest first), which is
 * the order the chain was built in.
 *
 * Seals that are missing (deleted) are filtered out, as are seals that
 * predate the chain feature (they carry no `chain` object).
 *
 * @returns {Promise<object[]>}
 */
export async function listSealsByChain() {
  const { index, sealsByKey } = await readPopulation();

  const chained = [];
  for (const key of index) {
    const seal = sealsByKey.get(key);
    if (!seal || !seal.chain || !Number.isFinite(seal.chain.seq)) continue;
    chained.push(seal);
  }

  return chained.sort((a, b) => a.chain.seq - b.chain.seq);
}

/**
 * getLatestSealInChain()
 *
 * Return the seal with the HIGHEST `chain.seq` — the most recently
 * created seal. Returns null when there is no chained seal.
 *
 * @returns {Promise<object|null>}
 */
export async function getLatestSealInChain() {
  const seals = await listSealsByChain();
  if (seals.length === 0) return null;
  return seals[seals.length - 1];
}

/**
 * purgeLegacyAndDemoSeals()
 *
 * Remove pre-v3.0.0 unchained legacy test records and demo seals from KVS so
 * an evaluation/dev register can be reset cleanly without touching real v3+ seals.
 *
 * @returns {Promise<{ removedCount: number, remainingCount: number }>}
 */
export async function purgeLegacyAndDemoSeals() {
  const index = await readAuditIndex();
  const demoRegistry = await readDemoRegistry();
  const keptKeys = [];
  let removedCount = 0;

  for (const key of index) {
    const seal = await getSeal(key);
    const isLegacyUnchained = seal && !seal.chain;
    const isDemo =
      !seal ||
      seal.isDemo === true ||
      seal.sealedBy === 'SIMULATED_APPROVER' ||
      Object.prototype.hasOwnProperty.call(demoRegistry, key);

    if (isLegacyUnchained || isDemo) {
      await storage.delete(`seal:${key}`);
      removedCount += 1;
    } else {
      keptKeys.push(key);
    }
  }

  await kvsSet('audit-index', keptKeys);
  await storage.delete('demo-artifacts');
  if (keptKeys.length === 0) {
    await storage.delete('audit-chain-head');
  }

  return { removedCount, remainingCount: keptKeys.length };
}

// ---------------------------------------------------------------------------
// Change freeze policy  —  policy:freeze
// ---------------------------------------------------------------------------

/**
 * KVS key holding the configured change freeze windows.
 *
 * The record is a plain array of window objects. Semantics (validation,
 * boundary rules, corrupt-record handling) live in core/freezePolicy.js so
 * the validator and the resolver share ONE implementation; this module only
 * stores and reads bytes, exactly as it does for seals.
 */
export const FREEZE_POLICY_KEY = 'policy:freeze';

/**
 * getFreezePolicyRecord()
 *
 * Read the raw freeze policy record. Returns undefined when no policy has
 * ever been configured (a legitimate state: no freeze in effect). Throws on
 * KVS failure so callers can distinguish "no policy" from "store is down".
 *
 * @returns {Promise<any>}
 */
export async function getFreezePolicyRecord() {
  return kvsGet(FREEZE_POLICY_KEY);
}

/**
 * saveFreezePolicyRecord(windows)
 *
 * Persist a validated window list. Shape is checked here (it is an array);
 * entry semantics are checked by freezePolicy.normaliseFreezeWindows BEFORE
 * this is called, so a corrupt record can never be written from the UI.
 *
 * @param {object[]} windows
 * @returns {Promise<void>}
 */
export async function saveFreezePolicyRecord(windows) {
  if (!Array.isArray(windows)) {
    throw new Error('saveFreezePolicyRecord expects an array of freeze windows');
  }
  await kvsSet(FREEZE_POLICY_KEY, windows);
}

// ---------------------------------------------------------------------------
// JSM (service request) policy  —  policy:jsm
// ---------------------------------------------------------------------------

/**
 * KVS key holding the configured JSM request-detection policy.
 *
 * Record shape: { requestIssueTypes: string[] } — the issue type names that
 * identify a Jira issue as a service-desk request for the requester-
 * independence gate (core/jsmPolicy.js). As with the freeze policy, this
 * module owns the BYTES only: defaults, normalisation and corrupt-record
 * handling live in jsmPolicy.js so the validator and the resolver share
 * ONE implementation.
 */
export const JSM_POLICY_KEY = 'policy:jsm';

/**
 * getJsmPolicyRecord()
 *
 * Read the raw JSM policy record. Returns undefined when no policy has ever
 * been configured (a legitimate state: the disclosed default applies).
 * Throws on KVS failure so callers can distinguish "no policy" from "store
 * is down".
 *
 * @returns {Promise<any>}
 */
export async function getJsmPolicyRecord() {
  return kvsGet(JSM_POLICY_KEY);
}

/**
 * saveJsmPolicyRecord(record)
 *
 * Persist a JSM policy object. Shape is checked here; entry semantics are
 * checked by jsmPolicy.normaliseJsmPolicy BEFORE this is called, so a
 * corrupt record can never be written from the UI.
 *
 * @param {object} record - { requestIssueTypes: string[] }
 * @returns {Promise<void>}
 */
export async function saveJsmPolicyRecord(record) {
  if (!record || typeof record !== 'object' || Array.isArray(record)) {
    throw new Error('saveJsmPolicyRecord expects a policy object { requestIssueTypes }');
  }
  await kvsSet(JSM_POLICY_KEY, record);
}

// ---------------------------------------------------------------------------
// N-eye quorum policy + approval register
//   —  policy:quorum, quorum-approvals:<issueKey>
// ---------------------------------------------------------------------------

/**
 * KVS key holding the configured N-eye quorum policy:
 *   { requiredApprovers: number }
 *
 * An absent record is a legitimate state: the legacy single-independent-
 * approver model, disclosed by the gate rather than assumed silently.
 * Semantics (bounds, normalisation, corrupt-record handling) live in
 * core/quorumPolicy.js; this module owns the bytes only.
 */
export const QUORUM_POLICY_KEY = 'policy:quorum';

/**
 * getQuorumPolicyRecord() — raw policy record; undefined when never configured.
 * Throws on KVS failure so callers can distinguish "no policy" from "down".
 *
 * @returns {Promise<any>}
 */
export async function getQuorumPolicyRecord() {
  return kvsGet(QUORUM_POLICY_KEY);
}

/**
 * saveQuorumPolicyRecord(record) — persist { requiredApprovers }.
 * Entry semantics are checked by quorumPolicy.normaliseQuorumPolicy BEFORE
 * this is called, so a corrupt record can never be written from the UI.
 *
 * @param {object} record
 * @returns {Promise<void>}
 */
export async function saveQuorumPolicyRecord(record) {
  if (!record || typeof record !== 'object' || Array.isArray(record)) {
    throw new Error('saveQuorumPolicyRecord expects a policy object { requiredApprovers }');
  }
  await kvsSet(QUORUM_POLICY_KEY, record);
}

/**
 * clearQuorumPolicyRecord() — remove the policy, returning the app to the
 * legacy single-independent-approver model. An explicit administrator act;
 * the UI sends it as requiredApprovers: null.
 *
 * @returns {Promise<void>}
 */
export async function clearQuorumPolicyRecord() {
  await storage.delete(QUORUM_POLICY_KEY);
}

/**
 * quorumApprovalKey(issueKey) — the KVS key of an issue's approval register.
 * The issue key is validated before it reaches a key, exactly as for seals:
 * an unvalidated component could let one record address another's namespace.
 *
 * @param {string} issueKey
 * @returns {string}
 */
export function quorumApprovalKey(issueKey) {
  return `quorum-approvals:${assertIssueKey(issueKey)}`;
}

/**
 * getQuorumApprovalRecord(issueKey) — the raw register, or null when the
 * issue has no register (or the stored value is not a usable object).
 *
 * @param {string} issueKey
 * @returns {Promise<object|null>}
 */
export async function getQuorumApprovalRecord(issueKey) {
  const value = await kvsGet(quorumApprovalKey(issueKey));
  return value && typeof value === 'object' && !Array.isArray(value) ? value : null;
}

/**
 * saveQuorumApprovalRecord(issueKey, record) — persist the register.
 *
 * @param {string} issueKey
 * @param {object} record
 * @returns {Promise<void>}
 */
export async function saveQuorumApprovalRecord(issueKey, record) {
  await kvsSet(quorumApprovalKey(issueKey), record);
}

// ---------------------------------------------------------------------------
// Scheduled sweep state  —  sweep:last
// ---------------------------------------------------------------------------

/**
 * KVS key holding the last scheduled-sweep run record:
 *   { cursor, lastRunAt, verified, indeterminate, tampered, failed, population }
 *
 * The cursor makes the sweep round-robin across the register so every sealed
 * issue is revisited within a bounded number of runs instead of the same
 * head-of-index issues being checked forever.
 */
export const SWEEP_STATE_KEY = 'sweep:last';

/**
 * getSweepState() — last sweep run record, or null when none has run.
 * @returns {Promise<object|null>}
 */
export async function getSweepState() {
  const value = await kvsGet(SWEEP_STATE_KEY);
  return value && typeof value === 'object' && !Array.isArray(value) ? value : null;
}

/**
 * saveSweepState(state) — persist a sweep run record.
 * @param {object} state
 * @returns {Promise<void>}
 */
export async function saveSweepState(state) {
  await kvsSet(SWEEP_STATE_KEY, state);
}

// ---------------------------------------------------------------------------
// Merkle checkpoint  —  chain:merkle
// ---------------------------------------------------------------------------

/**
 * KVS key holding the pinned Merkle checkpoint record:
 *   { root, leafCount, computedAt }
 *
 * A checkpoint is a PINNING event: it records the register-integrity root at
 * the moment an administrator (or an export) chose to freeze it for
 * comparison. It is never rewritten by a background job, so "the root moved"
 * always means the register changed after the pin.
 */
export const MERKLE_CHECKPOINT_KEY = 'chain:merkle';

/**
 * getMerkleCheckpointRecord() — pinned checkpoint, or null when none pinned.
 * @returns {Promise<object|null>}
 */
export async function getMerkleCheckpointRecord() {
  const value = await kvsGet(MERKLE_CHECKPOINT_KEY);
  return value && typeof value === 'object' && !Array.isArray(value) ? value : null;
}

/**
 * saveMerkleCheckpointRecord(record) — pin a checkpoint and return it.
 * @param {object} record
 * @returns {Promise<object>}
 */
export async function saveMerkleCheckpointRecord(record) {
  await kvsSet(MERKLE_CHECKPOINT_KEY, record);
  return record;
}

/**
 * computeRegisterMerkleRoot()
 *
 * Recompute the Merkle root over the CURRENT chained register without
 * writing anything. Leaves are the seals' chain hashes in chronological
 * (seq-ascending) order — the same order verifyChain walks.
 *
 * Returns null when the register holds no chained seals: a root over an
 * empty population would be a meaningless "proof", so callers must disclose
 * the empty case rather than quote a digest.
 *
 * @returns {Promise<{root: string, leafCount: number}|null>}
 */
export async function computeRegisterMerkleRoot() {
  const seals = await listSealsByChain();
  const leaves = seals
    .map((seal) => (seal.chain ? seal.chain.hash : null))
    .filter((hash) => typeof hash === 'string' && /^[0-9a-f]{64}$/i.test(hash));
  const root = computeMerkleRoot(leaves);
  if (root === null) return null;
  return { root, leafCount: leaves.length };
}

/**
 * refreshMerkleCheckpoint()
 *
 * Recompute the root and PIN it as a new checkpoint record. Returns null
 * when the register holds no chained seals (nothing to pin).
 *
 * @returns {Promise<{root: string, leafCount: number, computedAt: string}|null>}
 */
export async function refreshMerkleCheckpoint() {
  const fresh = await computeRegisterMerkleRoot();
  if (!fresh) return null;
  const record = { ...fresh, computedAt: new Date().toISOString() };
  await saveMerkleCheckpointRecord(record);
  return record;
}

// ---------------------------------------------------------------------------
// Pull-request seals  —  pr-seal:<workspaceUuid>:<repositoryUuid>:<pullRequestId>
// ---------------------------------------------------------------------------

/**
 * Maximum number of PR seals indexed per repository.
 *
 * KVS has no prefix scan, so a per-repository index key keeps the push
 * handler O(index) instead of impossible. Capped like the doc-watch list so
 * one pathological repository cannot grow the index without bound; the cap
 * is disclosed by dropping the OLDEST ids, which is why a PR seal can age
 * out of the index (the record itself survives under its own key).
 */
export const MAX_PR_SEAL_INDEX = 500;

/**
 * prSealKey(workspaceUuid, repositoryUuid, pullRequestId)
 *
 * Build the KVS key for a PR seal. Each component is validated before it
 * reaches a key: a component containing a colon or a non-string would let
 * one record address another's namespace, the same reason issue keys are
 * validated in isValidIssueKey.
 *
 * @param {any} workspaceUuid
 * @param {any} repositoryUuid
 * @param {any} pullRequestId
 * @returns {string}
 * @throws {Error} when a component is unusable
 */
export function prSealKey(workspaceUuid, repositoryUuid, pullRequestId) {
  const parts = [workspaceUuid, repositoryUuid];
  for (const part of parts) {
    if (typeof part !== 'string' || !part || part.includes(':')) {
      throw new Error(`Invalid PR seal key component: ${JSON.stringify(part)}`);
    }
  }
  const id = Number(pullRequestId);
  if (!Number.isInteger(id) || id <= 0) {
    throw new Error(`Invalid PR seal key component: ${JSON.stringify(pullRequestId)}`);
  }
  return `pr-seal:${workspaceUuid}:${repositoryUuid}:${id}`;
}

/**
 * prSealIndexKey(workspaceUuid, repositoryUuid)
 *
 * @param {string} workspaceUuid
 * @param {string} repositoryUuid
 * @returns {string}
 */
export function prSealIndexKey(workspaceUuid, repositoryUuid) {
  return `pr-seal-index:${workspaceUuid}:${repositoryUuid}`;
}

/**
 * getPrSeal(workspaceUuid, repositoryUuid, pullRequestId)
 *
 * Read one PR seal record, or null when none exists.
 *
 * @returns {Promise<object|null>}
 */
export async function getPrSeal(workspaceUuid, repositoryUuid, pullRequestId) {
  const key = prSealKey(workspaceUuid, repositoryUuid, pullRequestId);
  const value = await kvsGet(key);
  return value && typeof value === 'object' && !Array.isArray(value) ? value : null;
}

/**
 * savePrSeal(record)
 *
 * Persist a PR seal record and keep the per-repository index in step.
 * The index is updated BEFORE the record write is relied upon: a record
 * without an index entry is invisible to the push handler, and a missing
 * index entry is recoverable (the record re-adds itself on the next event),
 * while the reverse would silently drop coverage.
 *
 * @param {object} record - must carry workspaceUuid, repositoryUuid, pullRequestId
 * @returns {Promise<void>}
 */
export async function savePrSeal(record) {
  const key = prSealKey(record.workspaceUuid, record.repositoryUuid, record.pullRequestId);
  const indexKey = prSealIndexKey(record.workspaceUuid, record.repositoryUuid);

  const index = await kvsGet(indexKey);
  const ids = Array.isArray(index) ? index : [];
  if (!ids.includes(record.pullRequestId)) {
    // Newest-first, capped: the oldest ids age out of the INDEX, not of storage.
    await kvsSet(indexKey, [record.pullRequestId, ...ids].slice(0, MAX_PR_SEAL_INDEX));
  }

  await kvsSet(key, record);
}

/**
 * listRepoPrSeals(workspaceUuid, repositoryUuid)
 *
 * Every PR seal record indexed for a repository, in index order. Dead
 * index entries (record deleted) are skipped; unreadable ones are skipped
 * too — the push handler treats an unreadable seal as "not observed",
 * which is the honest state: it cannot void what it cannot read.
 *
 * @returns {Promise<object[]>}
 */
export async function listRepoPrSeals(workspaceUuid, repositoryUuid) {
  const index = await kvsGet(prSealIndexKey(workspaceUuid, repositoryUuid));
  const ids = Array.isArray(index) ? index : [];
  const records = await Promise.all(ids.map((id) => getPrSeal(workspaceUuid, repositoryUuid, id)));
  return records.filter((record) => record !== null);
}
