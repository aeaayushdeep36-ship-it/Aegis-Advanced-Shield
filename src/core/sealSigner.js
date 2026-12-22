/**
 * sealSigner.js — Aegis Shield Ed25519 Seal Signing (C3)
 *
 * WHAT THIS MODULE IS
 * -------------------
 * Every seal written from now on is a SIGNED record (sealVersion 2): an
 * Ed25519 signature over the seal's immutable attestation fields, produced
 * by a key held in a KVS keyring. This module owns the signing SEMANTICS —
 * keyring lifecycle, payload construction, signing and verification.
 * storage.js owns the seal bytes and calls into here at the single seal
 * write path (saveSeal).
 *
 * WHAT THE SIGNATURE COVERS
 * -------------------------
 * The signature is taken over the canonical JSON of:
 *
 *   { issueKey, sealedHash, sealedAt, seq, sealedBy,
 *     hashAlgorithm, snapshotHash, evidenceHash }
 *
 *   - sealedHash    — the caller's attested snapshot digest
 *   - snapshotHash  — re-computed here from the snapshot actually stored,
 *                     binding the signature to the stored snapshot object
 *   - evidenceHash  — digest of the immutable-at-write evidence bundle
 *                     (contributors, SoD verdict/evidence, reseal history,
 *                     quorum evidence, demo flag, linked page set)
 *   - seq           — the seal's chain position (stable across re-seals
 *                     and re-links; prevHash is deliberately NOT signed
 *                     because a re-seal cascade legitimately rewrites
 *                     successors' prevHash — the CHAIN covers linkage,
 *                     the signature covers content and identity)
 *
 * Mutable-by-design fields (status, statusHistory, tamperEvents,
 * lastCheckedAt) are NOT covered: the tamper watcher and status
 * transitions legitimately append to them, and covering them would make
 * every legitimate update look like tampering. That limitation is stated
 * rather than hidden — same disclosure as the chain's status exclusion.
 *
 * WHY THE CHAIN ALSO COVERS THE SIGNATURE (chain v2)
 * ---------------------------------------------------
 * computeChainHashV2 additionally folds in sealedBy and the signature
 * value. Consequence: stripping the signature from a v2 record — or
 * downgrading the record to look like a v1 seal — changes what the chain
 * formula recomputes to, so the stored chain hash no longer matches and
 * verifyChain reports the record as modified after it was written. The
 * two mechanisms cover each other's blind spots:
 *   - chain alone: a party who recomputes the chain consistently after
 *     editing a record defeats it;
 *   - signature alone: does not notice reordering or deletion of whole
 *     records;
 *   - together: record alteration AND register-level manipulation are
 *     both detected, and a downgrade is detected by BOTH.
 *
 * THE HONEST CAVEAT — ASSURANCE THEATER, BOUNDARIES UNCHANGED
 * ------------------------------------------------------------
 * The signing private key lives in the SAME KVS trust domain as the seal
 * records it protects. A party with unrestricted KVS write access can
 * read the keyring and re-sign anything they alter. The signature is
 * therefore DEFENCE IN DEPTH — it raises the bar from "edit a record" to
 * "edit a record AND know to use the keyring AND keep the chain
 * consistent" — it is NOT a new security boundary and must never be
 * presented to auditors as one. What it genuinely buys: detection of
 * record edits made WITHOUT keyring awareness (the common case),
 * non-repudiation narrative for the attesting actor, and algorithm
 * agility for the evidence digests.
 *
 * KEYRING LIFECYCLE
 * -----------------
 * KVS record `signing-keyring`:
 *   { activeKeyId, keys: [{ keyId, algorithm, publicKey, privateKey,
 *                           keyVersion, createdAt, retiredAt }] }
 * Keys are generated lazily on first seal. Rotation retires the active
 * key (retiredAt) and keeps its FULL entry — retired keys must remain
 * verifiable forever, or old seals would rot into unverifiable.
 *
 * Private key material NEVER leaves the backend: no resolver, trigger,
 * validator or agent surface may return it. getPublicKeyStatus() exists
 * for the UI and returns public material only.
 */

import {
  generateKeyPairSync,
  randomUUID,
  sign as cryptoSign,
  verify as cryptoVerify,
  createPrivateKey,
  createPublicKey
} from 'crypto';
import { kvs as storage } from '@forge/kvs';
import {
  computeHash,
  canonicalStringify,
  isHashAlgorithm,
  HASH_ALGORITHMS,
  DEFAULT_HASH_ALGORITHM
} from './hasher.js';

/** The signature algorithm. Ed25519: deterministic, fast, no parameter negotiation. */
export const SIGNATURE_ALGORITHM = 'ed25519';

/** The seal record version this module writes. */
export const SEAL_VERSION = 2;

/** KVS key of the signing keyring. */
export const SIGNING_KEYRING_KEY = 'signing-keyring';

// ---------------------------------------------------------------------------
// Keyring bytes (this module owns them; storage.js owns the seal bytes)
// ---------------------------------------------------------------------------

async function kvsGet(key) {
  try {
    return await storage.get(key);
  } catch (err) {
    throw new Error(`KVS read failed for "${key}": ${err?.message || err}`);
  }
}

async function kvsSet(key, value) {
  try {
    await storage.set(key, value);
  } catch (err) {
    throw new Error(`KVS write failed for "${key}": ${err?.message || err}`);
  }
}

/**
 * isKeyringRecord(value) — structural check of a stored keyring.
 *
 * A record that exists but does not have this shape is CORRUPT: the app
 * cannot attest with it and cannot verify against it. It is never
 * silently replaced — replacing it would orphan every seal signed under
 * the lost keys.
 */
function isKeyringRecord(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  if (typeof value.activeKeyId !== 'string' || !value.activeKeyId) return false;
  if (!Array.isArray(value.keys) || value.keys.length === 0) return false;
  return value.keys.every(k =>
    k && typeof k === 'object'
    && typeof k.keyId === 'string' && k.keyId
    && typeof k.publicKey === 'string' && k.publicKey
    && typeof k.privateKey === 'string' && k.privateKey
    && k.algorithm === SIGNATURE_ALGORITHM
  );
}

/**
 * loadKeyring({ createIfMissing }) — read the keyring, optionally
 * generating it on first use.
 *
 * @param {object} [options]
 * @param {boolean} [options.createIfMissing] - true on the signing path
 *        (generate lazily); false on verification (never create keys
 *        while answering a question)
 * @returns {Promise<object|null>} the keyring record, or null when it is
 *          absent and createIfMissing is false
 * @throws {Error} when the record is present but CORRUPT, or when the KVS
 *         read fails — callers fail closed
 */
export async function loadKeyring({ createIfMissing = false } = {}) {
  const raw = await kvsGet(SIGNING_KEYRING_KEY);

  if (raw === undefined || raw === null) {
    if (!createIfMissing) return null;
    const generated = generateKeyEntry(1);
    const keyring = { activeKeyId: generated.keyId, keys: [generated] };
    await kvsSet(SIGNING_KEYRING_KEY, keyring);
    return keyring;
  }

  if (!isKeyringRecord(raw)) {
    throw new Error(
      `The signing keyring record "${SIGNING_KEYRING_KEY}" is corrupt. Aegis Shield will not ` +
      'replace it silently — seals signed under the existing keys must stay verifiable. ' +
      'An administrator must repair or remove the record.'
    );
  }

  const active = raw.keys.find(k => k.keyId === raw.activeKeyId);
  if (!active) {
    throw new Error(
      `The signing keyring references active key "${raw.activeKeyId}" which is not present in the keyring.`
    );
  }

  return raw;
}

/**
 * generateKeyEntry(keyVersion) — produce a fresh Ed25519 key entry with
 * keys exported as base64 DER (SPKI public / PKCS#8 private).
 */
function generateKeyEntry(keyVersion) {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  return {
    keyId: `ed25519-${randomUUID()}`,
    algorithm: SIGNATURE_ALGORITHM,
    publicKey: publicKey.export({ type: 'spki', format: 'der' }).toString('base64'),
    privateKey: privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64'),
    keyVersion,
    createdAt: new Date().toISOString(),
    retiredAt: null
  };
}

/**
 * ensureActiveSigningKey() — the signing path's key source.
 *
 * @returns {Promise<{keyId: string, privateKey: string, keyVersion: number}>}
 * @throws {Error} on a corrupt keyring or KVS failure — saveSeal fails
 *         closed rather than writing an unsigned seal
 */
export async function ensureActiveSigningKey() {
  const keyring = await loadKeyring({ createIfMissing: true });
  const active = keyring.keys.find(k => k.keyId === keyring.activeKeyId);
  return {
    keyId: active.keyId,
    privateKey: active.privateKey,
    keyVersion: active.keyVersion
  };
}

/**
 * rotateSigningKey() — retire the active key and activate a fresh one.
 *
 * Retired keys are KEPT (public AND private): every seal signed under
 * them must remain verifiable forever, and the private material stays
 * available for the rare deliberate re-sign under the original key.
 * Rotation never invalidates an existing seal.
 *
 * @returns {Promise<{activeKeyId: string, retiredKeyIds: string[], keyCount: number}>}
 */
export async function rotateSigningKey() {
  const keyring = await loadKeyring({ createIfMissing: true });

  const now = new Date().toISOString();
  const keys = keyring.keys.map(k =>
    k.keyId === keyring.activeKeyId && !k.retiredAt ? { ...k, retiredAt: now } : k
  );
  const maxVersion = keys.reduce((max, k) => (Number.isInteger(k.keyVersion) && k.keyVersion > max ? k.keyVersion : max), 0);
  const fresh = generateKeyEntry(maxVersion + 1);
  keys.push(fresh);

  const next = { activeKeyId: fresh.keyId, keys };
  await kvsSet(SIGNING_KEYRING_KEY, next);

  return {
    activeKeyId: fresh.keyId,
    retiredKeyIds: keyring.keys.filter(k => k.keyId !== fresh.keyId).map(k => k.keyId),
    keyCount: keys.length
  };
}

/**
 * getPublicKeyStatus() — the UI/audit view of the keyring.
 *
 * PUBLIC MATERIAL ONLY. Private key bytes must never appear in any
 * response; this function is the single sanctioned reader for surfaces.
 *
 * @returns {Promise<object>} { status, activeKeyId, keyCount, keys: [...] }
 */
export async function getPublicKeyStatus() {
  try {
    const keyring = await loadKeyring({ createIfMissing: false });
    if (!keyring) {
      return {
        status: 'NO_KEYRING',
        activeKeyId: null,
        keyCount: 0,
        keys: [],
        note: 'No signing key exists yet. One is generated lazily at the first seal; seals written before that are v1 (unsigned) and verify as UNSIGNED.'
      };
    }
    return {
      status: 'OK',
      activeKeyId: keyring.activeKeyId,
      keyCount: keyring.keys.length,
      keys: keyring.keys.map(k => ({
        keyId: k.keyId,
        algorithm: k.algorithm,
        keyVersion: k.keyVersion,
        createdAt: k.createdAt,
        retiredAt: k.retiredAt || null,
        publicKey: k.publicKey,
        active: k.keyId === keyring.activeKeyId
      }))
    };
  } catch (err) {
    return {
      status: 'CORRUPT',
      activeKeyId: null,
      keyCount: 0,
      keys: [],
      error: err?.message || 'unknown error'
    };
  }
}

// ---------------------------------------------------------------------------
// Payload construction + signing
// ---------------------------------------------------------------------------

/** textOf — normalise a possibly-missing scalar into a stable string|null. */
function textOf(value) {
  if (value === undefined || value === null) return null;
  return String(value);
}

/**
 * buildSignaturePayload(fields) — the canonical JSON string that is
 * signed.
 *
 * Every field is normalised to string|null FIRST, so a missing field and
 * an empty field cannot produce two different byte strings for the same
 * logical record, and the payload is deterministic across the sealing and
 * verification paths (which may hold undefined vs null for the same
 * absent field after a KVS round-trip).
 *
 * @param {object} fields
 * @returns {string} canonical JSON text (UTF-8)
 */
export function buildSignaturePayload(fields) {
  const payload = {
    evidenceHash: textOf(fields.evidenceHash),
    hashAlgorithm: textOf(fields.hashAlgorithm),
    issueKey: textOf(fields.issueKey),
    sealedAt: textOf(fields.sealedAt),
    sealedBy: textOf(fields.sealedBy),
    sealedHash: textOf(fields.sealedHash),
    seq: Number.isFinite(fields.seq) ? String(fields.seq) : null,
    snapshotHash: textOf(fields.snapshotHash)
  };
  // Canonical JSON: keys sorted, no insignificant whitespace. The key
  // order below is already alphabetical; canonicalStringify enforces it
  // rather than trusting insertion order.
  return canonicalStringify(payload);
}

/**
 * signPayload(payloadString, privateKeyBase64) — Ed25519 sign.
 *
 * @param {string} payloadString - canonical JSON text
 * @param {string} privateKeyBase64 - PKCS#8 DER, base64
 * @returns {string} base64 signature
 */
export function signPayload(payloadString, privateKeyBase64) {
  const privateKey = createPrivateKey({
    key: Buffer.from(privateKeyBase64, 'base64'),
    format: 'der',
    type: 'pkcs8'
  });
  const signature = cryptoSign(null, Buffer.from(payloadString, 'utf8'), privateKey);
  return signature.toString('base64');
}

/**
 * computeEvidenceHash(sealData, algorithm) — digest of the evidence
 * bundle that is immutable AT WRITE TIME.
 *
 * Deliberately excludes the mutable-by-design fields (status,
 * statusHistory, tamperEvents, lastCheckedAt): the watcher and status
 * transitions append to those legitimately, and signing them would make
 * every legitimate update look like tampering.
 *
 * @param {object} sealData - the record (or sealData-as-being-written)
 * @param {string} algorithm - allow-listed hash algorithm
 * @returns {string} hex digest
 */
export function computeEvidenceHash(sealData, algorithm = DEFAULT_HASH_ALGORITHM) {
  return computeHash({
    contributors: Array.isArray(sealData.contributors) ? sealData.contributors : [],
    isDemo: sealData.isDemo === true,
    linkedPageIds: Array.isArray(sealData.linkedPageIds) ? sealData.linkedPageIds : [],
    quorum: sealData.quorum ?? null,
    resealHistory: sealData.resealHistory ?? null,
    sodEvidence: sealData.sodEvidence ?? null,
    sodVerdict: sealData.sodVerdict ?? null
  }, algorithm);
}

/**
 * signSealRecord({ issueKey, sealData, sealedAt, seq }) — the full
 * signing pass used by saveSeal.
 *
 * Returns the v2 additions for the seal record. Throws (fail closed) on a
 * corrupt keyring, KVS failure or an unlisted hash algorithm: a seal is
 * never written unsigned when v2 is the standard.
 *
 * @returns {Promise<{
 *   sealVersion: 2,
 *   hashAlgorithm: string,
 *   snapshotHash: string,
 *   evidenceHash: string,
 *   signature: { algorithm: 'ed25519', keyId: string, value: string }
 * }>}
 */
export async function signSealRecord({ issueKey, sealData, sealedAt, seq }) {
  const hashAlgorithm = sealData.hashAlgorithm || DEFAULT_HASH_ALGORITHM;
  if (!isHashAlgorithm(hashAlgorithm)) {
    throw new Error(
      `saveSeal(${issueKey}) refused: hashAlgorithm "${String(hashAlgorithm)}" is not on the allow-list ` +
      `(${HASH_ALGORITHMS.join(', ')}).`
    );
  }

  const snapshotHash = computeHash(sealData.snapshot, hashAlgorithm);
  const evidenceHash = computeEvidenceHash(sealData, hashAlgorithm);

  const signingKey = await ensureActiveSigningKey();
  const payload = buildSignaturePayload({
    issueKey,
    sealedHash: sealData.sealedHash,
    sealedAt,
    seq,
    sealedBy: sealData.sealedBy,
    hashAlgorithm,
    snapshotHash,
    evidenceHash
  });
  const value = signPayload(payload, signingKey.privateKey);

  return {
    sealVersion: SEAL_VERSION,
    hashAlgorithm,
    snapshotHash,
    evidenceHash,
    signature: {
      algorithm: SIGNATURE_ALGORITHM,
      keyId: signingKey.keyId,
      value
    }
  };
}

// ---------------------------------------------------------------------------
// Verification
// ---------------------------------------------------------------------------

/**
 * verifySealSignature(seal) — the record-integrity verdict for one seal.
 *
 * Four states, all disclosed:
 *
 *   VALID        — the signature matches the stored record, the stored
 *                  snapshot re-hashes to the sealed snapshotHash and the
 *                  stored evidence re-hashes to the sealed evidenceHash.
 *   INVALID      — POSITIVE evidence of record alteration: a signed
 *                  field, the snapshot object or the evidence bundle no
 *                  longer matches what was signed. This is a record-level
 *                  tamper signal, distinct from issue-content drift.
 *   UNSIGNED     — a v1 seal: no signature was ever applied. Not a
 *                  failure; the seal predates the signing feature.
 *   UNVERIFIABLE — the check could not be completed (keyring unreadable
 *                  or corrupt, signing key absent, algorithm unknown).
 *                  An availability/coverage gap — NOT a clean result and
 *                  NOT an accusation.
 *
 * @param {object|null} seal - the stored seal record
 * @returns {Promise<{status: 'VALID'|'INVALID'|'UNSIGNED'|'UNVERIFIABLE', keyId: string|null, reason: string|null}>}
 */
export async function verifySealSignature(seal) {
  if (!seal || typeof seal !== 'object') {
    return { status: 'UNSIGNED', keyId: null, reason: 'no seal record' };
  }

  const isV2 = seal.sealVersion === SEAL_VERSION;
  const sig = seal.signature;
  const hasSignature = Boolean(sig && typeof sig === 'object' && typeof sig.value === 'string' && sig.value);

  if (!isV2 && !hasSignature) {
    return {
      status: 'UNSIGNED',
      keyId: null,
      reason: 'seal predates the signing feature (v1) — no signature was ever applied'
    };
  }
  if (isV2 && !hasSignature) {
    return {
      status: 'INVALID',
      keyId: null,
      reason: 'a v2 seal record carries no signature — the record is not as it was written (signature stripped?)'
    };
  }
  if (!isV2 && hasSignature) {
    return {
      status: 'INVALID',
      keyId: sig.keyId || null,
      reason: 'seal record carries a signature but no v2 version marker — malformed record'
    };
  }

  const algorithm = seal.hashAlgorithm;
  if (!isHashAlgorithm(algorithm)) {
    return {
      status: 'UNVERIFIABLE',
      keyId: sig.keyId || null,
      reason: `the seal's recorded hash algorithm "${String(algorithm)}" is not on the allow-list — the digest cannot be recomputed`
    };
  }

  // 1. The stored snapshot must still hash to the sealed snapshotHash.
  //    This binds the signature to the snapshot OBJECT, not just to the
  //    scalar fields: editing the snapshot without re-signing is caught
  //    here even though every signed scalar still matches.
  let recomputedSnapshotHash;
  try {
    recomputedSnapshotHash = computeHash(seal.snapshot, algorithm);
  } catch (err) {
    return { status: 'UNVERIFIABLE', keyId: sig.keyId || null, reason: `the stored snapshot could not be re-hashed: ${err?.message}` };
  }
  if (recomputedSnapshotHash !== seal.snapshotHash) {
    return {
      status: 'INVALID',
      keyId: sig.keyId || null,
      reason: 'the stored snapshot no longer hashes to the sealed snapshotHash — the snapshot was altered after sealing'
    };
  }

  // 2. The stored evidence bundle must still hash to the sealed
  //    evidenceHash (same binding argument for the evidence fields).
  let recomputedEvidenceHash;
  try {
    recomputedEvidenceHash = computeEvidenceHash(seal, algorithm);
  } catch (err) {
    return { status: 'UNVERIFIABLE', keyId: sig.keyId || null, reason: `the stored evidence could not be re-hashed: ${err?.message}` };
  }
  if (recomputedEvidenceHash !== seal.evidenceHash) {
    return {
      status: 'INVALID',
      keyId: sig.keyId || null,
      reason: 'the stored evidence bundle no longer hashes to the sealed evidenceHash — evidence was altered after sealing'
    };
  }

  // 3. The signature itself, over the stored field values.
  let keyring;
  try {
    keyring = await loadKeyring({ createIfMissing: false });
  } catch (err) {
    return {
      status: 'UNVERIFIABLE',
      keyId: sig.keyId || null,
      reason: `the signing keyring could not be read: ${err?.message}`
    };
  }
  if (!keyring) {
    return {
      status: 'UNVERIFIABLE',
      keyId: sig.keyId || null,
      reason: 'a signed seal exists but the signing keyring is absent — the signing key was removed'
    };
  }

  const keyEntry = keyring.keys.find(k => k.keyId === sig.keyId);
  if (!keyEntry) {
    return {
      status: 'UNVERIFIABLE',
      keyId: sig.keyId || null,
      reason: `signing key "${String(sig.keyId)}" is not in the keyring — the key was removed, so the signature cannot be checked`
    };
  }

  const payload = buildSignaturePayload({
    issueKey: seal.issueKey,
    sealedHash: seal.sealedHash,
    sealedAt: seal.sealedAt,
    seq: seal.chain?.seq,
    sealedBy: seal.sealedBy,
    hashAlgorithm: algorithm,
    snapshotHash: seal.snapshotHash,
    evidenceHash: seal.evidenceHash
  });

  let valid = false;
  try {
    const publicKey = createPublicKey({
      key: Buffer.from(keyEntry.publicKey, 'base64'),
      format: 'der',
      type: 'spki'
    });
    valid = cryptoVerify(null, Buffer.from(payload, 'utf8'), publicKey, Buffer.from(sig.value, 'base64'));
  } catch (err) {
    return {
      status: 'UNVERIFIABLE',
      keyId: sig.keyId || null,
      reason: `the signature could not be checked against key "${String(sig.keyId)}": ${err?.message}`
    };
  }

  return valid
    ? { status: 'VALID', keyId: sig.keyId, reason: null }
    : {
        status: 'INVALID',
        keyId: sig.keyId || null,
        reason: 'the signature does not match the stored record fields — a signed field was altered after sealing'
      };
}