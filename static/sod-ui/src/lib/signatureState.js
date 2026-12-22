/**
 * signatureState.js — Maps the backend seal-signature verdict (C3) onto
 * UI copy and tone.
 *
 * Pure and browser-free for the same reason as complianceState.js: the
 * four verdicts must never be re-worded per component, and the mapping
 * must be unit-testable without a bundler.
 *
 * THE FOUR STATES ARE NOT INTERCHANGEABLE:
 *
 *   VALID        — the record verifies against its Ed25519 signature.
 *   INVALID      — POSITIVE evidence the seal RECORD was altered after
 *                  sealing. Distinct from issue-content drift: this is
 *                  about the stored compliance record itself.
 *   UNSIGNED     — a v1 seal that predates the signing feature. Not a
 *                  failure; the seal simply carries no signature.
 *   UNVERIFIABLE — the check could not be completed (keyring unreadable,
 *                  key removed, algorithm unknown). A coverage GAP: never
 *                  rendered as clean, never rendered as an accusation.
 *
 * The trust-domain caveat travels with VALID: the signing key lives in
 * the same storage trust domain as the records, so a valid signature is
 * defence in depth, not a new security boundary.
 */

/** Tone → class names, kept literal so Tailwind can see them. */
export const SIGNATURE_TONES = {
  emerald: 'bg-emerald-50 text-emerald-800 border-emerald-300',
  rose: 'bg-rose-50 text-rose-800 border-rose-300',
  amber: 'bg-amber-50 text-amber-900 border-amber-300',
  slate: 'bg-slate-100 text-slate-700 border-slate-300',
  indigo: 'bg-indigo-50 text-indigo-800 border-indigo-300'
};

/**
 * SIGNATURE_STATUS_META — canonical label + tone + one-line disclosure
 * for each verdict. UNKNOWN is the fallback for statuses a future backend
 * may add: an unrecognised verdict is disclosed as such, never guessed.
 */
export const SIGNATURE_STATUS_META = {
  VALID: {
    label: 'SIGNED RECORD VERIFIED',
    shortLabel: 'SIGNED',
    tone: 'emerald',
    detail: 'The seal record verifies against its Ed25519 signature. The signing key lives in the same storage trust domain as the records, so this is defence in depth — not a new security boundary.'
  },
  INVALID: {
    label: 'RECORD SIGNATURE INVALID',
    shortLabel: 'RECORD ALTERED',
    tone: 'rose',
    detail: 'A field covered by the seal signature (identity, evidence digests, algorithm, timestamp, actor, chain position) no longer matches what was signed. This is a RECORD-level tamper signal — the stored compliance record was altered, distinct from issue-content drift.'
  },
  UNSIGNED: {
    label: 'PRE-SIGNATURE RECORD (v1)',
    shortLabel: 'v1 · UNSIGNED',
    tone: 'slate',
    detail: 'This seal was written before the signing feature existed and carries no signature. That is disclosed, not a failure: the hash chain still covers its content and position.'
  },
  UNVERIFIABLE: {
    label: 'SIGNATURE UNVERIFIABLE',
    shortLabel: 'UNVERIFIABLE',
    tone: 'indigo',
    detail: 'The signature could not be checked — the keyring is unreadable or the signing key was removed. This is a verification gap, NOT a clean result and NOT an accusation. An administrator must repair the keyring.'
  },
  UNKNOWN: {
    label: 'SIGNATURE STATUS UNKNOWN',
    shortLabel: 'UNKNOWN',
    tone: 'slate',
    detail: 'The backend returned a signature status this UI does not recognise. No verdict is implied.'
  }
};

/**
 * getSignatureMeta(signature)
 *
 * Normalises the resolver's `signature` field ({status, keyId, reason}
 * or null) into badge metadata. A null/absent field maps to UNKNOWN —
 * the UI must never render a missing verdict as a passing one.
 *
 * @param {object|null|undefined} signature
 * @returns {{ label: string, tone: string, detail: string, status: string }}
 */
export function getSignatureMeta(signature) {
  const raw = signature?.status ? String(signature.status).toUpperCase() : 'UNKNOWN';
  const meta = SIGNATURE_STATUS_META[raw];
  // An unrecognised backend status is normalised to UNKNOWN: the UI must
  // never invent a verdict for it, and the meta object must not carry a
  // status the rest of the app does not know how to render.
  return { ...(meta || SIGNATURE_STATUS_META.UNKNOWN), status: meta ? raw : 'UNKNOWN' };
}

/**
 * formatSignatureKey(keyId) — short, readable form of a signing key id
 * for display. Full ids are long UUIDs; the panel shows the prefix and
 * the full value is available on hover (title attribute).
 *
 * @param {string|null|undefined} keyId
 * @returns {string}
 */
export function formatSignatureKey(keyId) {
  if (typeof keyId !== 'string' || keyId.length === 0) return '';
  // Key ids look like "ed25519-<uuid>". Keep the algorithm prefix and
  // the first UUID segment; the rest is noise on a 320px sidebar.
  const match = keyId.match(/^(ed25519-[0-9a-f]{8})/i);
  return match ? `${match[1]}…` : keyId.slice(0, 16);
}