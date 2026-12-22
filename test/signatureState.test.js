import test from 'node:test';
import assert from 'node:assert/strict';
import {
  getSignatureMeta,
  formatSignatureKey,
  SIGNATURE_STATUS_META,
  SIGNATURE_TONES
} from '../static/sod-ui/src/lib/signatureState.js';

/**
 * The seal-signature verdict mapping (C3) must keep the panel honest:
 *
 *   - INVALID is a RECORD-level tamper signal, never softened into a warning
 *   - UNVERIFIABLE is a gap, never rendered as clean
 *   - UNSIGNED is disclosed as the legacy v1 state, never as a failure
 *   - an absent or unknown verdict is never rendered as a pass
 */

// ---------------------------------------------------------------------------
// getSignatureMeta
// ---------------------------------------------------------------------------

test('a VALID signature maps to the emerald verified tone with the trust caveat', () => {
  const meta = getSignatureMeta({ status: 'VALID', keyId: 'ed25519-abc', reason: null });
  assert.equal(meta.label, SIGNATURE_STATUS_META.VALID.label);
  assert.equal(meta.tone, 'emerald');
  assert.match(meta.detail, /defence in depth/i);
  assert.match(meta.detail, /not a new security boundary/i);
});

test('an INVALID signature maps to the rose tamper tone and says RECORD-level', () => {
  const meta = getSignatureMeta({ status: 'INVALID', keyId: 'ed25519-abc', reason: 'altered' });
  assert.equal(meta.tone, 'rose');
  assert.match(meta.detail, /RECORD-level tamper signal/i);
  assert.match(meta.detail, /distinct from issue-content drift/i);
});

test('an UNSIGNED seal maps to the neutral slate tone — disclosed, not failed', () => {
  const meta = getSignatureMeta({ status: 'UNSIGNED', keyId: null, reason: 'v1' });
  assert.equal(meta.tone, 'slate');
  assert.match(meta.detail, /before the signing feature existed/i);
  assert.match(meta.detail, /not a failure/i);
});

test('an UNVERIFIABLE signature maps to the indigo gap tone — never clean, never an accusation', () => {
  const meta = getSignatureMeta({ status: 'UNVERIFIABLE', keyId: null, reason: 'keyring gone' });
  assert.equal(meta.tone, 'indigo');
  assert.match(meta.detail, /verification gap/i);
  assert.match(meta.detail, /NOT a clean result/i);
  assert.match(meta.detail, /NOT an accusation/i);
});

test('a missing or unrecognised verdict maps to UNKNOWN — never to a pass', () => {
  for (const input of [null, undefined, {}, { status: null }, { status: 'SOMETHING_NEW' }]) {
    const meta = getSignatureMeta(input);
    assert.equal(meta.status, 'UNKNOWN');
    assert.equal(meta.label, SIGNATURE_STATUS_META.UNKNOWN.label);
    assert.equal(meta.tone, 'slate');
  }
});

test('status casing is normalised — backend values are matched case-insensitively', () => {
  assert.equal(getSignatureMeta({ status: 'valid' }).status, 'VALID');
  assert.equal(getSignatureMeta({ status: 'Invalid' }).tone, 'rose');
});

// ---------------------------------------------------------------------------
// Tones and labels
// ---------------------------------------------------------------------------

test('every declared status has a short label, a tone that exists, and detail copy', () => {
  for (const [status, meta] of Object.entries(SIGNATURE_STATUS_META)) {
    assert.ok(meta.shortLabel, `${status} lacks a shortLabel`);
    assert.ok(SIGNATURE_TONES[meta.tone], `${status} references an unknown tone ${meta.tone}`);
    assert.ok(meta.detail && meta.detail.length > 20, `${status} lacks disclosure detail`);
  }
});

// ---------------------------------------------------------------------------
// formatSignatureKey
// ---------------------------------------------------------------------------

test('a full key id is shortened to its algorithm prefix and first UUID segment', () => {
  const keyId = 'ed25519-3f2b8c1a-9d4e-4f6a-8b2c-1d5e6f7a8b9c';
  assert.equal(formatSignatureKey(keyId), 'ed25519-3f2b8c1a…');
});

test('a non-conforming id degrades to a plain prefix, and empty input to an empty string', () => {
  // No ed25519-<8 hex> shape → the first 16 characters, verbatim.
  assert.equal(formatSignatureKey('some-other-key-format-here'), 'some-other-key-f');
  assert.equal(formatSignatureKey(null), '');
  assert.equal(formatSignatureKey(undefined), '');
  assert.equal(formatSignatureKey(''), '');
});