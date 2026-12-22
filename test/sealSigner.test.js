import test from 'node:test';
import assert from 'node:assert/strict';
import {
  SIGNATURE_ALGORITHM,
  SEAL_VERSION,
  SIGNING_KEYRING_KEY,
  loadKeyring,
  ensureActiveSigningKey,
  rotateSigningKey,
  getPublicKeyStatus,
  buildSignaturePayload,
  signPayload,
  computeEvidenceHash,
  signSealRecord,
  verifySealSignature
} from '../src/core/sealSigner.js';
import { computeHash, isHashAlgorithm, HASH_ALGORITHMS, DEFAULT_HASH_ALGORITHM } from '../src/core/hasher.js';
import { saveSeal, listAllSeals, computeChainHash, computeChainHashV2, CHAIN_GENESIS, addToAuditIndex } from '../src/core/storage.js';
import { evaluateTamper } from '../src/core/sodEngine.js';
import { uiResolverHandler } from '../src/resolvers/uiResolver.js';
import { __reset as resetApi, __on as onApi, __response as response } from './helpers/forge-api.mjs';
import { __reset as resetKvs, __store as kvsStore, __failKey } from './helpers/forge-kvs.mjs';
import { makeIssue, makePage, makeComment, makeRemoteLink, withLinkedPages } from './helpers/fixtures.mjs';
import { callResolver } from './helpers/forge-resolver.mjs';

/**
 * C3 — Ed25519 seal signing, hash agility and chain v2.
 *
 * Pins: the hash allow-list, the keyring lifecycle (lazy generation,
 * rotation keeps retired keys), the signature verdicts (VALID / INVALID /
 * UNSIGNED / UNVERIFIABLE), the chain-v2 bindings (sealedBy + signature
 * value), the downgrade detection, and the evaluateTamper integration.
 */

// ---------------------------------------------------------------------------
// Shared environment (same healthy baseline as sodEngine.test.js)
// ---------------------------------------------------------------------------

function setupHappyPath(overrides = {}) {
  resetApi();
  resetKvs();

  const issue = overrides.issue || makeIssue();
  const comments = overrides.comments || [makeComment('acct-commenter', 'Cody Commenter')];
  const remoteLinks = overrides.remoteLinks || [
    makeRemoteLink('https://acme.atlassian.net/wiki/spaces/SPACE/pages/101', 'Runbook'),
    makeRemoteLink('https://github.com/acme/pay/pull/42', 'PR #42')
  ];
  const pages = overrides.pages || { '101': makePage({ id: '101', title: 'Runbook', version: 3 }) };
  const pageHistory = overrides.pageHistory || { '101': ['acct-spec-editor'] };

  onApi('/rest/api/3/issue/PAY-42/comment', () => response({ json: { comments } }));
  onApi('/rest/api/3/issue/PAY-42/remotelink', () => response({ json: remoteLinks }));
  onApi('/rest/api/3/issue/PAY-42', () => response({ json: issue }));
  onApi('/wiki/api/v2/pages/', ({ url }) => {
    const id = url.match(/pages\/(\d+)/)?.[1];
    const page = pages[id];
    return page ? response({ json: page }) : response({ status: 404, text: 'not found' });
  });
  onApi('/wiki/rest/api/content/', ({ url }) => {
    const id = url.match(/content\/(\d+)/)?.[1];
    return response({ json: { createdBy: { accountId: 'acct-page-creator' }, results: [{ contributors: { publishers: { users: (pageHistory[id] || []).map(a => ({ accountId: a })) } } }] } });
  });
  onApi('aegis_getCrossProductContext', () => response({ json: { data: { devOps: { issueWorkspaceAssociations: { nodes: [] } } } } }));
  onApi('aegis_getIssueTeams', () => response({ json: { data: { jira: { issue: { assignee: { teams: { nodes: [] } } } } } } }));
  onApi('aegis_getTeamMembers', () => response({ json: { data: { team: { members: { nodes: [] } } } } }));
  onApi('/rest/api/3/user?', () => response({ json: { displayName: 'Resolved Name', avatarUrls: { '24x24': 'https://a/x.png' } } }));
  onApi('/rest/api/3/project/search', () => response({ json: { values: [{ key: 'PAY', id: '1', name: 'Payments' }] } }));
  onApi('/rest/api/3/user/assignable/search', () => response({ json: [] }));
  onApi('/rest/api/3/serverInfo', () => response({ json: { baseUrl: 'https://acme.atlassian.net' } }));

  return { issue, comments, remoteLinks, pages, pageHistory };
}

/** Seal an issue directly through saveSeal with a deterministic payload. */
function seal(issueKey, marker = 'a') {
  return saveSeal(issueKey, {
    sealedHash: marker.repeat(64),
    sealedAt: '2026-01-01T00:00:00.000Z',
    sealedBy: 'acct-approver',
    status: 'SEALED',
    snapshot: { issue: { key: issueKey, summary: `Release ${issueKey}` } },
    contributors: [],
    linkedPageIds: [],
    tamperEvents: []
  });
}

// ---------------------------------------------------------------------------
// Hash agility (hasher.js)
// ---------------------------------------------------------------------------

test('the allow-list holds sha256 and sha512, sha256 is the default', () => {
  assert.deepEqual(HASH_ALGORITHMS, ['sha256', 'sha512']);
  assert.equal(DEFAULT_HASH_ALGORITHM, 'sha256');
  assert.equal(isHashAlgorithm('sha256'), true);
  assert.equal(isHashAlgorithm('sha512'), true);
  assert.equal(isHashAlgorithm('md5'), false);
  assert.equal(isHashAlgorithm(undefined), false);
});

test('computeHash defaults to sha256 and honours an allow-listed algorithm', () => {
  const payload = { a: 1, b: [2, 3] };
  // The default must be byte-identical to the pre-agility behaviour.
  assert.equal(computeHash(payload), computeHash(payload, 'sha256'));
  assert.equal(computeHash(payload).length, 64);

  const sha512 = computeHash(payload, 'sha512');
  assert.equal(sha512.length, 128);
  assert.notEqual(sha512, computeHash(payload, 'sha256'));
});

test('an unlisted algorithm throws instead of silently digesting', () => {
  assert.throws(() => computeHash({ a: 1 }, 'md5'), /allow-list/);
  assert.throws(() => computeHash({ a: 1 }, 'SHA256'), /allow-list/, 'algorithm names are exact, not case-folded');
});

// ---------------------------------------------------------------------------
// Keyring lifecycle
// ---------------------------------------------------------------------------

test('the keyring is generated lazily and then stable across reads', async () => {
  resetKvs();
  const first = await loadKeyring({ createIfMissing: true });
  assert.equal(first.keys.length, 1);
  assert.equal(first.activeKeyId, first.keys[0].keyId);
  assert.equal(first.keys[0].algorithm, SIGNATURE_ALGORITHM);
  assert.ok(first.keys[0].publicKey && first.keys[0].privateKey);

  const second = await loadKeyring({ createIfMissing: true });
  assert.equal(second.activeKeyId, first.activeKeyId, 'the active key must not be regenerated on every read');
});

test('verification never creates keys — loadKeyring without createIfMissing returns null on an absent keyring', async () => {
  resetKvs();
  const keyring = await loadKeyring({ createIfMissing: false });
  assert.equal(keyring, null);
  assert.equal(kvsStore.get(SIGNING_KEYRING_KEY), undefined, 'nothing may be written on the verification path');
});

test('a corrupt keyring throws on the signing path and is never silently replaced', async () => {
  resetKvs();
  kvsStore.set(SIGNING_KEYRING_KEY, { activeKeyId: 'x', keys: 'not-a-list' });
  await assert.rejects(() => ensureActiveSigningKey(), /corrupt/i);
  // The corrupt record must still be there — replacing it would orphan
  // every seal signed under the lost keys.
  assert.ok(kvsStore.get(SIGNING_KEYRING_KEY));
});

test('a keyring whose activeKeyId is missing from keys is corrupt', async () => {
  resetKvs();
  await loadKeyring({ createIfMissing: true });
  const keyring = kvsStore.get(SIGNING_KEYRING_KEY);
  keyring.activeKeyId = 'ed25519-does-not-exist';
  kvsStore.set(SIGNING_KEYRING_KEY, keyring);
  await assert.rejects(() => ensureActiveSigningKey(), /not present in the keyring/);
});

test('rotation retires the active key, keeps it verifiable, and increments the version', async () => {
  resetKvs();
  const before = await loadKeyring({ createIfMissing: true });
  const result = await rotateSigningKey();

  assert.notEqual(result.activeKeyId, before.activeKeyId);
  assert.deepEqual(result.retiredKeyIds, [before.activeKeyId]);
  assert.equal(result.keyCount, 2);

  const keyring = kvsStore.get(SIGNING_KEYRING_KEY);
  assert.equal(keyring.activeKeyId, result.activeKeyId);
  const retired = keyring.keys.find(k => k.keyId === before.activeKeyId);
  assert.ok(retired.retiredAt, 'the retired key carries a retirement timestamp');
  assert.ok(retired.privateKey, 'the retired key material is retained for verification');
  const active = keyring.keys.find(k => k.keyId === result.activeKeyId);
  assert.equal(active.retiredAt, null);
  assert.equal(active.keyVersion, retired.keyVersion + 1);
});

test('getPublicKeyStatus reports NO_KEYRING before the first seal and NEVER exposes private material', async () => {
  resetKvs();
  const empty = await getPublicKeyStatus();
  assert.equal(empty.status, 'NO_KEYRING');

  await loadKeyring({ createIfMissing: true });
  const status = await getPublicKeyStatus();
  assert.equal(status.status, 'OK');
  assert.equal(status.keys.length, 1);
  assert.ok(status.keys[0].publicKey);
  assert.equal(status.keys[0].active, true);

  // The private key bytes must not appear anywhere in the surface response.
  const keyring = kvsStore.get(SIGNING_KEYRING_KEY);
  const serialized = JSON.stringify(status);
  assert.ok(!serialized.includes(keyring.keys[0].privateKey), 'private key material leaked into the status response');
});

test('getPublicKeyStatus discloses a corrupt keyring as CORRUPT, not as an error crash', async () => {
  resetKvs();
  kvsStore.set(SIGNING_KEYRING_KEY, 'garbage');
  const status = await getPublicKeyStatus();
  assert.equal(status.status, 'CORRUPT');
  assert.match(status.error, /corrupt/i);
});

// ---------------------------------------------------------------------------
// Signing + verification verdicts
// ---------------------------------------------------------------------------

test('saveSeal writes a v2 signed record that verifies VALID', async () => {
  resetKvs();
  await seal('PAY-42');

  const record = kvsStore.get('seal:PAY-42');
  assert.equal(record.sealVersion, SEAL_VERSION);
  assert.equal(record.hashAlgorithm, 'sha256');
  assert.equal(record.signature.algorithm, SIGNATURE_ALGORITHM);
  assert.ok(record.signature.keyId);
  assert.ok(record.signature.value);
  assert.ok(record.snapshotHash, 'the sealed snapshotHash is stored');
  assert.ok(record.evidenceHash, 'the sealed evidenceHash is stored');

  // The stored snapshotHash must be the digest of the stored snapshot.
  assert.equal(record.snapshotHash, computeHash(record.snapshot));

  const verdict = await verifySealSignature(record);
  assert.equal(verdict.status, 'VALID');
  assert.equal(verdict.keyId, record.signature.keyId);
  assert.equal(verdict.reason, null);
});

test('signSealRecord refuses an unlisted hash algorithm (fail closed)', async () => {
  resetKvs();
  await assert.rejects(
    () => signSealRecord({
      issueKey: 'PAY-42',
      sealData: { sealedHash: 'a'.repeat(64), sealedAt: '2026-01-01T00:00:00.000Z', sealedBy: 'acct-x', snapshot: {}, hashAlgorithm: 'md5' },
      seq: 1
    }),
    /allow-list/
  );
  assert.equal(kvsStore.get('seal:PAY-42'), undefined, 'nothing may be written when signing is refused');
});

test('a corrupt keyring blocks the seal write — no unsigned seal is ever produced', async () => {
  resetKvs();
  kvsStore.set(SIGNING_KEYRING_KEY, { activeKeyId: 'x', keys: [] });
  await assert.rejects(() => seal('PAY-42'), /corrupt/i);
  assert.equal(kvsStore.get('seal:PAY-42'), undefined);
});

test('a legacy v1 record (no version, no signature) is UNSIGNED, not a failure', async () => {
  resetKvs();
  const verdict = await verifySealSignature({
    issueKey: 'PAY-42',
    sealedHash: 'a'.repeat(64),
    sealedAt: '2026-01-01T00:00:00.000Z',
    sealedBy: 'acct-approver',
    snapshot: { issue: { key: 'PAY-42' } }
  });
  assert.equal(verdict.status, 'UNSIGNED');
  assert.match(verdict.reason, /predates the signing feature/);
});

test('a v2 record with the signature stripped is INVALID (stripping is not a downgrade to innocent)', async () => {
  resetKvs();
  await seal('PAY-42');
  const record = kvsStore.get('seal:PAY-42');
  delete record.signature;

  const verdict = await verifySealSignature(record);
  assert.equal(verdict.status, 'INVALID');
  assert.match(verdict.reason, /carries no signature/);
});

test('a record with a signature but no v2 marker is INVALID (malformed hybrid)', async () => {
  resetKvs();
  await seal('PAY-42');
  const record = kvsStore.get('seal:PAY-42');
  delete record.sealVersion;

  const verdict = await verifySealSignature(record);
  assert.equal(verdict.status, 'INVALID');
  assert.match(verdict.reason, /malformed/);
});

test('altering a signed scalar (sealedBy) is INVALID — the signature covers the actor', async () => {
  resetKvs();
  await seal('PAY-42');
  const record = kvsStore.get('seal:PAY-42');
  record.sealedBy = 'acct-impostor';

  const verdict = await verifySealSignature(record);
  assert.equal(verdict.status, 'INVALID');
  assert.match(verdict.reason, /does not match the stored record fields/);
});

test('altering the stored snapshot object is INVALID even though every signed scalar still matches', async () => {
  resetKvs();
  await seal('PAY-42');
  const record = kvsStore.get('seal:PAY-42');
  record.snapshot.issue.summary = 'Release PAY-42 (CHANGED)';

  const verdict = await verifySealSignature(record);
  assert.equal(verdict.status, 'INVALID');
  assert.match(verdict.reason, /snapshot was altered after sealing/);
});

test('altering the evidence bundle is INVALID via the evidenceHash binding', async () => {
  resetKvs();
  await seal('PAY-42');
  const record = kvsStore.get('seal:PAY-42');
  record.sodEvidence = { verdict: 'CLEARED', fabricated: true };

  const verdict = await verifySealSignature(record);
  assert.equal(verdict.status, 'INVALID');
  assert.match(verdict.reason, /evidence was altered after sealing/);
});

test('an unknown signing key is UNVERIFIABLE — a removed key is a gap, not an accusation', async () => {
  resetKvs();
  await seal('PAY-42');
  const record = kvsStore.get('seal:PAY-42');
  record.signature.keyId = 'ed25519-removed-key';

  const verdict = await verifySealSignature(record);
  assert.equal(verdict.status, 'UNVERIFIABLE');
  assert.match(verdict.reason, /not in the keyring/);
});

test('an absent keyring with a signed seal present is UNVERIFIABLE', async () => {
  resetKvs();
  await seal('PAY-42');
  const record = kvsStore.get('seal:PAY-42');
  kvsStore.delete(SIGNING_KEYRING_KEY);

  const verdict = await verifySealSignature(record);
  assert.equal(verdict.status, 'UNVERIFIABLE');
  assert.match(verdict.reason, /keyring is absent/);
});

test('a corrupt keyring during verification is UNVERIFIABLE, never INVALID', async () => {
  resetKvs();
  await seal('PAY-42');
  const record = kvsStore.get('seal:PAY-42');
  kvsStore.set(SIGNING_KEYRING_KEY, 'garbage');

  const verdict = await verifySealSignature(record);
  assert.equal(verdict.status, 'UNVERIFIABLE');
  assert.match(verdict.reason, /could not be read/);
});

test('a KVS failure on the keyring during verification is UNVERIFIABLE', async () => {
  resetKvs();
  await seal('PAY-42');
  const record = kvsStore.get('seal:PAY-42');
  __failKey(SIGNING_KEYRING_KEY);

  const verdict = await verifySealSignature(record);
  assert.equal(verdict.status, 'UNVERIFIABLE');
  assert.match(verdict.reason, /could not be read/);
});

test('an unknown recorded hash algorithm is UNVERIFIABLE — the digest cannot be recomputed', async () => {
  resetKvs();
  await seal('PAY-42');
  const record = kvsStore.get('seal:PAY-42');
  record.hashAlgorithm = 'sha1';

  const verdict = await verifySealSignature(record);
  assert.equal(verdict.status, 'UNVERIFIABLE');
  assert.match(verdict.reason, /not on the allow-list/);
});

test('a legitimate status update does NOT invalidate the signature (mutable fields are not covered)', async () => {
  resetKvs();
  await seal('PAY-42');

  const { updateSealStatus } = await import('../src/core/storage.js');
  await updateSealStatus('PAY-42', 'TAMPERED', { field: 'issue_snapshot', detectedAt: '2026-02-01T00:00:00.000Z' });

  const record = kvsStore.get('seal:PAY-42');
  assert.equal(record.status, 'TAMPERED');
  assert.ok(record.statusHistory.length >= 2, 'the transition is recorded in the history');

  const verdict = await verifySealSignature(record);
  assert.equal(verdict.status, 'VALID', 'status/statusHistory/tamperEvents are deliberately not signature-covered');
});

test('the signature payload is deterministic and field-normalised', () => {
  const fields = {
    issueKey: 'PAY-42',
    sealedHash: 'a'.repeat(64),
    sealedAt: '2026-01-01T00:00:00.000Z',
    seq: 3,
    sealedBy: 'acct-approver',
    hashAlgorithm: 'sha256',
    snapshotHash: 'b'.repeat(64),
    evidenceHash: 'c'.repeat(64)
  };
  const payload = buildSignaturePayload(fields);
  assert.equal(payload, buildSignaturePayload({ ...fields }));
  // undefined vs null for the same absent field must produce the same bytes.
  assert.equal(
    buildSignaturePayload({ ...fields, resealHistory: undefined }),
    buildSignaturePayload({ ...fields, resealHistory: null })
  );
});

test('signPayload produces a base64 signature that round-trips', async () => {
  resetKvs();
  const key = await ensureActiveSigningKey();
  const payload = buildSignaturePayload({
    issueKey: 'PAY-42',
    sealedHash: 'a'.repeat(64),
    sealedAt: '2026-01-01T00:00:00.000Z',
    seq: 1,
    sealedBy: 'acct-approver',
    hashAlgorithm: 'sha256',
    snapshotHash: 'b'.repeat(64),
    evidenceHash: 'c'.repeat(64)
  });
  const value = signPayload(payload, key.privateKey);
  assert.ok(value);
  assert.doesNotThrow(() => Buffer.from(value, 'base64'));

  const evidence = computeEvidenceHash({ contributors: [], isDemo: false, linkedPageIds: [] });
  assert.equal(evidence.length, 64);
});

// ---------------------------------------------------------------------------
// Chain v2 — bindings, dispatch and downgrade detection
// ---------------------------------------------------------------------------

test('computeChainHashV2 covers sealedBy and the signature value on top of v1', () => {
  const base = {
    seq: 1,
    prevHash: CHAIN_GENESIS,
    sealedHash: 'a'.repeat(64),
    sealedAt: '2026-01-01T00:00:00.000Z',
    issueKey: 'PAY-42',
    sealedBy: 'acct-approver',
    signatureValue: 'sig-value'
  };
  const hash = computeChainHashV2(base);
  assert.equal(hash.length, 64);
  assert.equal(hash, computeChainHashV2({ ...base }), 'deterministic');
  assert.notEqual(hash, computeChainHash(base), 'the v2 formula is distinct from v1');

  // Each new binding changes the digest — swapping the actor or the
  // signature breaks the link.
  assert.notEqual(computeChainHashV2({ ...base, sealedBy: 'acct-impostor' }), hash);
  assert.notEqual(computeChainHashV2({ ...base, signatureValue: 'other-sig' }), hash);
  // And so does every v1-covered field.
  assert.notEqual(computeChainHashV2({ ...base, sealedHash: 'b'.repeat(64) }), hash);
  assert.notEqual(computeChainHashV2({ ...base, seq: 2 }), hash);
  assert.notEqual(computeChainHashV2({ ...base, prevHash: '9'.repeat(64) }), hash);
});

test('a mixed register (legacy v1 records + new v2 seals) verifies', async () => {
  resetKvs();

  // A v1-era record: hand-built, chained with the v1 formula, exactly as
  // storage wrote it before the signing feature existed.
  const v1Hash = computeChainHash({
    seq: 1,
    prevHash: CHAIN_GENESIS,
    sealedHash: 'a'.repeat(64),
    sealedAt: '2026-01-01T00:00:00.000Z',
    issueKey: 'AAA-1'
  });
  kvsStore.set('seal:AAA-1', {
    issueKey: 'AAA-1',
    sealedHash: 'a'.repeat(64),
    sealedAt: '2026-01-01T00:00:00.000Z',
    sealedBy: 'acct-approver',
    status: 'SEALED',
    snapshot: { issue: { key: 'AAA-1' } },
    chain: { seq: 1, prevHash: CHAIN_GENESIS, hash: v1Hash }
  });
  await addToAuditIndex('AAA-1');

  // The new v2 seal chains onto the v1 record's hash.
  await seal('BBB-2', 'b');

  const listed = await listAllSeals(50, 0);
  assert.equal(listed.chainValid, true, `chain reported broken at ${listed.chainBrokenAt}: ${listed.chainReason}`);
});

test('downgrading a v2 record to look like v1 is caught by the chain', async () => {
  resetKvs();
  await seal('AAA-1');
  await seal('BBB-2', 'b');

  // The downgrade attack: strip sealVersion AND signature so the record
  // looks like a legacy v1 seal. The stored chain hash was produced by
  // the v2 formula, so the v1 recomputation can never match it.
  const victim = kvsStore.get('seal:AAA-1');
  delete victim.sealVersion;
  delete victim.signature;
  kvsStore.set('seal:AAA-1', victim);

  const listed = await listAllSeals(50, 0);
  assert.equal(listed.chainValid, false);
  assert.match(listed.chainReason || '', /modified after it was written/i);
});

test('stripping the signature from a v2 record is caught by the chain', async () => {
  resetKvs();
  await seal('AAA-1');

  const victim = kvsStore.get('seal:AAA-1');
  delete victim.signature;
  kvsStore.set('seal:AAA-1', victim);

  const listed = await listAllSeals(50, 0);
  assert.equal(listed.chainValid, false, 'the v2 chain hash covers the signature value');
});

test('a re-seal cascade keeps v2 signatures intact (prevHash is not signed)', async () => {
  resetKvs();
  await seal('AAA-1');
  await seal('BBB-2', 'b');

  // Re-seal AAA-1 (the documented remediation path).
  await saveSeal('AAA-1', {
    sealedHash: 'c'.repeat(64),
    sealedAt: '2026-02-01T00:00:00.000Z',
    sealedBy: 'acct-approver-2',
    status: 'SEALED',
    snapshot: { issue: { key: 'AAA-1', summary: 'Re-approved' } }
  });

  const listed = await listAllSeals(50, 0);
  assert.equal(listed.chainValid, true, `cascade broke the chain at ${listed.chainBrokenAt}: ${listed.chainReason}`);

  // The successor's ORIGINAL signature must survive the cascade —
  // re-linking never requires re-signing.
  const successor = kvsStore.get('seal:BBB-2');
  const verdict = await verifySealSignature(successor);
  assert.equal(verdict.status, 'VALID');
});

// ---------------------------------------------------------------------------
// evaluateTamper integration
// ---------------------------------------------------------------------------

async function sealViaResolver(actorId = 'acct-clean-1') {
  const result = await callResolver(uiResolverHandler, 'approveAndSeal', {
    payload: { issueKey: 'PAY-42' },
    context: { accountId: actorId }
  });
  assert.equal(result.status, 'SEALED', `seal failed: ${result.message || JSON.stringify(result)}`);
  return result;
}

test('evaluateTamper reports a VALID signature on a freshly sealed issue and stays clean', async () => {
  setupHappyPath();
  await sealViaResolver();

  const result = await evaluateTamper('PAY-42');
  assert.equal(result.tampered, false);
  assert.equal(result.indeterminate, false);
  assert.equal(result.signature.status, 'VALID');
  assert.equal(result.signature.keyId, kvsStore.get('seal:PAY-42').signature.keyId);
});

test('evaluateTamper flags a RECORD alteration that content comparison cannot see', async () => {
  setupHappyPath();
  await sealViaResolver();

  // Swap the attesting actor in the stored record. The live issue is
  // untouched, so the content comparison would stay silent — only the
  // signature binding catches this.
  const record = kvsStore.get('seal:PAY-42');
  record.sealedBy = 'acct-impostor';
  kvsStore.set('seal:PAY-42', record);

  const result = await evaluateTamper('PAY-42');
  assert.equal(result.tampered, true);
  assert.equal(result.signature.status, 'INVALID');
  assert.ok(
    result.diff.some(line => /RECORD-level tamper signal/i.test(line)),
    'the diff must name the record-level signal distinctly from content drift'
  );
});

test('evaluateTamper reports UNVERIFIABLE (indeterminate) when the keyring is gone', async () => {
  setupHappyPath();
  await sealViaResolver();

  kvsStore.delete(SIGNING_KEYRING_KEY);

  const result = await evaluateTamper('PAY-42');
  assert.equal(result.tampered, false, 'a missing keyring is a gap, never an accusation');
  assert.equal(result.indeterminate, true);
  assert.equal(result.signature.status, 'UNVERIFIABLE');
  assert.ok(result.diff.some(line => /verification gap, NOT a clean result/i.test(line)));
});

test('evaluateTamper on a legacy UNSIGNED seal is unaffected by the signature check', async () => {
  setupHappyPath();
  await sealViaResolver();

  // Simulate a pre-signing record: strip the v2 fields entirely.
  const record = kvsStore.get('seal:PAY-42');
  delete record.sealVersion;
  delete record.signature;
  delete record.snapshotHash;
  delete record.evidenceHash;
  // Re-chain with the v1 formula so the chain walk stays silent about
  // the (simulated) legacy record — this test pins the SIGNATURE path
  // only, not the chain.
  const { computeChainHash: v1 } = await import('../src/core/storage.js');
  record.chain.hash = v1({
    seq: record.chain.seq,
    prevHash: record.chain.prevHash,
    sealedHash: record.sealedHash,
    sealedAt: record.sealedAt,
    issueKey: 'PAY-42'
  });
  kvsStore.set('seal:PAY-42', record);

  const result = await evaluateTamper('PAY-42');
  assert.equal(result.tampered, false);
  assert.equal(result.indeterminate, false);
  assert.equal(result.signature.status, 'UNSIGNED');
});

// ---------------------------------------------------------------------------
// Resolver ops — keyring status + rotation
// ---------------------------------------------------------------------------

test('getSigningKeyStatus exposes public material and the trust-domain caveat only', async () => {
  setupHappyPath();
  await sealViaResolver();

  const result = await callResolver(uiResolverHandler, 'getSigningKeyStatus', { payload: {}, context: {} });
  assert.equal(result.status, 'OK');
  assert.ok(result.activeKeyId);
  assert.equal(result.keys.length, 1);
  assert.ok(result.keys[0].publicKey);
  assert.match(result.caveat, /same KVS trust domain/i);
  assert.match(result.caveat, /NOT a new security boundary/i);

  const keyring = kvsStore.get(SIGNING_KEYRING_KEY);
  assert.ok(!JSON.stringify(result).includes(keyring.keys[0].privateKey), 'private material must never appear');
});

test('rotateSigningKey retires the old key and seals under both keys verify', async () => {
  setupHappyPath();
  await sealViaResolver('acct-clean-1');
  const before = kvsStore.get(SIGNING_KEYRING_KEY);
  const oldKeyId = before.activeKeyId;

  const rotated = await callResolver(uiResolverHandler, 'rotateSigningKey', { payload: {}, context: {} });
  assert.equal(rotated.status, 'OK');
  assert.notEqual(rotated.activeKeyId, oldKeyId);
  assert.deepEqual(rotated.retiredKeyIds, [oldKeyId]);

  // The seal made under the OLD key still verifies after rotation.
  const verdict = await verifySealSignature(kvsStore.get('seal:PAY-42'));
  assert.equal(verdict.status, 'VALID');

  // A seal made AFTER rotation uses the new key.
  await sealViaResolver('acct-clean-2');
  const after = kvsStore.get(SIGNING_KEYRING_KEY);
  const secondSeal = kvsStore.get('seal:PAY-42');
  assert.equal(secondSeal.signature.keyId, after.activeKeyId);
  assert.equal((await verifySealSignature(secondSeal)).status, 'VALID');
});

test('getSigningKeyStatus before any seal discloses NO_KEYRING without creating one', async () => {
  setupHappyPath();
  const result = await callResolver(uiResolverHandler, 'getSigningKeyStatus', { payload: {}, context: {} });
  assert.equal(result.status, 'NO_KEYRING');
  assert.equal(kvsStore.get(SIGNING_KEYRING_KEY), undefined, 'the status op must not generate keys');
});