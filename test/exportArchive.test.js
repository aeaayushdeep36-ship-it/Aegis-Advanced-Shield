import test from 'node:test';
import assert from 'node:assert/strict';
import {
  archiveAuditPacket,
  readExportArchive,
  listExportArchives,
  buildArchiveFooterHtml,
  ARCHIVE_THRESHOLD_BYTES,
  EXPORT_ARCHIVE_CAP,
  EXPORT_ARCHIVE_INDEX_KEY,
  sha256Base64
} from '../src/core/exportArchive.js';
import { __reset as resetKvs, __store as kvsStore } from './helpers/forge-kvs.mjs';
import { __objects, __setFailUpload, __reset as resetObjects } from '@forge/object-store';

/**
 * B4 (AEGIS ADVANCED) — OBJECT STORE EXPORT ARCHIVE
 * --------------------------------------------------
 * The archive exists because KVS caps a value at 512 KB and an audit
 * packet can exceed it. These tests pin the honesty rules: an archive
 * failure never fails the export and is always stated; a below-threshold
 * packet is not claimed as archived; a read re-computes the checksum and
 * reports a mismatch as a tamper-evident failure.
 *
 * The upload/download transport is standard fetch (as the SDK README
 * shows), so the transport is stubbed here; the object-store fake only
 * supplies presigned URLs, exactly as the real client does.
 */

const realFetch = globalThis.fetch;
let uploadFail = false;
let downloadOverride = null;

globalThis.fetch = async (url, options = {}) => {
  const u = String(url);
  if (u.includes('/upload/')) {
    if (uploadFail) return { ok: false, status: 500, async text() { return 'rejected'; } };
    const key = decodeURIComponent(u.slice(u.indexOf('/upload/') + '/upload/'.length));
    __objects.set(key, { body: options.body, contentType: options.headers?.['content-type'] });
    return { ok: true, status: 200, async text() { return ''; } };
  }
  if (u.includes('/download/')) {
    const key = decodeURIComponent(u.slice(u.indexOf('/download/') + '/download/'.length));
    const record = __objects.get(key);
    if (!record) return { ok: false, status: 404, async text() { return 'gone'; } };
    const body = downloadOverride ? downloadOverride(record.body) : record.body;
    return { ok: true, status: 200, async text() { return body; } };
  }
  return { ok: false, status: 404, async text() { return 'not found'; } };
};

test.after(() => {
  globalThis.fetch = realFetch;
});

function resetEnv() {
  resetKvs();
  resetObjects();
  uploadFail = false;
  downloadOverride = null;
}

const bigHtml = () => `<p>${'x'.repeat(ARCHIVE_THRESHOLD_BYTES + 1)}</p>`;
const smallHtml = '<p>small packet</p>';

// ---------------------------------------------------------------------------
// Threshold behaviour
// ---------------------------------------------------------------------------

test('a packet below the threshold is not archived and says so', async () => {
  resetEnv();
  const result = await archiveAuditPacket({ issueKey: 'PAY-42', html: smallHtml });
  assert.equal(result.archived, false);
  assert.equal(result.reason, 'below-threshold');
  assert.equal(result.size, Buffer.byteLength(smallHtml, 'utf8'));
  assert.equal(__objects.size, 0);
  assert.equal(kvsStore.get(EXPORT_ARCHIVE_INDEX_KEY), undefined);
});

test('an oversized packet is uploaded, checksummed and indexed', async () => {
  resetEnv();
  const html = bigHtml();
  const result = await archiveAuditPacket({ issueKey: 'PAY-42', html });

  assert.equal(result.archived, true);
  assert.ok(result.objectKey.startsWith('audit-packet:PAY-42:'));
  assert.equal(result.checksum, sha256Base64(html));
  assert.equal(result.size, Buffer.byteLength(html, 'utf8'));
  assert.ok(result.createdAt);

  // The exact bytes landed in the fake store under the object key.
  const stored = __objects.get(result.objectKey);
  assert.equal(stored.body, html);
  assert.equal(stored.contentType, 'text/html');

  // Metadata record + newest-first index in KVS.
  const record = kvsStore.get(`export-archive-record:${result.objectKey}`);
  assert.equal(record.checksum, result.checksum);
  assert.deepEqual(kvsStore.get(EXPORT_ARCHIVE_INDEX_KEY), [result.objectKey]);
});

// ---------------------------------------------------------------------------
// Archive failures never fail the export — they are stated
// ---------------------------------------------------------------------------

test('an upload rejection is reported and leaves no metadata record', async () => {
  resetEnv();
  uploadFail = true;
  const result = await archiveAuditPacket({ issueKey: 'PAY-42', html: bigHtml() });
  assert.equal(result.archived, false);
  assert.match(result.error, /upload rejected \(HTTP 500\)/);
  assert.equal(kvsStore.get(EXPORT_ARCHIVE_INDEX_KEY), undefined);
});

test('a missing upload URL is reported and leaves no metadata record', async () => {
  resetEnv();
  __setFailUpload(true);
  const result = await archiveAuditPacket({ issueKey: 'PAY-42', html: bigHtml() });
  assert.equal(result.archived, false);
  assert.match(result.error, /no upload URL/);
  assert.equal(kvsStore.get(EXPORT_ARCHIVE_INDEX_KEY), undefined);
});

// ---------------------------------------------------------------------------
// Listing
// ---------------------------------------------------------------------------

test('listExportArchives returns records newest-first and counts dead entries', async () => {
  resetEnv();
  const a = await archiveAuditPacket({ issueKey: 'PAY-42', html: bigHtml() });
  const b = await archiveAuditPacket({ issueKey: 'PAY-43', html: bigHtml() });
  assert.equal(a.archived, true);
  assert.equal(b.archived, true);

  const listed = await listExportArchives();
  assert.deepEqual(listed.archives.map(r => r.objectKey), [b.objectKey, a.objectKey]);
  assert.equal(listed.skipped, 0);

  // A record deleted out from under its index id is skipped, not hidden.
  kvsStore.delete(`export-archive-record:${a.objectKey}`);
  const after = await listExportArchives();
  assert.deepEqual(after.archives.map(r => r.objectKey), [b.objectKey]);
  assert.equal(after.skipped, 1);
});

test('the index is capped and ages oldest ids out while records survive', async () => {
  resetEnv();
  for (let i = 0; i < EXPORT_ARCHIVE_CAP + 5; i += 1) {
    const result = await archiveAuditPacket({ issueKey: `PAY-${i}`, html: bigHtml() });
    assert.equal(result.archived, true);
  }
  const index = kvsStore.get(EXPORT_ARCHIVE_INDEX_KEY);
  assert.equal(index.length, EXPORT_ARCHIVE_CAP);
  // The newest id leads; the oldest five aged out of the INDEX only.
  assert.ok(index[0].startsWith(`audit-packet:PAY-${EXPORT_ARCHIVE_CAP + 4}:`));
  for (let i = 0; i < 5; i += 1) {
    assert.ok(
      !index.some(k => k.startsWith(`audit-packet:PAY-${i}:`)),
      `PAY-${i} should have aged out of the index`
    );
  }
  const listed = await listExportArchives();
  assert.equal(listed.archives.length, EXPORT_ARCHIVE_CAP);
  assert.equal(listed.skipped, 0);
});

// ---------------------------------------------------------------------------
// Reads are tamper-evident
// ---------------------------------------------------------------------------

test('readExportArchive verifies the checksum on download', async () => {
  resetEnv();
  const html = bigHtml();
  const archived = await archiveAuditPacket({ issueKey: 'PAY-42', html });

  const read = await readExportArchive(archived.objectKey);
  assert.equal(read.found, true);
  assert.equal(read.html, html);
  assert.equal(read.verified, true);
  assert.equal(read.checksum, archived.checksum);
});

test('a changed download fails the checksum check instead of passing', async () => {
  resetEnv();
  const archived = await archiveAuditPacket({ issueKey: 'PAY-42', html: bigHtml() });
  downloadOverride = (body) => `${body}<!-- tampered -->`;

  const read = await readExportArchive(archived.objectKey);
  assert.equal(read.found, true);
  assert.equal(read.verified, false);
  assert.equal(read.html, `${bigHtml()}<!-- tampered -->`);
});

test('reading an unknown object key reports found:false, never empty content', async () => {
  resetEnv();
  const read = await readExportArchive('audit-packet:GHOST:1');
  assert.equal(read.found, false);
  assert.equal(read.html, undefined);

  const empty = await readExportArchive('');
  assert.equal(empty.found, false);
});

// ---------------------------------------------------------------------------
// Footer honesty
// ---------------------------------------------------------------------------

test('the footer states exactly what happened to the archive', () => {
  const below = buildArchiveFooterHtml({ archived: false, reason: 'below-threshold', size: 100 });
  assert.match(below, /below the 409600-byte archive threshold/);

  const ok = buildArchiveFooterHtml({ archived: true, objectKey: 'k', checksum: 'c', size: 999, createdAt: 't' });
  assert.match(ok, /<code>k<\/code>/);
  assert.match(ok, /<code>c<\/code>/);

  const failed = buildArchiveFooterHtml({ archived: false, size: 999, error: 'store down' });
  assert.match(failed, /did NOT complete: store down/);
  assert.match(failed, /not a digital signature/);

  assert.equal(buildArchiveFooterHtml(null), '');
});