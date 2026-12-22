/**
 * exportArchive.js — Aegis Advanced B4: Object Store audit-packet archive
 *
 * WHY THIS EXISTS
 * ---------------
 * Forge KVS caps a single value at 512 KB (storage.MAX_SEAL_BYTES). An
 * audit packet for a heavily-linked issue — contributor matrix, tamper
 * history, ledger census, Merkle checkpoint — can grow past that ceiling,
 * and the packet is exactly the artefact an auditor must be able to keep.
 * The `objectStore` module (storageClass: standard) gives the app object
 * storage with no per-object size ceiling; this module moves oversized
 * packets there and keeps the small metadata record in KVS.
 *
 * WHAT IS WHERE
 * -------------
 *   object store  — the packet bytes, addressed by `audit-packet:<issue>:<ts>`
 *   KVS           — one metadata record per archive (checksum, size,
 *                   contentType, createdAt) under `export-archive-record:<key>`,
 *                   plus a newest-first index capped at EXPORT_ARCHIVE_CAP.
 *                   The index ages oldest ids out, the records survive —
 *                   the same disclosure rule the PR-seal and doc-watch
 *                   indexes follow.
 *
 * INTEGRITY OF THE ARCHIVE
 * ------------------------
 * The metadata record carries a SHA-256 (base64) checksum of the exact
 * bytes uploaded. readExportArchive RE-COMPUTES the checksum over the
 * downloaded bytes and reports `verified` honestly: a mismatch is a
 * tamper-evident read failure, never a silent pass. The archive is not a
 * signature — it detects accidental or deliberate byte change, nothing
 * more, and the footer says so.
 *
 * HONESTY RULES
 * -------------
 *  - An archive failure NEVER fails the export: the packet is a reporting
 *    artefact, and losing the archive must not destroy the report. The
 *    failure is stated in the page footer and in the return value.
 *  - A packet below the threshold is not archived, and the result says
 *    `below-threshold` rather than pretending an archive exists.
 *  - Reads never fabricate content: no record → `found: false`; no
 *    download URL or HTTP failure → an error, never empty-but-ok HTML.
 *
 * TRANSPORT NOTE
 * --------------
 * Upload/download travel over standard fetch to the presigned URLs, as
 * the @forge/object-store README shows. Whether the deployed runtime's
 * egress policy permits the presigned host is a DEPLOY-TIME verification
 * item, recorded here so nobody discovers it during the demo.
 */

import { createHash } from 'node:crypto';
import objectStore from '@forge/object-store';
import { kvs as store } from '@forge/kvs';

/** Packets at or below this size stay on the existing KVS/Confluence path. */
export const ARCHIVE_THRESHOLD_BYTES = 400 * 1024;

/** KVS index of archived packets, newest first. */
export const EXPORT_ARCHIVE_INDEX_KEY = 'export-archive-index';

/** Index cap; oldest ids age out of the index, records survive. */
export const EXPORT_ARCHIVE_CAP = 50;

const RECORD_PREFIX = 'export-archive-record:';

/**
 * objectKeyFor(issueKey) — a stable-enough, collision-resistant object key.
 *
 * @param {string} issueKey
 * @returns {string}
 */
export function objectKeyFor(issueKey) {
  return `audit-packet:${issueKey}:${Date.now()}`;
}

/**
 * sha256Base64(text) — the checksum algorithm the archive commits to.
 *
 * @param {string} text
 * @returns {string}
 */
export function sha256Base64(text) {
  return createHash('sha256').update(text, 'utf8').digest('base64');
}

/**
 * archiveAuditPacket({ issueKey, html, contentType })
 *
 * Upload `html` to the object store when it exceeds the threshold; record
 * its metadata in KVS either way the upload turns out.
 *
 * @param {object} args
 * @param {string} args.issueKey
 * @param {string} args.html - the packet HTML to archive
 * @param {string} [args.contentType]
 * @returns {Promise<{archived: boolean, size: number, objectKey?: string, checksum?: string, createdAt?: string, error?: string, reason?: string}>}
 */
export async function archiveAuditPacket({ issueKey, html, contentType = 'text/html' }) {
  const size = Buffer.byteLength(html, 'utf8');
  if (size <= ARCHIVE_THRESHOLD_BYTES) {
    return { archived: false, size, reason: 'below-threshold' };
  }

  const objectKey = objectKeyFor(issueKey);
  const checksum = sha256Base64(html);

  try {
    const upload = await objectStore.createUploadUrl({
      key: objectKey,
      length: size,
      checksum,
      checksumType: 'SHA256'
    });
    if (!upload || !upload.url) {
      return { archived: false, size, error: 'object store returned no upload URL' };
    }

    const put = await fetch(upload.url, {
      method: 'PUT',
      headers: { 'content-type': contentType },
      body: html
    });
    if (!put.ok) {
      return { archived: false, size, error: `upload rejected (HTTP ${put.status})` };
    }

    const record = {
      objectKey,
      checksum,
      size,
      contentType,
      issueKey,
      createdAt: new Date().toISOString()
    };
    await saveArchiveRecord(record);
    return { archived: true, ...record };
  } catch (err) {
    // Never fatal: the export continues and says the archive did not happen.
    return { archived: false, size, error: err?.message || 'unknown archive error' };
  }
}

async function saveArchiveRecord(record) {
  const index = await store.get(EXPORT_ARCHIVE_INDEX_KEY);
  const ids = Array.isArray(index) ? index : [];
  await store.set(EXPORT_ARCHIVE_INDEX_KEY, [record.objectKey, ...ids].slice(0, EXPORT_ARCHIVE_CAP));
  await store.set(RECORD_PREFIX + record.objectKey, record);
}

/**
 * listExportArchives() — every readable archive record, newest first.
 *
 * Dead index entries (record deleted) are skipped and counted: the list
 * must not imply an archive exists because an index id remains.
 *
 * @returns {Promise<{archives: object[], skipped: number}>}
 */
export async function listExportArchives() {
  const index = await store.get(EXPORT_ARCHIVE_INDEX_KEY);
  const ids = Array.isArray(index) ? index : [];
  const records = await Promise.all(ids.map(id => store.get(RECORD_PREFIX + id)));
  const archives = records.filter(Boolean);
  return { archives, skipped: ids.length - archives.length };
}

/**
 * readExportArchive(objectKey) — download the archived bytes and verify
 * their checksum against the recorded metadata.
 *
 * @param {string} objectKey
 * @returns {Promise<{found: boolean, html?: string, checksum?: string, size?: number, verified?: boolean, error?: string}>}
 */
export async function readExportArchive(objectKey) {
  if (typeof objectKey !== 'string' || !objectKey) {
    return { found: false, error: 'no object key supplied' };
  }

  const record = await store.get(RECORD_PREFIX + objectKey);
  if (!record) return { found: false };

  try {
    const download = await objectStore.createDownloadUrl(objectKey);
    if (!download || !download.url) {
      return { found: true, error: 'object store returned no download URL' };
    }

    const res = await fetch(download.url);
    if (!res.ok) {
      return { found: true, error: `download rejected (HTTP ${res.status})` };
    }

    const html = await res.text();
    const verified = sha256Base64(html) === record.checksum;
    return {
      found: true,
      html,
      checksum: record.checksum,
      size: record.size,
      contentType: record.contentType,
      createdAt: record.createdAt,
      verified
    };
  } catch (err) {
    return { found: true, error: err?.message || 'unknown download error' };
  }
}

/**
 * buildArchiveFooterHtml(archiveResult) — the honest footer appended to
 * every exported packet. It states what happened to the archive, including
 * when nothing was archived, and repeats that a checksum is not a
 * signature.
 *
 * @param {object} archiveResult - what archiveAuditPacket returned
 * @returns {string}
 */
export function buildArchiveFooterHtml(archiveResult) {
  if (!archiveResult) return '';
  const lines = ['<h2>Object Store Archive</h2><ul>'];
  if (archiveResult.archived) {
    lines.push(`<li>Archived packet: <code>${archiveResult.objectKey}</code></li>`);
    lines.push(`<li>SHA-256 checksum (base64): <code>${archiveResult.checksum}</code></li>`);
    lines.push(`<li>Size: ${archiveResult.size} bytes, stored at ${archiveResult.createdAt}</li>`);
  } else if (archiveResult.reason === 'below-threshold') {
    lines.push(`<li>Packet is ${archiveResult.size} bytes — below the ${ARCHIVE_THRESHOLD_BYTES}-byte archive threshold; no object store copy was made.</li>`);
  } else {
    lines.push(`<li>Packet is ${archiveResult.size} bytes but the object store archive did NOT complete: ${archiveResult.error}</li>`);
    lines.push('<li>The exported page above is complete; only the archive copy is missing.</li>');
  }
  lines.push('<li>A checksum detects byte change; it is not a digital signature and does not prove authorship.</li>');
  lines.push('</ul>');
  return lines.join('');
}