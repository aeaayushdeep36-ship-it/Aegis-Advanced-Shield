import test from 'node:test';
import assert from 'node:assert/strict';
import { buildAuditReportHtml } from '../src/services/confluenceClient.js';

/**
 * The exported audit packet is the artefact a human auditor reads. It is
 * published to Confluence, so it is also the most outward-facing thing the
 * app produces: anything it asserts becomes a statement in front of a
 * reviewer.
 *
 * The rules these tests pin down:
 *
 *   - Every verdict is a MEASUREMENT, never a default.
 *   - A missing verdict degrades to "no conclusion asserted", not to a
 *     clean-looking result.
 *   - The report never claims to be signed, immutable or certified.
 *   - Tenant-supplied text cannot inject markup into the page.
 */

/** A seal record with a recorded, CLEARED SoD verdict. */
function makeSeal(overrides = {}) {
  return {
    issueKey: 'PAY-42',
    status: 'SEALED',
    sealedHash: 'a'.repeat(64),
    sealedAt: '2026-01-01T00:00:00.000Z',
    sealedBy: 'acct-clean-1',
    tamperEvents: [],
    statusHistory: [{ from: null, to: 'SEALED', at: '2026-01-01T00:00:00.000Z' }],
    sodVerdict: 'CLEARED',
    sodEvidence: {
      evaluatedAt: '2026-01-01T00:00:00.000Z',
      candidate: 'acct-clean-1',
      verdict: 'CLEARED',
      conflicts: [],
      contributorsExamined: 5,
      partialCoverage: false,
      failedSources: []
    },
    ...overrides
  };
}

// ---------------------------------------------------------------------------
// The segregation-of-duties finding
// ---------------------------------------------------------------------------

test('the report states the segregation-of-duties verdict recorded on the seal', () => {
  const html = buildAuditReportHtml(makeSeal(), 'PAY-42', [], {
    tamperStatus: 'SEALED',
    failedSources: []
  });

  assert.match(html, /Segregation of Duties Verdict:<\/strong> CLEARED/);
  assert.match(html, /recorded on the seal/i);
  assert.match(html, /acct-clean-1/);
});

test('the report does not present a live placeholder evaluation as an approver clearance', () => {
  // The export runs a clearance evaluation against a placeholder candidate
  // to build the contributor matrix. Its verdict says nothing about any
  // person, so it must never be rendered as one person's clearance.
  const html = buildAuditReportHtml(makeSeal(), 'PAY-42', [], {
    tamperStatus: 'SEALED',
    // A stale call-site value that says CLEARED for nobody in particular.
    clearanceVerdict: 'CLEARED',
    failedSources: []
  });

  assert.doesNotMatch(html, /proposed approver/i);
});

test('a seal with no recorded segregation-of-duties verdict asserts no conclusion', () => {
  const seal = makeSeal();
  delete seal.sodVerdict;
  delete seal.sodEvidence;

  const html = buildAuditReportHtml(seal, 'PAY-42', [], {
    tamperStatus: 'SEALED',
    failedSources: []
  });

  assert.match(html, /No segregation-of-duties verdict was recorded on the seal/i);
  assert.match(html, /no clearance conclusion is asserted/i);
  assert.doesNotMatch(html, /Segregation of Duties Verdict:<\/strong> CLEARED/);
});

test('a recorded CONFLICT verdict says the change is not independently approved', () => {
  const html = buildAuditReportHtml(
    makeSeal({
      sodVerdict: 'CONFLICT',
      sodEvidence: {
        evaluatedAt: '2026-01-01T00:00:00.000Z',
        candidate: 'acct-assignee',
        verdict: 'CONFLICT',
        conflicts: [{ accountId: 'acct-assignee', role: 'Assignee' }],
        failedSources: []
      }
    }),
    'PAY-42',
    [],
    { tamperStatus: 'SEALED', failedSources: [] }
  );

  assert.match(html, /Segregation of Duties Verdict:<\/strong> CONFLICT/);
  assert.match(html, /NOT independently approved/);
});

test('a partial clearance says which sources were missing at seal time', () => {
  const html = buildAuditReportHtml(
    makeSeal({
      sodEvidence: {
        evaluatedAt: '2026-01-01T00:00:00.000Z',
        candidate: 'acct-clean-1',
        verdict: 'CLEARED',
        failedSources: ['confluence:history:101']
      }
    }),
    'PAY-42',
    [],
    { tamperStatus: 'SEALED', failedSources: [] }
  );

  assert.match(html, /clearance is therefore partial/i);
  assert.match(html, /confluence:history:101/);
});

// ---------------------------------------------------------------------------
// The integrity finding
// ---------------------------------------------------------------------------

test('a tampered seal states that the attested content changed', () => {
  const html = buildAuditReportHtml(makeSeal({ status: 'TAMPERED' }), 'PAY-42', [], {
    tamperStatus: 'TAMPERED',
    failedSources: []
  });

  assert.match(html, /Integrity Verdict:<\/strong> TAMPERED/);
  assert.match(html, /changed after approval/i);
});

test('an indeterminate verification asserts no integrity conclusion', () => {
  const html = buildAuditReportHtml(makeSeal(), 'PAY-42', [], {
    tamperStatus: 'INDETERMINATE',
    failedSources: ['confluence:page:101']
  });

  assert.match(html, /No integrity conclusion is asserted/i);
  assert.match(html, /confluence:page:101/);
});

test('an unsealed issue reports that there is no integrity evidence', () => {
  const html = buildAuditReportHtml(null, 'PAY-42', [], {
    tamperStatus: 'UNSEALED',
    failedSources: []
  });

  assert.match(html, /No cryptographic seal has been applied/i);
  assert.match(html, /no integrity evidence to report/i);
});

// ---------------------------------------------------------------------------
// The append-only logs
// ---------------------------------------------------------------------------

test('the report prints every recorded status transition', () => {
  const html = buildAuditReportHtml(
    makeSeal({
      status: 'CLEARED',
      statusHistory: [
        { from: null, to: 'SEALED', at: '2026-01-01T00:00:00.000Z' },
        { from: 'SEALED', to: 'TAMPERED', at: '2026-01-02T00:00:00.000Z' },
        { from: 'TAMPERED', to: 'CLEARED', at: '2026-01-03T00:00:00.000Z' }
      ]
    }),
    'PAY-42',
    [],
    { tamperStatus: 'CLEARED', failedSources: [] }
  );

  assert.match(html, /Status Transition History/);
  assert.match(html, /2026-01-02T00:00:00.000Z/);
  assert.match(html, /SEALED<\/td><td>TAMPERED/);
  assert.match(html, /TAMPERED<\/td><td>CLEARED/);
});

test('the report prints every recorded tamper event with both digests', () => {
  const html = buildAuditReportHtml(
    makeSeal({
      tamperEvents: [{
        detectedAt: '2026-01-02T00:00:00.000Z',
        sealedHash: 'a'.repeat(64),
        liveHash: 'b'.repeat(64),
        diff: ['issue.summary changed']
      }]
    }),
    'PAY-42',
    [],
    { tamperStatus: 'TAMPERED', failedSources: [] }
  );

  assert.match(html, /Tamper Event History/);
  assert.match(html, /'a'.repeat|issue\.summary changed/);
  assert.match(html, /b{64}/);
});

// ---------------------------------------------------------------------------
// The report must not claim to be more than it is
// ---------------------------------------------------------------------------

test('the report does not claim to be signed, immutable or certified', () => {
  const html = buildAuditReportHtml(makeSeal(), 'PAY-42', [], {
    tamperStatus: 'SEALED',
    failedSources: []
  });

  assert.doesNotMatch(html, /digitally signed(?! attestation)/i, 'it must not claim a digital signature');
  assert.match(html, /not a digitally signed attestation/i);
  assert.match(html, /not an immutable or FIPS-validated repository/i);
  assert.doesNotMatch(html, /SOC 2 (certified|compliant)/i);
  assert.doesNotMatch(html, /SOX 404 attestation/i);
});

test('the report does not claim the storage is immutable', () => {
  const html = buildAuditReportHtml(makeSeal(), 'PAY-42', [], { tamperStatus: 'SEALED' });

  assert.match(html, /immutability of this ledger is not provided by this application/i);
});

test('the report names the storage limitation on the mutable status field', () => {
  const html = buildAuditReportHtml(makeSeal(), 'PAY-42', [], { tamperStatus: 'SEALED' });

  assert.match(html, /does NOT cover the mutable/i);
  assert.match(html, /append-only by convention rather than by technical enforcement/i);
});

// ---------------------------------------------------------------------------
// Injection
// ---------------------------------------------------------------------------

test('tenant-supplied text cannot inject markup into the published page', () => {
  const hostile = '<script>alert(1)</script>';
  const html = buildAuditReportHtml(
    makeSeal({ sealedBy: hostile }),
    hostile,
    [{ accountId: hostile, displayName: hostile, source: hostile, role: hostile }],
    { tamperStatus: 'SEALED', failedSources: [hostile] }
  );

  assert.doesNotMatch(html, /<script>/i, 'markup from tenant content must be escaped');
  // The escaped form: <script>
  assert.ok(
    html.includes('&' + 'lt;script' + '&' + 'gt;'),
    'the hostile text must appear in escaped form'
  );
});

test('stored values interpolated into the findings cannot inject markup either', () => {
  // The findings paragraphs are built by helper functions, not by the
  // template, so they have to escape for themselves. `sealedBy`,
  // `sealedAt` and the source names are all stored data.
  const hostile = '</p><script>alert(1)</script><p>';
  const html = buildAuditReportHtml(
    makeSeal({
      sealedBy: hostile,
      sealedAt: hostile,
      sodEvidence: {
        evaluatedAt: hostile,
        candidate: hostile,
        verdict: 'CLEARED',
        failedSources: [hostile]
      }
    }),
    'PAY-42',
    [],
    { tamperStatus: 'SEALED', failedSources: [hostile] }
  );

  assert.doesNotMatch(html, /<script>/i);
  assert.ok(
    html.includes('&' + 'lt;script' + '&' + 'gt;'),
    'the hostile text must appear in escaped form'
  );
});

test('the report renders without a seal record and without verification input', () => {
  const html = buildAuditReportHtml(null, 'PAY-42');

  assert.match(html, /Aegis Shield Compliance Audit Report/);
  assert.match(html, /No segregation-of-duties verdict was recorded on the seal/i);
  assert.match(html, /No status transitions were recorded/);
  assert.match(html, /No tamper events were recorded for this seal/);
});

// ---------------------------------------------------------------------------
// Register integrity checkpoint section
// ---------------------------------------------------------------------------

test('the report quotes the Merkle root with its leaf count and coverage caveat', () => {
  const html = buildAuditReportHtml(makeSeal(), 'PAY-42', [], {
    tamperStatus: 'SEALED',
    failedSources: [],
    registerIntegrity: { root: 'f'.repeat(64), leafCount: 3 }
  });

  assert.match(html, /Register Integrity Checkpoint/);
  assert.ok(html.includes('f'.repeat(64)));
  assert.match(html, /3 chained seal record/);
  // The root must never be quoted without saying what it covers.
  assert.match(html, /covers ONLY the chained leaves/i);
  assert.match(html, /not a signature/i);
});

test('an empty register reports that no root exists rather than quoting nothing', () => {
  const html = buildAuditReportHtml(makeSeal(), 'PAY-42', [], {
    tamperStatus: 'SEALED',
    failedSources: [],
    registerIntegrity: null
  });

  assert.match(html, /Register Integrity Checkpoint/);
  assert.match(html, /no chained seal records/i);
});

test('a failed root computation is reported as an availability failure, not an empty register', () => {
  const html = buildAuditReportHtml(makeSeal(), 'PAY-42', [], {
    tamperStatus: 'SEALED',
    failedSources: [],
    registerIntegrity: null,
    registerIntegrityError: 'KVS read failed for "audit-index"'
  });

  assert.match(html, /could NOT be computed at export time/i);
  assert.match(html, /availability failure, not a finding/i);
  assert.doesNotMatch(html, /no chained seal records/i);
});

test('a hostile register-integrity value cannot inject markup into the page', () => {
  const hostile = '<script>alert(1)</script>';
  const html = buildAuditReportHtml(makeSeal(), 'PAY-42', [], {
    tamperStatus: 'SEALED',
    failedSources: [],
    registerIntegrity: { root: hostile, leafCount: 1 },
    registerIntegrityError: hostile
  });

  assert.doesNotMatch(html, /<script>/i);
  assert.ok(html.includes('&' + 'lt;script' + '&' + 'gt;'));
});
