import test from 'node:test';
import assert from 'node:assert/strict';
import { detectAnomalies, DEFAULT_THRESHOLDS } from '../src/core/anomalies.js';

/**
 * APPROVAL-BEHAVIOUR ANOMALY TESTS
 * --------------------------------
 * The anomaly panel is the most accusation-adjacent surface in the app,
 * so the tests pin both directions: a signal must fire when the pattern
 * is present (with its evidence keys), and must stay SILENT when the
 * pattern is absent or below threshold. A heuristic that fires on noise
 * is worse than no heuristic — it trains operators to ignore the panel.
 */

/** Build a minimal seal record for the heuristic input contract. */
function sealRecord({ issueKey, sealedBy, sealedAt, status = 'SEALED', resealHistory }) {
  return { issueKey, sealedBy, sealedAt, status, ...(resealHistory ? { resealHistory } : {}) };
}

const T0 = Date.parse('2026-03-02T10:00:00.000Z'); // 10:00 UTC — inside business hours
const iso = (offsetMs) => new Date(T0 + offsetMs).toISOString();

test('an empty population yields no anomalies and is reported as such', () => {
  const result = detectAnomalies([]);
  assert.deepEqual(result.anomalies, []);
  assert.equal(result.populationCount, 0);
  assert.equal(result.unattributedCount, 0);
  assert.equal(result.interpretation, 'OBSERVATION');
});

test('a burst at the default threshold raises exactly one signal with evidence', () => {
  const seals = [0, 1, 2, 3, 4].map((i) =>
    sealRecord({ issueKey: `PAY-${i}`, sealedBy: 'acct-burst', sealedAt: iso(i * 60_000) })
  );
  const result = detectAnomalies(seals);
  const bursts = result.anomalies.filter((a) => a.signal === 'approver_burst');
  assert.equal(bursts.length, 1);
  assert.equal(bursts[0].approver, 'acct-burst');
  assert.equal(bursts[0].count, 5);
  assert.equal(bursts[0].evidenceKeys.length, 5);
});

test('one seal below the burst threshold raises nothing', () => {
  const seals = [0, 1, 2, 3].map((i) =>
    sealRecord({ issueKey: `PAY-${i}`, sealedBy: 'acct-burst', sealedAt: iso(i * 60_000) })
  );
  const result = detectAnomalies(seals);
  assert.deepEqual(result.anomalies.filter((a) => a.signal === 'approver_burst'), []);
});

test('the burst window is honoured: five approvals over two hours are not a burst', () => {
  // Three at T0, two ninety minutes later: no single hour contains five.
  const seals = [
    sealRecord({ issueKey: 'PAY-1', sealedBy: 'acct-spread', sealedAt: iso(0) }),
    sealRecord({ issueKey: 'PAY-2', sealedBy: 'acct-spread', sealedAt: iso(60_000) }),
    sealRecord({ issueKey: 'PAY-3', sealedBy: 'acct-spread', sealedAt: iso(120_000) }),
    sealRecord({ issueKey: 'PAY-4', sealedBy: 'acct-spread', sealedAt: iso(90 * 60_000) }),
    sealRecord({ issueKey: 'PAY-5', sealedBy: 'acct-spread', sealedAt: iso(91 * 60_000) })
  ];
  const result = detectAnomalies(seals);
  assert.deepEqual(result.anomalies.filter((a) => a.signal === 'approver_burst'), []);
});

test('out-of-hours approvals raise the off-hours signal at threshold', () => {
  const night = Date.parse('2026-03-02T23:00:00.000Z');
  const seals = [
    sealRecord({ issueKey: 'PAY-1', sealedBy: 'acct-night', sealedAt: new Date(night).toISOString() }),
    sealRecord({ issueKey: 'PAY-2', sealedBy: 'acct-night', sealedAt: new Date(night + 60_000).toISOString() })
  ];
  const result = detectAnomalies(seals);
  const offHours = result.anomalies.filter((a) => a.signal === 'off_hours_approvals');
  assert.equal(offHours.length, 1);
  assert.equal(offHours[0].count, 2);
});

test('a single out-of-hours approval is below threshold and silent', () => {
  const night = Date.parse('2026-03-02T23:00:00.000Z');
  const seals = [sealRecord({ issueKey: 'PAY-1', sealedBy: 'acct-night', sealedAt: new Date(night).toISOString() })];
  const result = detectAnomalies(seals);
  assert.deepEqual(result.anomalies.filter((a) => a.signal === 'off_hours_approvals'), []);
});

test('business-hours approvals never raise the off-hours signal', () => {
  const seals = [0, 1].map((i) =>
    sealRecord({ issueKey: `PAY-${i}`, sealedBy: 'acct-day', sealedAt: iso(i * 60_000) })
  );
  const result = detectAnomalies(seals);
  assert.deepEqual(result.anomalies.filter((a) => a.signal === 'off_hours_approvals'), []);
});

test('the tamper-rate signal fires at the rate threshold and not below it', () => {
  const halfTampered = [
    sealRecord({ issueKey: 'PAY-1', sealedBy: 'acct-drift', sealedAt: iso(0), status: 'TAMPERED' }),
    sealRecord({ issueKey: 'PAY-2', sealedBy: 'acct-drift', sealedAt: iso(60_000), status: 'SEALED' })
  ];
  const result = detectAnomalies(halfTampered);
  const rates = result.anomalies.filter((a) => a.signal === 'approver_tamper_rate');
  assert.equal(rates.length, 1);
  assert.equal(rates[0].count, 1);

  // One seal cannot establish a rate: below tamperRateMinSeals it is silent.
  const single = [sealRecord({ issueKey: 'PAY-9', sealedBy: 'acct-drift', sealedAt: iso(0), status: 'TAMPERED' })];
  assert.deepEqual(detectAnomalies(single).anomalies.filter((a) => a.signal === 'approver_tamper_rate'), []);
});

test('re-seal churn raises the churn signal per issue', () => {
  const seals = [
    sealRecord({
      issueKey: 'PAY-1',
      sealedBy: 'acct-churn',
      sealedAt: iso(0),
      resealHistory: [{ at: iso(-7200_000) }, { at: iso(-3600_000) }]
    })
  ];
  const result = detectAnomalies(seals);
  const churn = result.anomalies.filter((a) => a.signal === 'issue_reseal_churn');
  assert.equal(churn.length, 1);
  assert.equal(churn[0].issueKey, 'PAY-1');
  assert.equal(churn[0].count, 2);
});

test('records without an attributable approver are counted, not dropped or guessed', () => {
  const seals = [
    sealRecord({ issueKey: 'PAY-1', sealedBy: null, sealedAt: iso(0) }),
    sealRecord({ issueKey: 'PAY-2', sealedBy: 'acct-x', sealedAt: 'not-a-timestamp' })
  ];
  const result = detectAnomalies(seals);
  assert.equal(result.populationCount, 2);
  assert.equal(result.unattributedCount, 2);
  assert.deepEqual(result.anomalies, []);
});

test('threshold overrides are honoured and garbage overrides fall back to defaults', () => {
  const seals = [0, 1, 2].map((i) =>
    sealRecord({ issueKey: `PAY-${i}`, sealedBy: 'acct-small', sealedAt: iso(i * 60_000) })
  );
  // Lower the burst count to 3: the same population now signals.
  const tuned = detectAnomalies(seals, { thresholds: { burstCount: 3 } });
  assert.equal(tuned.anomalies.filter((a) => a.signal === 'approver_burst').length, 1);

  // A NaN or negative override must not disable or invert the signal.
  const garbage = detectAnomalies(seals, { thresholds: { burstCount: NaN, offHoursMinSeals: -4 } });
  assert.equal(garbage.thresholds.burstCount, DEFAULT_THRESHOLDS.burstCount);
  assert.equal(garbage.thresholds.offHoursMinSeals, DEFAULT_THRESHOLDS.offHoursMinSeals);
});

test('every anomaly carries the evidence keys a reviewer needs', () => {
  const seals = [0, 1, 2, 3, 4].map((i) =>
    sealRecord({ issueKey: `PAY-${i}`, sealedBy: 'acct-burst', sealedAt: iso(i * 60_000) })
  );
  const result = detectAnomalies(seals);
  for (const anomaly of result.anomalies) {
    assert.ok(Array.isArray(anomaly.evidenceKeys), `signal ${anomaly.signal} has no evidence list`);
    assert.equal(typeof anomaly.detail, 'string');
    assert.equal(typeof anomaly.signal, 'string');
  }
});