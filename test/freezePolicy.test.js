import test from 'node:test';
import assert from 'node:assert/strict';
import {
  normaliseFreezeWindows,
  findActiveFreezeWindow,
  evaluateFreezeGate,
  buildFreezeBlockMessage
} from '../src/core/freezePolicy.js';
import { __reset as resetKvs, __store as kvsStore, __failKey as failKey } from './helpers/forge-kvs.mjs';

/**
 * CHANGE FREEZE POLICY TESTS
 * --------------------------
 * The freeze gate is the newest block in the workflow validator, and the
 * newest way to stop a transition tenant-wide. Two failure directions are
 * pinned here: a window that should freeze must freeze (including its
 * boundary instants), and a policy the app cannot understand must NOT be
 * waved through — a control that cannot read its own policy blocks.
 */

const NOW = Date.parse('2026-03-15T12:00:00.000Z');

test('no policy record is a legitimate "not frozen" state', () => {
  const result = normaliseFreezeWindows(undefined);
  assert.deepEqual(result.windows, []);
  assert.deepEqual(result.errors, []);
});

test('a non-list record is reported corrupt rather than treated as empty', () => {
  const result = normaliseFreezeWindows('freeze everything');
  assert.deepEqual(result.windows, []);
  assert.equal(result.errors.length, 1);
  assert.match(result.errors[0], /not a list/i);
});

test('malformed windows are rejected individually, valid ones survive', () => {
  const result = normaliseFreezeWindows([
    { start: '2026-03-15T00:00:00.000Z', end: '2026-03-16T00:00:00.000Z', label: 'Month-end close' },
    { start: 'not-a-date', end: '2026-03-16T00:00:00.000Z' },
    { start: '2026-03-16T00:00:00.000Z', end: '2026-03-15T00:00:00.000Z' }, // inverted
    null
  ]);
  assert.equal(result.windows.length, 1);
  assert.equal(result.errors.length, 3);
  assert.equal(result.windows[0].label, 'Month-end close');
});

test('valid windows normalise to epoch-ms bounds and canonical ISO strings', () => {
  const { windows } = normaliseFreezeWindows([
    { start: '2026-03-15T00:00:00.000Z', end: '2026-03-16T00:00:00.000Z' }
  ]);
  assert.equal(windows[0].startMs, Date.parse('2026-03-15T00:00:00.000Z'));
  assert.equal(windows[0].endMs, Date.parse('2026-03-16T00:00:00.000Z'));
  assert.equal(windows[0].startISO, '2026-03-15T00:00:00.000Z');
  assert.equal(windows[0].label, null);
});

test('the window boundary is start-inclusive and end-exclusive', () => {
  const { windows } = normaliseFreezeWindows([
    { start: '2026-03-15T00:00:00.000Z', end: '2026-03-16T00:00:00.000Z' }
  ]);
  const startMs = windows[0].startMs;
  const endMs = windows[0].endMs;
  assert.equal(findActiveFreezeWindow(windows, startMs), windows[0]);
  assert.equal(findActiveFreezeWindow(windows, endMs), null);
  assert.equal(findActiveFreezeWindow(windows, startMs - 1), null);
  assert.equal(findActiveFreezeWindow(windows, startMs + 1000), windows[0]);
});

test('back-to-back windows neither overlap nor leave a gap', () => {
  const { windows } = normaliseFreezeWindows([
    { start: '2026-03-15T00:00:00.000Z', end: '2026-03-16T00:00:00.000Z', label: 'first' },
    { start: '2026-03-16T00:00:00.000Z', end: '2026-03-17T00:00:00.000Z', label: 'second' }
  ]);
  assert.equal(findActiveFreezeWindow(windows, Date.parse('2026-03-16T00:00:00.000Z')).label, 'second');
  // NOW sits inside the first window: exactly one window covers it, never two.
  assert.equal(
    windows.filter((w) => w.startMs <= NOW && NOW < w.endMs).length,
    1
  );
  assert.equal(findActiveFreezeWindow(windows, NOW).label, 'first');
});

test('evaluateFreezeGate reads the stored policy and decides', async () => {
  resetKvs();
  kvsStore.set('policy:freeze', [
    { start: new Date(NOW - 3_600_000).toISOString(), end: new Date(NOW + 3_600_000).toISOString(), label: 'Active' }
  ]);
  const gate = await evaluateFreezeGate(NOW);
  assert.equal(gate.status, 'OK');
  assert.equal(gate.frozen, true);
  assert.equal(gate.window.label, 'Active');
});

test('evaluateFreezeGate reports CORRUPT for a record it cannot parse', async () => {
  resetKvs();
  kvsStore.set('policy:freeze', 'not-a-list');
  const gate = await evaluateFreezeGate(NOW);
  assert.equal(gate.status, 'CORRUPT');
  assert.equal(gate.frozen, false);
  assert.ok(gate.errors.length > 0);
});

test('evaluateFreezeGate propagates a KVS failure instead of deciding', async () => {
  resetKvs();
  failKey('policy:freeze');
  await assert.rejects(() => evaluateFreezeGate(NOW), /Simulated KVS failure/);
  failKey(null);
});

test('the freeze block message names the window and says it is a policy block', () => {
  const { windows } = normaliseFreezeWindows([
    { start: '2026-03-15T00:00:00.000Z', end: '2026-03-16T00:00:00.000Z', label: 'Month-end close' }
  ]);
  const message = buildFreezeBlockMessage('PAY-42', windows[0]);
  assert.match(message, /Change Freeze Window Active for PAY-42/);
  assert.match(message, /Month-end close/);
  assert.match(message, /2026-03-15T00:00:00\.000Z/);
  assert.match(message, /POLICY block, not a compliance finding/i);
  assert.doesNotMatch(message, /Segregation of Duties Violation/i);
});