import test from 'node:test';
import assert from 'node:assert/strict';
import {
  normaliseJsmPolicy,
  evaluateJsmRequesterGate,
  buildJsmRequesterBlockMessage,
  buildJsmUnknownRequesterMessage,
  DEFAULT_JSM_ISSUE_TYPES
} from '../src/core/jsmPolicy.js';
import { __reset as resetApi, __on as onApi, __response as response, calls as apiCalls } from './helpers/forge-api.mjs';
import { __reset as resetKvs, __store as kvsStore, __failKey as failKey } from './helpers/forge-kvs.mjs';
import { makeIssue } from './helpers/fixtures.mjs';

/**
 * C4 — JSM requester-independence gate (unit level).
 *
 * The validator integration lives in sodWorkflowValidator.test.js; this
 * file pins the policy normalisation, the gate verdicts and the message
 * discipline (violation vs availability) of core/jsmPolicy.js.
 */

function jsmIssue(fieldsOverrides = {}) {
  return makeIssue({ fields: { issuetype: { name: 'Service Request' }, ...fieldsOverrides } });
}

function setup({ policy, issue = jsmIssue() } = {}) {
  resetApi();
  resetKvs();
  if (policy !== undefined) kvsStore.set('policy:jsm', policy);
  onApi('/rest/api/3/issue/PAY-42', () => response({ json: issue }));
}

function jiraIssueCalls() {
  return apiCalls.filter(c => c.product === 'jira' && c.url.includes('/rest/api/3/issue/'));
}

// ---------------------------------------------------------------------------
// Policy normalisation
// ---------------------------------------------------------------------------

test('no record → the disclosed default list, flagged isDefault', () => {
  const policy = normaliseJsmPolicy(undefined);
  assert.deepEqual(policy.requestIssueTypes, DEFAULT_JSM_ISSUE_TYPES);
  assert.equal(policy.isDefault, true);
  assert.deepEqual(policy.errors, []);
});

test('a non-object record is CORRUPT, never silently defaulted', () => {
  for (const raw of ['nope', 42, ['Service Request']]) {
    const policy = normaliseJsmPolicy(raw);
    assert.ok(policy.errors.length > 0, `expected errors for ${JSON.stringify(raw)}`);
    assert.equal(policy.isDefault, false);
  }
});

test('a record without requestIssueTypes is CORRUPT', () => {
  const policy = normaliseJsmPolicy({ somethingElse: true });
  assert.equal(policy.errors.length, 1);
  assert.match(policy.errors[0], /requestIssueTypes/);
});

test('malformed entries are reported and the rest are kept', () => {
  const policy = normaliseJsmPolicy({ requestIssueTypes: ['Service Request', '', 42, null] });
  assert.deepEqual(policy.requestIssueTypes, ['Service Request']);
  assert.equal(policy.errors.length, 3);
});

test('entries are trimmed and case-insensitively deduped', () => {
  const policy = normaliseJsmPolicy({ requestIssueTypes: [' service request ', 'Service Request', 'Change Enablement'] });
  assert.deepEqual(policy.requestIssueTypes, ['service request', 'Change Enablement']);
  assert.deepEqual(policy.errors, []);
});

test('an explicit empty list is a valid disabled state, not corrupt', () => {
  const policy = normaliseJsmPolicy({ requestIssueTypes: [] });
  assert.deepEqual(policy.requestIssueTypes, []);
  assert.deepEqual(policy.errors, []);
});

// ---------------------------------------------------------------------------
// Gate verdicts
// ---------------------------------------------------------------------------

test('a non-JSM issue type passes the gate untouched and returns the issue read', async () => {
  setup({ issue: makeIssue() }); // issuetype 'Task'
  const gate = await evaluateJsmRequesterGate('PAY-42', 'acct-approver');
  assert.equal(gate.status, 'OK');
  assert.equal(gate.isJsmRequest, false);
  assert.equal(gate.isDefault, true);
  assert.ok(gate.issue, 'the gate must return its issue read for the clearance gate to share');
});

test('a service request with an independent requester passes and names the requester', async () => {
  setup();
  const gate = await evaluateJsmRequesterGate('PAY-42', 'acct-approver');
  assert.equal(gate.status, 'OK');
  assert.equal(gate.isJsmRequest, true);
  assert.equal(gate.requesterAccountId, 'acct-reporter');
});

test('issue-type matching is case-insensitive', async () => {
  setup({ issue: jsmIssue({ issuetype: { name: 'service request' } }) });
  const gate = await evaluateJsmRequesterGate('PAY-42', 'acct-approver');
  assert.equal(gate.status, 'OK');
  assert.equal(gate.isJsmRequest, true);
});

test('the requester approving their own request is BLOCKED as a named violation', async () => {
  setup();
  const gate = await evaluateJsmRequesterGate('PAY-42', 'acct-reporter');
  assert.equal(gate.status, 'BLOCKED');
  assert.equal(gate.reason, 'REQUESTER_IS_ACTOR');
  assert.equal(gate.requesterAccountId, 'acct-reporter');
});

test('an anonymous service request (no reporter) fails closed as REQUESTER_UNKNOWN', async () => {
  setup({ issue: jsmIssue({ reporter: null }) });
  const gate = await evaluateJsmRequesterGate('PAY-42', 'acct-approver');
  assert.equal(gate.status, 'BLOCKED');
  assert.equal(gate.reason, 'REQUESTER_UNKNOWN');
});

test('a reporter without an accountId also fails closed as REQUESTER_UNKNOWN', async () => {
  setup({ issue: jsmIssue({ reporter: { displayName: 'Anonymous' } }) });
  const gate = await evaluateJsmRequesterGate('PAY-42', 'acct-approver');
  assert.equal(gate.status, 'BLOCKED');
  assert.equal(gate.reason, 'REQUESTER_UNKNOWN');
});

test('a missing actor on a JSM issue fails closed as ACTOR_UNKNOWN', async () => {
  setup();
  const gate = await evaluateJsmRequesterGate('PAY-42', null);
  assert.equal(gate.status, 'BLOCKED');
  assert.equal(gate.reason, 'ACTOR_UNKNOWN');
});

test('a corrupt policy record is CORRUPT and the issue is never fetched', async () => {
  setup({ policy: 'nope' });
  const gate = await evaluateJsmRequesterGate('PAY-42', 'acct-approver');
  assert.equal(gate.status, 'CORRUPT');
  assert.equal(gate.isJsmRequest, false);
  assert.equal(jiraIssueCalls().length, 0, 'a corrupt policy must short-circuit before any issue read');
});

test('an empty policy list disables the gate without reading the issue', async () => {
  setup({ policy: { requestIssueTypes: [] } });
  const gate = await evaluateJsmRequesterGate('PAY-42', 'acct-approver');
  assert.equal(gate.status, 'OK');
  assert.equal(gate.policyDisabled, true);
  assert.equal(gate.isJsmRequest, false);
  assert.equal(jiraIssueCalls().length, 0);
});

test('a KVS failure on the policy record propagates — the caller fails closed', async () => {
  setup();
  failKey('policy:jsm');
  await assert.rejects(() => evaluateJsmRequesterGate('PAY-42', 'acct-approver'), /policy:jsm/);
});

test('an issue-read failure propagates — never a silent pass', async () => {
  setup();
  onApi('/rest/api/3/issue/PAY-42', () => { throw new Error('simulated Jira outage'); });
  await assert.rejects(() => evaluateJsmRequesterGate('PAY-42', 'acct-approver'));
});

// ---------------------------------------------------------------------------
// Message discipline
// ---------------------------------------------------------------------------

test('the requester-is-actor message names the rule, the requester and the basis', () => {
  const message = buildJsmRequesterBlockMessage('PAY-42', 'acct-reporter');
  assert.match(message, /Service Request Independence/);
  assert.match(message, /acct-reporter/);
  assert.match(message, /cannot be the person who approves/);
  assert.match(message, /SOX Section 404/);
  // The disclosed limitation travels with the violation.
  assert.match(message, /reporter field/);
});

test('the unknown-requester message is an availability failure, not an accusation', () => {
  const message = buildJsmUnknownRequesterMessage('PAY-42');
  assert.match(message, /requester could not be identified/i);
  assert.match(message, /control coverage failure/i);
  assert.match(message, /NOT an assertion/i);
  assert.doesNotMatch(message, /Segregation of Duties Violation/i);
});