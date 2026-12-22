import test from 'node:test';
import assert from 'node:assert/strict';
import { verificationSweepHandler } from '../src/triggers/verificationSweep.js';
import { __reset as resetApi, __on as onApi, __response as response, calls } from './helpers/forge-api.mjs';
import { __reset as resetKvs, __store as kvsStore, __failKey as failKey } from './helpers/forge-kvs.mjs';
import { makeIssue, makeSeal, withLinkedPages } from './helpers/fixtures.mjs';
import { computeHash, buildIssueSnapshot, buildPageEvidence, extractPRLinks } from '../src/core/hasher.js';
import { extractLinkedPageIds } from '../src/core/confluenceLinks.js';

/**
 * SCHEDULED SWEEP TESTS
 * ---------------------
 * The sweep is the app's blind-spot closer: it must void drifted seals
 * that no event reported, must NOT alert on seals the watcher already
 * alerted on, must treat unreadable evidence as a coverage gap rather
 * than a finding, and must never throw into the platform's retry loop.
 */

/** Register the Jira routes for one issue key, mirroring the watcher tests. */
function routeIssue(key, { issue = makeIssue(), pages = {}, remoteLinks = [] } = {}) {
  const links = withLinkedPages(remoteLinks, pages);
  onApi(`/rest/api/3/issue/${key}/comment`, () => response({ json: { comments: [] } }));
  onApi(`/rest/api/3/issue/${key}/remotelink`, () => response({ json: links }));
  onApi(`/rest/api/3/issue/${key}`, () => response({ json: issue }));
  return links;
}

/** Register the shared Confluence/Graph/user routes once per test. */
function routeShared() {
  onApi('/wiki/api/v2/pages/', () => response({ status: 404, text: 'not found' }));
  onApi('/wiki/rest/api/content/', () => response({ json: { createdBy: { accountId: 'acct-creator' }, results: [] } }));
  onApi('aegis_getCrossProductContext', () => response({ json: { data: { devOps: { issueWorkspaceAssociations: { nodes: [] } } } } }));
  onApi('/rest/api/3/user?', () => response({ json: { displayName: 'Resolved', avatarUrls: {} } }));
}

/** Store a seal whose digest matches the live state served for `key`. */
function storeSealFor(key, links) {
  const issue = makeIssue();
  const snapshot = buildIssueSnapshot(issue, [], extractPRLinks(links), extractLinkedPageIds(links));
  kvsStore.set(`seal:${key}`, makeSeal({
    sealedHash: computeHash(snapshot),
    snapshot,
    linkedPageIds: extractLinkedPageIds(links)
  }));
  // The audit index is what listAllSeals (and therefore the sweep) walks;
  // a seal record alone is invisible to it. Newest-first, as storage writes it.
  const index = kvsStore.get('audit-index');
  kvsStore.set('audit-index', Array.isArray(index) ? [key, ...index] : [key]);
}

function resetEnv() {
  resetApi();
  resetKvs();
  routeShared();
}

function sweepState() {
  return kvsStore.get('sweep:last');
}

function commentPosts() {
  return calls.filter(c => c.product === 'jira' && c.method === 'POST' && c.url.includes('/comment'));
}

// ---------------------------------------------------------------------------

test('an empty register produces a clean zeroed run record', async () => {
  resetEnv();
  await verificationSweepHandler();
  const state = sweepState();
  assert.equal(state.population, 0);
  assert.equal(state.verified, 0);
  assert.equal(state.tampered, 0);
  assert.equal(state.failed, 0);
  assert.equal(typeof state.lastRunAt, 'string');
});

test('an intact seal is verified and left untouched', async () => {
  resetEnv();
  const links = routeIssue('PAY-42');
  storeSealFor('PAY-42', links);

  await verificationSweepHandler();

  const state = sweepState();
  assert.equal(state.population, 1);
  assert.equal(state.verified, 1);
  assert.equal(state.tampered, 0);
  assert.equal(state.indeterminate, 0);
  assert.equal(state.failed, 0);
  assert.equal(kvsStore.get('seal:PAY-42').status, 'SEALED');
  assert.equal(commentPosts().length, 0);
});

test('drift the watcher never saw is voided and alerted by the sweep', async () => {
  resetEnv();
  const links = routeIssue('PAY-42');
  storeSealFor('PAY-42', links);

  // The issue changes with no event delivered to the watcher: only the
  // sweep can catch this.
  onApi('/rest/api/3/issue/PAY-42', () => response({ json: makeIssue({ fields: { summary: 'Edited in the blind spot' } }) }));

  await verificationSweepHandler();

  assert.equal(kvsStore.get('seal:PAY-42').status, 'TAMPERED');
  const posts = commentPosts();
  assert.equal(posts.length, 1);
  assert.match(kvsStore.get('seal:PAY-42').tamperEvents.at(-1).field, /scheduled_sweep/);
  const state = sweepState();
  assert.equal(state.tampered, 1);
  assert.equal(state.verified, 0);
});

test('a seal the watcher already alerted on is voided but not re-alerted', async () => {
  resetEnv();
  const links = routeIssue('PAY-42');
  storeSealFor('PAY-42', links);
  // The watcher alerted one second ago: inside the shared debounce window.
  kvsStore.get('seal:PAY-42').lastTamperAlertAt = new Date().toISOString();
  onApi('/rest/api/3/issue/PAY-42', () => response({ json: makeIssue({ fields: { summary: 'Changed' } }) }));

  await verificationSweepHandler();

  assert.equal(kvsStore.get('seal:PAY-42').status, 'TAMPERED');
  assert.equal(commentPosts().length, 0, 'the debounce window must suppress the duplicate alert');
});

test('a seal already TAMPERED is not re-voided or re-alerted', async () => {
  resetEnv();
  const links = routeIssue('PAY-42');
  storeSealFor('PAY-42', links);
  kvsStore.get('seal:PAY-42').status = 'TAMPERED';
  onApi('/rest/api/3/issue/PAY-42', () => response({ json: makeIssue({ fields: { summary: 'Changed' } }) }));

  const eventsBefore = kvsStore.get('seal:PAY-42').tamperEvents.length;
  await verificationSweepHandler();

  assert.equal(kvsStore.get('seal:PAY-42').tamperEvents.length, eventsBefore, 'no duplicate tamper event');
  assert.equal(commentPosts().length, 0);
  assert.equal(sweepState().tampered, 0);
});

test('an unreadable issue is a coverage gap, not a finding', async () => {
  resetEnv();
  const links = routeIssue('PAY-42');
  storeSealFor('PAY-42', links);
  onApi('/rest/api/3/issue/PAY-42', () => { throw new Error('boom'); });

  await verificationSweepHandler();

  const state = sweepState();
  assert.equal(state.indeterminate, 1);
  assert.equal(state.tampered, 0);
  assert.equal(kvsStore.get('seal:PAY-42').status, 'SEALED');
  assert.equal(commentPosts().length, 0);
});

test('an unreadable seal record is not swept and not counted as verified', async () => {
  resetEnv();
  const links = routeIssue('PAY-42');
  storeSealFor('PAY-42', links);
  failKey('seal:PAY-42');

  await verificationSweepHandler();

  // The record is unreadable, so it is not LIVE and never enters a batch.
  // The honest run record is a zeroed population — not a verified seal.
  const state = sweepState();
  assert.equal(state.population, 0);
  assert.equal(state.verified, 0);
  assert.equal(state.tampered, 0);
  assert.equal(commentPosts().length, 0);
  failKey(null);
});

test('a failed alert still leaves the seal voided and is counted as a failure', async () => {
  resetEnv();
  const links = routeIssue('PAY-42');
  storeSealFor('PAY-42', links);
  onApi('/rest/api/3/issue/PAY-42', () => response({ json: makeIssue({ fields: { summary: 'Changed' } }) }));
  // The void must survive a failed alert post: status first, comment second.
  onApi('/rest/api/3/issue/PAY-42/comment', () => { throw new Error('comment post failed'); });

  await verificationSweepHandler();

  assert.equal(kvsStore.get('seal:PAY-42').status, 'TAMPERED');
  const state = sweepState();
  assert.equal(state.tampered, 1);
  assert.equal(state.failed, 1);
});

test('the cursor round-robins and a corrupt cursor is normalised', async () => {
  resetEnv();
  const linksA = routeIssue('PAY-42');
  const linksB = routeIssue('PAY-43');
  storeSealFor('PAY-42', linksA);
  storeSealFor('PAY-43', linksB);
  // A stale/corrupt cursor from an older population must not crash the run.
  kvsStore.set('sweep:last', { cursor: 999 });

  await verificationSweepHandler();

  const state = sweepState();
  assert.equal(state.verified, 2);
  // 999 % 2 = 1 → the batch wraps → next cursor 1.
  assert.equal(state.cursor, 1);
});

test('demo artefacts are excluded from the swept population', async () => {
  resetEnv();
  const links = routeIssue('PAY-42');
  storeSealFor('PAY-42', links);
  kvsStore.get('seal:PAY-42').isDemo = true;

  await verificationSweepHandler();

  const state = sweepState();
  assert.equal(state.population, 0);
  assert.equal(state.verified, 0);
});

test('the sweep never throws, whatever the store does', async () => {
  resetEnv();
  const links = routeIssue('PAY-42');
  storeSealFor('PAY-42', links);
  // Whole-store failure: the run must log and return, not propagate.
  failKey('seal:PAY-42');
  failKey('audit-index');

  await verificationSweepHandler(); // must not reject

  failKey(null);
});