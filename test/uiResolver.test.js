import test from 'node:test';
import assert from 'node:assert/strict';
import { uiResolverHandler } from '../src/resolvers/uiResolver.js';
import { __reset as resetApi, __on as onApi, __response as response } from './helpers/forge-api.mjs';
import { __reset as resetKvs, __store as kvsStore, __failKey } from './helpers/forge-kvs.mjs';
import {
  makeIssue,
  makePage,
  makeComment,
  makeRemoteLink,
  makeSeal,
  withLinkedPages
} from './helpers/fixtures.mjs';
import { computeHash, buildIssueSnapshot, buildPageEvidence, extractPRLinks } from '../src/core/hasher.js';
import { computeChainHash, CHAIN_GENESIS, AUDIT_INDEX_CAP } from '../src/core/storage.js';
import { extractLinkedPageIds } from '../src/core/confluenceLinks.js';
import { callResolver } from './helpers/forge-resolver.mjs';

/**
 * The resolver is the boundary between the UI and the compliance engine.
 * `approveAndSeal` is the operation that creates evidence, so every way it
 * can be wrong is tested here.
 */

/**
 * Install a baseline environment: one issue, one comment, one linked
 * Confluence page, one linked PR, and a healthy Teamwork Graph.
 */
function setupEnv({ issue = makeIssue(), comments = [], remoteLinks, pages = {} } = {}) {
  resetApi();
  resetKvs();

  const links = remoteLinks || withLinkedPages([], pages);

  onApi('/rest/api/3/issue/PAY-42/comment', () => response({ json: { comments } }));
  onApi('/rest/api/3/issue/PAY-42/remotelink', () => response({ json: links }));
  onApi('/rest/api/3/issue/PAY-42', () => response({ json: issue }));
  onApi('/wiki/api/v2/pages/', ({ url }) => {
    const id = url.match(/pages\/(\d+)/)?.[1];
    const page = pages[id];
    return page ? response({ json: page }) : response({ status: 404, text: 'not found' });
  });
  onApi('/wiki/rest/api/content/', () => response({ json: {
    createdBy: { accountId: 'acct-page-creator' },
    results: [{ contributors: { publishers: { users: [{ accountId: 'acct-spec-editor' }] } } }]
  } }));
  onApi('aegis_getCrossProductContext', () => response({ json: { data: { devOps: { issueWorkspaceAssociations: { nodes: [] } } } } }));
  onApi('aegis_getIssueTeams', () => response({ json: { data: { jira: { issue: { assignee: { teams: { nodes: [] } } } } } } }));
  onApi('aegis_getTeamMembers', () => response({ json: { data: { team: { members: { nodes: [] } } } } }));
  onApi('/rest/api/3/user?', () => response({ json: { displayName: 'Resolved Name', avatarUrls: {} } }));
  onApi('/rest/api/3/project/search', () => response({ json: { values: [{ key: 'PAY', id: '1', name: 'Payments' }] } }));
  onApi('/rest/api/3/user/assignable/search', () => response({ json: [
    { accountId: 'acct-clean-1', displayName: 'Nina Neutral' }
  ] }));
  onApi('/rest/api/3/serverInfo', () => response({ json: { baseUrl: 'https://acme.atlassian.net' } }));

  return { issue, comments, links, pages };
}

/** A resolver payload for the acting (independent) approver. */
const APPROVER = { issueKey: 'PAY-42', accountId: 'acct-clean-1' };

// ---------------------------------------------------------------------------
// approveAndSeal — happy path
// ---------------------------------------------------------------------------

test('approveAndSeal seals the issue for an independent approver', async () => {
  const env = setupEnv({
    pages: { '101': makePage({ id: '101' }) },
    remoteLinks: [
      makeRemoteLink('https://acme.atlassian.net/wiki/spaces/SPACE/pages/101', 'Runbook'),
      makeRemoteLink('https://github.com/acme/pay/pull/42', 'PR #42')
    ]
  });

  const result = await callResolver(uiResolverHandler, 'approveAndSeal', {
    payload: { issueKey: 'PAY-42' },
    context: { accountId: 'acct-clean-1' }
  });

  assert.equal(result.status, 'SEALED');
  assert.equal(result.sealedBy, 'acct-clean-1');
  assert.ok(result.sealedHash);
  assert.equal(result.sealedHash.length, 64);

  const seal = kvsStore.get('seal:PAY-42');
  assert.ok(seal, 'the seal must be persisted');
  assert.equal(seal.status, 'SEALED');
  assert.equal(seal.sealedBy, 'acct-clean-1');
  assert.deepEqual(seal.linkedPageIds, ['101']);
});

test('approveAndSeal stores a hash that matches the stored snapshot', async () => {
  setupEnv({ pages: { '101': makePage({ id: '101' }) } });
  await callResolver(uiResolverHandler, 'approveAndSeal', {
    payload: { issueKey: 'PAY-42' },
    context: { accountId: 'acct-clean-1' }
  });

  const seal = kvsStore.get('seal:PAY-42');
  assert.equal(computeHash(seal.snapshot), seal.sealedHash, 'the stored digest must match the stored snapshot');
});

test('approveAndSeal records the linked specification set in the snapshot', async () => {
  setupEnv({ pages: { '101': makePage({ id: '101' }) } });
  await callResolver(uiResolverHandler, 'approveAndSeal', {
    payload: { issueKey: 'PAY-42' },
    context: { accountId: 'acct-clean-1' }
  });

  const seal = kvsStore.get('seal:PAY-42');
  assert.deepEqual(seal.snapshot.linkedPageIds, ['101']);
  assert.equal(seal.snapshot.linkedPages.length, 1);
  assert.ok(seal.snapshot.linkedPages[0].bodyHash);
});

test('approveAndSeal registers a doc-watch entry for every linked page', async () => {
  setupEnv({ pages: { '101': makePage({ id: '101' }) } });
  await callResolver(uiResolverHandler, 'approveAndSeal', {
    payload: { issueKey: 'PAY-42' },
    context: { accountId: 'acct-clean-1' }
  });

  assert.deepEqual(kvsStore.get('doc-watch:101'), ['PAY-42']);
});

// ---------------------------------------------------------------------------
// approveAndSeal — fail closed
// ---------------------------------------------------------------------------

test('approveAndSeal refuses to seal without an identified actor', async () => {
  setupEnv();
  const result = await callResolver(uiResolverHandler, 'approveAndSeal', {
    payload: { issueKey: 'PAY-42' },
    context: {}
  });

  assert.equal(result.status, 'BLOCKED');
  assert.equal(result.error, 'NO_ACTOR');
  assert.equal(kvsStore.get('seal:PAY-42'), undefined, 'no seal may be written');
});

test('approveAndSeal refuses to seal when the actor is a contributor', async () => {
  setupEnv({ comments: [makeComment('acct-clean-1', 'Nina')] });
  const result = await callResolver(uiResolverHandler, 'approveAndSeal', {
    payload: { issueKey: 'PAY-42' },
    context: { accountId: 'acct-clean-1' }
  });

  assert.equal(result.status, 'BLOCKED');
  assert.equal(result.error, 'SOD_CONFLICT');
  assert.equal(kvsStore.get('seal:PAY-42'), undefined);
});

test('approveAndSeal refuses to seal when the contributor record is incomplete', async () => {
  setupEnv();
  onApi('/wiki/rest/api/content/', () => response({ status: 500, text: 'boom' }));
  // Ensure a linked page exists so the history endpoint is consulted.
  onApi('/rest/api/3/issue/PAY-42/remotelink', () => response({ json: [
    makeRemoteLink('https://acme.atlassian.net/wiki/spaces/SPACE/pages/101', 'Runbook')
  ] }));

  const result = await callResolver(uiResolverHandler, 'approveAndSeal', {
    payload: { issueKey: 'PAY-42' },
    context: { accountId: 'acct-clean-1' }
  });

  assert.equal(result.status, 'BLOCKED');
  assert.equal(result.error, 'INCOMPLETE_COVERAGE');
  assert.equal(kvsStore.get('seal:PAY-42'), undefined);
});

test('approveAndSeal refuses to seal when a linked specification cannot be read', async () => {
  // A seal must attest to the exact content that was approved. Sealing a
  // placeholder for a document we never read produced a seal that claimed
  // coverage of a spec it had not seen, and guaranteed a false tamper
  // event at the next verification.
  setupEnv({ pages: { '101': makePage({ id: '101' }) } });
  onApi('/wiki/api/v2/pages/', () => response({ status: 404, text: 'not found' }));

  const result = await callResolver(uiResolverHandler, 'approveAndSeal', {
    payload: { issueKey: 'PAY-42' },
    context: { accountId: 'acct-clean-1' }
  });

  assert.equal(result.status, 'BLOCKED');
  assert.equal(result.error, 'INCOMPLETE_COVERAGE');
  assert.match(result.message, /101/);
  assert.equal(kvsStore.get('seal:PAY-42'), undefined);
});

test('approveAndSeal refuses to seal when the remote links cannot be read', async () => {
  setupEnv();
  onApi('/rest/api/3/issue/PAY-42/remotelink', () => response({ status: 500, text: 'boom' }));

  const result = await callResolver(uiResolverHandler, 'approveAndSeal', {
    payload: { issueKey: 'PAY-42' },
    context: { accountId: 'acct-clean-1' }
  });

  assert.equal(result.status, 'BLOCKED');
  assert.equal(result.error, 'INCOMPLETE_COVERAGE');
  assert.equal(kvsStore.get('seal:PAY-42'), undefined);
});

test('approveAndSeal refuses to seal when the issue cannot be read', async () => {
  setupEnv();
  onApi('/rest/api/3/issue/PAY-42', () => response({ status: 500, text: 'boom' }));

  const result = await callResolver(uiResolverHandler, 'approveAndSeal', {
    payload: { issueKey: 'PAY-42' },
    context: { accountId: 'acct-clean-1' }
  });

  assert.equal(result.status, 'BLOCKED');
  assert.equal(result.error, 'INCOMPLETE_COVERAGE');
  assert.equal(kvsStore.get('seal:PAY-42'), undefined);
});

// ---------------------------------------------------------------------------
// approveAndSeal — audit lineage
// ---------------------------------------------------------------------------

test('approveAndSeal preserves the tamper event history when re-sealing', async () => {
  // Regression: re-sealing wrote `tamperEvents: []`, erasing the record of
  // the violation at the exact moment it was remediated — so the published
  // audit record showed a clean approval.
  setupEnv({ pages: { '101': makePage({ id: '101' }) } });

  kvsStore.set('seal:PAY-42', makeSeal({
    sealedHash: 'b'.repeat(64),
    status: 'TAMPERED',
    tamperEvents: [{
      field: 'issue_snapshot',
      actor: 'acct-user',
      detectedAt: '2026-01-01T00:00:00.000Z',
      diff: ['Field "summary" changed']
    }],
    resealHistory: []
  }));

  const result = await callResolver(uiResolverHandler, 'approveAndSeal', {
    payload: { issueKey: 'PAY-42' },
    context: { accountId: 'acct-clean-1' }
  });

  assert.equal(result.status, 'SEALED');
  const seal = kvsStore.get('seal:PAY-42');
  assert.equal(seal.tamperEvents.length, 1, 'the tamper event must survive the re-seal');
  assert.equal(seal.tamperEvents[0].actor, 'acct-user');
  assert.equal(seal.resealHistory.length, 1, 'the superseded approval must be recorded');
  assert.equal(seal.resealHistory[0].sealedHash, 'b'.repeat(64));
  assert.equal(seal.resealHistory[0].supersededBy, 'acct-clean-1');
});

test('approveAndSeal records the first approval without a reseal history', async () => {
  setupEnv({ pages: { '101': makePage({ id: '101' }) } });
  await callResolver(uiResolverHandler, 'approveAndSeal', {
    payload: { issueKey: 'PAY-42' },
    context: { accountId: 'acct-clean-1' }
  });

  const seal = kvsStore.get('seal:PAY-42');
  assert.deepEqual(seal.resealHistory, []);
  assert.deepEqual(seal.tamperEvents, []);
});

// ---------------------------------------------------------------------------
// getIssueClearance
// ---------------------------------------------------------------------------

test('getIssueClearance reports the full compliance state', async () => {
  setupEnv({ comments: [makeComment('acct-reporter', 'Rita Reporter')] });

  const result = await callResolver(uiResolverHandler, 'getIssueClearance', {
    payload: { issueKey: 'PAY-42' },
    context: { accountId: 'acct-reporter' }
  });

  assert.equal(result.status, 'OK');
  assert.equal(result.clearanceVerdict, 'CONFLICT');
  assert.equal(result.cleared, false);
  assert.equal(result.sealStatus, 'SOD_CONFLICT');
  assert.ok(result.contributors.length > 0);
});

test('getIssueClearance never reports a clean result for an unsealed issue', async () => {
  setupEnv();
  const result = await callResolver(uiResolverHandler, 'getIssueClearance', {
    payload: { issueKey: 'PAY-42' },
    context: { accountId: 'acct-clean-1' }
  });

  assert.equal(result.sealed, false);
  assert.equal(result.sealStatus, 'UNSEALED');
  assert.equal(result.cleared, true, 'an independent approver with no conflict is clear');
});

test('getIssueClearance returns an error for a missing issue key', async () => {
  setupEnv();
  const result = await callResolver(uiResolverHandler, 'getIssueClearance', {
    payload: {},
    context: {}
  });

  assert.equal(result.status, 'ERROR');
});

test('getIssueClearance surfaces INDETERMINATE as its own state', async () => {
  setupEnv();
  onApi('/rest/api/3/issue/PAY-42', () => response({ status: 503, text: 'unavailable' }));

  const result = await callResolver(uiResolverHandler, 'getIssueClearance', {
    payload: { issueKey: 'PAY-42' },
    context: { accountId: 'acct-clean-1' }
  });

  assert.equal(result.sealStatus, 'INDETERMINATE');
  assert.equal(result.cleared, false);
  assert.ok(result.failedSources.length > 0);
});

// ---------------------------------------------------------------------------
// reverifySeal
// ---------------------------------------------------------------------------

test('reverifySeal reports an intact seal', async () => {
  setupEnv({ pages: { '101': makePage({ id: '101' }) } });
  await callResolver(uiResolverHandler, 'approveAndSeal', {
    payload: { issueKey: 'PAY-42' },
    context: { accountId: 'acct-clean-1' }
  });

  const result = await callResolver(uiResolverHandler, 'reverifySeal', {
    payload: { issueKey: 'PAY-42' },
    context: { accountId: 'acct-clean-1' }
  });

  assert.equal(result.tampered, false);
  assert.equal(result.indeterminate, false);
  assert.equal(result.sealStatus, 'SEALED');
});

test('reverifySeal marks the seal TAMPERED and records the event', async () => {
  setupEnv({ pages: { '101': makePage({ id: '101' }) } });
  await callResolver(uiResolverHandler, 'approveAndSeal', {
    payload: { issueKey: 'PAY-42' },
    context: { accountId: 'acct-clean-1' }
  });

  onApi('/rest/api/3/issue/PAY-42', () => response({ json: makeIssue({ fields: { summary: 'Changed' } }) }));

  const result = await callResolver(uiResolverHandler, 'reverifySeal', {
    payload: { issueKey: 'PAY-42' },
    context: { accountId: 'acct-clean-1' }
  });

  assert.equal(result.tampered, true);
  assert.equal(result.sealStatus, 'TAMPERED');

  const seal = kvsStore.get('seal:PAY-42');
  assert.equal(seal.status, 'TAMPERED');
  assert.ok(seal.tamperEvents.length > 0);
});

// ---------------------------------------------------------------------------
// getSoxLedgerExport
// ---------------------------------------------------------------------------

test('the SOX ledger reports no assurance over an empty population', async () => {
  setupEnv();
  const result = await callResolver(uiResolverHandler, 'getSoxLedgerExport', {
    payload: {},
    context: {}
  });

  assert.equal(result.success, true);
  const ledger = result.data;
  assert.equal(ledger.executiveSummary.totalPopulationAudited, 0);
  assert.equal(ledger.executiveSummary.integrityPassRate, null, 'a 100% pass rate over zero samples is a false claim');
  assert.equal(
    ledger.auditLedgerMetadata.independentAuditConclusion.complianceStatus,
    'NO_POPULATION_AUDITED'
  );
  assert.equal(ledger.auditLedgerMetadata.independentAuditConclusion.dualControlEnforced, false);
});

test('the SOX ledger does not claim the storage is immutable', async () => {
  setupEnv();
  const result = await callResolver(uiResolverHandler, 'getSoxLedgerExport', { payload: {}, context: {} });
  const storage = result.data.auditLedgerMetadata.cryptographicStandard.storageMedium;

  assert.doesNotMatch(storage, /immutable/i);
  assert.match(storage, /not FIPS-validated/i);
});

test('the SOX ledger reports the population it actually measured', async () => {
  setupEnv({ pages: { '101': makePage({ id: '101' }) } });
  await callResolver(uiResolverHandler, 'approveAndSeal', {
    payload: { issueKey: 'PAY-42' },
    context: { accountId: 'acct-clean-1' }
  });

  const result = await callResolver(uiResolverHandler, 'getSoxLedgerExport', { payload: {}, context: {} });
  const ledger = result.data;

  assert.equal(ledger.executiveSummary.totalPopulationAudited, 1);
  assert.equal(ledger.executiveSummary.integrityPassRate, '100%');
  assert.equal(ledger.populationSampleCensus.length, 1);
  assert.equal(ledger.populationSampleCensus[0].releaseKey, 'PAY-42');
});

// ---------------------------------------------------------------------------
// The census claim.
//
// The export enumerates a bounded window of the register. When the window
// is smaller than the register, the ledger has to say so AND say how many
// records it did not reach. It used to derive "the remaining N" from two
// variables that were always equal, so the sentence it produced claimed
// that ZERO records had been left out while simultaneously saying the
// census was incomplete.
// ---------------------------------------------------------------------------

/**
 * Seed the KVS fake with `count` seal records that form a VALID hash
 * chain, most-recent-first in the audit index.
 *
 * The census window holds 1,000 records, so a register larger than that is
 * the only way to exercise the path where the export cannot reach every
 * record. Writing 1,001 seals through `saveSeal()` would re-link the
 * whole chain on every call; this writes the final state directly.
 *
 * @param {number} count
 * @param {object} [options]
 * @param {number} [options.demoCount] - how many of the NEWEST seals are demo content
 * @param {boolean} [options.capIndex] - apply the real audit-index cap: the
 *   index retains only the newest AUDIT_INDEX_CAP entries, so the oldest
 *   records age OUT of the index while their seal records remain in
 *   storage. This is what actually happens in production once a register
 *   grows past the cap.
 */
function seedRegister(count, { demoCount = 0, capIndex = false } = {}) {
  const keys = [];
  for (let i = 0; i < count; i++) keys.push(`PAY-${1000 + i}`);

  let prevHash = CHAIN_GENESIS;
  const records = new Map();

  // Oldest first, so the chain links are built in chronological order.
  for (let i = 0; i < count; i++) {
    const issueKey = keys[i];
    const sealedAt = new Date(Date.UTC(2026, 0, 1, 0, 0, i)).toISOString();
    const sealedHash = 'a'.repeat(64);
    const chain = {
      seq: i + 1,
      prevHash,
      hash: computeChainHash({ seq: i + 1, prevHash, sealedHash, sealedAt, issueKey })
    };
    prevHash = chain.hash;

    records.set(issueKey, {
      issueKey,
      sealedHash,
      sealedAt,
      createdAt: sealedAt,
      sealedBy: 'acct-clean-1',
      status: 'SEALED',
      snapshot: {
        snapshotVersion: '1.2',
        issue: { key: issueKey, summary: `Change ${i}` },
        linkedPageIds: [],
        linkedPages: [],
        linkedPRs: []
      },
      linkedPageIds: [],
      contributors: [],
      tamperEvents: [],
      statusHistory: [{ from: null, to: 'SEALED', at: sealedAt }],
      sodVerdict: 'CLEARED',
      chain
    });
  }

  // The newest `demoCount` seals are sandbox content.
  for (let i = 0; i < demoCount; i++) {
    records.get(keys[count - 1 - i]).isDemo = true;
  }

  // The audit index is most-recent-first. With `capIndex`, the index is
  // sliced to the real cap, so the oldest records age OUT of the index
  // while their seal records stay in storage — exactly the state a
  // production register reaches once it grows past 1,000 seals.
  const index = [...keys].reverse();
  kvsStore.set('audit-index', capIndex ? index.slice(0, AUDIT_INDEX_CAP) : index);
  for (const [key, record] of records) {
    kvsStore.set(`seal:${key}`, record);
  }

  return keys;
}

test('the ledger reports how many register records it did not enumerate', async () => {
  setupEnv();
  seedRegister(1050);

  const result = await callResolver(uiResolverHandler, 'getSoxLedgerExport', { payload: {}, context: {} });
  const summary = result.data.executiveSummary;

  assert.equal(summary.registerPopulation, 1050, 'the register holds 1,050 live non-demo seals');
  assert.equal(summary.totalPopulationAudited, 1000, 'the census window enumerates 1,000 of them');
  assert.equal(summary.recordsNotEnumerated, 50);
  assert.equal(summary.populationCensusComplete, false);
  assert.equal(summary.populationCapped, true);
  assert.match(summary.samplingMethodology, /50 record\(s\) were not enumerated/);

  // The old sentence claimed that zero records had been left out.
  assert.doesNotMatch(summary.samplingMethodology, /remaining 0 were not enumerated/i);
});

test('the ledger claims a full census only when it enumerated every record', async () => {
  setupEnv();
  seedRegister(3);

  const result = await callResolver(uiResolverHandler, 'getSoxLedgerExport', { payload: {}, context: {} });
  const summary = result.data.executiveSummary;

  assert.equal(summary.registerPopulation, 3);
  assert.equal(summary.recordsNotEnumerated, 0);
  assert.equal(summary.populationCensusComplete, true);
  assert.equal(summary.populationCapped, false);
  assert.match(summary.samplingMethodology, /100% full census/);

  // Drift detection is event-driven. The ledger must not describe itself
  // as providing "continuous assurance".
  assert.doesNotMatch(summary.samplingMethodology, /continuous assurance/i);
  assert.doesNotMatch(JSON.stringify(result.data), /continuous assurance/i);
});

test('excluded demo seals do not inflate the population the ledger claims', async () => {
  setupEnv();
  seedRegister(1050, { demoCount: 100 });

  const result = await callResolver(uiResolverHandler, 'getSoxLedgerExport', { payload: {}, context: {} });
  const summary = result.data.executiveSummary;

  // 100 of the newest seals are demo content, so they are excluded from
  // the population AND they occupy 100 slots of the census window.
  assert.equal(summary.demoSealsExcluded, 100);
  assert.equal(summary.registerPopulation, 950, '950 live non-demo seals exist in the register');
  assert.equal(summary.totalPopulationAudited, 900, 'the window reached 900 of them');
  assert.equal(summary.recordsNotEnumerated, 50);
  assert.equal(summary.populationCensusComplete, false);
});

test('the KPI strip discloses that it did not reach every register record', async () => {
  setupEnv();
  seedRegister(1050);

  const result = await callResolver(uiResolverHandler, 'getAuditMetrics', { payload: {}, context: {} });

  assert.equal(result.status, 'OK');
  assert.equal(result.populationCapped, true);
  assert.equal(result.registerPopulation, 1050);
  assert.equal(result.sealedCount, 1000);
});

// ---------------------------------------------------------------------------
// The SoD verdict must be EVIDENCE, not an inference from a missing field.
//
// The resolver refuses to seal an issue whose approver has a conflict, so
// a seal can only exist for a CLEARED approval — but the verdict was
// never written to the seal. The ledger therefore inferred compliance
// from the ABSENCE of a verdict, which made "no verdict was ever
// recorded" indistinguishable from "the approver was found independent".
// ---------------------------------------------------------------------------

test('approveAndSeal records the SoD verdict on the seal', async () => {
  setupEnv({ pages: { '101': makePage({ id: '101' }) } });
  await callResolver(uiResolverHandler, 'approveAndSeal', {
    payload: { issueKey: 'PAY-42' },
    context: { accountId: 'acct-clean-1' }
  });

  const seal = kvsStore.get('seal:PAY-42');
  assert.equal(seal.sodVerdict, 'CLEARED');
  assert.equal(seal.sodEvidence.verdict, 'CLEARED');
  assert.equal(seal.sodEvidence.candidate, 'acct-clean-1');
  // The Jira reporter, assignee and creator, plus the Confluence page
  // creator and the version publisher.
  assert.equal(seal.sodEvidence.contributorsExamined, 5);
});

test('a seal with no recorded SoD verdict is not reported as compliant', async () => {
  setupEnv();
  seedRegister(1);

  // Strip the verdict, as if the seal had been written before the verdict
  // was persisted. The chain hash does not cover this field, so the
  // register still verifies.
  const record = kvsStore.get('seal:PAY-1000');
  delete record.sodVerdict;
  kvsStore.set('seal:PAY-1000', record);

  const result = await callResolver(uiResolverHandler, 'getSoxLedgerExport', { payload: {}, context: {} });
  const ledger = result.data;
  const row = ledger.populationSampleCensus[0];

  assert.equal(row.segregationOfDutiesControl.status, 'INCOMPLETE_VERIFICATION');
  assert.equal(row.segregationOfDutiesControl.sodVerdict, null);
  assert.equal(ledger.executiveSummary.segregationOfDutiesUnverified, 1);
  assert.equal(
    ledger.auditLedgerMetadata.independentAuditConclusion.dualControlEnforced,
    false,
    'an unverified approval must not be reported as dual control being enforced'
  );
});

test('a seal with a recorded CLEARED verdict is reported as compliant', async () => {
  setupEnv();
  seedRegister(1);

  const result = await callResolver(uiResolverHandler, 'getSoxLedgerExport', { payload: {}, context: {} });
  const ledger = result.data;
  const row = ledger.populationSampleCensus[0];

  assert.equal(row.segregationOfDutiesControl.status, 'COMPLIANT_INDEPENDENT_SIGNOFF');
  assert.equal(row.segregationOfDutiesControl.sodVerdict, 'CLEARED');
  assert.equal(ledger.executiveSummary.segregationOfDutiesUnverified, 0);
  assert.equal(ledger.auditLedgerMetadata.independentAuditConclusion.dualControlEnforced, true);
});

// ---------------------------------------------------------------------------
// The ledger's own metadata must not claim to be an artefact it is not.
//
// Section 404(b) is the attestation obligation of a REGISTERED PUBLIC
// ACCOUNTING FIRM. A Forge application's JSON export is not one, and a
// document titled as a "404(b) Ledger" reads as exactly that.
// ---------------------------------------------------------------------------
test('the ledger does not present itself as a Section 404(b) attestation artefact', async () => {
  setupEnv();
  const result = await callResolver(uiResolverHandler, 'getSoxLedgerExport', { payload: {}, context: {} });
  const meta = result.data.auditLedgerMetadata;

  assert.doesNotMatch(
    meta.documentTitle,
    /404\(b\)/i,
    'the title must not claim to be a Section 404(b) artefact'
  );
  assert.doesNotMatch(
    meta.auditStandard,
    /404\(b\)\s*ITGC/i,
    'the standard must not present the ledger as an ITGC attestation'
  );
  // AS 2201 governs the AUDITOR's audit of management's assessment. It is
  // a real citation, but the ledger must say what role it plays.
  assert.match(meta.auditStandard, /AS 2201/);
  assert.match(meta.auditStandard, /neither management nor a registered public accounting firm/i);
});

test('the ledger names no Trust Services Criteria codes it has not read', async () => {
  setupEnv();
  const result = await callResolver(uiResolverHandler, 'getSoxLedgerExport', { payload: {}, context: {} });
  const meta = result.data.auditLedgerMetadata;

  const frameworkText = meta.frameworksAddressed.join(' ');

  // The criterion codes were never verified against the AICPA source, and
  // an unverifiable citation in an audit ledger is worse than none.
  assert.doesNotMatch(frameworkText, /\bCC\d+\.\d+/, 'no unverified criterion codes may be cited');
  assert.match(frameworkText, /performs no SOC 2 examination/i);
  assert.match(frameworkText, /claims no Trust Services Criteria/i);
});

test('the ledger names DORA Article 9 by its actual title', async () => {
  setupEnv();
  const result = await callResolver(uiResolverHandler, 'getSoxLedgerExport', { payload: {}, context: {} });
  const meta = result.data.auditLedgerMetadata;

  const frameworkText = meta.frameworksAddressed.join(' ');

  assert.match(frameworkText, /Article 9 \(Protection and prevention\)/);
  assert.doesNotMatch(
    frameworkText,
    /Protection of ICT systems/i,
    'that was never the title of Article 9'
  );
});

// ---------------------------------------------------------------------------
// Audit-register integrity — a broken hash chain must be REPORTED, with a
// reason, through every surface that talks about the population.
// ---------------------------------------------------------------------------

/**
 * Corrupt a stored seal so its chain link no longer matches its content.
 * This is the shape of the thing the chain exists to detect.
 */
function corruptSeal(issueKey) {
  const stored = kvsStore.get(`seal:${issueKey}`);
  stored.sealedHash = 'tampered-hash';
  kvsStore.set(`seal:${issueKey}`, stored);
}

test('the dashboard metrics report a broken audit chain', async () => {
  setupEnv({ pages: { '101': makePage({ id: '101' }) } });
  await callResolver(uiResolverHandler, 'approveAndSeal', {
    payload: { issueKey: 'PAY-42' },
    context: { accountId: 'acct-clean-1' }
  });
  corruptSeal('PAY-42');

  const result = await callResolver(uiResolverHandler, 'getAuditMetrics', { payload: {}, context: {} });

  assert.equal(result.status, 'OK');
  assert.equal(result.chainValid, false, 'the dashboard must not report a valid chain over a corrupted register');
  assert.ok(result.chainBrokenAt, 'the break position must be reported');
  assert.ok(result.chainReason, 'the break reason must be reported');
  assert.ok(
    String(result.chainReason).includes('PAY-42'),
    `the reason must name the broken seal: ${result.chainReason}`
  );
});

test('the SOX ledger reports a broken audit chain as an integrity failure', async () => {
  setupEnv({ pages: { '101': makePage({ id: '101' }) } });
  await callResolver(uiResolverHandler, 'approveAndSeal', {
    payload: { issueKey: 'PAY-42' },
    context: { accountId: 'acct-clean-1' }
  });
  corruptSeal('PAY-42');

  const result = await callResolver(uiResolverHandler, 'getSoxLedgerExport', { payload: {}, context: {} });
  const ledger = result.data;

  assert.equal(
    ledger.auditLedgerMetadata.independentAuditConclusion.complianceStatus,
    'AUDIT_REGISTER_INTEGRITY_FAILURE',
    'a broken chain outranks every other finding'
  );

  const chain = ledger.executiveSummary.auditRegisterChain;
  assert.equal(chain.valid, false);
  assert.ok(chain.brokenAt, 'the break position must be in the ledger');
  assert.ok(chain.reason, 'the break reason must be in the ledger');
  assert.match(chain.note, /BROKEN/i);
});

test('an intact register reports a valid chain on both surfaces', async () => {
  setupEnv({ pages: { '101': makePage({ id: '101' }) } });
  await callResolver(uiResolverHandler, 'approveAndSeal', {
    payload: { issueKey: 'PAY-42' },
    context: { accountId: 'acct-clean-1' }
  });

  const metrics = await callResolver(uiResolverHandler, 'getAuditMetrics', { payload: {}, context: {} });
  assert.equal(metrics.chainValid, true);
  assert.equal(metrics.chainBrokenAt, null);
  assert.equal(metrics.chainReason, null);

  const ledger = await callResolver(uiResolverHandler, 'getSoxLedgerExport', { payload: {}, context: {} });
  assert.equal(ledger.data.executiveSummary.auditRegisterChain.valid, true);
  assert.equal(ledger.data.executiveSummary.auditRegisterChain.brokenAt, null);
});

// ---------------------------------------------------------------------------
// A register that could not be CHECKED is neither valid nor broken.
//
// A KVS outage used to be reported as "Missing seal record for PAY-42" —
// an accusation that the tenant deleted a seal. It was the store failing,
// not the register being altered. These tests pin the two cases apart.
// ---------------------------------------------------------------------------

test('a seal record that cannot be read is NOT reported as a deletion', async () => {
  setupEnv({ pages: { '101': makePage({ id: '101' }) } });
  await callResolver(uiResolverHandler, 'approveAndSeal', {
    payload: { issueKey: 'PAY-42' },
    context: { accountId: 'acct-clean-1' }
  });

  // The store fails for this one key; everything else keeps working.
  __failKey('seal:PAY-42');

  const metrics = await callResolver(uiResolverHandler, 'getAuditMetrics', { payload: {}, context: {} });

  assert.equal(metrics.status, 'OK');
  assert.equal(metrics.chainIndeterminate, true, 'an unreadable record must not read as a clean chain');
  assert.notEqual(
    metrics.chainReason,
    'Missing seal record for PAY-42',
    'a read failure must not be phrased as a deletion'
  );
  assert.doesNotMatch(
    String(metrics.chainReason || ''),
    /\bmissing\b|\bdeleted\b|\bremoved\b/i,
    `an unreadable record must not be described as deleted: ${metrics.chainReason}`
  );

  // The record is not in the counts, so the counts must be disclosed as
  // a lower bound rather than presented as the whole register.
  assert.equal(metrics.unreadableCount, 1);
  assert.equal(metrics.corruptCount, 0);
});

test('the SOX ledger reports an unverifiable register as not verified, not as an integrity failure', async () => {
  setupEnv({ pages: { '101': makePage({ id: '101' }) } });
  await callResolver(uiResolverHandler, 'approveAndSeal', {
    payload: { issueKey: 'PAY-42' },
    context: { accountId: 'acct-clean-1' }
  });

  __failKey('seal:PAY-42');

  const result = await callResolver(uiResolverHandler, 'getSoxLedgerExport', { payload: {}, context: {} });
  const ledger = result.data;

  assert.notEqual(
    ledger.auditLedgerMetadata.independentAuditConclusion.complianceStatus,
    'AUDIT_REGISTER_INTEGRITY_FAILURE',
    'an outage must not be exported as evidence that records were altered'
  );

  const chain = ledger.executiveSummary.auditRegisterChain;
  assert.equal(chain.indeterminate, true);
  assert.equal(chain.valid, false, 'an unverified chain is not a valid chain');
  assert.doesNotMatch(chain.note, /altered or removed/i);
  assert.match(chain.note, /could NOT be verified/i);

  // The unreadable record is not in the population figures, so the
  // ledger must say the figures are a lower bound.
  assert.equal(ledger.executiveSummary.unreadableRecords, 1);
  assert.ok(
    ledger.executiveSummary.populationCompletenessNote,
    'the ledger must disclose that the population is incomplete'
  );
  assert.match(ledger.executiveSummary.populationCompletenessNote, /lower bound/i);
});

test('a genuinely deleted seal is still reported as a chain break', async () => {
  setupEnv({ pages: { '101': makePage({ id: '101' }) } });
  await callResolver(uiResolverHandler, 'approveAndSeal', {
    payload: { issueKey: 'PAY-42' },
    context: { accountId: 'acct-clean-1' }
  });

  // The record is GONE — the key simply does not exist. That is a
  // deletion, and it must still be reported as one.
  kvsStore.delete('seal:PAY-42');

  const metrics = await callResolver(uiResolverHandler, 'getAuditMetrics', { payload: {}, context: {} });

  assert.equal(metrics.chainIndeterminate, false, 'a deleted record is a break, not an outage');
  assert.equal(metrics.chainValid, false);
  assert.match(String(metrics.chainReason), /Missing seal record for PAY-42/i);
});

// ---------------------------------------------------------------------------
// The ledger's tenant identification
// ---------------------------------------------------------------------------

test('the ledger identifies the tenant from the platform, not from caller input', async () => {
  setupEnv();
  // The fake's serverInfo reports https://acme.atlassian.net. A caller
  // that supplies a different origin must not be able to make the ledger
  // claim it was produced for that tenant.
  const result = await callResolver(uiResolverHandler, 'getSoxLedgerExport', {
    payload: { siteUrl: 'https://attacker.example.com' },
    context: {}
  });

  const meta = result.data.auditLedgerMetadata;
  assert.equal(meta.tenantOrigin, 'https://acme.atlassian.net');
  assert.equal(meta.tenantDomain, 'acme.atlassian.net');
  assert.equal(meta.tenantOriginSource, 'platform');
});

test('a caller-supplied tenant origin is rejected when it is not a usable URL', async () => {
  setupEnv();
  // Make the platform value unavailable so the caller-supplied value is
  // the only candidate.
  onApi('/rest/api/3/serverInfo', () => response({ status: 503, text: 'unavailable' }));

  const result = await callResolver(uiResolverHandler, 'getSoxLedgerExport', {
    payload: { siteUrl: 'not a url at all' },
    context: {}
  });

  const meta = result.data.auditLedgerMetadata;
  assert.equal(meta.tenantOrigin, null, 'an unusable origin must not be recorded');
  assert.equal(meta.tenantDomain, null);
  assert.equal(meta.tenantOriginSource, 'unknown');
});

test('the Atlassian API host is never recorded as the tenant origin', async () => {
  setupEnv();
  onApi('/rest/api/3/serverInfo', () => response({ status: 503, text: 'unavailable' }));

  const result = await callResolver(uiResolverHandler, 'getSoxLedgerExport', {
    payload: { siteUrl: 'https://api.atlassian.com' },
    context: {}
  });

  assert.equal(result.data.auditLedgerMetadata.tenantOrigin, null);
});

// ---------------------------------------------------------------------------
// The dispatch contract
// ---------------------------------------------------------------------------

/**
 * The frontend calls the backend through the Forge bridge:
 *
 *     invoke('getIssueClearance', { issueKey })
 *
 * The bridge routes that name to a `resolver.define(...)` key. The real
 * `@forge/resolver` dispatcher THROWS on an unknown key — it does not
 * return undefined — so a typo in either place is a runtime failure in
 * production that no unit test would ever see.
 *
 * The test fake used to return a plain object of handlers, which meant
 * every test reached into `callResolver(uiResolverHandler, 'getIssueClearance', ...)`
 * directly and the dispatch path was never exercised. These tests close
 * that gap: the fake now mirrors the real SDK's dispatcher, and the
 * operation names are cross-checked against the frontend's own source.
 */

test('every resolver operation the frontend invokes is actually defined', async () => {
  // Read the frontend's own source, so the check cannot drift from it.
  const fs = await import('node:fs/promises');
  const path = await import('node:path');
  const uiDir = path.resolve('static/sod-ui/src/components');

  const files = await fs.readdir(uiDir);
  const invoked = new Set();

  for (const file of files) {
    if (!file.endsWith('.jsx')) continue;
    const source = await fs.readFile(path.join(uiDir, file), 'utf8');
    for (const match of source.matchAll(/invoke\(\s*['"]([A-Za-z0-9_]+)['"]/g)) {
      invoked.add(match[1]);
    }
  }

  assert.ok(invoked.size > 0, 'the frontend must invoke at least one resolver operation');

  // The real dispatcher throws on an unknown key, so a resolved call is
  // proof the operation is defined on the backend.
  for (const operation of invoked) {
    let undefinedOperation = false;
    try {
      await callResolver(uiResolverHandler, operation, { payload: {}, context: {} });
    } catch (err) {
      if (/has no definition/.test(err?.message || '')) undefinedOperation = true;
      else throw err;
    }
    assert.equal(
      undefinedOperation,
      false,
      `the frontend invokes '${operation}' but the backend does not define it`
    );
  }
});

test('the resolver dispatcher throws on an unknown operation name', async () => {
  await assert.rejects(
    () => callResolver(uiResolverHandler, 'noSuchOperation', { payload: {}, context: {} }),
    /Resolver has no definition for 'noSuchOperation'/
  );
});

test('the resolver dispatcher returns a JSON-serialisable result', async () => {
  setupEnv();
  const result = await callResolver(uiResolverHandler, 'getAuditMetrics', {
    payload: {},
    context: {}
  });

  // The real dispatcher round-trips an object result through JSON, so a
  // result carrying a Date, a Map or an undefined-valued key behaves
  // differently in production than in a naive test. Assert the shape is
  // already plain JSON.
  assert.deepEqual(result, JSON.parse(JSON.stringify(result)));
});

test('the ledger does not present a framework list as governing its conclusions', async () => {
  setupEnv();
  const result = await callResolver(uiResolverHandler, 'getSoxLedgerExport', { payload: {}, context: {} });
  const meta = result.data.auditLedgerMetadata;

  // "governingFrameworks" read as though these frameworks determined the
  // ledger's conclusions. They do not — the ledger records control
  // outcomes, and a compliance conclusion is an auditor's to make.
  assert.equal(meta.governingFrameworks, undefined);
  assert.ok(Array.isArray(meta.frameworksAddressed));
  assert.ok(meta.frameworksAddressed.length > 0);
  assert.match(meta.frameworksRelationship, /does not assess, determine or attest compliance/i);
});

test('the ledger does not fabricate regulatory sub-number citations', async () => {
  setupEnv();
  const result = await callResolver(uiResolverHandler, 'getSoxLedgerExport', { payload: {}, context: {} });
  const serialised = JSON.stringify(result.data);

  // SOX Section 404 has no subsections 404.1 / 404.2, and DORA Article 9
  // contains no paragraph 9.1 titled "Cryptographic Integrity". A label
  // formatted like a citation invites an examiner to look it up and find
  // nothing — which is worse than not citing it at all.
  assert.doesNotMatch(serialised, /"Rule 404\.\d/);
  assert.doesNotMatch(serialised, /"Rule 9\.\d/);
  assert.doesNotMatch(serialised, /\b404\.1\b|\b404\.2\b/);

  // The citations that ARE real are still present.
  assert.match(serialised, /Section 404\(b\)/);
  assert.match(serialised, /Regulation \(EU\) 2022\/2554, Article 9/);
  assert.match(serialised, /21 CFR §11\.10/);
});

// ---------------------------------------------------------------------------
// A REGISTER PAST THE INDEX CAP MUST NOT BE REPORTED AS TAMPERED
// ---------------------------------------------------------------------------
//
// The audit index retains only the newest AUDIT_INDEX_CAP entries. Once a
// register grows past that cap, the oldest records have aged out of the
// INDEX — they are still in storage, but the chain can no longer be
// walked back to genesis through the window.
//
// Reporting that as an integrity failure would tell every large tenant
// that their audit register had been tampered with, when the only thing
// that happened is that the register grew. That is a false accusation of
// evidence destruction.

test('a register past the index cap is reported as truncated, not as an integrity failure', async () => {
  setupEnv();
  seedRegister(AUDIT_INDEX_CAP + 25, { capIndex: true });

  const result = await callResolver(uiResolverHandler, 'getSoxLedgerExport', { payload: {}, context: {} });
  const ledger = result.data;
  const conclusion = ledger.auditLedgerMetadata.independentAuditConclusion;

  assert.equal(
    conclusion.complianceStatus,
    'AUDIT_REGISTER_TAIL_TRUNCATED',
    'a truncated register must not be reported as an integrity failure'
  );

  const chain = ledger.executiveSummary.auditRegisterChain;
  assert.equal(chain.valid, false, 'the chain cannot be verified back to genesis');
  assert.equal(chain.indeterminate, true);
  assert.equal(chain.truncated, true, 'the truncation must be its own disclosed condition');
  assert.equal(chain.brokenAt, null, 'no record was broken, so no break position may be attributed');
  assert.doesNotMatch(
    chain.note,
    /BROKEN|altered or removed/i,
    'a truncation must never be worded as a tamper finding'
  );
  assert.match(chain.note, /aged out of the/i);

  // The census claim must also be withheld: the export cannot describe
  // the whole register, so "100% full census" would be false.
  assert.equal(
    ledger.executiveSummary.populationCensusComplete,
    false,
    'a truncated register cannot be a complete census'
  );
  assert.doesNotMatch(
    ledger.executiveSummary.samplingMethodology,
    /100% full census/i,
    'the 100% census claim must not survive a truncation'
  );
});

test('the dashboard metrics disclose a truncated register without alleging alteration', async () => {
  setupEnv();
  seedRegister(AUDIT_INDEX_CAP + 5, { capIndex: true });

  const result = await callResolver(uiResolverHandler, 'getAuditMetrics', { payload: {}, context: {} });

  assert.equal(result.status, 'OK');
  assert.equal(result.chainValid, false);
  assert.equal(result.chainIndeterminate, true);
  assert.equal(result.chainTruncated, true, 'the truncation must be disclosed to the UI');
  assert.equal(result.chainBrokenAt, null);
  assert.doesNotMatch(
    String(result.chainReason),
    /altered after it was written|Missing seal record/i,
    'a truncation must not be worded as an alteration or a deletion'
  );
});

// ---------------------------------------------------------------------------
// C1 — N-eye quorum: policy ops, approval register ops, seal gate
// ---------------------------------------------------------------------------

function quorumEntry(accountId, issueUpdated = '2026-11-25T12:00:00.000+0000') {
  return {
    accountId,
    displayName: null,
    recordedAt: '2026-11-25T10:00:00.000Z',
    issueUpdated,
    clearanceVerdict: 'CLEARED'
  };
}

function sealAs(actorId) {
  return callResolver(uiResolverHandler, 'approveAndSeal', {
    payload: { issueKey: 'PAY-42' },
    context: { accountId: actorId }
  });
}

test('getQuorumPolicy with no record discloses the legacy single-approver model', async () => {
  setupEnv();
  const result = await callResolver(uiResolverHandler, 'getQuorumPolicy', { payload: {}, context: {} });
  assert.equal(result.status, 'OK');
  assert.equal(result.configured, false);
  assert.equal(result.requiredApprovers, null);
});

test('saveQuorumPolicy accepts a valid N and getQuorumPolicy reflects it', async () => {
  setupEnv();
  const saved = await callResolver(uiResolverHandler, 'saveQuorumPolicy', {
    payload: { requiredApprovers: 3 },
    context: {}
  });
  assert.equal(saved.status, 'OK');
  assert.equal(saved.configured, true);

  const read = await callResolver(uiResolverHandler, 'getQuorumPolicy', { payload: {}, context: {} });
  assert.equal(read.requiredApprovers, 3);
  assert.equal(read.configured, true);
});

test('saveQuorumPolicy refuses out-of-range and non-integer values', async () => {
  setupEnv();
  for (const bad of [0, 11, 1.5, '3', true]) {
    const result = await callResolver(uiResolverHandler, 'saveQuorumPolicy', {
      payload: { requiredApprovers: bad },
      context: {}
    });
    assert.equal(result.status, 'ERROR', `expected ERROR for ${String(bad)}`);
    assert.equal(kvsStore.get('policy:quorum'), undefined, 'nothing may be persisted on refusal');
  }
});

test('saveQuorumPolicy treats an absent field as a client fault, not a clear', async () => {
  setupEnv();
  kvsStore.set('policy:quorum', { requiredApprovers: 2 });
  const result = await callResolver(uiResolverHandler, 'saveQuorumPolicy', { payload: {}, context: {} });
  assert.equal(result.status, 'ERROR');
  assert.equal(kvsStore.get('policy:quorum').requiredApprovers, 2, 'the existing policy must survive');
});

test('saveQuorumPolicy with requiredApprovers null explicitly clears to the legacy model', async () => {
  setupEnv();
  kvsStore.set('policy:quorum', { requiredApprovers: 2 });
  const result = await callResolver(uiResolverHandler, 'saveQuorumPolicy', {
    payload: { requiredApprovers: null },
    context: {}
  });
  assert.equal(result.status, 'OK');
  assert.equal(result.cleared, true);
  assert.equal(kvsStore.get('policy:quorum'), undefined);
});

test('recordQuorumApproval with no policy records but discloses it does not gate sealing', async () => {
  setupEnv();
  const result = await callResolver(uiResolverHandler, 'recordQuorumApproval', {
    payload: { issueKey: 'PAY-42' },
    context: { accountId: 'acct-clean-1' }
  });
  assert.equal(result.status, 'RECORDED');
  assert.equal(result.required, null);
  assert.match(result.message, /legacy single-approver model/);
});

test('recordQuorumApproval refuses a contributor', async () => {
  setupEnv();
  kvsStore.set('policy:quorum', { requiredApprovers: 2 });
  const result = await callResolver(uiResolverHandler, 'recordQuorumApproval', {
    payload: { issueKey: 'PAY-42' },
    context: { accountId: 'acct-reporter' }
  });
  assert.equal(result.status, 'BLOCKED');
  assert.equal(result.reason, 'CONFLICT');
  assert.equal(kvsStore.get('quorum-approvals:PAY-42'), undefined);
});

test('recordQuorumApproval refuses without an identified actor', async () => {
  setupEnv();
  const result = await callResolver(uiResolverHandler, 'recordQuorumApproval', {
    payload: { issueKey: 'PAY-42' },
    context: {}
  });
  assert.equal(result.status, 'BLOCKED');
  assert.equal(result.reason, 'NO_ACTOR');
});

test('getQuorumStatus returns the register with the issue key attached', async () => {
  setupEnv();
  kvsStore.set('policy:quorum', { requiredApprovers: 2 });
  kvsStore.set('quorum-approvals:PAY-42', {
    issueKey: 'PAY-42',
    approvals: [quorumEntry('acct-clean-1')],
    updatedAt: '2026-11-25T10:00:00.000Z'
  });
  const result = await callResolver(uiResolverHandler, 'getQuorumStatus', {
    payload: { issueKey: 'PAY-42' },
    context: {}
  });
  assert.equal(result.status, 'OK');
  assert.equal(result.issueKey, 'PAY-42');
  assert.equal(result.current, 1);
  assert.equal(result.required, 2);
});

test('approveAndSeal with no quorum policy seals and the seal discloses quorum was not applied', async () => {
  setupEnv();
  const result = await sealAs('acct-clean-1');
  assert.equal(result.status, 'SEALED');
  assert.equal(result.quorum.applied, false);

  const seal = kvsStore.get('seal:PAY-42');
  assert.equal(seal.quorum.applied, false);
  assert.equal(seal.quorum.reason, 'NO_POLICY');
});

test('approveAndSeal with a quorum policy and no approvals blocks the seal', async () => {
  setupEnv();
  kvsStore.set('policy:quorum', { requiredApprovers: 2 });
  const result = await sealAs('acct-clean-1');
  assert.equal(result.status, 'BLOCKED');
  assert.equal(result.error, 'QUORUM_UNSATISFIED');
  assert.equal(result.sealStatus, 'QUORUM_UNSATISFIED');
  assert.equal(kvsStore.get('seal:PAY-42'), undefined, 'no seal may exist for a blocked seal attempt');
});

test('approveAndSeal seals once the required current approvals include the sealing actor', async () => {
  setupEnv();
  kvsStore.set('policy:quorum', { requiredApprovers: 2 });
  kvsStore.set('quorum-approvals:PAY-42', {
    issueKey: 'PAY-42',
    approvals: [quorumEntry('acct-clean-1'), quorumEntry('acct-clean-2')],
    updatedAt: '2026-11-25T10:00:00.000Z'
  });

  const result = await sealAs('acct-clean-2');
  assert.equal(result.status, 'SEALED');
  assert.equal(result.quorum.applied, true);
  assert.equal(result.quorum.required, 2);
  assert.equal(result.quorum.current, 2);

  const seal = kvsStore.get('seal:PAY-42');
  assert.equal(seal.quorum.applied, true);
  assert.equal(seal.quorum.current, 2);
  assert.equal(seal.quorum.approvers.length, 2);
  assert.match(result.message, /N-eye quorum/);
});

test('approveAndSeal blocks when the approvals exist but the sealing actor is not one of them', async () => {
  setupEnv();
  kvsStore.set('policy:quorum', { requiredApprovers: 2 });
  kvsStore.set('quorum-approvals:PAY-42', {
    issueKey: 'PAY-42',
    approvals: [quorumEntry('acct-clean-1'), quorumEntry('acct-clean-2')],
    updatedAt: '2026-11-25T10:00:00.000Z'
  });

  const result = await sealAs('acct-outsider');
  assert.equal(result.status, 'BLOCKED');
  assert.equal(result.error, 'QUORUM_UNSATISFIED');
  assert.equal(result.quorum.actorRecorded, false);
  assert.match(result.message, /not among the current recorded approvers/);
});

test('approveAndSeal blocks when every approval is stale against the current issue state', async () => {
  setupEnv();
  kvsStore.set('policy:quorum', { requiredApprovers: 2 });
  kvsStore.set('quorum-approvals:PAY-42', {
    issueKey: 'PAY-42',
    approvals: [
      quorumEntry('acct-clean-1', '2026-01-01T00:00:00.000+0000'),
      quorumEntry('acct-clean-2', '2026-01-01T00:00:00.000+0000')
    ],
    updatedAt: '2026-01-01T00:00:00.000Z'
  });

  const result = await sealAs('acct-clean-1');
  assert.equal(result.status, 'BLOCKED');
  assert.equal(result.error, 'QUORUM_UNSATISFIED');
  assert.equal(result.quorum.current, 0);
  assert.equal(result.quorum.staleCount, 2);
  assert.match(result.message, /stale/i);
});

test('approveAndSeal fails closed on a corrupt quorum policy', async () => {
  setupEnv();
  kvsStore.set('policy:quorum', { requiredApprovers: 'lots' });
  const result = await sealAs('acct-clean-1');
  assert.equal(result.status, 'BLOCKED');
  assert.equal(result.error, 'QUORUM_POLICY_CORRUPT');
  assert.equal(kvsStore.get('seal:PAY-42'), undefined);
});
