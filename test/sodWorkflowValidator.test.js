import test from 'node:test';
import assert from 'node:assert/strict';
import { workflowValidatorHandler } from '../src/validators/sodWorkflowValidator.js';
import { __reset as resetApi, __on as onApi, __response as response } from './helpers/forge-api.mjs';
import { __reset as resetKvs, __store as kvsStore, __failKey as failKey } from './helpers/forge-kvs.mjs';
import { makeIssue, makePage, makeComment, makeRemoteLink, makeSeal, withLinkedPages } from './helpers/fixtures.mjs';
import { computeHash, buildIssueSnapshot, buildPageEvidence, extractPRLinks } from '../src/core/hasher.js';
import { extractLinkedPageIds } from '../src/core/confluenceLinks.js';

/**
 * Install a baseline environment where everything reads successfully and
 * the actor has no contribution conflict.
 */
function setupEnv({ issue = makeIssue(), comments = [], remoteLinks = [], pages = {} } = {}) {
  resetApi();
  resetKvs();

  onApi('/rest/api/3/issue/PAY-42/comment', () => response({ json: { comments } }));
  onApi('/rest/api/3/issue/PAY-42/remotelink', () => response({ json: remoteLinks }));
  onApi('/rest/api/3/issue/PAY-42', () => response({ json: issue }));
  onApi('/wiki/api/v2/pages/', ({ url }) => {
    const id = url.match(/pages\/(\d+)/)?.[1];
    const page = pages[id];
    return page ? response({ json: page }) : response({ status: 404, text: 'not found' });
  });
  onApi('/wiki/rest/api/content/', () => response({ json: { createdBy: { accountId: 'acct-creator' }, results: [] } }));
  onApi('aegis_getCrossProductContext', () => response({ json: { data: { devOps: { issueWorkspaceAssociations: { nodes: [] } } } } }));
  onApi('/rest/api/3/user?', () => response({ json: { displayName: 'Resolved', avatarUrls: {} } }));
}

/**
 * Store a seal whose digest matches the given live state.
 */
function storeMatchingSeal(issue, pages = {}, remoteLinks = []) {
  // The link set must agree with the page set, exactly as it does in
  // production — a page only reaches Aegis through a Jira remote link.
  const links = withLinkedPages(remoteLinks, pages);
  // The live API must serve the same link set the seal was taken over,
  // otherwise the verifier correctly reports an unlinked spec.
  onApi('/rest/api/3/issue/PAY-42/remotelink', () => response({ json: links }));

  const linkedPages = Object.values(pages).map(p => buildPageEvidence({
    id: p.id, title: p.title, version: p.version, body: p.body
  }));
  const linkedPageIds = extractLinkedPageIds(links);
  const snapshot = buildIssueSnapshot(issue, linkedPages, extractPRLinks(links), linkedPageIds);
  kvsStore.set('seal:PAY-42', makeSeal({
    sealedHash: computeHash(snapshot),
    snapshot,
    linkedPageIds
  }));
}

const PAYLOAD = {
  issue: { key: 'PAY-42' },
  context: { accountId: 'acct-approver' },
  transition: { id: '31', name: 'Approve for Production' }
};

// ---------------------------------------------------------------------------
// Happy path
// ---------------------------------------------------------------------------

test('workflow validator allows a transition for an independent approver on an unsealed issue', async () => {
  setupEnv();
  const result = await workflowValidatorHandler(PAYLOAD);
  assert.equal(result.result, true);
  assert.equal(result.errorMessage, undefined);
});

test('workflow validator allows a transition when the sealed issue is unchanged', async () => {
  const issue = makeIssue();
  const pages = { '101': makePage({ id: '101' }) };
  setupEnv({ issue, pages });
  storeMatchingSeal(issue, pages);

  const result = await workflowValidatorHandler(PAYLOAD);
  assert.equal(result.result, true);
});

// ---------------------------------------------------------------------------
// Gate 1 — tamper
// ---------------------------------------------------------------------------

test('workflow validator blocks a transition when the seal has been tampered', async () => {
  const issue = makeIssue();
  const pages = { '101': makePage({ id: '101' }) };
  setupEnv({ issue, pages });
  storeMatchingSeal(issue, pages);

  // The issue changes after sealing.
  onApi('/rest/api/3/issue/PAY-42', () => response({ json: makeIssue({ fields: { summary: 'Changed after seal' } }) }));

  const result = await workflowValidatorHandler(PAYLOAD);
  assert.equal(result.result, false);
  assert.match(result.errorMessage, /TAMPER DETECTED/i);
  assert.match(result.errorMessage, /summary/i);
  assert.match(result.errorMessage, /Sealed Hash/i);
  assert.match(result.errorMessage, /Live Hash/i);
});

test('workflow validator tamper message shows the differing hashes', async () => {
  const issue = makeIssue();
  setupEnv({ issue });
  storeMatchingSeal(issue);
  onApi('/rest/api/3/issue/PAY-42', () => response({ json: makeIssue({ fields: { summary: 'Drifted' } }) }));

  const result = await workflowValidatorHandler(PAYLOAD);
  const match = result.errorMessage.match(/Sealed Hash:\s+([0-9a-f]+)/);
  const liveMatch = result.errorMessage.match(/Live Hash:\s+([0-9a-f]+)/);
  assert.ok(match, 'expected a sealed hash in the message');
  assert.ok(liveMatch, 'expected a live hash in the message');
  assert.notEqual(match[1], liveMatch[1]);
});

// ---------------------------------------------------------------------------
// Gate 2/3 — SoD
// ---------------------------------------------------------------------------

test('workflow validator blocks a transition when the actor is the issue reporter', async () => {
  setupEnv();
  const result = await workflowValidatorHandler({
    ...PAYLOAD,
    context: { accountId: 'acct-reporter' }
  });

  assert.equal(result.result, false);
  assert.match(result.errorMessage, /Segregation of Duties/i);
  assert.match(result.errorMessage, /Reporter/);
  assert.match(result.errorMessage, /SOX|DORA/i);
});

test('workflow validator blocks a transition when the actor commented on the issue', async () => {
  setupEnv({ comments: [makeComment('acct-approver', 'Approver')] });
  const result = await workflowValidatorHandler(PAYLOAD);
  assert.equal(result.result, false);
  assert.match(result.errorMessage, /Commenter/);
});

test('the blocked-transition message lists EVERY role the actor held', async () => {
  // The actor is reporter, assignee, creator, commenter and comment
  // editor — five distinct roles. The engine folds all five into one
  // contributor entry, and the message must show all of them. A cap
  // here would silently under-report the contribution.
  const issue = makeIssue({
    fields: {
      reporter: { accountId: 'acct-approver', displayName: 'Ava Approver' },
      assignee: { accountId: 'acct-approver', displayName: 'Ava Approver' },
      creator: { accountId: 'acct-approver', displayName: 'Ava Approver' }
    }
  });
  setupEnv({
    issue,
    comments: [
      makeComment('acct-approver', 'Ava Approver'),
      makeComment('acct-other', 'Otto Other', {
        updateAuthor: { accountId: 'acct-approver', displayName: 'Ava Approver' }
      })
    ]
  });

  const result = await workflowValidatorHandler(PAYLOAD);

  assert.equal(result.result, false);
  for (const role of ['Reporter', 'Assignee', 'Creator', 'Commenter', 'Comment Editor']) {
    assert.match(
      result.errorMessage,
      new RegExp(role),
      `the blocked-transition message must name the "${role}" role: ${result.errorMessage}`
    );
  }
});

test('workflow validator blocks a transition when the actor edited a linked Confluence page', async () => {
  const issue = makeIssue();
  const pages = { '101': makePage({ id: '101' }) };
  setupEnv({
    issue,
    pages,
    remoteLinks: [makeRemoteLink('https://acme.atlassian.net/wiki/spaces/SPACE/pages/101', 'Runbook')]
  });
  onApi('/wiki/rest/api/content/', () => response({ json: {
    createdBy: { accountId: 'acct-creator' },
    results: [{ contributors: { publishers: { users: [{ accountId: 'acct-approver' }] } } }]
  } }));

  const result = await workflowValidatorHandler(PAYLOAD);
  assert.equal(result.result, false);
  assert.match(result.errorMessage, /Spec Editor/);
});

test('workflow validator blocks when a linked spec cannot be resolved, and says how to fix it', async () => {
  // The link points at a Confluence page but carries no page ID, so that
  // page's editors are never checked. The transition must not be allowed
  // on an evaluation that could not see the spec — and the message must
  // tell the operator that the fix is to repair the LINK.
  setupEnv({
    remoteLinks: [
      makeRemoteLink('https://acme.atlassian.net/wiki/spaces/SPACE/pages/101', 'Runbook'),
      makeRemoteLink('https://acme.atlassian.net/wiki/display/SPACE/Runbook+Page', 'Legacy runbook link')
    ]
  });

  const result = await workflowValidatorHandler(PAYLOAD);

  assert.equal(result.result, false);
  assert.match(result.errorMessage, /confluence:unresolvedLinks/i);
  assert.match(result.errorMessage, /page ID/i, 'the message must name what is wrong');
  assert.match(result.errorMessage, /Replace the link/i, 'the message must be actionable');
});

// ---------------------------------------------------------------------------
// Fail-closed behaviour
// ---------------------------------------------------------------------------

test('workflow validator BLOCKS when the issue key is missing (previously it allowed)', async () => {
  setupEnv();
  const result = await workflowValidatorHandler({ context: { accountId: 'acct-approver' } });
  assert.equal(result.result, false, 'a missing issue key must not permit an unvalidated transition');
  assert.match(result.errorMessage, /could not be completed/i);
  assert.match(result.errorMessage, /issue key/i);
});

test('workflow validator BLOCKS when the actor id is missing (previously it allowed)', async () => {
  setupEnv();
  const result = await workflowValidatorHandler({ issue: { key: 'PAY-42' } });
  assert.equal(result.result, false, 'an unidentified actor must not permit an unvalidated transition');
  assert.match(result.errorMessage, /account ID/i);
});

test('workflow validator BLOCKS on an unexpected internal error (previously it allowed)', async () => {
  setupEnv();
  // Force a failure inside the evaluation path.
  onApi('/rest/api/3/issue/PAY-42', () => { throw new Error('simulated SDK explosion'); });

  const result = await workflowValidatorHandler(PAYLOAD);
  assert.equal(result.result, false, 'an internal error must not silently approve a transition');
  assert.match(result.errorMessage, /could not be completed/i);
});

test('workflow validator BLOCKS when contributor coverage is incomplete', async () => {
  setupEnv();
  // Confluence history is unreachable → the contributor set is incomplete.
  onApi('/wiki/rest/api/content/', () => response({ status: 500, text: 'boom' }));
  // Ensure a linked page exists so the history endpoint is actually consulted.
  onApi('/rest/api/3/issue/PAY-42/remotelink', () => response({ json: [
    makeRemoteLink('https://acme.atlassian.net/wiki/spaces/SPACE/pages/101', 'Runbook')
  ] }));

  const result = await workflowValidatorHandler(PAYLOAD);
  assert.equal(result.result, false);
  assert.match(result.errorMessage, /could not be completed/i);
});

test('workflow validator BLOCKS when a sealed issue cannot be fully re-verified', async () => {
  const issue = makeIssue();
  const pages = { '101': makePage({ id: '101' }) };
  setupEnv({ issue, pages });
  storeMatchingSeal(issue, pages);

  // The sealed page becomes unreadable: verification is indeterminate,
  // which is NOT proof of integrity.
  onApi('/wiki/api/v2/pages/', () => response({ status: 503, text: 'unavailable' }));

  const result = await workflowValidatorHandler(PAYLOAD);
  assert.equal(result.result, false);
  assert.match(result.errorMessage, /could not be completed/i);
});

test('workflow validator distinguishes an availability failure from a policy violation', async () => {
  setupEnv();
  const violation = await workflowValidatorHandler({
    ...PAYLOAD,
    context: { accountId: 'acct-reporter' }
  });
  assert.match(violation.errorMessage, /Segregation of Duties Violation/i);
  assert.doesNotMatch(violation.errorMessage, /could not be completed/i);

  setupEnv();
  onApi('/rest/api/3/issue/PAY-42', () => { throw new Error('boom'); });
  const failure = await workflowValidatorHandler(PAYLOAD);
  assert.match(failure.errorMessage, /could not be completed/i);
  assert.doesNotMatch(failure.errorMessage, /Segregation of Duties Violation/i);
});

// ---------------------------------------------------------------------------
// Payload robustness
// ---------------------------------------------------------------------------

test('workflow validator accepts the alternative issueKey payload shape', async () => {
  setupEnv();
  const result = await workflowValidatorHandler({ issueKey: 'PAY-42', accountId: 'acct-approver' });
  assert.equal(result.result, true);
});

test('workflow validator never throws, whatever the payload contains', async () => {
  setupEnv();
  for (const payload of [null, undefined, {}, { issue: null }, { context: null }, { issue: {}, context: {} }]) {
    const result = await workflowValidatorHandler(payload);
    assert.equal(typeof result.result, 'boolean');
    assert.equal(result.result, false);
    assert.ok(typeof result.errorMessage === 'string' && result.errorMessage.length > 0);
  }
});

// ---------------------------------------------------------------------------
// Gate 2 — change freeze window
// ---------------------------------------------------------------------------

test('workflow validator blocks a transition inside an active freeze window', async () => {
  setupEnv();
  const now = Date.now();
  kvsStore.set('policy:freeze', [{
    start: new Date(now - 3_600_000).toISOString(),
    end: new Date(now + 3_600_000).toISOString(),
    label: 'Month-end close'
  }]);

  const result = await workflowValidatorHandler(PAYLOAD);
  assert.equal(result.result, false);
  assert.match(result.errorMessage, /Change Freeze Window Active/i);
  assert.match(result.errorMessage, /Month-end close/);
  // A freeze block must not be mistaken for a compliance violation.
  assert.doesNotMatch(result.errorMessage, /Segregation of Duties Violation/i);
  assert.doesNotMatch(result.errorMessage, /could not be completed/i);
});

test('workflow validator allows a transition when the freeze window has expired', async () => {
  setupEnv();
  const now = Date.now();
  kvsStore.set('policy:freeze', [{
    start: new Date(now - 7_200_000).toISOString(),
    end: new Date(now - 3_600_000).toISOString(),
    label: 'Last month'
  }]);

  const result = await workflowValidatorHandler(PAYLOAD);
  assert.equal(result.result, true);
});

test('workflow validator allows a transition before a future freeze window opens', async () => {
  setupEnv();
  const now = Date.now();
  kvsStore.set('policy:freeze', [{
    start: new Date(now + 3_600_000).toISOString(),
    end: new Date(now + 7_200_000).toISOString(),
    label: 'Next month'
  }]);

  const result = await workflowValidatorHandler(PAYLOAD);
  assert.equal(result.result, true);
});

test('workflow validator fails closed on a corrupt freeze policy record', async () => {
  setupEnv();
  kvsStore.set('policy:freeze', 'not-a-list');

  const result = await workflowValidatorHandler(PAYLOAD);
  assert.equal(result.result, false);
  assert.match(result.errorMessage, /freeze policy record could not be read/i);
  assert.match(result.errorMessage, /could not be completed/i);
});

test('workflow validator fails closed when the freeze policy cannot be read', async () => {
  setupEnv();
  kvsStore.set('policy:freeze', [{
    start: new Date(Date.now() - 3_600_000).toISOString(),
    end: new Date(Date.now() + 3_600_000).toISOString()
  }]);
  // Make the policy record unreadable: the gate must not wave the
  // transition through because it could not check the calendar.
  failKey('policy:freeze');

  const result = await workflowValidatorHandler(PAYLOAD);
  assert.equal(result.result, false);
  assert.match(result.errorMessage, /could not be completed/i);
});

// ---------------------------------------------------------------------------
// Gate 4 — JSM service-request requester independence (C4)
// ---------------------------------------------------------------------------

function setupJsmEnv({ policy, issue = makeIssue({ fields: { issuetype: { name: 'Service Request' } } }) } = {}) {
  setupEnv({ issue });
  if (policy !== undefined) kvsStore.set('policy:jsm', policy);
}

test('validator allows a transition on a service request with an independent requester', async () => {
  setupJsmEnv();
  // Actor acct-approver, requester acct-reporter — independent.
  const result = await workflowValidatorHandler(PAYLOAD);
  assert.equal(result.result, true);
});

test('validator blocks the requester of a service request approving it, naming the rule', async () => {
  setupJsmEnv();
  const result = await workflowValidatorHandler({
    ...PAYLOAD,
    context: { accountId: 'acct-reporter' }
  });

  assert.equal(result.result, false);
  assert.match(result.errorMessage, /Service Request Independence/i);
  assert.match(result.errorMessage, /acct-reporter/);
  // A named violation — not an availability failure.
  assert.doesNotMatch(result.errorMessage, /could not be completed/i);
});

test('validator blocks an anonymous service request as a coverage failure', async () => {
  setupJsmEnv({
    issue: makeIssue({ fields: { issuetype: { name: 'Service Request' }, reporter: null } })
  });
  const result = await workflowValidatorHandler(PAYLOAD);

  assert.equal(result.result, false);
  assert.match(result.errorMessage, /requester could not be identified/i);
  assert.match(result.errorMessage, /NOT an assertion/i);
  assert.doesNotMatch(result.errorMessage, /Service Request Independence/i);
});

test('validator fails closed on a corrupt JSM policy record', async () => {
  setupJsmEnv({ policy: 'nope' });
  const result = await workflowValidatorHandler(PAYLOAD);

  assert.equal(result.result, false);
  assert.match(result.errorMessage, /JSM issue-type policy record could not be read/i);
  assert.match(result.errorMessage, /could not be completed/i);
});

test('an empty JSM list explicitly disables the gate', async () => {
  setupJsmEnv({
    policy: { requestIssueTypes: [] },
    issue: makeIssue({ fields: { issuetype: { name: 'Service Request' }, reporter: null } })
  });
  const result = await workflowValidatorHandler(PAYLOAD);
  assert.equal(result.result, true);
});

test('a custom JSM list redefines which issue types are gated', async () => {
  // 'Change Enablement' is now the gated type: the requester is blocked
  // by the JSM gate with the JSM message.
  setupJsmEnv({
    policy: { requestIssueTypes: ['Change Enablement'] },
    issue: makeIssue({ fields: { issuetype: { name: 'Change Enablement' } } })
  });
  const gated = await workflowValidatorHandler({
    ...PAYLOAD,
    context: { accountId: 'acct-reporter' }
  });
  assert.equal(gated.result, false);
  assert.match(gated.errorMessage, /Service Request Independence/i);

  // 'Service Request' is no longer gated by THIS policy: the requester is
  // still blocked, but by the generic clearance path (reporter is a
  // contributor) — not by the JSM message.
  setupJsmEnv({
    policy: { requestIssueTypes: ['Change Enablement'] },
    issue: makeIssue({ fields: { issuetype: { name: 'Service Request' } } })
  });
  const ungated = await workflowValidatorHandler({
    ...PAYLOAD,
    context: { accountId: 'acct-reporter' }
  });
  assert.equal(ungated.result, false);
  assert.match(ungated.errorMessage, /Segregation of Duties/i);
  assert.doesNotMatch(ungated.errorMessage, /Service Request Independence/i);
});

test('the JSM gate shares one issue read with the clearance evaluation', async () => {
  setupJsmEnv();
  const result = await workflowValidatorHandler(PAYLOAD);
  assert.equal(result.result, true);

  const issueReads = (await import('./helpers/forge-api.mjs')).calls
    .filter(c => c.product === 'jira' && /\/rest\/api\/3\/issue\/PAY-42\?fields=/.test(c.url));
  // The JSM gate reads the issue once and hands the SAME object to
  // evaluateClearance (options.issue), so the transition costs exactly one
  // core issue read — no duplicate fetch, no read-skew between gates.
  assert.equal(issueReads.length, 1, `expected exactly one issue read, saw ${issueReads.length}`);
});
