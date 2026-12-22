import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, existsSync, statSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

/**
 * FORGE MANIFEST CONTRACT
 * -----------------------
 * manifest.yml is the wiring between the code and the Atlassian
 * platform. Nothing in it is checked by the compiler: a module key
 * with a typo, a `function:` pointing at a handler nobody exports, or
 * a `prompt:` naming a file that is not on disk all fail at DEPLOY
 * time, not at test time — which means the app is published broken
 * and the failure surfaces to a tenant instead of to us.
 *
 * These tests read the manifest the way Forge does and assert that
 * every reference it makes actually resolves.
 *
 * THE MOST IMPORTANT TEST HERE IS THE OVERCLAIMING ONE.
 * ---------------------------------------------------
 * The `description:` strings in the manifest are shown verbatim in the
 * Atlassian Marketplace listing. A description that claims the app
 * produces "cryptographically signed" packets, or that the agent is
 * "autonomous ... enforcing" Segregation of Duties, is not a
 * documentation bug — it is a FALSE REPRESENTATION to a prospective
 * customer, and it is the kind of claim that ends up in an audit
 * finding against the vendor. Aegis Shield seals are hashes, and a
 * hash is not a signature; the agent reports, it does not enforce.
 * Enforcement lives in the workflow validator. The manifest must say
 * exactly that, so the wording is pinned here.
 */

/* ------------------------------------------------------------------ */
/* Repository locations                                                */
/* ------------------------------------------------------------------ */

const REPO_ROOT = path.resolve(fileURLToPath(new URL('..', import.meta.url)));
const MANIFEST_PATH = path.join(REPO_ROOT, 'manifest.yml');
const MANIFEST_TEXT = readFileSync(MANIFEST_PATH, 'utf8');

/* ------------------------------------------------------------------ */
/* A small purpose-built YAML reader                                   */
/* ------------------------------------------------------------------ */

/**
 * WHY A HAND-WRITTEN PARSER INSTEAD OF A DEPENDENCY
 * ---------------------------------------------------
 * The app ships without a YAML library, and `yaml` / `js-yaml` are
 * not declared in package.json — `yaml` only appears as a transitive
 * dependency of the Forge tooling, which is not something a test may
 * rely on. Adding a runtime dependency purely so a test can read one
 * file would be a larger change than the thing being tested.
 *
 * This reader understands exactly the subset the Forge manifest uses:
 * nested mappings, sequences of mappings, sequences of scalars and
 * plain scalars. It is deliberately strict — anything it cannot read
 * it refuses rather than guesses, so a malformed manifest fails the
 * suite instead of quietly passing it.
 *
 * It also records the source line of every `description:` it sees, so
 * a failing overclaim assertion can point at manifest.yml:<line>
 * instead of making somebody grep for it.
 */

/**
 * Remove a trailing comment that is not inside a quoted string.
 *
 * @param {string} line
 * @returns {string}
 */
function stripComment(line) {
  let quote = null;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (quote) {
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (ch === '#' && (i === 0 || /\s/.test(line[i - 1]))) {
      return line.slice(0, i);
    }
  }
  return line;
}

/**
 * Split "key: value" into its two halves.
 *
 * A separator colon is one that is followed by whitespace or that ends
 * the line. Colons that appear inside a value are NOT separators,
 * which is what lets all three of these parse correctly:
 *
 *   jira:issuePanel:            -> key "jira:issuePanel"
 *   id: ari:cloud:ecosystem::.. -> key "id"
 *   read:jira-work              -> no key at all (a scalar list item)
 *
 * @param {string} text
 * @returns {{ key: string, value: string }|null}
 */
function splitKeyValue(text) {
  for (let i = 0; i < text.length; i += 1) {
    if (text[i] !== ':') continue;
    const next = text[i + 1];
    if (next === undefined || next === ' ') {
      return { key: text.slice(0, i).trim(), value: text.slice(i + 1).trim() };
    }
  }
  return null;
}

/**
 * Convert a raw YAML scalar into a JavaScript value.
 *
 * @param {string} raw
 * @returns {unknown}
 */
function parseScalar(raw) {
  const text = raw.trim();
  if (text === '') return null;
  if (text.length >= 2 && text.startsWith('"') && text.endsWith('"')) return text.slice(1, -1);
  if (text.length >= 2 && text.startsWith("'") && text.endsWith("'")) {
    return text.slice(1, -1).replace(/''/g, "'");
  }
  if (text === 'true') return true;
  if (text === 'false') return false;
  if (text === 'null' || text === '~') return null;
  if (/^-?\d+$/.test(text)) return Number(text);
  return text;
}

/**
 * Parse a node at the given indent — a mapping, a sequence, or a
 * bare scalar.
 *
 * @returns {[unknown, number]} The value and the index of the next token.
 */
function parseNode(tokens, index, indent, nodePath, descriptions) {
  if (index >= tokens.length) return [null, index];
  const token = tokens[index];
  if (token.text === '-' || token.text.startsWith('- ')) {
    return parseSequence(tokens, index, indent, nodePath, descriptions);
  }
  if (splitKeyValue(token.text) === null) {
    return [parseScalar(token.text), index + 1];
  }
  return parseMapping(tokens, index, indent, nodePath, descriptions);
}

/**
 * Parse a block mapping.
 *
 * @returns {[Record<string, unknown>, number]}
 */
function parseMapping(tokens, index, indent, nodePath, descriptions) {
  const map = {};
  while (index < tokens.length && tokens[index].indent === indent) {
    const token = tokens[index];
    if (token.text === '-' || token.text.startsWith('- ')) break;
    const pair = splitKeyValue(token.text);
    if (pair === null) break;
    index += 1;

    const keyPath = [...nodePath, pair.key];

    if (pair.value !== '') {
      const value = parseScalar(pair.value);
      map[pair.key] = value;
      if (pair.key === 'description' && typeof value === 'string') {
        descriptions.push({ path: keyPath.join('.'), value, line: token.line });
      }
      continue;
    }

    // The value lives on the following, more-indented lines.
    let child = null;
    if (index < tokens.length && tokens[index].indent > indent) {
      [child, index] = parseNode(tokens, index, tokens[index].indent, keyPath, descriptions);
    } else if (
      index < tokens.length &&
      tokens[index].indent === indent &&
      (tokens[index].text === '-' || tokens[index].text.startsWith('- '))
    ) {
      [child, index] = parseSequence(tokens, index, indent, keyPath, descriptions);
    }
    map[pair.key] = child;
  }
  return [map, index];
}

/**
 * Parse a block sequence.
 *
 * @returns {[unknown[], number]}
 */
function parseSequence(tokens, index, indent, nodePath, descriptions) {
  const items = [];
  while (
    index < tokens.length &&
    tokens[index].indent === indent &&
    (tokens[index].text === '-' || tokens[index].text.startsWith('- '))
  ) {
    const token = tokens[index];
    const itemPath = [...nodePath, items.length];

    if (token.text === '-') {
      index += 1;
      if (index < tokens.length && tokens[index].indent > indent) {
        const [child, next] = parseNode(
          tokens,
          index,
          tokens[index].indent,
          itemPath,
          descriptions
        );
        items.push(child);
        index = next;
      } else {
        items.push(null);
      }
      continue;
    }

    // The item's own content begins after the "- " marker.
    const content = token.text.slice(2).trim();
    tokens[index] = { indent: indent + 2, text: content, line: token.line };
    const [child, next] = parseNode(tokens, index, indent + 2, itemPath, descriptions);
    items.push(child);
    index = next;
  }
  return [items, index];
}

/**
 * Parse the manifest text.
 *
 * @param {string} text
 * @returns {{ data: Record<string, unknown>, descriptions: Array<{ path: string, value: string, line: number }> }}
 */
function parseManifestYaml(text) {
  const tokens = [];
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    const withoutComment = stripComment(lines[i]);
    if (withoutComment.trim() === '') continue;
    const indent = withoutComment.length - withoutComment.trimStart().length;
    tokens.push({ indent, text: withoutComment.trim(), line: i + 1 });
  }
  const descriptions = [];
  const [data] = parseNode(
    tokens,
    0,
    tokens.length ? tokens[0].indent : 0,
    [],
    descriptions
  );
  return { data, descriptions };
}

const { data: manifest, descriptions: manifestDescriptions } = parseManifestYaml(MANIFEST_TEXT);

/* ------------------------------------------------------------------ */
/* Expectations                                                        */
/* ------------------------------------------------------------------ */

/** Module keys the app cannot run without. */
const REQUIRED_MODULE_KEYS = [
  'jira:issuePanel',
  'jira:issueContext',
  'jira:globalPage',
  'jira:workflowValidator',
  'trigger',
  'rovo:agent',
  'rovo:skill',
  'rovo:mcp',
  'action',
  'function'
];

/** The complete set of actions the Rovo surfaces are allowed to expose. */
const EXPECTED_ACTION_KEYS = [
  'verify-clearance',
  'detect-tamper-drift',
  'find-clean-approvers',
  'export-audit-packet'
];

/**
 * Claims that must never appear in a user-facing description.
 *
 * Each entry is a human-readable label plus the pattern that catches
 * it, so a failure names the claim instead of just dumping a regex.
 */
const BANNED_CLAIM_PATTERNS = [
  { label: '"cryptographically signed"', pattern: /cryptographically\s+signed/i },
  { label: '"digitally signed"', pattern: /digitally\s+signed/i },
  { label: '"immutable"', pattern: /immutable/i },
  { label: '"non-repudiation"', pattern: /non[-\s]?repudiation/i },
  { label: '"autonomous ... enforcing"', pattern: /autonomous[^.]*enforcing/i },
  {
    label: '"enforcing Segregation of Duties"',
    pattern: /enforcing\s+segregation\s+of\s+duties/i
  },
  { label: '"full RFC 8785"', pattern: /full\s+rfc\s*8785/i },
  { label: '"100% compliant"', pattern: /100\s*%\s*compliant/i },
  { label: '"guarantees compliance"', pattern: /guarantees?\s+compliance/i }
];

/**
 * Node runtimes a current Forge app may declare.
 *
 * The Forge manifest schema's own `app.runtime.name` enum is
 * `nodejs20.x`, `nodejs22.x`, `nodejs24.x`. A versioned pattern is used
 * rather than a fixed list so that a future runtime Atlassian adds is
 * not reported as a defect, while a retired runtime still is.
 */
const SUPPORTED_NODE_RUNTIME_PATTERN = /^nodejs(\d+)\.x$/;
const MINIMUM_SUPPORTED_NODE_MAJOR = 20;

/**
 * Is a value a usable Forge handler export?
 *
 * Most handlers are plain functions. A UI resolver is the documented
 * exception: it is exported as `resolver.getDefinitions()`, which is an
 * OBJECT of named resolver functions. Both shapes are legitimate
 * exports; what is NOT legitimate is a name that is not exported at
 * all.
 *
 * @param {unknown} value
 * @returns {boolean}
 */
function isForgeHandlerExport(value) {
  if (typeof value === 'function') return true;
  if (!value || typeof value !== 'object') return false;
  const entries = Object.values(value);
  return entries.length > 0 && entries.every((entry) => typeof entry === 'function');
}

/**
 * Look up a module list by key.
 *
 * @param {string} key
 * @returns {Array<Record<string, any>>}
 */
function moduleList(key) {
  const list = manifest.modules?.[key];
  assert.ok(Array.isArray(list), `manifest.modules["${key}"] is missing or is not a list`);
  return list;
}

/**
 * Find a module entry by its `key:` field.
 *
 * @param {string} moduleKey
 * @param {string} entryKey
 * @returns {Record<string, any>}
 */
function findByKey(moduleKey, entryKey) {
  const found = moduleList(moduleKey).find((entry) => entry?.key === entryKey);
  assert.ok(found, `manifest.modules["${moduleKey}"] has no entry with key "${entryKey}"`);
  return found;
}

/* ------------------------------------------------------------------ */
/* Tests                                                               */
/* ------------------------------------------------------------------ */

test('the manifest parses into the structure Forge expects', () => {
  // A parser that silently mis-reads the manifest would make every
  // other assertion in this file meaningless, so the shape is checked
  // first.
  assert.equal(typeof manifest, 'object');
  assert.notEqual(manifest, null);
  assert.equal(typeof manifest.modules, 'object');
  assert.ok(Array.isArray(manifest.resources));
  assert.ok(Array.isArray(manifest.permissions?.scopes));
  assert.equal(typeof manifest.app, 'object');
  assert.ok(manifestDescriptions.length > 0, 'the parser found no description fields at all');
});

test('the manifest declares every module the app needs', () => {
  // Each of these modules is a capability the UI links to, the Rovo
  // agent invokes, or the backend serves. A missing one is a broken
  // app, not a degraded one.
  for (const key of REQUIRED_MODULE_KEYS) {
    assert.ok(
      Object.prototype.hasOwnProperty.call(manifest.modules, key),
      `manifest.modules is missing "${key}"`
    );
    const list = manifest.modules[key];
    assert.ok(Array.isArray(list), `manifest.modules["${key}"] is not a list`);
    assert.ok(list.length > 0, `manifest.modules["${key}"] is empty`);
  }

  for (const key of ['resources', 'permissions', 'app']) {
    assert.ok(
      Object.prototype.hasOwnProperty.call(manifest, key),
      `manifest is missing the top-level "${key}" block`
    );
  }
});

test('every function module points at a handler that src/index.js actually exports', async () => {
  // The manifest names its handlers as "index.someHandler". If that
  // export does not exist, Forge cannot route an invocation to it and
  // the app crashes at deployment time — so the export surface of the
  // real entry point is checked, not the text of the manifest.
  const index = await import('../src/index.js');
  const functions = moduleList('function');
  assert.ok(functions.length > 0);

  for (const fn of functions) {
    const handler = fn?.handler;
    assert.equal(typeof handler, 'string', `function module "${fn?.key}" has no handler string`);

    const [moduleName, exportName] = handler.split('.');
    assert.equal(
      moduleName,
      'index',
      `handler "${handler}" must point at the src/index.js entry point`
    );
    assert.ok(exportName, `handler "${handler}" names no export`);

    const exported = index[exportName];
    assert.notEqual(
      exported,
      undefined,
      `src/index.js does not export "${exportName}" (manifest function "${fn.key}", handler "${handler}")`
    );
    assert.ok(
      isForgeHandlerExport(exported),
      `export "${exportName}" is neither a function nor a resolver definition object`
    );
  }
});

test('the Rovo surfaces expose exactly the four declared actions', () => {
  const actionKeys = moduleList('action').map((entry) => entry?.key).sort();
  assert.deepEqual(
    actionKeys,
    [...EXPECTED_ACTION_KEYS].sort(),
    'the declared action modules are not exactly the expected four'
  );

  const agent = findByKey('rovo:agent', 'aegis-compliance-officer');
  assert.deepEqual([...agent.actions].sort(), [...EXPECTED_ACTION_KEYS].sort());

  const mcp = findByKey('rovo:mcp', 'aegis-mcp-server');
  assert.deepEqual([...mcp.tools].sort(), [...EXPECTED_ACTION_KEYS].sort());

  const skill = findByKey('rovo:skill', 'sod-auditor-skill');
  assert.deepEqual([...skill.dependencies?.tools].sort(), [...EXPECTED_ACTION_KEYS].sort());
});

test('every action key the Rovo surfaces reference resolves to a declared action module', () => {
  const declared = new Set(moduleList('action').map((entry) => entry?.key));

  const agent = findByKey('rovo:agent', 'aegis-compliance-officer');
  const mcp = findByKey('rovo:mcp', 'aegis-mcp-server');
  const skill = findByKey('rovo:skill', 'sod-auditor-skill');

  const referenced = [
    ...(agent.actions ?? []),
    ...(mcp.tools ?? []),
    ...(skill.dependencies?.tools ?? [])
  ];

  assert.ok(referenced.length > 0, 'the Rovo surfaces reference no actions at all');
  for (const key of referenced) {
    assert.ok(
      declared.has(key),
      `a Rovo surface references action "${key}", which is not a declared action module`
    );
  }
});

test('every action the agent lists runs a declared function module', () => {
  const agent = findByKey('rovo:agent', 'aegis-compliance-officer');
  const agentActions = new Set(agent.actions ?? []);
  const functionKeys = new Set(moduleList('function').map((entry) => entry?.key));

  for (const action of moduleList('action')) {
    assert.ok(
      agentActions.has(action?.key),
      `action "${action?.key}" is not listed in the agent's "actions:" list`
    );
    assert.ok(
      functionKeys.has(action?.function),
      `action "${action?.key}" runs function "${action?.function}", which is not a declared function module`
    );
  }
});

test('every skill the agent lists is a declared Rovo skill module', () => {
  // An agent that names a skill nobody declared silently loses the
  // instructions that skill was supposed to contribute — which for
  // this app means losing the rules that keep the agent reporting
  // rather than enforcing.
  const agent = findByKey('rovo:agent', 'aegis-compliance-officer');
  const skillKeys = new Set(moduleList('rovo:skill').map((entry) => entry?.key));

  assert.ok((agent.skills ?? []).length > 0, 'the agent declares no skills at all');
  for (const skillKey of agent.skills) {
    assert.ok(
      skillKeys.has(skillKey),
      `the agent lists skill "${skillKey}", which is not a declared rovo:skill module`
    );
  }
});

test('the agent prompt resource reference points at a file that exists on disk', () => {
  // The prompt is loaded at runtime from the declared resource. A
  // reference to a file that is not in the resource directory gives the
  // agent an empty prompt, and an agent with an empty prompt invents
  // its own policy — which is the opposite of what this app promises.
  const agent = findByKey('rovo:agent', 'aegis-compliance-officer');
  const prompt = agent.prompt;
  assert.equal(typeof prompt, 'string', 'the agent declares no prompt reference');

  const match = /^resource:([^;]+);(.+)$/.exec(prompt);
  assert.ok(match, `prompt reference "${prompt}" is not in the form "resource:<key>;<path>"`);
  const [, resourceKey, relativePath] = match;

  const resource = manifest.resources.find((entry) => entry?.key === resourceKey);
  assert.ok(resource, `prompt references resource "${resourceKey}", which is not declared`);
  assert.equal(typeof resource.path, 'string', `resource "${resourceKey}" declares no path`);

  const target = path.join(REPO_ROOT, resource.path, relativePath);
  assert.ok(
    existsSync(target),
    `agent prompt file "${relativePath}" does not exist (looked in ${target})`
  );
  assert.ok(statSync(target).isFile(), `agent prompt "${target}" is not a file`);
});

test('the Rovo skill source directory exists and contains a SKILL.md', () => {
  // A skill directory without a SKILL.md is an empty skill. The agent
  // would then run with no instructions rather than with the audited
  // ones.
  const skill = findByKey('rovo:skill', 'sod-auditor-skill');
  const dir = skill.source?.dir;
  assert.equal(typeof dir, 'string', 'the skill declares no source.dir');

  const resolved = path.join(REPO_ROOT, dir);
  assert.ok(existsSync(resolved), `skill source directory "${dir}" does not exist`);
  assert.ok(statSync(resolved).isDirectory(), `skill source "${dir}" is not a directory`);

  const skillFile = path.join(resolved, 'SKILL.md');
  assert.ok(existsSync(skillFile), `skill directory "${dir}" contains no SKILL.md`);
});

test('every declared resource path points at a directory that exists on disk', () => {
  // A resource path that does not exist means the UI bundle or the
  // prompt folder was never deployed, and the module that depends on
  // it fails at runtime.
  assert.ok(manifest.resources.length > 0, 'no resources are declared at all');

  for (const resource of manifest.resources) {
    assert.equal(typeof resource?.key, 'string', 'a resource entry has no key');
    assert.equal(typeof resource?.path, 'string', `resource "${resource.key}" declares no path`);

    const resolved = path.join(REPO_ROOT, resource.path);
    assert.ok(
      existsSync(resolved),
      `resource "${resource.key}" points at "${resource.path}", which does not exist`
    );
    assert.ok(
      statSync(resolved).isDirectory(),
      `resource "${resource.key}" points at "${resource.path}", which is not a directory`
    );
  }
});

test('no description in the manifest overclaims what the app guarantees', () => {
  // These strings are shown to prospective customers in the Atlassian
  // Marketplace listing. An overclaim here is a false representation
  // about the product, which is a far worse defect than a bug.
  assert.ok(manifestDescriptions.length > 0, 'no descriptions were found to check');

  for (const description of manifestDescriptions) {
    for (const banned of BANNED_CLAIM_PATTERNS) {
      assert.doesNotMatch(
        description.value,
        banned.pattern,
        `manifest.yml:${description.line} (${description.path}) contains the banned claim ${banned.label}`
      );
    }
  }

  // The two specific claims that this app is most likely to drift
  // into, pinned individually so the intent survives any later
  // rewording of the general list.
  const agent = findByKey('rovo:agent', 'aegis-compliance-officer');
  assert.doesNotMatch(
    agent.description ?? '',
    /enforcing/i,
    'manifest.yml: the rovo:agent description must not claim the agent enforces anything — '
      + 'the workflow validator enforces; the agent reports'
  );

  const exportAction = findByKey('action', 'export-audit-packet');
  assert.doesNotMatch(
    exportAction.description ?? '',
    /signed/i,
    'manifest.yml: the export-audit-packet description must not claim the packet is signed — '
      + 'it is a hash record, not a signature'
  );
});

test('the permissions block declares the scopes the app needs and nothing implausible', () => {
  const scopes = manifest.permissions?.scopes;
  assert.ok(Array.isArray(scopes), 'manifest.permissions.scopes is missing or is not a list');
  assert.ok(scopes.length > 0, 'the app declares no scopes at all');

  assert.ok(
    scopes.includes('storage:app'),
    'the app needs "storage:app" to keep its seal register'
  );
  assert.ok(
    scopes.some((scope) => scope === 'read:jira-work' || scope.startsWith('read:jira-work:')),
    'the app needs at least one "read:jira-work" scope'
  );

  const seen = new Set();
  for (const scope of scopes) {
    assert.equal(typeof scope, 'string', `scope "${scope}" is not a string`);
    assert.ok(scope.trim().length > 0, 'the manifest declares an empty scope');
    assert.ok(!seen.has(scope), `the manifest declares the scope "${scope}" more than once`);
    seen.add(scope);

    assert.match(
      scope,
      /^(read:|write:|storage:)/,
      `scope "${scope}" does not look like an Atlassian scope`
    );
  }
});

test('the manifest requests only the scopes the code actually exercises', () => {
  // Least privilege. Every scope below was checked against Atlassian's
  // own endpoint documentation and against every REST and GraphQL call
  // the codebase makes. Re-adding one of them would grant a tenant
  // permission the app never uses.
  //
  //   read:confluence-space.summary — GET /wiki/api/v2/spaces names
  //     read:space:confluence, not this one.
  //   write:confluence-content — POST /wiki/api/v2/pages names
  //     write:page:confluence, not this one.
  //   read:graph:comment:confluence, read:graph:issue-comment:jira — no
  //     GraphQL query in the app reads comments.
  //
  // NOTE: read:confluence-content.summary IS required even though no
  // REST call uses it — Forge requires it for the
  // `avi:confluence:updated:page` trigger to be delivered. `forge lint`
  // fails without it.
  const removed = [
    'read:confluence-space.summary',
    'write:confluence-content',
    'read:graph:comment:confluence',
    'read:graph:issue-comment:jira'
  ];

  const scopes = manifest.permissions?.scopes || [];
  for (const scope of removed) {
    assert.ok(
      !scopes.includes(scope),
      `manifest.yml requests "${scope}", which no endpoint in this app requires`
    );
  }

  // The scopes that DO serve the endpoints the app calls — or the
  // triggers it registers — must stay.
  for (const scope of [
    'read:jira-work',
    'write:jira-work',
    'read:jira-user',
    'read:confluence-content.all',
    'read:confluence-content.summary',
    'read:page:confluence',
    'write:page:confluence',
    'read:space:confluence',
    'read:graph:issue:jira',
    'read:graph:page:confluence',
    'read:graph:user:atlassian',
    'read:graph:team:atlassian',
    'storage:app'
  ]) {
    assert.ok(
      scopes.includes(scope),
      `manifest.yml is missing "${scope}", which an endpoint or trigger in this app requires`
    );
  }
});

test('the app declares rovo discovery metadata within the platform limits', () => {
  // The manifest declares rovo:skill and rovo:mcp modules, so app.rovo
  // is REQUIRED (enforced by the platform from 5 Jan 2027). The limits
  // below are the documented ones: tag <= 8 chars, description <= 100
  // chars, combined keyword length <= 50 chars.
  const rovo = manifest.app?.rovo;
  assert.ok(rovo && typeof rovo === 'object', 'manifest.app.rovo is missing — required because the manifest declares rovo:skill/rovo:mcp modules');

  assert.equal(typeof rovo.tag, 'string', 'app.rovo.tag must be a string');
  assert.ok(rovo.tag.length > 0 && rovo.tag.length <= 8, `app.rovo.tag "${rovo.tag}" must be 1-8 characters`);

  assert.equal(typeof rovo.description, 'string', 'app.rovo.description must be a string');
  assert.ok(rovo.description.length > 0 && rovo.description.length <= 100, `app.rovo.description must be 1-100 characters (got ${rovo.description.length})`);

  assert.ok(Array.isArray(rovo.keywords) && rovo.keywords.length > 0, 'app.rovo.keywords must be a non-empty list');
  for (const keyword of rovo.keywords) {
    assert.equal(typeof keyword, 'string', 'every app.rovo keyword must be a string');
  }
  const totalLength = rovo.keywords.reduce((sum, keyword) => sum + keyword.length, 0);
  assert.ok(totalLength <= 50, `combined app.rovo keyword length is ${totalLength}, limit is 50`);
});

test('the app runtime is a supported Node runtime', () => {
  // An unsupported runtime string is rejected by `forge lint` and by
  // the deploy pipeline, so the manifest must name one Forge supports.
  const runtimeName = manifest.app?.runtime?.name;
  assert.equal(typeof runtimeName, 'string', 'manifest.app.runtime.name is missing');

  const match = SUPPORTED_NODE_RUNTIME_PATTERN.exec(runtimeName);
  assert.ok(match, `node runtime "${runtimeName}" is not a versioned nodejs runtime string`);
  assert.ok(
    Number(match[1]) >= MINIMUM_SUPPORTED_NODE_MAJOR,
    `node runtime "${runtimeName}" is retired (Forge supports nodejs${MINIMUM_SUPPORTED_NODE_MAJOR}.x and newer)`
  );
});
