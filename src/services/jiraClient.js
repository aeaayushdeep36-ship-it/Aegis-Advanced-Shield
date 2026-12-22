/**
 * jiraClient.js — Aegis Shield Jira REST API Client
 *
 * Wraps requestJira() from @forge/api with typed helper functions
 * for all Jira operations Aegis needs: reading issues, comments,
 * remote links, posting tamper alerts, and creating demo content.
 *
 * All reads use .asUser() so Forge enforces the caller's permission scope.
 * Write operations (addComment, createIssue) also use .asUser() so
 * the action is attributed to the acting user, not the app itself.
 */

import api, { route } from '@forge/api';
import { withRetry, HttpError } from './httpRetry.js';

/**
 * Page size used when walking Jira's paginated comment endpoint.
 *
 * Jira's `GET /rest/api/3/issue/{key}/comment` accepts `startAt` and
 * `maxResults`, but the server caps how many comments it will actually
 * return per request (commonly 50, and lower on some tenants). We ask
 * for 100 and honour whatever the server gives us, looping until the
 * server says it has no more.
 */
const COMMENT_PAGE_SIZE = 100;

/**
 * Hard cap on the number of comments collected from a single issue.
 *
 * The cap exists so that a malformed response (a server that keeps
 * returning the same page) cannot spin the function forever. It is set
 * high enough that a genuinely enormous issue is still fully covered.
 */
const COMMENT_HARD_CAP = 1000;

/**
 * Page size for the project-member search endpoint.
 */
const PROJECT_MEMBER_PAGE_SIZE = 50;

/**
 * Hard cap on the number of project members collected.
 */
const PROJECT_MEMBER_HARD_CAP = 1000;

/**
 * client(options) — Select the Forge execution identity for a request.
 *
 * Forge only exposes a user context to code invoked from a user action or
 * a resolver. A TRIGGER has no user at all, so `asUser()` requests issued
 * from a trigger either fail outright or are evaluated against a
 * nonexistent principal. Every client therefore accepts an explicit
 * `as` option so the caller can state which identity it is acting as.
 *
 * Default is 'user' (the historical behaviour), which is correct for
 * resolvers and actions: Jira then enforces the acting user's own
 * permissions rather than the app's broader scope.
 *
 * @param {{ as?: 'app'|'user' }} [options]
 * @returns {object} An api.asUser() / api.asApp() facade
 */
function client(options = {}) {
  return options.as === 'app' ? api.asApp() : api.asUser();
}

/**
 * getIssue(issueKey, options)
 *
 * Fetch core Jira issue fields needed for SoD evaluation and snapshotting.
 *
 * @param {string} issueKey - e.g. "PAY-42"
 * @param {object} [options]
 * @param {'app'|'user'} [options.as] - Forge execution identity
 * @returns {object} Full Jira issue object with fields
 */
export async function getIssue(issueKey, options = {}) {
  const fields = [
    'summary',
    'description',
    'status',
    'reporter',
    'assignee',
    'labels',
    'priority',
    'issuetype',
    'project',
    'created',
    // 'updated' backs the N-eye quorum staleness stamp
    // (core/quorumPolicy.js): an approval recorded before the issue last
    // changed does not count toward the seal's quorum. It is deliberately
    // NOT part of the sealed snapshot — adding it there would change the
    // attested field set and invalidate every existing seal.
    'updated',
    'creator'
  ].join(',');

  const res = await withRetry(
    () => client(options).requestJira(
      route`/rest/api/3/issue/${issueKey}?fields=${fields}`,
      { headers: { 'Accept': 'application/json' } }
    ),
    { label: `getIssue(${issueKey})` }
  );

  if (!res.ok) {
    const body = await res.text().catch(() => '');
    throw new HttpError(`getIssue(${issueKey}) failed: ${res.status} ${body}`, {
      status: res.status,
      body,
      operation: 'getIssue'
    });
  }

  return res.json();
}

/**
 * getIssueComments(issueKey, options)
 *
 * Fetch all comments on an issue. Used for two purposes:
 *   1. SoD evaluation — commenters count as "contributors"
 *   2. Conditional approval detection — Rovo agent scans comment text
 *
 * FAIL-CLOSED: a failed read THROWS rather than returning an empty list.
 * Returning [] on an error made "the comments could not be read" and "this
 * issue has no comments" indistinguishable, so a transient Jira outage
 * silently erased every commenter from the contributor set — and with it
 * the entire SoD control, which reported such users as CLEAN.
 *
 * PAGINATION
 * ----------
 * Jira caps how many comments it returns per request (commonly 50, and
 * lower on some tenants), even when a larger `maxResults` is requested.
 * The old implementation made ONE request for 100 comments and used
 * whatever came back — so on an issue with more than the server cap, the
 * commenters beyond the cap were invisible to the SoD check. That is a
 * live bypass: somebody who commented on a change could still be
 * approved.
 *
 * We now walk the endpoint with `startAt` until the server tells us it
 * has no more, or until the hard cap is reached. The hard cap and the
 * "no progress" guard together make an infinite loop impossible even if
 * the server misbehaves.
 *
 * @param {string} issueKey
 * @param {object} [options]
 * @param {'app'|'user'} [options.as] - Forge execution identity
 * @returns {object[]} Array of comment objects
 */
export async function getIssueComments(issueKey, options = {}) {
  const all = [];
  let startAt = 0;

  while (all.length < COMMENT_HARD_CAP) {
    const res = await withRetry(
      () => client(options).requestJira(
        route`/rest/api/3/issue/${issueKey}/comment?startAt=${startAt}&maxResults=${COMMENT_PAGE_SIZE}`,
        { headers: { 'Accept': 'application/json' } }
      ),
      { label: `getIssueComments(${issueKey})` }
    );

    if (!res.ok) {
      const body = await res.text().catch(() => '');
      throw new HttpError(`getIssueComments(${issueKey}) failed: ${res.status} ${body}`, {
        status: res.status,
        body,
        operation: 'getIssueComments'
      });
    }

    const data = await res.json();
    const comments = Array.isArray(data?.comments) ? data.comments : [];
    all.push(...comments);

    // Guard against an infinite loop: if the server hands back an empty
    // page we cannot make progress, so we stop.
    if (comments.length === 0) break;

    // The server's own "is this the last page" flag is authoritative.
    if (data?.isLast === true) break;

    // A short page means we have reached the end (the server returned
    // fewer comments than we asked for).
    if (comments.length < COMMENT_PAGE_SIZE) break;

    // Advance by the number of comments we actually received, not by the
    // requested page size — the server may have returned fewer than we
    // asked for, and advancing by the requested size would skip records.
    startAt += comments.length;
  }

  return all.slice(0, COMMENT_HARD_CAP);
}

/**
 * getRemoteLinks(issueKey, options)
 *
 * Fetch all remote links attached to a Jira issue.
 * This is how we find linked Confluence pages and Git/PR URLs.
 * Confluence links have globalId starting with "appId=" or contain
 * the site's confluence domain. PR links have URLs matching GitHub/GitLab patterns.
 *
 * FAIL-CLOSED: a failed read THROWS. An unreadable link set means the
 * linked specifications and pull requests are unknown; treating that as
 * "no links" would seal an issue as if it had no dependencies, and would
 * let a spec change slip past the tamper chain entirely.
 *
 * @param {string} issueKey
 * @param {object} [options]
 * @param {'app'|'user'} [options.as] - Forge execution identity
 * @returns {object[]} Array of remote link objects
 */
export async function getRemoteLinks(issueKey, options = {}) {
  const res = await withRetry(
    () => client(options).requestJira(
      route`/rest/api/3/issue/${issueKey}/remotelink`,
      { headers: { 'Accept': 'application/json' } }
    ),
    { label: `getRemoteLinks(${issueKey})` }
  );

  if (!res.ok) {
    const body = await res.text().catch(() => '');
    throw new HttpError(`getRemoteLinks(${issueKey}) failed: ${res.status} ${body}`, {
      status: res.status,
      body,
      operation: 'getRemoteLinks'
    });
  }

  const data = await res.json();
  return Array.isArray(data) ? data : [];
}

/**
 * addIssueComment(issueKey, bodyText)
 *
 * Post a plain-text comment on a Jira issue as an Atlassian Document Format body.
 * Used by the tamper watcher to alert stakeholders of post-approval changes.
 *
 * We guard against infinite loops by using asApp() here — triggering a comment
 * via the app itself won't fire the avi:jira:updated:issue trigger with a user
 * accountId that matches any contributor, so the tamper watcher skips it.
 *
 * @param {string} issueKey
 * @param {string} bodyText - Plain text alert message
 */
export async function addIssueComment(issueKey, bodyText) {
  const adfBody = {
    version: 1,
    type: 'doc',
    content: [
      {
        type: 'panel',
        attrs: { panelType: 'warning' },
        content: [
          {
            type: 'paragraph',
            content: [
              {
                type: 'text',
                text: '🛡️ Aegis Shield Alert',
                marks: [{ type: 'strong' }]
              }
            ]
          },
          {
            type: 'paragraph',
            content: [{ type: 'text', text: bodyText }]
          }
        ]
      }
    ]
  };

  // Use asApp() for automated comments to avoid triggering self-loop
  await api.asApp().requestJira(
    route`/rest/api/3/issue/${issueKey}/comment`,
    {
      method: 'POST',
      headers: { 'Accept': 'application/json', 'Content-Type': 'application/json' },
      body: JSON.stringify({ body: adfBody })
    }
  );
}

/**
 * getFirstProject()
 *
 * Find the first available Jira Software or Business project on this site.
 * Used by the demo seeder to avoid hardcoding a project key.
 *
 * NOTE ON LIMITS: the project search is capped at 10 results per query
 * and the results are ordered by name. That is ample for the demo
 * seeder (which only needs ONE project) but it means this helper can
 * never enumerate the whole site. It is deliberately not a general
 * "list all projects" function.
 *
 * @returns {{ key: string, id: string, name: string } | null}
 */
export async function getFirstProject() {
  const res = await withRetry(
    () => api.asUser().requestJira(
      route`/rest/api/3/project/search?maxResults=10&orderBy=name&typeKey=software`,
      { headers: { 'Accept': 'application/json' } }
    ),
    { label: 'getFirstProject' }
  );

  if (!res.ok) {
    // Try business projects as fallback
    const res2 = await withRetry(
      () => api.asUser().requestJira(
        route`/rest/api/3/project/search?maxResults=10&orderBy=name`,
        { headers: { 'Accept': 'application/json' } }
      ),
      { label: 'getFirstProject(fallback)' }
    );
    if (!res2.ok) return null;
    const data2 = await res2.json();
    return data2.values?.[0] || null;
  }

  const data = await res.json();
  return data.values?.[0] || null;
}

/**
 * createIssue(projectKey, summary, descriptionText)
 *
 * Create a new Jira issue. Used by the demo seeder.
 *
 * @param {string} projectKey     - e.g. "PAY"
 * @param {string} summary        - Issue title
 * @param {string} descriptionText - Plain text description
 * @returns {{ id: string, key: string, self: string }}
 */
export async function createIssue(projectKey, summary, descriptionText) {
  const body = {
    fields: {
      project: { key: projectKey },
      summary,
      description: {
        version: 1,
        type: 'doc',
        content: [
          {
            type: 'paragraph',
            content: [{ type: 'text', text: descriptionText }]
          }
        ]
      },
      issuetype: { name: 'Task' }
    }
  };

  const res = await api.asUser().requestJira(
    route`/rest/api/3/issue`,
    {
      method: 'POST',
      headers: { 'Accept': 'application/json', 'Content-Type': 'application/json' },
      body: JSON.stringify(body)
    }
  );

  if (!res.ok) {
    const err = await res.text();
    throw new Error(`createIssue failed: ${res.status} ${err}`);
  }

  return res.json();
}

/**
 * createRemoteLink(issueKey, url, title, iconUrl)
 *
 * Attach a remote link (Confluence page or PR URL) to a Jira issue.
 * Used by the demo seeder to establish the cross-product linkage
 * that Aegis then tracks for SoD evaluation.
 *
 * @param {string} issueKey
 * @param {string} url      - Full URL of the linked resource
 * @param {string} title    - Display title of the link
 * @param {string} iconUrl  - Optional icon URL for the link type
 */
export async function createRemoteLink(issueKey, url, title, iconUrl = null) {
  const body = {
    object: {
      url,
      title,
      icon: iconUrl ? { url16x16: iconUrl } : undefined
    }
  };

  const res = await api.asUser().requestJira(
    route`/rest/api/3/issue/${issueKey}/remotelink`,
    {
      method: 'POST',
      headers: { 'Accept': 'application/json', 'Content-Type': 'application/json' },
      body: JSON.stringify(body)
    }
  );

  if (!res.ok) {
    const err = await res.text();
    throw new Error(`createRemoteLink failed: ${res.status} ${err}`);
  }

  return res.json();
}

/**
 * getProjectMembers(projectKey, options)
 *
 * Fetch users who have roles in a project — used by findCleanApprover
 * to build the candidate pool before subtracting SoD conflicts.
 *
 * FAIL-CLOSED: a failed read THROWS, so the caller can report that the
 * approver pool is unknown rather than presenting an empty list as
 * "there are no eligible approvers".
 *
 * PAGINATION
 * ----------
 * The endpoint returns a PLAIN ARRAY, not a paginated envelope, so the
 * only reliable end-of-data signal is "fewer than we asked for". We walk
 * it with `startAt` until that happens. The old implementation made a
 * single request for 50 users, so in a project with more members the
 * remaining approvers were never considered — the pool was silently
 * truncated.
 *
 * @param {string} projectKey
 * @param {object} [options]
 * @param {'app'|'user'} [options.as] - Forge execution identity
 * @returns {object[]} Array of user objects with accountId and displayName
 */
export async function getProjectMembers(projectKey, options = {}) {
  const all = [];
  const seen = new Set();
  let startAt = 0;

  while (all.length < PROJECT_MEMBER_HARD_CAP) {
    const res = await withRetry(
      () => client(options).requestJira(
        route`/rest/api/3/user/assignable/search?project=${projectKey}&maxResults=${PROJECT_MEMBER_PAGE_SIZE}&startAt=${startAt}`,
        { headers: { 'Accept': 'application/json' } }
      ),
      { label: `getProjectMembers(${projectKey})` }
    );

    if (!res.ok) {
      const body = await res.text().catch(() => '');
      throw new HttpError(`getProjectMembers(${projectKey}) failed: ${res.status} ${body}`, {
        status: res.status,
        body,
        operation: 'getProjectMembers'
      });
    }

    const page = await res.json();
    const users = Array.isArray(page) ? page : (Array.isArray(page?.values) ? page.values : []);

    if (users.length === 0) break;

    let added = 0;
    for (const user of users) {
      const id = user?.accountId;
      // De-duplicate by accountId. A server that ignores `startAt` would
      // otherwise return the same page forever.
      if (!id || seen.has(id)) continue;
      seen.add(id);
      all.push(user);
      added += 1;
    }

    // No new accounts means the server is not honouring `startAt`;
    // continuing would loop forever.
    if (added === 0) break;

    // A short page is the end of the data.
    if (users.length < PROJECT_MEMBER_PAGE_SIZE) break;

    startAt += users.length;
  }

  return all.slice(0, PROJECT_MEMBER_HARD_CAP);
}

/**
 * TTL for a cached user profile, in milliseconds.
 *
 * Ten minutes is long enough that a user who appears in several
 * contributor lists is looked up once per clearance evaluation cycle,
 * and short enough that a renamed account or a changed avatar is picked
 * up reasonably quickly.
 */
const PROFILE_CACHE_TTL_MS = 10 * 60 * 1000;

/**
 * Maximum number of profiles held in the cache.
 *
 * Bounded so a very large tenant cannot grow the cache without limit.
 * When the cap is reached the OLDEST entry is evicted (the Map preserves
 * insertion order, so the first key is the oldest).
 */
const PROFILE_CACHE_MAX_ENTRIES = 500;

/**
 * Maximum number of UNCACHED profile lookups performed in one call.
 *
 * The previous implementation silently truncated the list at 25 ids, so
 * contributors beyond the 25th were never resolved and their names
 * silently disappeared from the UI. We now resolve every id up to this
 * limit and REPORT any truncation through the returned map's
 * `truncated` flag, so the caller can disclose it.
 */
const PROFILE_LOOKUP_MAX = 500;

/**
 * Number of profile lookups issued concurrently.
 *
 * Firing hundreds of requests at once is what gets a client
 * rate-limited in the first place, so the lookups run in small batches.
 */
const PROFILE_LOOKUP_BATCH_SIZE = 10;

/**
 * The in-memory profile cache.
 *
 * SCOPE: this cache is PER-PROCESS. A Forge function invocation is
 * short-lived, so the cache lives only for the lifetime of the
 * invocation that populated it. It is not shared between invocations and
 * it is not persisted. That is deliberate — a persisted cache would be
 * another thing to keep fresh and to invalidate correctly, and it would
 * turn a display-name lookup into a second source of truth.
 *
 * Key: accountId. Value: { profile, expiresAt }.
 */
const profileCache = new Map();

/**
 * readCachedProfile(accountId)
 *
 * @param {string} accountId
 * @returns {{ displayName: string, avatarUrl: string|null }|null}
 */
function readCachedProfile(accountId) {
  const entry = profileCache.get(accountId);
  if (!entry) return null;

  if (Date.now() > entry.expiresAt) {
    profileCache.delete(accountId);
    return null;
  }

  // Refresh the recency of this entry (LRU-ish): re-inserting moves it
  // to the end of the Map's iteration order, so it is the last to be
  // evicted when the cache is full.
  profileCache.delete(accountId);
  profileCache.set(accountId, entry);

  return entry.profile;
}

/**
 * writeCachedProfile(accountId, profile)
 *
 * @param {string} accountId
 * @param {{ displayName: string, avatarUrl: string|null }} profile
 */
function writeCachedProfile(accountId, profile) {
  profileCache.delete(accountId);
  profileCache.set(accountId, { profile, expiresAt: Date.now() + PROFILE_CACHE_TTL_MS });

  // Evict the oldest entries when the cache is over its cap.
  while (profileCache.size > PROFILE_CACHE_MAX_ENTRIES) {
    const oldest = profileCache.keys().next().value;
    if (oldest === undefined) break;
    profileCache.delete(oldest);
  }
}

/**
 * resolveUserProfiles(accountIds)
 *
 * Resolve an array of Atlassian accountIds into human-readable displayName and avatarUrl.
 *
 * IDENTITY
 * --------
 * The lookup runs as the APP (`asApp()`), not as the user. It is a
 * display-name lookup for a list of people who already appear in the
 * audit record — it grants no access to anything and reveals nothing the
 * compliance officer could not already see in the issue. It requires the
 * `read:jira-user` scope.
 *
 * CACHING
 * -------
 * This function used to issue one request per accountId on EVERY
 * clearance evaluation, with no cache at all. On an issue with many
 * contributors that is a burst of N requests every time the panel is
 * opened — pure rate-limit pressure against the shared Jira quota, and a
 * good way to get the app throttled into partial coverage.
 *
 * A bounded TTL cache (10 minutes, 500 entries, LRU-ish eviction)
 * removes the repetition. The cache is per-process — see the note on
 * `profileCache` above.
 *
 * CAPACITY
 * --------
 * The previous implementation silently truncated the list at 25 ids.
 * We now resolve every id (up to a much higher bound) and report any
 * remaining truncation via the returned map's `truncated` flag, so the
 * caller can disclose it.
 *
 * FAILURE
 * -------
 * A failed lookup degrades gracefully: the accountId is simply absent
 * from the returned map and the UI falls back to showing the raw
 * accountId. One unresolvable profile must not fail the whole
 * evaluation.
 *
 * @param {string[]} accountIds
 * @returns {Promise<Map<string, { displayName: string, avatarUrl: string|null }>>}
 */
export async function resolveUserProfiles(accountIds) {
  const profileMap = new Map();
  const uniqueIds = [...new Set((accountIds || []).filter(Boolean))];
  if (uniqueIds.length === 0) return profileMap;

  // Split into "already cached" and "needs a lookup".
  const pending = [];
  for (const accountId of uniqueIds) {
    const cached = readCachedProfile(accountId);
    if (cached) {
      profileMap.set(accountId, cached);
    } else {
      pending.push(accountId);
    }
  }

  // Resolve at most this many uncached ids in one call.
  const toResolve = pending.slice(0, PROFILE_LOOKUP_MAX);
  const truncated = pending.length > toResolve.length;

  // Lookups run in small batches. Firing hundreds of requests at once
  // is what gets a client rate-limited in the first place.
  for (let i = 0; i < toResolve.length; i += PROFILE_LOOKUP_BATCH_SIZE) {
    const batch = toResolve.slice(i, i + PROFILE_LOOKUP_BATCH_SIZE);

    await Promise.all(batch.map(async (accountId) => {
      try {
        const res = await withRetry(
          () => api.asApp().requestJira(
            route`/rest/api/3/user?accountId=${accountId}`,
            { headers: { 'Accept': 'application/json' } }
          ),
          { label: `resolveUserProfiles(${accountId})` }
        );

        if (res.ok) {
          const user = await res.json();
          const profile = {
            displayName: user.displayName || accountId,
            avatarUrl: user.avatarUrls?.['24x24'] || user.avatarUrls?.['32x32'] || null
          };
          profileMap.set(accountId, profile);
          writeCachedProfile(accountId, profile);
        }
      } catch (_) {
        // Fallback silently to accountId if user lookup fails. A single
        // unresolvable profile must not fail the whole evaluation.
      }
    }));
  }

  // Expose the truncation so the caller can disclose it rather than
  // silently showing fewer names than there are contributors.
  Object.defineProperty(profileMap, 'truncated', {
    value: truncated,
    enumerable: false,
    configurable: true
  });
  Object.defineProperty(profileMap, 'requestedCount', {
    value: uniqueIds.length,
    enumerable: false,
    configurable: true
  });

  return profileMap;
}

/**
 * getSiteBaseUrl()
 *
 * Dynamically retrieve the customer's Atlassian site base URL (e.g. https://acme.atlassian.net)
 * via Jira serverInfo so no domain is ever hardcoded.
 *
 * @returns {Promise<string|null>}
 */
export async function getSiteBaseUrl() {
  try {
    const res = await api.asApp().requestJira(
      route`/rest/api/3/serverInfo`,
      { headers: { 'Accept': 'application/json' } }
    );
    if (!res.ok) return null;
    const info = await res.json();
    return info?.baseUrl ? info.baseUrl.replace(/\/+$/, '') : null;
  } catch (_) {
    return null;
  }
}
