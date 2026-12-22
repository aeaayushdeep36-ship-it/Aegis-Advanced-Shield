/**
 * prSeal.js — Aegis Shield Pull-Request Seal Primitives
 *
 * WHAT A PR SEAL IS
 * -----------------
 * The Jira seal (storage.js) pins an approved CHANGE. A PR seal pins an
 * approved PULL REQUEST: who authored it, who approved it, which branch
 * head was approved, and which Jira issues it claims to implement. It is
 * the Bitbucket-side counterpart that lets the custom merge check answer
 * "may this code merge?" with recorded evidence rather than live guesses.
 *
 * WHY THE EVIDENCE IS RECORDED, NOT FETCHED AT MERGE TIME
 * -------------------------------------------------------
 * The merge-check payload carries only ids (workspace, repository,
 * pullrequest) — not authors, reviewers or heads. Rather than invent a
 * REST dependency, the seal is assembled from the Bitbucket Forge EVENTS
 * (avi:bitbucket:updated:pullrequest-reviewer-status, ...:push:repository,
 * ...:fulfilled:pullrequest), whose payload shapes are documented, and
 * stored in KVS. At merge time the check reads what was recorded and
 * re-verifies the linked Jira seals through the existing engine.
 *
 * HONESTY RULES CARRIED FROM THE JIRA SEAL
 * ---------------------------------------
 *  - A reviewer's `status` string is normalised to UPPER CASE; anything
 *    that is not APPROVED is not an approval. Bitbucket's own casing
 *    (e.g. "changes_requested") must not be mistaken for approval.
 *  - An empty approver list is NOT an approval: the merge check blocks on
 *    it (dual control), exactly as the workflow validator blocks a
 *    self-approval.
 *  - A seal whose recorded head moved after approval is TAMPERED: the
 *    code that was approved is no longer the code that will merge.
 *  - Unknown coverage (no record at all) is reported as such by the merge
 *    check, never presented as a pass of the controls.
 */

/** Seal integrity / lifecycle states for a PR record. */
export const PR_STATUS_SEALED = 'SEALED';
export const PR_STATUS_TAMPERED = 'TAMPERED';
export const PR_STATUS_MERGED = 'MERGED';

/**
 * isApprovedReviewerStatus(status) — True only for a literal APPROVED
 * status, case-insensitively.
 *
 * Bitbucket's reviewer status strings are free-form-ish (documented example:
 * "changes_requested"). Anything other than APPROVED — UNAPPROVED,
 * CHANGES_REQUESTED, COMMENTED, absent — is not an approval.
 *
 * @param {any} status
 * @returns {boolean}
 */
export function isApprovedReviewerStatus(status) {
  return String(status ?? '').trim().toUpperCase() === 'APPROVED';
}

/**
 * mapReviewers(reviewersValue) — normalise the event's Reviewer[] payload.
 *
 * The documented shape is { value: Reviewer[], truncated }, each Reviewer
 * being { user: { accountId?, uuid?, kind? }, status, timestamp }. Both the
 * nested and the flat form are tolerated because trigger payload versions
 * drift; an absent or malformed list yields an EMPTY array (unknown
 * coverage), never a fabricated approval.
 *
 * @param {any} reviewersValue
 * @returns {Array<{accountId: string|null, uuid: string|null, status: string|null, timestamp: string|null, approved: boolean}>}
 */
export function mapReviewers(reviewersValue) {
  const list = Array.isArray(reviewersValue)
    ? reviewersValue
    : (reviewersValue && Array.isArray(reviewersValue.value) ? reviewersValue.value : []);

  return list
    .filter((reviewer) => reviewer && typeof reviewer === 'object')
    .map((reviewer) => {
      const user = reviewer.user && typeof reviewer.user === 'object' ? reviewer.user : {};
      const status = typeof reviewer.status === 'string' ? reviewer.status : null;
      return {
        accountId: typeof user.accountId === 'string' ? user.accountId : null,
        uuid: typeof user.uuid === 'string' ? user.uuid : null,
        status,
        timestamp: typeof reviewer.timestamp === 'string' ? reviewer.timestamp : null,
        approved: isApprovedReviewerStatus(status)
      };
    });
}

/**
 * authorIdentity(prAuthor) — the stable ids of a pull-request author.
 *
 * @param {any} prAuthor
 * @returns {{accountId: string|null, uuid: string|null, displayName: string|null}}
 */
export function authorIdentity(prAuthor) {
  const author = prAuthor && typeof prAuthor === 'object' ? prAuthor : {};
  return {
    accountId: typeof author.accountId === 'string' ? author.accountId : null,
    uuid: typeof author.uuid === 'string' ? author.uuid : null,
    displayName: typeof author.displayName === 'string' ? author.displayName : null
  };
}

/**
 * identitiesMatch(a, b) — True when two identity records refer to the same
 * person: same account ID, or same UUID when account IDs are absent.
 *
 * @param {{accountId?: string|null, uuid?: string|null}} a
 * @param {{accountId?: string|null, uuid?: string|null}} b
 * @returns {boolean}
 */
export function identitiesMatch(a, b) {
  if (!a || !b) return false;
  if (a.accountId && b.accountId) return a.accountId === b.accountId;
  if (a.uuid && b.uuid) return a.uuid === b.uuid;
  return false;
}

/**
 * extractLinkedIssueKeys(...texts) — Jira issue keys mentioned in free text.
 *
 * Accepts several strings (title, source branch, destination branch) and
 * returns the distinct valid keys in first-seen order. The shape is the
 * same Jira key shape storage.isValidIssueKey enforces, so a key that
 * cannot address a seal record is never collected.
 *
 * @param {...string} texts
 * @returns {string[]}
 */
export function extractLinkedIssueKeys(...texts) {
  const seen = new Set();
  for (const text of texts) {
    if (typeof text !== 'string' || !text) continue;
    for (const match of text.matchAll(/[A-Za-z][A-Za-z0-9_]{1,63}-\d{1,10}/g)) {
      const key = match[0];
      if (!seen.has(key)) seen.add(key);
    }
  }
  return [...seen];
}

/**
 * branchHeadHash(branch) — the commit hash of a documented Branch payload.
 *
 * Branch = { branch: string, commit: { hash: string } }. A missing hash is
 * null (unknown head), never the empty string — an empty head would compare
 * equal to another empty head and hide a change.
 *
 * @param {any} branch
 * @returns {string|null}
 */
export function branchHeadHash(branch) {
  const commit = branch && typeof branch === 'object' ? branch.commit : null;
  const hash = commit && typeof commit === 'object' ? commit.hash : null;
  return typeof hash === 'string' && hash ? hash : null;
}

/**
 * branchName(branch) — the name of a documented Branch payload, or null.
 *
 * @param {any} branch
 * @returns {string|null}
 */
export function branchName(branch) {
  const name = branch && typeof branch === 'object' ? branch.branch : null;
  return typeof name === 'string' && name ? name : null;
}