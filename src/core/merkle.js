/**
 * merkle.js — Aegis Shield Register Checkpoint (Merkle Tree)
 *
 * WHY A MERKLE ROOT ON TOP OF THE HASH CHAIN
 * ------------------------------------------
 * The per-seal hash chain (storage.js) proves ORDER and LINK integrity:
 * every seal points at the seal before it, so inserting, deleting or
 * reordering a record breaks a link. What it does not give you is a
 * single value you can quote, publish or compare to say "the register
 * was exactly this, at this moment".
 *
 * A Merkle root does exactly that. Every leaf is a seal's chain hash,
 * combined pairwise up a binary tree with SHA-256. The root is a single
 * 64-character hex digest that changes if ANY leaf changes, is inserted
 * or is removed — one value an examiner can hold a register accountable
 * to, the same way a git commit hash pins a tree of files.
 *
 * PROPERTIES AND LIMITS (stated, not hidden)
 * ------------------------------------------
 *  - The root covers ONLY the leaves it is given. Aegis gives it the
 *    chained leaves of the audit register, so a truncated (capped) index
 *    yields a root over the retained window only. Callers MUST disclose
 *    leafCount alongside the root; the root alone is not a census.
 *  - A Merkle root is a digest, not a signature. Like every other digest
 *    in this app it detects alteration; it does not prove who made it or
 *    bind the register to a signer.
 *  - Recomputing the root from the register and comparing it with a
 *    previously published root is the verification step. Nothing here
 *    verifies anything by itself.
 *
 * TREE RULES (deliberately the simplest correct ones)
 * ---------------------------------------------------
 *  - Leaves are taken in the order given (chronological chain order).
 *  - An odd node at any level is promoted unchanged to the next level.
 *    (Promotion rather than duplication keeps the root sensitive to
 *    removal of the last leaf: duplicating it would make "delete the
 *    final seal" invisible to the root.)
 *  - Internal node = SHA-256(leftHex + rightHex) over the raw 32 bytes.
 */

import { createHash } from 'crypto';

/**
 * SHA-256 over the concatenation of two 32-byte digests.
 *
 * @param {Buffer} left  - 32-byte digest
 * @param {Buffer} right - 32-byte digest
 * @returns {Buffer} 32-byte digest
 */
function hashPair(left, right) {
  return createHash('sha256').update(Buffer.concat([left, right])).digest();
}

/**
 * isHexDigest(value) — True when value is a 64-character lowercase/uppercase hex string.
 *
 * The chain hashes this module digests are 64-char hex. Accepting
 * arbitrary strings as leaves would let a caller compute a "root" over
 * values that are not digests at all, producing a number that looks
 * like proof. The input is therefore checked, not trusted.
 *
 * @param {any} value
 * @returns {boolean}
 */
function isHexDigest(value) {
  return typeof value === 'string' && /^[0-9a-fA-F]{64}$/.test(value);
}

/**
 * computeMerkleRoot(leafHexHashes)
 *
 * Build the Merkle root over an ordered list of 64-char hex leaf digests.
 *
 * @param {string[]} leafHexHashes - leaf digests in tree order (chronological chain order)
 * @returns {string|null} the root hex digest, or null for an empty leaf list
 * @throws {TypeError} when any leaf is not a 64-character hex digest
 */
export function computeMerkleRoot(leafHexHashes) {
  if (!Array.isArray(leafHexHashes)) {
    throw new TypeError('computeMerkleRoot expects an array of hex digests');
  }
  if (leafHexHashes.length === 0) return null;

  for (const leaf of leafHexHashes) {
    if (!isHexDigest(leaf)) {
      throw new TypeError(`computeMerkleRoot received a non-digest leaf: ${JSON.stringify(leaf)}`);
    }
  }

  // One level at a time until a single node remains. An odd node is
  // CARRIED UP unchanged to the next level — never hashed with itself,
  // which would make it indistinguishable from a real pair and hide the
  // removal of its would-be sibling. A single leaf therefore survives to
  // the top as its own root.
  let level = leafHexHashes.map((hex) => Buffer.from(hex, 'hex'));
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i + 1 < level.length; i += 2) {
      next.push(hashPair(level[i], level[i + 1]));
    }
    if (level.length % 2 === 1) next.push(level[level.length - 1]);
    level = next;
  }

  return level[0].toString('hex');
}

/**
 * verifyMerkleRoot(leafHexHashes, candidateRoot)
 *
 * Recompute the root over the given leaves and compare it with a
 * candidate. This is the whole verification story: a root means nothing
 * unless something recomputes it from the register it claims to pin.
 *
 * @param {string[]} leafHexHashes
 * @param {string} candidateRoot
 * @returns {boolean}
 */
export function verifyMerkleRoot(leafHexHashes, candidateRoot) {
  if (!isHexDigest(candidateRoot)) return false;
  const recomputed = computeMerkleRoot(leafHexHashes);
  return recomputed !== null && recomputed.toLowerCase() === candidateRoot.toLowerCase();
}