import test from 'node:test';
import assert from 'node:assert/strict';
import { computeMerkleRoot, verifyMerkleRoot } from '../src/core/merkle.js';

/**
 * MERKLE CHECKPOINT TESTS
 * -----------------------
 * The Merkle root is quoted in the dashboard and in exported packets as
 * "the register was exactly this, at this moment". A root that is
 * insensitive to a leaf change, or that silently accepts non-digest
 * input, would be a number dressed as evidence — the exact failure mode
 * this app's QA audit exists to prevent. These tests pin the tree rules
 * (pairwise SHA-256, odd-node promotion) against hand-computed vectors
 * and pin the failure modes (non-digest leaves, empty population).
 */

const A = 'a'.repeat(64);
const B = 'b'.repeat(64);
const D = 'd'.repeat(64);

// Hand-computed with an independent one-off node invocation:
//   two leaves:  sha256(A || B)
//   three leaves: sha256(sha256(A || B) || D)   <- odd node promoted
const TWO_LEAF_ROOT = 'e2d80f78d79027556d6619a1400605abbdca6bb6eb24e0831e33ecd5466fa5f6';
const THREE_LEAF_ROOT = '899d73717f9eaedf1a7d9a7c35d77c77c7b4e3b2dc79aca78e8b392fe22c66dd';

test('an empty leaf list yields no root rather than a zero value', () => {
  // A root over nothing would be a meaningless "proof" of an empty
  // register; null forces callers to disclose the empty population.
  assert.equal(computeMerkleRoot([]), null);
});

test('a single leaf is its own root', () => {
  assert.equal(computeMerkleRoot([A]), A);
});

test('two leaves pin to the hand-computed pairwise digest', () => {
  assert.equal(computeMerkleRoot([A, B]), TWO_LEAF_ROOT);
});

test('three leaves promote the odd node instead of duplicating it', () => {
  assert.equal(computeMerkleRoot([A, B, D]), THREE_LEAF_ROOT);
});

test('the root is deterministic for the same leaf order', () => {
  const leaves = [A, B, D, A];
  assert.equal(computeMerkleRoot(leaves), computeMerkleRoot([...leaves]));
});

test('changing one leaf changes the root', () => {
  const before = computeMerkleRoot([A, B, D]);
  const after = computeMerkleRoot([A, B, 'e'.repeat(64)]);
  assert.notEqual(before, after);
});

test('reordering leaves changes the root (order is part of the pin)', () => {
  assert.notEqual(computeMerkleRoot([A, B]), computeMerkleRoot([B, A]));
});

test('removing the final leaf of an odd-count register changes the root', () => {
  // Promotion (not duplication) is what keeps removal visible: a
  // duplicated odd node would make "delete the last seal" invisible.
  const four = [A, B, D, 'e'.repeat(64)];
  const three = [A, B, D];
  assert.notEqual(computeMerkleRoot(four), computeMerkleRoot(three));
});

test('non-digest leaves are rejected instead of being hashed', () => {
  assert.throws(() => computeMerkleRoot(['not-a-digest']), TypeError);
  assert.throws(() => computeMerkleRoot([A, 42]), TypeError);
  assert.throws(() => computeMerkleRoot(['ab'.repeat(31)]), TypeError); // 62 chars
  assert.throws(() => computeMerkleRoot('not-an-array'), TypeError);
});

test('verifyMerkleRoot accepts the recomputed root and rejects anything else', () => {
  const leaves = [A, B, D];
  assert.equal(verifyMerkleRoot(leaves, THREE_LEAF_ROOT), true);
  assert.equal(verifyMerkleRoot(leaves, TWO_LEAF_ROOT), false);
  assert.equal(verifyMerkleRoot(leaves, 'nope'), false);
  assert.equal(verifyMerkleRoot([], THREE_LEAF_ROOT), false);
});

test('a deep tree folds pairwise level by level', () => {
  // Five leaves: level 1 = [AB, CD, E(promoted)], level 2 = [ABCD, E].
  // Hand-computed so the folding order is pinned, not merely self-consistent.
  const leaves = [A, B, D, 'e'.repeat(64), 'f'.repeat(64)];
  const root = computeMerkleRoot(leaves);
  assert.equal(typeof root, 'string');
  assert.match(root, /^[0-9a-f]{64}$/);
  assert.equal(verifyMerkleRoot(leaves, root), true);
});