# CHANGES — Aegis Advanced

Working-copy report for `D:\Freelance\Aegis Sheild\Aegis Advanced`, on top of base commit `6cce04a` (branch `main`). All work below is uncommitted in the worktree. The sibling `Aegis` folder (frozen Tier A reference) was **not** touched.

**Identity:** package renamed `aegis-shield` → `aegis-advanced` ("Aegis Advanced - Aegis Shield with Tier B expansions (Codegeist 2026 working copy)"). The manifest still carries the base app's id — see **Deployment notes** at the bottom; this is deliberate and gated.

---

## 1. New backend modules (all untracked → new)

| Module | Purpose |
|---|---|
| `src/core/quorumPolicy.js` | **C1 — N-eye quorum policy.** Multi-approver quorum rules for clearance; corrupt/unreadable quorum register fails closed. |
| `src/core/sealSigner.js` | **C3 — Ed25519 seal signing.** Signs every v2 seal; four-state verification verdicts (VALID / INVALID / UNSUPPORTED / INDETERMINATE), key registry with retired keys, private key material never leaves the backend. |
| `src/core/jsmPolicy.js` | **C4 — JSM requester-independence gate.** Blocks self-approval paths in JSM request flows. |
| `src/core/merkle.js` | Register checkpoint (Merkle tree) over the seal register; root pinning for tamper detection. |
| `src/core/prSeal.js` | Pull-request seal primitives + store (supports the shelved Bitbucket gate and PR-linked seals). |
| `src/core/freezePolicy.js` | Change-freeze window policy for clearance evaluation. |
| `src/core/anomalies.js` | Approval-behaviour observations (anomaly disclosure; observations are never accusations). |
| `src/core/exportArchive.js` | **B4 — object-store audit-packet archive.** Packet bytes go to `@forge/object-store` (above the KVS 512 KB ceiling); KVS keeps metadata records (SHA-256 checksum/size/createdAt); reads re-verify checksums; presigned URLs are single-use and never logged. |
| `src/triggers/verificationSweep.js` | Scheduled hourly sweep: re-verifies a bounded round-robin batch of sealed issues, voids stale seals, treats unreadable records as coverage gaps (never throws). |
| `src/triggers/bitbucketWatcher.js` | Bitbucket PR-seal trigger — **implemented and tested but deliberately NOT wired** (see manifest note §3). |
| `src/validators/bitbucketMergeCheck.js` | Bitbucket custom merge check — same shelved status as the watcher. |

## 2. New UI (untracked → new)

- `static/sod-ui/src/components/QuorumPanel.jsx` — quorum status panel wired into the Issue Panel.
- `static/sod-ui/src/lib/signatureState.js` — maps backend seal-signature verdicts (C3) onto UI copy and tones.
- Visual differentiation from the base Aegis app: `styles.css` and component changes give the Advanced SPA its own look (deliberate, per product direction).

## 3. `manifest.yml` (modified, +45 lines)

- **Scheduled trigger** `aegis-verification-sweep` (hourly, `appIsLicensed` filter) → `index.verificationSweepHandler`.
- **Object storage** `aegis-export-archive` (standard class) for B4.
- **Rovo discovery metadata** (`tag: aegis`, description, keywords) — required once `rovo:skill`/`rovo:mcp` modules are declared (platform-enforced from 5 Jan 2027).
- **Shelved Bitbucket note:** `bitbucket:mergeCheck` + `avi:bitbucket:*` cannot live in this app — Forge rejects workspace-class scopes alongside site-class scopes. The gate code ships in `src/` and tests, unwired.
- **WARNING comment above `app.id`:** this copy shares the base app's id (`ari:cloud:ecosystem::app/2e737949-…`); a distinct console app id **must** be minted before any deploy.

## 4. Modified existing files (highlights)

- `src/resolvers/uiResolver.js` (+540) — new ops for quorum, signature state, freeze/anomaly surfaces, export-archive reads, SOX ledger export.
- `src/core/storage.js` (+576) — hash-chained seal register, v2 seal records, tamper events, purge lifecycle, size-guarded writes.
- `static/sod-ui/src/components/GlobalDashboard.jsx` (+812) — dashboard expansion: quorum, sweep, signature and export surfaces wired to the new resolver ops.
- `src/core/hasher.js`, `src/core/sodEngine.js`, `src/validators/sodWorkflowValidator.js` (+91), `src/services/confluenceClient.js`, `src/services/jiraClient.js`, `src/actions/rovoActions.js`, `src/triggers/tamperWatcher.js`, `src/index.js` — integrated the new modules (sweep export, anomaly/quorum/signature plumbing, Rovo action wiring).
- `package.json` / `package-lock.json` — rename + `@forge/object-store@^3.1.3` dependency.

## 5. Tests

- New suites: `anomalies`, `bitbucketMergeCheck`, `bitbucketWatcher`, `exportArchive`, `freezePolicy`, `jsmPolicy`, `merkle`, `prSeal`, `quorumPolicy`, `sealSigner`, `signatureState`, `tierAOps`, `verificationSweep`, plus helper `test/helpers/forge-object-store.mjs`.
- Extended: `auditReport`, `manifest`, `sodWorkflowValidator`, `uiResolver`, `test/helpers/loader.mjs`.
- **Suite total: 707 tests, all passing** (offline; `@forge/*` mocked; no network).

## 6. Finalization pass (this session)

Simplification (behavior-preserving only, tests re-run after):
- Removed dead helper `HASH_ALGORITHMS_FOR_MESSAGE()` from `src/core/sealSigner.js` (defined, never called; flagged by the security audit).
- Removed unused `Users` import from `static/sod-ui/src/components/IssuePanel.jsx`.

Cleanup:
- Deleted scratch docs `SHELVED-B2-B3.md` and `SHELVED-BITBUCKET-SOD.md` (their decisions now live in the manifest note and this file); fixed the two dangling references (`manifest.yml`, `src/index.js`).
- Verified no other stray/temp/backup files exist; every remaining untracked file is a source or test module.

Reference: a full security audit of this working tree was run separately (documented **incomplete** run — coverage complete, validation not funded; 11 unvalidated candidates + hardening notes; zero confirmed findings). Reports live outside the project dir at `~/security-audit-skill/aegis-advanced/run-1/` so the project stays clean.

## 7. Verification status

- `npm test` → **707/707 pass** (re-run after every change above).
- `npx forge lint` → **0 errors, 0 warnings**; one expected approval notice (`MAJOR_VERSION_RULE` from `core:os` usage — deployment-time acknowledgement, not a code issue).

## 8. Deployment notes (for the owner — deployment intentionally NOT performed)

1. **Mint a new console app id** and replace the id in `manifest.yml` before deploying; deploying under the shared id would overwrite the base Aegis installation (WARNING comment sits directly above the id).
2. `forge lint` reports a major-version upgrade approval (`core:os`) — acknowledge at deploy time.
3. The Bitbucket gate ships unwired by design (platform scope-class restriction); revisit as a companion app if that lifts.
4. `static/sod-ui/dist/` is gitignored but is the manifest's resource directory — build (`npm run build` in `static/sod-ui`) before packaging.
5. Security-audit candidates (unvalidated, not findings) are inventoried in the run dir's `NEEDS-VALIDATION.md`; the top family is app-scoped KVS reads without caller-to-resource binding across four surfaces — worth a validation pass before production use.