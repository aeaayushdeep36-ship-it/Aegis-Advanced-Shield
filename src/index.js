/**
 * index.js — Aegis Shield Forge Entry Point
 *
 * This file exports all Forge function handlers referenced in manifest.yml.
 * Forge uses the handler strings (e.g. "index.uiResolverHandler") to route
 * invocations to the correct exported function in this file.
 *
 * Handler mapping (manifest.yml function key → export here):
 *   ui-resolver         → uiResolverHandler      (from uiResolver.js)
 *   workflow-validator  → workflowValidatorHandler (from sodWorkflowValidator.js)
 *   tamper-watcher      → tamperWatcherHandler    (from tamperWatcher.js)
 *   action-clearance    → verifyClearanceAction   (from rovoActions.js)
 *   action-drift        → detectTamperDriftAction (from rovoActions.js)
 *   action-clean        → findCleanApproversAction(from rovoActions.js)
 *   action-export       → exportAuditPacketAction (from rovoActions.js)
 *   verification-sweep  → verificationSweepHandler (from verificationSweep.js)
 *
 * NOT exported (shelved, platform-gated: Forge forbids Bitbucket
 * workspace-class scopes alongside Jira/Confluence site-class scopes):
 *   bitbucketWatcherHandler  (src/triggers/bitbucketWatcher.js)
 *   bitbucketMergeCheckHandler (src/validators/bitbucketMergeCheck.js)
 */

export { uiResolverHandler } from './resolvers/uiResolver.js';
export { workflowValidatorHandler } from './validators/sodWorkflowValidator.js';
export { tamperWatcherHandler } from './triggers/tamperWatcher.js';
export {
  verifyClearanceAction,
  detectTamperDriftAction,
  findCleanApproversAction,
  exportAuditPacketAction
} from './actions/rovoActions.js';
export { verificationSweepHandler } from './triggers/verificationSweep.js';
