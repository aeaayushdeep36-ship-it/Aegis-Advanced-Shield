/**
 * loader.mjs — ESM resolver hook that swaps the Atlassian Forge SDK
 * packages for local, controllable fakes while the test suite runs.
 *
 * WHY A LOADER HOOK INSTEAD OF A TEST SEAM IN PRODUCTION CODE
 * -----------------------------------------------------------
 * The alternative is to thread a "client" parameter through every module
 * so tests can inject fakes. That would add indirection to production code
 * purely for testability — clutter in a codebase whose whole value
 * proposition is being auditable.
 *
 * A loader hook keeps the production modules untouched: they import
 * '@forge/api' exactly as they do in production, and the loader resolves
 * that specifier to a fake implementation. The behaviour under test is
 * the real behaviour.
 *
 * The hook is registered by test/helpers/register.mjs, which is loaded via
 * `node --import` in the npm test script.
 */

/** Map of bare specifiers to their fake implementations. */
const MOCKS = {
  '@forge/api': new URL('./forge-api.mjs', import.meta.url).href,
  '@forge/kvs': new URL('./forge-kvs.mjs', import.meta.url).href,
  '@forge/resolver': new URL('./forge-resolver.mjs', import.meta.url).href,
  '@forge/bridge': new URL('./forge-bridge.mjs', import.meta.url).href,
  // Aegis Advanced B4: the object-store SDK is faked so the export
  // archive's presigned-URL contract is testable without a Forge runtime.
  '@forge/object-store': new URL('./forge-object-store.mjs', import.meta.url).href
};

export async function resolve(specifier, context, nextResolve) {
  const mock = MOCKS[specifier];
  if (mock) {
    return {
      url: mock,
      shortCircuit: true,
      format: 'module'
    };
  }
  return nextResolve(specifier, context);
}
