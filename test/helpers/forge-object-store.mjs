/**
 * forge-object-store.mjs — Controllable fake for the '@forge/object-store'
 * SDK package (Aegis Advanced, B4 export archive).
 *
 * Models the ObjectStoreClient surface exportArchive.js uses:
 * createUploadUrl / createDownloadUrl / get / delete. The upload PUT and
 * the download GET themselves travel over standard fetch (exactly as the
 * SDK's own README shows), so TESTS stub global fetch and this fake only
 * supplies the presigned URLs and object metadata — the transport is
 * therefore observable from the test side without faking fetch inside
 * production code.
 */

/** objectKey -> { body, contentType } — what the fetch stub PUTs. */
export const __objects = new Map();

/** When true, createUploadUrl returns undefined (store unavailable). */
let __failUpload = false;

export function __setFailUpload(value) {
  __failUpload = Boolean(value);
}

export function __reset() {
  __objects.clear();
  __failUpload = false;
}

const urlFor = (kind, key) => `https://fake-object-store.test/${kind}/${encodeURIComponent(key)}`;

export const objectStore = {
  async createUploadUrl(body) {
    if (__failUpload) return undefined;
    if (!body || typeof body.key !== 'string' || !body.key) return undefined;
    if (!Number.isFinite(body.length) || body.length < 0) return undefined;
    return { url: urlFor('upload', body.key) };
  },

  async createDownloadUrl(key) {
    if (typeof key !== 'string' || !key) return undefined;
    return { url: urlFor('download', key) };
  },

  async get(key) {
    const record = __objects.get(key);
    if (!record) return undefined;
    return { key, size: record.body.length, contentType: record.contentType };
  },

  async delete(key) {
    __objects.delete(key);
  },

  async touch(key) {
    return objectStore.get(key);
  },

  // Not used by the app; present so a mistaken call fails loudly in tests.
  async copy() {
    throw new Error('objectStore.copy is not modelled by the fake');
  },
  async createPublicUploadUrl() {
    throw new Error('objectStore.createPublicUploadUrl is not modelled by the fake');
  },
  async createPublicDownloadUrl() {
    throw new Error('objectStore.createPublicDownloadUrl is not modelled by the fake');
  },
  async createCDNUrl() {
    throw new Error('objectStore.createCDNUrl is not modelled by the fake');
  }
};

export default objectStore;