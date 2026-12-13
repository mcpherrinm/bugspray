/**
 * @typedef {Object} HttpRequestRecord
 * @property {string} method
 * @property {string} url
 * @property {Record<string, string>} headers
 * @property {string} body
 */

/**
 * @typedef {Object} HttpResponseRecord
 * @property {number} status
 * @property {string} statusText
 * @property {Array<[string, string]>} headers
 * @property {string} body
 * @property {string | null} contentType
 */

/**
 * @typedef {Object} StoredObject
 * @property {string} url
 * @property {string} type
 * @property {string} name
 * @property {string} parent
 * @property {any} resource - JSON-serializable response payload. Per-type classes own the shape.
 * @property {string} [key] - Name of the signing key in the KeyStore.
 * @property {string} [csrKey] - Orders only: name of the key that signed the CSR sent to finalize.
 * @property {HttpRequestRecord} [lastRequest]
 * @property {HttpResponseRecord} [lastResponse]
 */

/**
 * @typedef {Object} ObjectStore
 * @property {(url: string) => StoredObject | undefined} get
 * @property {() => Iterable<[string, StoredObject]>} list
 * @property {(obj: StoredObject) => void} put
 * @property {(url: string) => void} delete - removes just this entry; see `deleteObjectTree` in acme.js for cascading
 * @property {() => void} clear
 */

const STORAGE_KEY = "bugspray";

/**
 * The browser ObjectStore: one Map, written to localStorage whole on every
 * change. Fine at the sizes a testing session produces.
 * @returns {ObjectStore}
 */
export function createObjectStore() {
    /** @type {Map<string, StoredObject>} */
    const objects = new Map(Object.entries(JSON.parse(window.localStorage.getItem(STORAGE_KEY) || "{}")));
    const save = () => window.localStorage.setItem(STORAGE_KEY, JSON.stringify(Object.fromEntries(objects)));
    return {
        get: (url) => objects.get(url),
        list: () => objects.entries(),
        put: (obj) => { objects.set(obj.url, obj); save(); },
        delete: (url) => { objects.delete(url); save(); },
        clear: () => { objects.clear(); save(); },
    };
}
