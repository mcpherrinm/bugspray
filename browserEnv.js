import {createObjectStore} from "./storage.js";
import {deserializeKeyPair, serializeKeyPair} from "./keys.js";

/**
 * @typedef {Object} Env
 * @property {import("./storage.js").ObjectStore} objectStore
 * @property {import("./jws.js").KeyStore} keyStore
 * @property {typeof fetch} fetch
 * @property {SubtleCrypto} subtle
 */

/**
 * Build a browser-backed Env: localStorage for objects and keys, window.fetch, window.crypto.subtle.
 * @returns {Env}
 */
export function buildBrowserEnv() {
    const subtle = window.crypto.subtle;

    const KEY_PREFIX = 'bugspray|key|';

    /** @type {import("./jws.js").KeyStore} */
    const keyStore = {
        async get(name) {
            const stored = window.localStorage.getItem(KEY_PREFIX + name);
            if (stored === null) return null;
            return await deserializeKeyPair(subtle, JSON.parse(stored));
        },
        async put(name, pair) {
            const data = JSON.stringify(await serializeKeyPair(subtle, pair));
            window.localStorage.setItem(KEY_PREFIX + name, data);
        },
        list() {
            /** @type {string[]} */
            const names = [];
            for (let i = 0; i < window.localStorage.length; i++) {
                const k = window.localStorage.key(i);
                if (k && k.startsWith(KEY_PREFIX)) names.push(k.slice(KEY_PREFIX.length));
            }
            return names.sort((x, y) => x.localeCompare(y, undefined, {numeric: true}));
        },
        delete(name) {
            window.localStorage.removeItem(KEY_PREFIX + name);
        },
    };

    return {
        objectStore: createObjectStore(),
        keyStore,
        fetch: window.fetch.bind(window),
        subtle,
    };
}
