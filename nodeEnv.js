import {readFileSync, writeFileSync, existsSync} from "node:fs";
import {deserializeKeyPair, serializeKeyPair} from "./keys.js";

/**
 * @typedef {import("./browserEnv.js").Env} Env
 * @typedef {import("./storage.js").StoredObject} StoredObject
 */

/**
 * @typedef {Object} StateFile
 * @property {Record<string, StoredObject>} objects
 * @property {Record<string, {private: any, public: any}>} keys
 */

/** @returns {StateFile} */
function loadState(/** @type {string} */ path) {
    if (!existsSync(path)) return {objects: {}, keys: {}};
    const text = readFileSync(path, 'utf8');
    return JSON.parse(text);
}

function saveState(/** @type {string} */ path, /** @type {StateFile} */ state) {
    writeFileSync(path, JSON.stringify(state, null, 2));
}

/**
 * Build a Bun/Node-backed Env that persists state to a single JSON file.
 * @param {{statePath: string}} opts
 * @returns {Env}
 */
export function buildNodeEnv({statePath}) {
    const state = loadState(statePath);
    const subtle = globalThis.crypto.subtle;

    /** @type {Map<string, StoredObject>} */
    const objects = new Map(Object.entries(state.objects));

    function persistObjects() {
        state.objects = Object.fromEntries(objects);
        saveState(statePath, state);
    }

    /** @type {import("./storage.js").ObjectStore} */
    const objectStore = {
        get: (url) => objects.get(url),
        list: () => objects.entries(),
        put: (obj) => {
            objects.set(obj.url, obj);
            persistObjects();
        },
        delete: (url) => {
            objects.delete(url);
            persistObjects();
        },
        clear: () => {
            objects.clear();
            persistObjects();
        },
    };

    /** @type {import("./jws.js").KeyStore} */
    const keyStore = {
        async get(name) {
            const stored = state.keys[name];
            if (!stored) return null;
            return await deserializeKeyPair(subtle, stored);
        },
        async put(name, pair) {
            state.keys[name] = await serializeKeyPair(subtle, pair);
            saveState(statePath, state);
        },
        list() {
            return Object.keys(state.keys).sort();
        },
        delete(name) {
            delete state.keys[name];
            saveState(statePath, state);
        },
    };

    return {
        objectStore,
        keyStore,
        fetch: globalThis.fetch.bind(globalThis),
        subtle,
    };
}
