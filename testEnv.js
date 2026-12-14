// What the unit tests share: an in-memory Env, a small stored tree, and a fetch stub.

import {fromStored} from "./acme.js";
import {generateKeyPair} from "./keys.js";

export const DIR = "https://ca/dir";
export const ACCT = "https://ca/acct/1";
export const ORDER = "https://ca/order/1";
export const AUTHZ = "https://ca/authz/1";
export const CHALL = "https://ca/chall/1";

/**
 * An in-memory Env. `fetch` fails until a test stubs it with `stubFetch`.
 * @returns {import("./browserEnv.js").Env}
 */
export function fakeEnv() {
    /** @type {Map<string, import("./storage.js").StoredObject>} */
    const objects = new Map();
    /** @type {Map<string, CryptoKeyPair>} */
    const keys = new Map();
    return {
        objectStore: {
            get: (url) => objects.get(url),
            list: () => objects.entries(),
            put: (obj) => { objects.set(obj.url, obj); },
            delete: (url) => { objects.delete(url); },
            clear: () => { objects.clear(); },
        },
        keyStore: {
            async get(name) { return keys.get(name) ?? null; },
            async put(name, pair) { keys.set(name, pair); },
            list: () => [...keys.keys()],
            delete: (name) => { keys.delete(name); },
        },
        fetch: /** @type {any} */ (async () => { throw new Error("unexpected fetch"); }),
        subtle: globalThis.crypto.subtle,
    };
}

/**
 * An Env holding a directory, an account with key "k1", and an order with one
 * authorization and one challenge of the given type.
 */
export async function seededEnv(challengeType = "http-01") {
    const env = fakeEnv();
    await env.keyStore.put("k1", await generateKeyPair(env.subtle));
    const put = (url, type, parent, resource) =>
        env.objectStore.put({url, type, name: "", parent, resource, key: type === "directory" ? undefined : "k1"});
    put(DIR, "directory", "", {
        newNonce: "https://ca/new-nonce", newAccount: "https://ca/new-acct", newOrder: "https://ca/new-order",
        meta: {caaIdentities: ["example-ca.org"]},
    });
    put(ACCT, "account", DIR, {status: "valid"});
    put(ORDER, "order", ACCT, {status: "pending", finalize: `${ORDER}/finalize`, authorizations: [AUTHZ]});
    put(AUTHZ, "authorization", ORDER, {identifier: {type: "dns", value: "example.com"}});
    put(CHALL, "challenge", AUTHZ, {type: challengeType, status: "pending", token: "tok123"});
    return env;
}

/** @param {import("./browserEnv.js").Env} env @param {string} url */
export const load = (env, url) => fromStored(env.objectStore.get(url), env);

/**
 * Make `env.fetch` answer every request with `reply`, recording what was sent.
 * @param {import("./browserEnv.js").Env} env
 * @param {{status?: number, headers?: Record<string, string>, body?: string}} reply
 */
export function stubFetch(env, reply) {
    /** @type {Array<{url: string, init: RequestInit}>} */
    const calls = [];
    env.fetch = /** @type {any} */ (async (url, init) => {
        calls.push({url, init});
        return new Response(reply.body ?? "", {status: reply.status ?? 200, headers: reply.headers ?? {}});
    });
    return calls;
}

/** @param {string} s */
export const unb64url = (s) => Buffer.from(s, "base64url").toString("utf8");
