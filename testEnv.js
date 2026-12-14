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

// Issued by Pebble for two DNS names. What `openssl x509 -text` says of it:
//   serial 0x6bcc2aec4b667582, issuer "CN=Pebble Intermediate CA 61a2dc", empty subject,
//   valid Dec 14 02:19:13 2026 GMT to Dec 20 02:19:12 2026 GMT,
//   authority key identifier D6:A2:87:55:F1:63:74:9B:D1:61:B4:C5:FF:D0:95:57:62:87:AE:84
export const PEBBLE_LEAF = `-----BEGIN CERTIFICATE-----
MIIBsjCCAVigAwIBAgIIa8wq7EtmdYIwCgYIKoZIzj0EAwIwKDEmMCQGA1UEAxMd
UGViYmxlIEludGVybWVkaWF0ZSBDQSA2MWEyZGMwHhcNMjYxMjE0MDIxOTEzWhcN
MjYxMjIwMDIxOTEyWjAAMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEZ3OnhR9i
HmeEe3uY05bKrksRDPI3xsEoL3VsylN4oCu057Dr+f/qG8ACgBSXXlqIhXasVoZt
lxXBRnOHcOpBZaOBkzCBkDAOBgNVHQ8BAf8EBAMCB4AwEwYDVR0lBAwwCgYIKwYB
BQUHAwEwDAYDVR0TAQH/BAIwADAfBgNVHSMEGDAWgBTWoodV8WN0m9FhtMX/0JVX
YoeuhDA6BgNVHREBAf8EMDAughRmaXh0dXJlLmV4YW1wbGUudGVzdIIWKi5maXh0
dXJlLmV4YW1wbGUudGVzdDAKBggqhkjOPQQDAgNIADBFAiARcK6XQYXz07+sxN2W
08WwF4f4dFsjrBc7qeiUqy7KNwIhAJ/yKsNcYPPUk8X9S9yZEYFbBHBy7zxYPMbh
tVGU18ve
-----END CERTIFICATE-----`;

// Self-signed by openssl with no authority key identifier, a serial whose
// encoding needs a leading zero (0x87654321), and every kind of name.
export const OPENSSL_SELF_SIGNED = `-----BEGIN CERTIFICATE-----
MIICsjCCAligAwIBAgIFAIdlQyEwCgYIKoZIzj0EAwIwPDELMAkGA1UEBhMCVVMx
FjAUBgNVBAoMDUJ1Z3NwcmF5IFRlc3QxFTATBgNVBAMMDGxlYWYuZXhhbXBsZTAe
Fw0yNjEyMTQwMjE4MjBaFw0yNzAzMTQwMjE4MjBaMDwxCzAJBgNVBAYTAlVTMRYw
FAYDVQQKDA1CdWdzcHJheSBUZXN0MRUwEwYDVQQDDAxsZWFmLmV4YW1wbGUwggFL
MIIBAwYHKoZIzj0CATCB9wIBATAsBgcqhkjOPQEBAiEA/////wAAAAEAAAAAAAAA
AAAAAAD///////////////8wWwQg/////wAAAAEAAAAAAAAAAAAAAAD/////////
//////wEIFrGNdiqOpPns+u9VXaYhrxlHQawzFOw9jvOPD4n0mBLAxUAxJ02CIbn
BJNqZnjhE50mt4GffpAEQQRrF9Hy4SxCR/i85uVjpEDydwN9gS3rM6D0oTlF2JjC
lk/jQuL+Gn+bjufrSnwPnhYrzjNXazFezsu2QGg3v1H1AiEA/////wAAAAD/////
/////7zm+q2nF56E87nKwvxjJVECAQEDQgAEUAgVRQCFgOGJ1/A5v6MOD3Cc/ry6
ni9rzIiz/D76/OIG6BeD0xIZSp5f5lG5sEwsLdDvOCwwCzJ4BgQ4fPH+Z6NTMFEw
TwYDVR0RBEgwRoIMbGVhZi5leGFtcGxlgg4qLmxlYWYuZXhhbXBsZYcEwAACB4cQ
IAENuAAAAAAAAAAAAAAAAYEOYUBsZWFmLmV4YW1wbGUwCgYIKoZIzj0EAwIDSAAw
RQIgQxFatmxqrpYywTNWaoqgmj/uPHa5hkLU/a2t2q806ogCIQC5UpVG+pP4rcxV
whLkQk/1ikMiKv2AHO96nMx7p1Q6rg==
-----END CERTIFICATE-----`;
