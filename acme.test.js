import {test, expect, describe} from "bun:test";
import {
    NoncePool, NO_NONCE_SENTINEL, nonceStorageUrl, getNoncePool, resetNoncePools,
    AcmeObject, AcmeDirectory, AcmeAccount, AcmeOrder, AcmeAuthorization,
    AcmeChallenge, AcmeCertificate, fromStored, splitPemChain, parseLinkHeaders,
    signText, submitRequest, submitSigned, deleteObjectTree, objectTree,
} from "./acme.js";
import {protect} from "./jws.js";

/**
 * @returns {import("./browserEnv.js").Env}
 */
function fakeEnv() {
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
        fetch: globalThis.fetch.bind(globalThis),
        subtle: globalThis.crypto.subtle,
    };
}

describe("NoncePool", () => {
    test("add/take/delete round-trip", () => {
        const env = fakeEnv();
        const pool = new NoncePool(env, "https://ca/dir", []);
        pool.add("n1", 1000);
        pool.add("n2", 2000);
        pool.add("n3", 3000);
        expect(pool.entries.length).toBe(3);

        // take is LIFO
        expect(pool.take()).toBe("n3");
        expect(pool.entries.length).toBe(2);

        // delete by value
        expect(pool.delete("n1")).toBe(true);
        expect(pool.entries.length).toBe(1);
        expect(pool.entries[0].nonce).toBe("n2");

        // delete missing returns false
        expect(pool.delete("nope")).toBe(false);
    });

    test("take from empty returns sentinel", () => {
        const env = fakeEnv();
        const pool = new NoncePool(env, "https://ca/dir", []);
        expect(pool.take()).toBe(NO_NONCE_SENTINEL);
    });

    test("persists into the object store", () => {
        const env = fakeEnv();
        const pool = new NoncePool(env, "https://ca/dir", []);
        pool.add("n1", 12345);
        const stored = env.objectStore.get(nonceStorageUrl("https://ca/dir"));
        expect(stored).toBeDefined();
        expect(stored.type).toBe("nonces");
        expect(stored.parent).toBe("https://ca/dir");
        expect(stored.resource.nonces).toEqual([{nonce: "n1", timestamp: 12345}]);
        expect(stored.name).toBe("Nonce Pool (1)");
    });

    test("hydrates from storage and migrates legacy string entries", () => {
        const env = fakeEnv();
        env.objectStore.put({
            url: nonceStorageUrl("https://ca/dir"),
            type: "nonces", name: "", parent: "https://ca/dir",
            resource: {nonces: ["legacy", {nonce: "newer", timestamp: 5}]},
        });
        const pool = NoncePool.load(env, "https://ca/dir");
        expect(pool.entries).toEqual([
            {nonce: "legacy", timestamp: null},
            {nonce: "newer", timestamp: 5},
        ]);
    });

    test("captureFromHeaders skips when header missing", () => {
        const env = fakeEnv();
        const pool = new NoncePool(env, "https://ca/dir", []);
        pool.captureFromHeaders(new Headers());
        expect(pool.entries.length).toBe(0);
        pool.captureFromHeaders(new Headers({"replay-nonce": "abc"}));
        expect(pool.entries.length).toBe(1);
        expect(pool.entries[0].nonce).toBe("abc");
    });

    test("getNoncePool memoizes per env", () => {
        resetNoncePools();
        const env = fakeEnv();
        const a = getNoncePool(env, "https://ca/dir");
        const b = getNoncePool(env, "https://ca/dir");
        expect(a).toBe(b);
    });
});

describe("parent-chain walks", () => {
    test("directoryUrl and accountUrl walk through arbitrary depth", () => {
        const env = fakeEnv();
        const dirUrl = "https://ca/dir";
        const acctUrl = "https://ca/acct/1";
        const orderUrl = "https://ca/order/1";
        const authzUrl = "https://ca/authz/1";
        const chUrl = "https://ca/chall/1";
        env.objectStore.put({url: dirUrl, type: "directory", name: "", parent: "", resource: {}});
        env.objectStore.put({url: acctUrl, type: "account", name: "", parent: dirUrl, resource: {}});
        env.objectStore.put({url: orderUrl, type: "order", name: "", parent: acctUrl, resource: {}});
        env.objectStore.put({url: authzUrl, type: "authorization", name: "", parent: orderUrl, resource: {}});
        env.objectStore.put({url: chUrl, type: "challenge", name: "", parent: authzUrl, resource: {}});

        const ch = fromStored(env.objectStore.get(chUrl), env);
        expect(ch.directoryUrl).toBe(dirUrl);
        expect(ch.accountUrl).toBe(acctUrl);
    });
});

describe("fromStored dispatch", () => {
    const env = fakeEnv();
    /** @type {Array<{type: string, cls: typeof AcmeObject}>} */
    const cases = [
        {type: "directory", cls: AcmeDirectory},
        {type: "account", cls: AcmeAccount},
        {type: "order", cls: AcmeOrder},
        {type: "authorization", cls: AcmeAuthorization},
        {type: "challenge", cls: AcmeChallenge},
        {type: "certificate", cls: AcmeCertificate},
    ];
    for (const {type, cls} of cases) {
        test(`type=${type} → ${cls.name}`, () => {
            const obj = fromStored({url: `https://x/${type}`, type, name: "", parent: "", resource: {}}, env);
            expect(obj).toBeInstanceOf(cls);
        });
    }

    test("unknown type falls back to AcmeObject", () => {
        const obj = fromStored({url: "x", type: "weird", name: "", parent: "", resource: {}}, env);
        expect(obj).toBeInstanceOf(AcmeObject);
    });
});

describe("AcmeOrder.normalizeCsr", () => {
    test("base64url DER passes through unchanged", () => {
        expect(AcmeOrder.normalizeCsr("abc-_123")).toBe("abc-_123");
        expect(AcmeOrder.normalizeCsr("  abc  ")).toBe("abc");
    });

    test("PEM is stripped and base64-→base64url converted", () => {
        const pem = "-----BEGIN CERTIFICATE REQUEST-----\nAB+/CD\nEF==\n-----END CERTIFICATE REQUEST-----";
        // base64 "AB+/CDEF" → base64url "AB-_CDEF" (trailing == padding dropped)
        expect(AcmeOrder.normalizeCsr(pem)).toBe("AB-_CDEF");
    });
});

describe("AcmeCertificate", () => {
    test("ingest splits multi-cert chain", () => {
        const cert = "-----BEGIN CERTIFICATE-----\nMIIA\n-----END CERTIFICATE-----";
        const cert2 = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----";
        const body = `${cert}\n${cert2}\n`;
        const ingested = AcmeCertificate.ingest(body, "application/pem-certificate-chain");
        expect(ingested.pem).toBe(body);
        expect(ingested.chain).toEqual([cert, cert2]);
    });

    test("ingest handles single cert with CRLF", () => {
        const body = "-----BEGIN CERTIFICATE-----\r\nMIIA\r\n-----END CERTIFICATE-----\r\n";
        const ingested = AcmeCertificate.ingest(body, "application/pem-certificate-chain");
        expect(ingested.chain.length).toBe(1);
    });

    test("ingest of empty body yields empty chain", () => {
        const ingested = AcmeCertificate.ingest("", "application/pem-certificate-chain");
        expect(ingested.chain).toEqual([]);
    });

    test("splitPemChain returns [] when no markers", () => {
        expect(splitPemChain("garbage")).toEqual([]);
    });

    test("alternateLinks parses Link: rel=alternate from stored response headers", () => {
        const env = fakeEnv();
        env.objectStore.put({
            url: "https://ca/cert/1", type: "certificate", name: "", parent: "https://ca/order/1",
            resource: {pem: "", chain: []},
            lastResponse: {
                status: 200, statusText: "OK", body: "", contentType: null,
                headers: [
                    ["content-type", "application/pem-certificate-chain"],
                    ["link", "<https://ca/acme/directory>;rel=\"index\""],
                    ["link", "<https://ca/acme/cert/1/alt/1>;rel=\"alternate\""],
                    ["link", "<https://ca/acme/cert/1/alt/2>;rel=\"alternate\", <https://ca/acme/cert/1/alt/3>;rel=\"alternate\""],
                ],
            },
        });
        const cert = /** @type {AcmeCertificate} */ (fromStored(env.objectStore.get("https://ca/cert/1"), env));
        expect(cert.alternateLinks()).toEqual([
            "https://ca/acme/cert/1/alt/1",
            "https://ca/acme/cert/1/alt/2",
            "https://ca/acme/cert/1/alt/3",
        ]);
    });

    test("alternateLinks is empty when no lastResponse recorded", () => {
        const env = fakeEnv();
        env.objectStore.put({
            url: "https://ca/cert/1", type: "certificate", name: "", parent: "https://ca/order/1",
            resource: null,
        });
        const cert = /** @type {AcmeCertificate} */ (fromStored(env.objectStore.get("https://ca/cert/1"), env));
        expect(cert.alternateLinks()).toEqual([]);
    });

    test("parseLinkHeaders handles unquoted params and comma-separated values", () => {
        const links = parseLinkHeaders([
            ["Link", "<https://x/a>; rel=alternate"],
            ["link", "<https://x/b>;rel=\"up\""],
        ]);
        expect(links).toEqual([
            {url: "https://x/a", params: {rel: "alternate"}},
            {url: "https://x/b", params: {rel: "up"}},
        ]);
    });

    test("fromStored migrates legacy {value, contentType} to {pem, chain}", () => {
        const env = fakeEnv();
        const pem = "-----BEGIN CERTIFICATE-----\nABC\n-----END CERTIFICATE-----";
        env.objectStore.put({
            url: "https://ca/cert/1", type: "certificate", name: "", parent: "https://ca/order/1",
            resource: {value: pem, contentType: "application/pem-certificate-chain"},
        });
        const cert = /** @type {AcmeCertificate} */ (fromStored(env.objectStore.get("https://ca/cert/1"), env));
        expect(cert).toBeInstanceOf(AcmeCertificate);
        // migrated in place
        const stored = env.objectStore.get("https://ca/cert/1");
        expect(stored.resource.pem).toBe(pem);
        expect(stored.resource.chain).toEqual([pem]);
        expect(stored.resource.value).toBeUndefined();
    });
});

describe("AcmeChallenge.instructions", () => {
    /** Build a chall→authz→order→account→directory tree for instructions tests. */
    function challengeTree(env, chType) {
        const dirUrl = "https://ca/dir";
        const acctUrl = "https://ca/acct/1";
        const orderUrl = "https://ca/order/1";
        const authzUrl = "https://ca/authz/1";
        const chUrl = "https://ca/chall/1";
        env.objectStore.put({url: dirUrl, type: "directory", name: "", parent: "",
            resource: {meta: {caaIdentities: ["example-ca.org"]}}});
        env.objectStore.put({url: acctUrl, type: "account", name: "", parent: dirUrl, resource: {}});
        env.objectStore.put({url: orderUrl, type: "order", name: "", parent: acctUrl, resource: {}});
        env.objectStore.put({url: authzUrl, type: "authorization", name: "", parent: orderUrl,
            resource: {identifier: {type: "dns", value: "example.com"}}});
        env.objectStore.put({url: chUrl, type: "challenge", name: "", parent: authzUrl,
            resource: {type: chType, status: "pending", token: "tok123"}, key: "k1"});
        return chUrl;
    }

    test("http-01 instructions include the well-known path and key authorization", async () => {
        const env = fakeEnv();
        const url = challengeTree(env, "http-01");
        const ch = /** @type {AcmeChallenge} */ (fromStored(env.objectStore.get(url), env));
        const items = await ch.instructions();
        const paths = items.filter(i => i.copiable).map(i => i.copiable);
        expect(paths[0]).toBe("http://example.com/.well-known/acme-challenge/tok123");
        // key authorization is "tok123.<thumbprint>"
        expect(paths[1].startsWith("tok123.")).toBe(true);
    });

    test("dns-01 instructions emit _acme-challenge.<domain> and a base64url SHA-256", async () => {
        const env = fakeEnv();
        const url = challengeTree(env, "dns-01");
        const ch = /** @type {AcmeChallenge} */ (fromStored(env.objectStore.get(url), env));
        const items = await ch.instructions();
        const copiables = items.filter(i => i.copiable).map(i => i.copiable);
        expect(copiables[0]).toBe("_acme-challenge.example.com");
        // base64url, no padding
        expect(/^[A-Za-z0-9_-]+$/.test(copiables[1])).toBe(true);
    });

    test("tls-alpn-01 emits a 64-char hex digest", async () => {
        const env = fakeEnv();
        const url = challengeTree(env, "tls-alpn-01");
        const ch = /** @type {AcmeChallenge} */ (fromStored(env.objectStore.get(url), env));
        const items = await ch.instructions();
        const copiables = items.filter(i => i.copiable).map(i => i.copiable);
        expect(copiables[0]).toBe("example.com");
        expect(copiables[1]).toMatch(/^[0-9a-f]{64}$/);
    });

    test("dns-persist-01 uses CAA identity and account URI", async () => {
        const env = fakeEnv();
        const url = challengeTree(env, "dns-persist-01");
        const ch = /** @type {AcmeChallenge} */ (fromStored(env.objectStore.get(url), env));
        const items = await ch.instructions();
        const copiables = items.filter(i => i.copiable).map(i => i.copiable);
        expect(copiables[0]).toBe("_validation-persist.example.com");
        expect(copiables[1]).toBe("example-ca.org; accounturi=https://ca/acct/1");
    });

    test("dns-persist-01 appends policy=wildcard for wildcard authzs", async () => {
        const env = fakeEnv();
        const url = challengeTree(env, "dns-persist-01");
        // Mark the parent authz as wildcard.
        const authz = env.objectStore.get("https://ca/authz/1");
        authz.resource.wildcard = true;
        env.objectStore.put(authz);

        const ch = /** @type {AcmeChallenge} */ (fromStored(env.objectStore.get(url), env));
        const items = await ch.instructions();
        const copiables = items.filter(i => i.copiable).map(i => i.copiable);
        expect(copiables[1]).toBe("example-ca.org; accounturi=https://ca/acct/1; policy=wildcard");
    });
});

describe("jws.protect", () => {
    test("kid form sets kid and omits jwk", async () => {
        const subtle = globalThis.crypto.subtle;
        const pair = await subtle.generateKey(
            {name: "ECDSA", namedCurve: "P-256"}, true, ["sign", "verify"]);
        const prot = await protect(subtle, pair, "https://acct/1", "nonce-abc", "https://x/y");
        expect(prot.alg).toBe("ES256");
        expect(prot.nonce).toBe("nonce-abc");
        expect(prot.url).toBe("https://x/y");
        expect(prot.kid).toBe("https://acct/1");
        expect(prot.jwk).toBeUndefined();
    });

    test("kid=null form embeds jwk and omits kid", async () => {
        const subtle = globalThis.crypto.subtle;
        const pair = await subtle.generateKey(
            {name: "ECDSA", namedCurve: "P-256"}, true, ["sign", "verify"]);
        const prot = await protect(subtle, pair, null, "nonce-abc", "https://x/y");
        expect(prot.kid).toBeUndefined();
        expect(prot.jwk).toBeDefined();
        expect(prot.jwk.kty).toBe("EC");
        expect(prot.jwk.crv).toBe("P-256");
        expect(typeof prot.jwk.x).toBe("string");
        expect(typeof prot.jwk.y).toBe("string");
    });
});

/** @param {string} s */
function unb64url(s) {
    return Buffer.from(s, "base64url").toString("utf8");
}

describe("signText", () => {
    test("signs protected and payload text verbatim, valid JSON or not", async () => {
        const env = fakeEnv();
        const protectedText = '{"nonce": "n1",\n  not json at all';
        const payloadText = "plain text \u00e9 \u2603";
        const jws = JSON.parse(await signText({env, key: "k", protectedText, payloadText}));
        expect(unb64url(jws.protected)).toBe(protectedText);
        expect(unb64url(jws.payload)).toBe(payloadText);

        const pair = await env.keyStore.get("k");
        const ok = await env.subtle.verify(
            {name: "ECDSA", hash: {name: "SHA-256"}}, pair.publicKey,
            Buffer.from(jws.signature, "base64url"),
            new TextEncoder().encode(`${jws.protected}.${jws.payload}`));
        expect(ok).toBe(true);
    });

    test("empty payload stays empty (POST-as-GET)", async () => {
        const env = fakeEnv();
        const jws = JSON.parse(await signText({env, key: "k", protectedText: "{}", payloadText: ""}));
        expect(jws.payload).toBe("");
    });
});

describe("submitRequest", () => {
    /**
     * @param {import("./browserEnv.js").Env} env
     * @param {{status?: number, headers?: Record<string, string>, body?: string}} reply
     */
    function stubFetch(env, reply) {
        /** @type {Array<{url: string, init: RequestInit}>} */
        const calls = [];
        env.fetch = /** @type {any} */ (async (url, init) => {
            calls.push({url, init});
            return new Response(reply.body ?? "", {status: reply.status ?? 200, headers: reply.headers ?? {}});
        });
        return calls;
    }

    test("unauthenticated GET stores the resource and sends no body", async () => {
        resetNoncePools();
        const env = fakeEnv();
        const calls = stubFetch(env, {
            body: '{"newNonce":"https://ca/nonce"}',
            headers: {"Content-Type": "application/json"},
        });
        const result = await submitRequest({
            env, url: "https://ca/dir", method: "GET", body: "ignored",
            type: "directory", parent: "", name: "CA", directoryUrl: "https://ca/dir",
        });
        expect(result.ok).toBe(true);
        expect(calls[0].init.method).toBe("GET");
        expect(calls[0].init.body).toBeUndefined();
        const stored = env.objectStore.get("https://ca/dir");
        expect(stored.name).toBe("CA");
        expect(stored.resource.newNonce).toBe("https://ca/nonce");
        expect(stored.lastRequest.body).toBe("");
    });

    test("type null captures the nonce without storing a resource", async () => {
        resetNoncePools();
        const env = fakeEnv();
        stubFetch(env, {headers: {"Replay-Nonce": "fresh"}});
        const result = await submitRequest({
            env, url: "https://ca/nonce", method: "HEAD",
            type: null, parent: "https://ca/dir", directoryUrl: "https://ca/dir",
        });
        expect(result.ok).toBe(true);
        expect(env.objectStore.get("https://ca/nonce")).toBeUndefined();
        expect(getNoncePool(env, "https://ca/dir").entries.map(e => e.nonce)).toEqual(["fresh"]);
    });

    test("unauthenticated POST sends the body as given", async () => {
        resetNoncePools();
        const env = fakeEnv();
        const calls = stubFetch(env, {status: 400, body: '{"type":"urn:ietf:params:acme:error:malformed"}'});
        const result = await submitRequest({
            env, url: "https://ca/new-order", method: "POST",
            headers: {"Content-Type": "application/json"}, body: '{"identifiers":[]}',
            type: "order", parent: "https://ca/acct/1", directoryUrl: "https://ca/dir",
        });
        expect(result.ok).toBe(false);
        expect(calls[0].init.body).toBe('{"identifiers":[]}');
        expect(env.objectStore.get("https://ca/new-order")).toBeUndefined();
    });

    test("submitSigned is a JOSE POST through the same path", async () => {
        resetNoncePools();
        const env = fakeEnv();
        const calls = stubFetch(env, {
            status: 201, body: '{"status":"valid"}',
            headers: {"Location": "https://ca/acct/1", "Replay-Nonce": "next"},
        });
        const result = await submitSigned({
            env, url: "https://ca/new-acct", signedBody: '{"signed":true}',
            type: "account", parent: "https://ca/dir", key: "k", directoryUrl: "https://ca/dir",
        });
        expect(result.targetUrl).toBe("https://ca/acct/1");
        expect(calls[0].init.method).toBe("POST");
        expect(calls[0].init.headers).toEqual({"Content-Type": "application/jose+json"});
        expect(calls[0].init.body).toBe('{"signed":true}');
        expect(env.objectStore.get("https://ca/acct/1").resource.status).toBe("valid");
    });
});

describe("deleteObjectTree", () => {
    function seed() {
        resetNoncePools();
        const env = fakeEnv();
        const put = (url, type, parent) => env.objectStore.put({url, type, name: "", parent, resource: {}});
        put("https://a/dir", "directory", "");
        put("https://a/acct", "account", "https://a/dir");
        put("https://a/order", "order", "https://a/acct");
        put("https://a/authz", "authorization", "https://a/order");
        put("https://a/chall", "challenge", "https://a/authz");
        put("https://a/cert", "certificate", "https://a/order");
        put("https://b/dir", "directory", "");
        put("https://b/acct", "account", "https://b/dir");
        getNoncePool(env, "https://a/dir").add("n1");
        return env;
    }
    const urls = (env) => Array.from(env.objectStore.list()).map(([u]) => u).sort();

    test("deleting an order removes its descendants only", () => {
        const env = seed();
        expect(deleteObjectTree(env, "https://a/order")).toBe(4);
        expect(urls(env)).toEqual([
            "https://a/acct", "https://a/dir", "https://a/dir/nonces", "https://b/acct", "https://b/dir"]);
    });

    test("deleting a directory removes everything under it, including its nonce pool", () => {
        const env = seed();
        expect(deleteObjectTree(env, "https://a/dir")).toBe(7);
        expect(urls(env)).toEqual(["https://b/acct", "https://b/dir"]);
        // The pool is really gone: a fresh one starts empty and nothing was written back.
        expect(getNoncePool(env, "https://a/dir").entries).toEqual([]);
        expect(env.objectStore.get("https://a/dir/nonces")).toBeUndefined();
    });

    test("deleting just the nonce pool empties it", () => {
        const env = seed();
        expect(deleteObjectTree(env, "https://a/dir/nonces")).toBe(1);
        expect(getNoncePool(env, "https://a/dir").entries).toEqual([]);
        expect(env.objectStore.get("https://a/dir")).toBeDefined();
    });

    test("objectTree lists parents before children with depths", () => {
        const env = seed();
        expect(objectTree(env, "https://a/acct").map(e => [e.object.type, e.depth])).toEqual([
            ["account", 0], ["order", 1], ["authorization", 2], ["challenge", 3], ["certificate", 2]]);
        expect(objectTree(env, "")).toEqual([]);
    });

    test("a URL that isn't stored removes nothing", () => {
        const env = seed();
        expect(deleteObjectTree(env, "https://nope")).toBe(0);
        expect(urls(env).length).toBe(9);
    });
});
