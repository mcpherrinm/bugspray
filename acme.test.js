import {test, expect, describe} from "bun:test";
import {createHmac} from "node:crypto";
import {
    NoncePool, AcmeOrder, AcmeCertificate, AcmeChallenge, parseLinkHeaders,
    signText, submitRequest, sendRequest, deleteObjectTree, objectTree, findAncestor, rekeyAccount,
} from "./acme.js";
import {jwkThumbprint, generateKeyPair, publicJwk} from "./keys.js";
import {
    DIR, ACCT, ORDER, AUTHZ, CHALL, fakeEnv, seededEnv, load, stubFetch, unb64url, PEBBLE_LEAF,
} from "./testEnv.js";

/** `sendRequest` with a nonce put in the pool for it. */
function sendRequestWithNonce(env, request, payload) {
    new NoncePool(env, DIR).add("n");
    return sendRequest(env, request, payload);
}

describe("NoncePool", () => {
    test("hands out the newest nonce first, and each only once", () => {
        const pool = new NoncePool(fakeEnv(), DIR);
        pool.add("n1");
        pool.add("n2");
        expect(pool.take()).toBe("n2");
        expect(pool.take()).toBe("n1");
        expect(pool.take()).toBeNull();
    });

    test("a nonce can be removed by value", () => {
        const pool = new NoncePool(fakeEnv(), DIR);
        pool.add("n1");
        pool.add("n2");
        expect(pool.delete("n1")).toBe(true);
        expect(pool.delete("n1")).toBe(false);
        expect(pool.entries.map((e) => e.nonce)).toEqual(["n2"]);
    });

    test("lives in the object store under its directory, shared by every pool for that directory", () => {
        const env = fakeEnv();
        new NoncePool(env, DIR).add("n1", 12345);
        const [stored] = Array.from(env.objectStore.list(), ([, o]) => o);
        expect(stored).toMatchObject({type: "nonces", parent: DIR});
        expect(new NoncePool(env, DIR).entries).toEqual([{nonce: "n1", timestamp: 12345}]);
        expect(new NoncePool(env, "https://other/dir").entries).toEqual([]);
    });

    test("reads pools stored before nonces had timestamps", () => {
        const env = fakeEnv();
        const pool = new NoncePool(env, DIR);
        env.objectStore.put({
            url: pool.url, type: "nonces", name: "", parent: DIR,
            resource: {nonces: ["legacy", {nonce: "newer", timestamp: 5}]},
        });
        expect(pool.entries).toEqual([{nonce: "legacy", timestamp: null}, {nonce: "newer", timestamp: 5}]);
        expect(pool.take()).toBe("newer");
        expect(pool.take()).toBe("legacy");
    });
});

describe("requests", () => {
    test("every object knows its directory and account, however deep it is", async () => {
        const env = await seededEnv();
        const challenge = load(env, CHALL);
        expect(challenge.directoryUrl).toBe(DIR);
        expect(challenge.accountUrl).toBe(ACCT);
        expect(load(env, DIR).accountUrl).toBeNull();
    });

    test("reload is a POST-as-GET signed by the owning account, replacing the object", async () => {
        const env = await seededEnv();
        expect(load(env, AUTHZ).request("reload")).toMatchObject({
            url: AUTHZ, authenticated: true, payload: "", key: "k1", kid: ACCT, directoryUrl: DIR,
            type: "authorization", parent: ORDER,
        });
    });

    test("a directory reloads with a plain GET, and newNonce is a HEAD that stores nothing", async () => {
        const env = await seededEnv();
        const directory = load(env, DIR);
        expect(directory.request("reload")).toMatchObject(
            {url: DIR, authenticated: false, method: "GET", type: "directory", parent: ""});
        expect(directory.request("newNonce")).toMatchObject(
            {url: "https://ca/new-nonce", authenticated: false, method: "HEAD", type: null, directoryUrl: DIR});
    });

    test("newAccount embeds the key (no kid) and files the account under the directory", async () => {
        const env = await seededEnv();
        expect(load(env, DIR).request("newAccount")).toMatchObject(
            {url: "https://ca/new-acct", authenticated: true, kid: null, type: "account", parent: DIR});
    });

    test("an account's newOrder goes to the directory's URL, signed as the account, filed under it", async () => {
        const env = await seededEnv();
        expect(load(env, ACCT).request("newOrder")).toMatchObject({
            url: "https://ca/new-order", authenticated: true, key: "k1", kid: ACCT, directoryUrl: DIR,
            type: "order", parent: ACCT,
        });
    });

    test("finalize posts to the order's finalize URL and replaces the order", async () => {
        expect(load(await seededEnv(), ORDER).request("finalize").storeAt).toBe(ORDER);
        const env = await seededEnv();
        expect(load(env, ORDER).request("finalize")).toMatchObject(
            {url: `${ORDER}/finalize`, kid: ACCT, type: "order", parent: ACCT});
    });

    test("responding to a challenge posts {} to the challenge itself", async () => {
        const env = await seededEnv();
        expect(load(env, CHALL).request("respond")).toMatchObject(
            {url: CHALL, payload: {}, kid: ACCT, type: "challenge", parent: AUTHZ});
    });

    test("an account updates its contacts and deactivates with a POST to itself", async () => {
        const env = await seededEnv();
        env.objectStore.put({...env.objectStore.get(ACCT), resource: {status: "valid", contact: ["mailto:a@example.com"]}});
        const account = load(env, ACCT);
        expect(account.methodEnabled("update")).toBe(true);
        expect(account.request("update")).toMatchObject({
            url: ACCT, type: "account", parent: DIR, kid: ACCT, key: "k1", payload: {contact: ["mailto:a@example.com"]},
        });
        expect(account.request("deactivate")).toMatchObject({url: ACCT, type: "account", payload: {status: "deactivated"}});
    });

    test("an authorization deactivates with a POST to itself", async () => {
        const env = await seededEnv();
        expect(load(env, AUTHZ).request("deactivate")).toMatchObject({
            url: AUTHZ, type: "authorization", parent: ORDER, kid: ACCT, payload: {status: "deactivated"},
        });
    });

    test("a certificate is revoked at the directory's revokeCert URL, as its account, by its leaf", async () => {
        const env = await seededEnv();
        const leaf = "-----BEGIN CERTIFICATE-----\nMIIB+/8=\n-----END CERTIFICATE-----";
        const issuer = "-----BEGIN CERTIFICATE-----\nMIIC\n-----END CERTIFICATE-----";
        const put = (resource) => env.objectStore.put(
            {url: "https://ca/cert/1", type: "certificate", name: "", parent: ORDER, key: "k1", resource});
        put({pem: `${leaf}\n${issuer}\n`, chain: [leaf, issuer]});

        // Not offered until the directory says where.
        expect(load(env, "https://ca/cert/1").methodEnabled("revokeCert")).toBe(false);
        expect(() => load(env, "https://ca/cert/1").request("revokeCert")).toThrow("does not advertise");

        const dir = env.objectStore.get(DIR);
        env.objectStore.put({...dir, resource: {...dir.resource, revokeCert: "https://ca/revoke"}});
        const cert = load(env, "https://ca/cert/1");
        expect(cert.methodEnabled("revokeCert")).toBe(true);
        expect(cert.request("revokeCert")).toMatchObject({
            url: "https://ca/revoke", authenticated: true, type: null, kid: ACCT, key: "k1",
            payload: {certificate: "MIIB-_8"}, directoryUrl: DIR,
        });

        // Nor on a certificate that hasn't been fetched.
        put(null);
        expect(load(env, "https://ca/cert/1").methodEnabled("revokeCert")).toBe(false);
    });

    test("a certificate knows the key it is for, from the order that was finalized", async () => {
        const env = await seededEnv();
        env.objectStore.put({url: "https://ca/cert/1", type: "certificate", name: "", parent: ORDER, resource: null});
        env.objectStore.put({url: "https://ca/cert/1/alt", type: "certificate", name: "", parent: "https://ca/cert/1", resource: null});
        const cert = (url) => /** @type {AcmeCertificate} */ (load(env, url));
        expect(cert("https://ca/cert/1").certificateKey).toBe("");
        env.objectStore.put({...env.objectStore.get(ORDER), csrKey: "cert1"});
        expect(cert("https://ca/cert/1").certificateKey).toBe("cert1");
        expect(cert("https://ca/cert/1/alt").certificateKey).toBe("cert1");
    });

    test("methods the directory doesn't advertise are disabled and can't be requested", async () => {
        const env = await seededEnv();
        const account = load(env, ACCT);
        expect(account.methodEnabled("newOrder")).toBe(true);
        expect(account.methodEnabled("newAuthz")).toBe(false);
        expect(() => account.request("newAuthz")).toThrow(/does not advertise newAuthz/);
        expect(() => load(env, AUTHZ).request("finalize")).toThrow(/no finalize method/);
    });
});

describe("submitRequest", () => {
    test("a GET sends no body and stores the reply under the given name", async () => {
        const env = fakeEnv();
        const calls = stubFetch(env, {body: '{"newNonce":"https://ca/nonce"}'});
        const result = await submitRequest({
            env, url: DIR, method: "GET", body: "ignored",
            type: "directory", parent: "", name: "CA", directoryUrl: DIR,
        });
        expect(result.ok).toBe(true);
        expect(calls[0].init.method).toBe("GET");
        expect(calls[0].init.body).toBeUndefined();
        expect(env.objectStore.get(DIR)).toMatchObject({
            name: "CA", resource: {newNonce: "https://ca/nonce"},
            lastRequest: {method: "GET", url: DIR, body: ""},
            lastResponse: {status: 200, body: '{"newNonce":"https://ca/nonce"}'},
        });
    });

    test("the reply's Replay-Nonce goes into the directory's pool, even when nothing is stored", async () => {
        const env = fakeEnv();
        stubFetch(env, {headers: {"Replay-Nonce": "fresh"}});
        await submitRequest({
            env, url: "https://ca/nonce", method: "HEAD", type: null, parent: DIR, directoryUrl: DIR,
        });
        expect(Array.from(env.objectStore.list(), ([url]) => url)).toEqual([new NoncePool(env, DIR).url]);
        expect(new NoncePool(env, DIR).take()).toBe("fresh");
    });

    test("an error reply is returned but not stored, and its nonce is still kept", async () => {
        const env = fakeEnv();
        const calls = stubFetch(env, {
            status: 400, body: '{"type":"urn:ietf:params:acme:error:malformed"}', headers: {"Replay-Nonce": "next"},
        });
        const result = await submitRequest({
            env, url: "https://ca/new-order", method: "POST",
            headers: {"Content-Type": "application/json"}, body: '{"identifiers":[]}',
            type: "order", parent: ACCT, directoryUrl: DIR,
        });
        expect(result.ok).toBe(false);
        expect(result.lastResponse.status).toBe(400);
        expect(calls[0].init.body).toBe('{"identifiers":[]}');
        expect(env.objectStore.get("https://ca/new-order")).toBeUndefined();
        expect(new NoncePool(env, DIR).take()).toBe("next");
    });

    test("a created object is stored at its Location, with a stub for each child it names", async () => {
        const env = await seededEnv();
        const order = {status: "valid", authorizations: [AUTHZ, "https://ca/authz/2"], certificate: "https://ca/cert/1"};
        stubFetch(env, {status: 201, body: JSON.stringify(order), headers: {Location: "https://ca/order/2"}});
        const result = await submitRequest({
            env, url: "https://ca/new-order", method: "POST", body: "{}",
            type: "order", parent: ACCT, key: "k1", directoryUrl: DIR, creates: true,
        });
        expect(result.targetUrl).toBe("https://ca/order/2");
        expect(env.objectStore.get("https://ca/order/2")).toMatchObject({type: "order", parent: ACCT, resource: order});
        const stub = {parent: "https://ca/order/2", resource: null, key: "k1"};
        expect(env.objectStore.get("https://ca/authz/2")).toMatchObject({type: "authorization", ...stub});
        expect(env.objectStore.get("https://ca/cert/1")).toMatchObject({type: "certificate", ...stub});
        // A child we already hold is left as it is.
        expect(env.objectStore.get(AUTHZ)).toMatchObject({parent: ORDER, resource: {identifier: {value: "example.com"}}});
    });

    test("an authorization's challenges are stored from the copies it carries, and refreshed when it reloads", async () => {
        const env = await seededEnv();
        const authz = (status) => JSON.stringify({
            identifier: {type: "dns", value: "example.com"},
            challenges: [
                {type: "http-01", url: CHALL, status, token: "tok123"},
                {type: "dns-01", url: "https://ca/chall/2", status: "pending", token: "tok456"},
            ],
        });
        const reload = () => submitRequest(
            {env, url: AUTHZ, method: "POST", body: "{}", type: "authorization", parent: ORDER, key: "k1", directoryUrl: DIR});

        stubFetch(env, {body: authz("pending")});
        await reload();
        expect(env.objectStore.get("https://ca/chall/2")).toMatchObject({
            type: "challenge", parent: AUTHZ, key: "k1",
            resource: {type: "dns-01", status: "pending", token: "tok456"},
        });

        stubFetch(env, {body: authz("valid")});
        await reload();
        expect(env.objectStore.get(CHALL).resource.status).toBe("valid");
    });

    test("a certificate is stored as its PEM chain, with the alternate chains it links to as children", async () => {
        const env = await seededEnv();
        const leaf = "-----BEGIN CERTIFICATE-----\nMIIA\n-----END CERTIFICATE-----";
        const issuer = "-----BEGIN CERTIFICATE-----\r\nMIIB\r\n-----END CERTIFICATE-----";
        stubFetch(env, {
            body: `${leaf}\n${issuer}\r\n`,
            headers: {
                "Content-Type": "application/pem-certificate-chain",
                Link: '<https://ca/dir>;rel="index", <https://ca/cert/1/alt/1>;rel="alternate"',
            },
        });
        await submitRequest({
            env, url: "https://ca/cert/1", method: "POST", body: "{}",
            type: "certificate", parent: ORDER, key: "k1", directoryUrl: DIR,
        });
        const cert = load(env, "https://ca/cert/1");
        expect(cert.resource).toEqual({pem: `${leaf}\n${issuer}\r\n`, chain: [leaf, issuer]});
        expect(cert.children()).toEqual([{url: "https://ca/cert/1/alt/1", label: "alternate chain", type: "certificate"}]);
        expect(env.objectStore.get("https://ca/cert/1/alt/1")).toMatchObject(
            {type: "certificate", parent: "https://ca/cert/1", resource: null});
    });

    test("a reply with no Location is stored where the request says, not at the URL it was sent to", async () => {
        const env = await seededEnv();
        stubFetch(env, {body: '{"status":"processing"}'});
        const result = await sendRequestWithNonce(env, load(env, ORDER).request("finalize"), {csr: "AAAA"});
        expect(result.targetUrl).toBe(ORDER);
        expect(env.objectStore.get(ORDER).resource.status).toBe("processing");
        expect(env.objectStore.get(`${ORDER}/finalize`)).toBeUndefined();
    });

    test("the key that signed an order's CSR is remembered across reloads", async () => {
        const env = await seededEnv();
        env.objectStore.put({...env.objectStore.get(ORDER), csrKey: "cert1"});
        stubFetch(env, {body: '{"status":"processing"}'});
        await submitRequest({env, url: ORDER, method: "POST", body: "{}", type: "order", parent: ACCT, directoryUrl: DIR});
        expect(env.objectStore.get(ORDER)).toMatchObject({resource: {status: "processing"}, csrKey: "cert1"});
    });
});

describe("an account's orders list", () => {
    const LIST = "https://ca/acct/1/orders";
    async function envWithList() {
        const env = await seededEnv();
        env.objectStore.put({...env.objectStore.get(ACCT), resource: {status: "valid", orders: LIST}});
        return env;
    }
    const reloadList = (env, url = LIST, parent = ACCT) => submitRequest(
        {env, url, method: "POST", body: "{}", type: "orders", parent, key: "k1", directoryUrl: DIR});

    test("is a child of the account when the account names one", async () => {
        expect(load(await seededEnv(), ACCT).children()).toEqual([]);
        expect(load(await envWithList(), ACCT).children()).toEqual([{url: LIST, label: "orders", type: "orders"}]);
    });

    test("reloading the account files the list under it, to be fetched as the account", async () => {
        const env = await envWithList();
        stubFetch(env, {body: JSON.stringify({status: "valid", orders: LIST})});
        await submitRequest({env, url: ACCT, method: "POST", body: "{}", type: "account", parent: DIR, key: "k1", directoryUrl: DIR});
        expect(env.objectStore.get(LIST)).toMatchObject({type: "orders", parent: ACCT, key: "k1", resource: null});
        expect(load(env, LIST).request("reload")).toMatchObject(
            {url: LIST, authenticated: true, payload: "", kid: ACCT, key: "k1", type: "orders", parent: ACCT});
    });

    test("orders it names that we haven't seen are filed under the account; ones we have are left alone", async () => {
        const env = await envWithList();
        stubFetch(env, {body: JSON.stringify({orders: [ORDER, "https://ca/order/2"]})});
        await reloadList(env);
        expect(load(env, LIST).displayFields()).toEqual([["orders", "2"]]);
        expect(env.objectStore.get("https://ca/order/2")).toMatchObject({type: "order", parent: ACCT, key: "k1", resource: null});
        expect(env.objectStore.get(ORDER)).toMatchObject({parent: ACCT, resource: {status: "pending"}});
        expect(load(env, "https://ca/order/2").accountUrl).toBe(ACCT);
    });

    test("a further page is filed under the page that links to it", async () => {
        const env = await envWithList();
        const next = `${LIST}?cursor=2`;
        stubFetch(env, {body: '{"orders":[]}', headers: {Link: `<${DIR}>;rel="index", <${next}>;rel="next"`}});
        await reloadList(env);
        expect(env.objectStore.get(next)).toMatchObject({type: "orders", parent: LIST, resource: null});

        stubFetch(env, {body: '{"orders":["https://ca/order/3"]}'});
        await reloadList(env, next, LIST);
        expect(env.objectStore.get("https://ca/order/3")).toMatchObject({type: "order", parent: ACCT});
    });

    test("a list that isn't a list of URLs names no orders", async () => {
        const env = await envWithList();
        stubFetch(env, {body: '{"orders":[{"not":"a url"}, 7]}'});
        expect((await reloadList(env)).ok).toBe(true);
        expect(load(env, LIST).children()).toEqual([]);
    });
});

describe("external account binding", () => {
    const MAC_KEY = "zWNDZM6eQGHWpSRTPal5eIUYFTu7EajVIoguysqZ9wG44nMEtx3MUAsUDkMTQ12W";
    const directory = (env) => /** @type {import("./acme.js").AcmeDirectory} */ (load(env, DIR));

    test("is a JWS over the account's public key, MACed with the CA's key, for the newAccount URL", async () => {
        const env = await seededEnv();
        const eab = await directory(env).externalAccountBinding("k1", "kid-1", MAC_KEY);
        expect(JSON.parse(unb64url(eab.protected))).toEqual({alg: "HS256", kid: "kid-1", url: "https://ca/new-acct"});
        expect(JSON.parse(unb64url(eab.payload))).toEqual(
            await publicJwk(env.subtle, (await env.keyStore.get("k1")).publicKey));
        // Checked against another implementation of HMAC-SHA256.
        const mac = createHmac("sha256", Buffer.from(MAC_KEY, "base64url")).update(`${eab.protected}.${eab.payload}`);
        expect(eab.signature).toBe(mac.digest("base64url"));
    });

    test("takes the MAC key padded or in the standard alphabet too", async () => {
        const env = await seededEnv();
        const key = Buffer.from("/+/+key bytes that need both alphabets?>");
        const plain = await directory(env).externalAccountBinding("k1", "kid", key.toString("base64url"));
        expect(await directory(env).externalAccountBinding("k1", "kid", key.toString("base64"))).toEqual(plain);
        expect(key.toString("base64")).toMatch(/[+/]/);
    });

    test("says what is wrong with a MAC key or an account key it can't use", async () => {
        const env = await seededEnv();
        await expect(directory(env).externalAccountBinding("k1", "kid", "not base64!")).rejects.toThrow("not valid base64url");
        await expect(directory(env).externalAccountBinding("k1", "kid", "")).rejects.toThrow("MAC key is empty");
        await expect(directory(env).externalAccountBinding("nope", "kid", MAC_KEY)).rejects.toThrow("no key named nope");
    });
});

describe("changing an account's key", () => {
    async function envWithNewKey() {
        const env = await seededEnv();
        const dir = env.objectStore.get(DIR);
        env.objectStore.put({...dir, resource: {...dir.resource, keyChange: "https://ca/key-change"}});
        await env.keyStore.put("k2", await generateKeyPair(env.subtle, "ec-p384"));
        return env;
    }
    const account = (env) => /** @type {import("./acme.js").AcmeAccount} */ (load(env, ACCT));
    const jwkOf = async (env, name) => publicJwk(env.subtle, (await env.keyStore.get(name)).publicKey);

    test("the inner JWS names the new key and the keyChange URL, and its payload the account and its current key", async () => {
        const env = await envWithNewKey();
        expect(await account(env).keyChangeInner("k2")).toEqual({
            protected: {alg: "ES384", jwk: await jwkOf(env, "k2"), url: "https://ca/key-change"},
            payload: {account: ACCT, oldKey: await jwkOf(env, "k1")},
        });
    });

    test("the payload is that inner JWS, signed by the new key; the request is signed by the current one", async () => {
        const env = await envWithNewKey();
        const payload = /** @type {any} */ (await account(env).keyChangePayload("k2"));
        expect(JSON.parse(unb64url(payload.protected))).toEqual((await account(env).keyChangeInner("k2")).protected);
        expect(JSON.parse(unb64url(payload.payload))).toMatchObject({account: ACCT});
        const {publicKey} = await env.keyStore.get("k2");
        const verified = await env.subtle.verify(
            {name: "ECDSA", hash: "SHA-384"}, publicKey,
            Buffer.from(payload.signature, "base64url"),
            new TextEncoder().encode(`${payload.protected}.${payload.payload}`));
        expect(verified).toBe(true);

        expect(account(env).request("keyChange")).toMatchObject(
            {url: "https://ca/key-change", key: "k1", kid: ACCT, type: null});
    });

    test("needs both keys, and a directory that offers keyChange", async () => {
        const env = await envWithNewKey();
        await expect(account(env).keyChangeInner("nope")).rejects.toThrow("no key named nope");
        env.keyStore.delete("k1");
        await expect(account(env).keyChangeInner("k2")).rejects.toThrow("no key named k1");
        await expect(account(await seededEnv()).keyChangeInner("k1")).rejects.toThrow("does not advertise keyChange");
    });

    test("once accepted, the account and everything under it sign with the new key; nothing else changes", async () => {
        const env = await envWithNewKey();
        env.objectStore.put({url: "https://ca/acct/2", type: "account", name: "", parent: DIR, key: "k1", resource: {}});
        env.objectStore.put({...env.objectStore.get(ORDER), csrKey: "k1"});
        rekeyAccount(env, ACCT, "k2");
        for (const url of [ACCT, ORDER, AUTHZ, CHALL]) expect(env.objectStore.get(url).key).toBe("k2");
        expect(env.objectStore.get("https://ca/acct/2").key).toBe("k1");
        expect(env.objectStore.get(ORDER).csrKey).toBe("k1");
        expect(load(env, CHALL).request("reload")).toMatchObject({key: "k2", kid: ACCT});
    });
});

describe("a server answering with something it made earlier", () => {
    const newOrder = (env) => submitRequest({
        env, url: "https://ca/new-order", method: "POST", body: "{}",
        type: "order", parent: ACCT, key: "k1", directoryUrl: DIR, creates: true,
    });

    test("order reuse: newOrder answered with an order we hold replaces it in place, keeping what we know of it", async () => {
        const env = await seededEnv();
        env.objectStore.put({...env.objectStore.get(ORDER), csrKey: "cert1"});
        const order = {status: "ready", finalize: `${ORDER}/finalize`, authorizations: [AUTHZ]};
        stubFetch(env, {status: 201, body: JSON.stringify(order), headers: {Location: ORDER}});
        const result = await newOrder(env);
        expect(result).toMatchObject({ok: true, targetUrl: ORDER});
        expect(env.objectStore.get(ORDER)).toMatchObject({type: "order", parent: ACCT, csrKey: "cert1", resource: order});
        // Its authorization and challenge are still there, untouched.
        expect(env.objectStore.get(AUTHZ)).toMatchObject({parent: ORDER, resource: {identifier: {value: "example.com"}}});
        expect(env.objectStore.get(CHALL)).toMatchObject({parent: AUTHZ});
        expect(Array.from(env.objectStore.list()).length).toBe(5);
    });

    test("authorization reuse: a new order naming an authorization we hold leaves it under the first order", async () => {
        const env = await seededEnv();
        env.objectStore.put({...env.objectStore.get(AUTHZ), resource: {status: "valid", identifier: {type: "dns", value: "example.com"}}});
        const order = {status: "ready", finalize: "https://ca/order/2/finalize", authorizations: [AUTHZ]};
        stubFetch(env, {status: 201, body: JSON.stringify(order), headers: {Location: "https://ca/order/2"}});
        expect((await newOrder(env)).ok).toBe(true);
        expect(env.objectStore.get(AUTHZ)).toMatchObject({parent: ORDER, resource: {status: "valid"}});
        // The new order still names it, and it can be reloaded from where it is.
        expect(load(env, "https://ca/order/2").children()).toEqual([{url: AUTHZ, label: "authorization", type: "authorization"}]);
        expect(load(env, AUTHZ).request("reload")).toMatchObject({url: AUTHZ, parent: ORDER, kid: ACCT, storeAt: AUTHZ});
    });

    test("challenge reuse: reloading a reused authorization refreshes the challenges it already has", async () => {
        const env = await seededEnv();
        const authz = {status: "valid", challenges: [{type: "http-01", url: CHALL, status: "valid", token: "tok123"}]};
        stubFetch(env, {body: JSON.stringify(authz)});
        expect((await sendRequestWithNonce(env, load(env, AUTHZ).request("reload"))).ok).toBe(true);
        expect(env.objectStore.get(CHALL)).toMatchObject({parent: AUTHZ, resource: {status: "valid"}});
    });

    test("account lookup: newAccount answered with the account we hold for that key replaces it in place", async () => {
        const env = await seededEnv();
        stubFetch(env, {status: 200, body: '{"status":"valid","contact":["mailto:a@example.com"]}', headers: {Location: ACCT}});
        const result = await sendRequestWithNonce(env, {...load(env, DIR).request("newAccount"), key: "k1"});
        expect(result).toMatchObject({ok: true, targetUrl: ACCT});
        expect(env.objectStore.get(ACCT)).toMatchObject({parent: DIR, key: "k1", resource: {contact: ["mailto:a@example.com"]}});
        expect(env.objectStore.get(ORDER).parent).toBe(ACCT);
    });

    test("a pre-authorization answered with an authorization we hold under an order leaves it there", async () => {
        const env = await seededEnv();
        stubFetch(env, {status: 201, body: '{"status":"pending"}', headers: {Location: AUTHZ}});
        const result = await submitRequest({
            env, url: "https://ca/new-authz", method: "POST", body: "{}",
            type: "authorization", parent: ACCT, key: "k1", directoryUrl: DIR, creates: true,
        });
        expect(result.ok).toBe(true);
        expect(env.objectStore.get(AUTHZ)).toMatchObject({parent: ORDER, resource: {status: "pending"}});
    });
});

describe("replies from a server that misbehaves", () => {
    const newOrder = (env, parent = ACCT) => submitRequest({
        env, url: "https://ca/new-order", method: "POST", body: "{}",
        type: "order", parent, key: "k1", directoryUrl: DIR, creates: true,
    });
    const reload = (env, url, type, parent) => submitRequest(
        {env, url, method: "POST", body: "{}", type, parent, key: "k1", directoryUrl: DIR});
    const urls = (env) => Array.from(env.objectStore.list(), ([url]) => url);

    test("a Location naming an object of another type is not stored over it", async () => {
        const env = await seededEnv();
        stubFetch(env, {status: 201, body: '{"status":"pending"}', headers: {Location: ACCT, "Replay-Nonce": "next"}});
        const result = await newOrder(env);
        expect(result.ok).toBe(false);
        expect(result.error).toContain("already stored with type account");
        expect(result.lastResponse.status).toBe(201);
        expect(env.objectStore.get(ACCT)).toMatchObject({type: "account", parent: DIR, resource: {status: "valid"}});
        expect(new NoncePool(env, DIR).take()).toBe("next");
    });

    test("a reply is not stored over one of its own ancestors", async () => {
        const env = await seededEnv();
        const outer = "https://ca/cert/1";
        env.objectStore.put({url: outer, type: "certificate", name: "", parent: ORDER, resource: {pem: "", chain: []}});
        stubFetch(env, {body: ""});
        const result = await submitRequest({
            env, url: `${outer}/alt/1`, storeAt: outer, method: "POST", body: "{}", type: "certificate", parent: outer,
            directoryUrl: DIR,
        });
        expect(result.ok).toBe(false);
        expect(result.error).toContain("one of its own ancestors");
        expect(env.objectStore.get(outer).parent).toBe(ORDER);
    });

    test("a Location naming another account's object of the same type is not stored over it", async () => {
        const env = await seededEnv();
        env.objectStore.put({url: "https://ca/acct/2", type: "account", name: "", parent: DIR, key: "k2", resource: {}});
        stubFetch(env, {status: 201, body: '{"status":"pending"}', headers: {Location: ORDER}});
        const result = await newOrder(env, "https://ca/acct/2");
        expect(result.ok).toBe(false);
        expect(result.error).toContain(`already stored under ${ACCT}`);
        expect(env.objectStore.get(ORDER)).toMatchObject({parent: ACCT, key: "k1"});
    });

    test("a Location naming another directory's account is not stored over it", async () => {
        const env = await seededEnv();
        env.objectStore.put({url: "https://b/dir", type: "directory", name: "", parent: "", resource: {}});
        stubFetch(env, {status: 201, body: '{"status":"valid"}', headers: {Location: ACCT}});
        const result = await submitRequest({
            env, url: "https://b/new-acct", method: "POST", body: "{}",
            type: "account", parent: "https://b/dir", key: "evil", directoryUrl: "https://b/dir", creates: true,
        });
        expect(result.ok).toBe(false);
        expect(env.objectStore.get(ACCT)).toMatchObject({parent: DIR, key: "k1"});
        expect(load(env, ORDER).directoryUrl).toBe(DIR);
    });

    test("a Location on a reply that creates nothing is ignored: the reply is the object that was asked about", async () => {
        const env = await seededEnv();
        env.objectStore.put({url: "https://ca/order/9", type: "order", name: "", parent: ACCT, key: "k1", resource: {status: "valid"}});
        stubFetch(env, {body: '{"status":"ready"}', headers: {Location: "https://ca/order/9"}});
        const result = await reload(env, ORDER, "order", ACCT);
        expect(result).toMatchObject({ok: true, targetUrl: ORDER});
        expect(env.objectStore.get(ORDER).resource.status).toBe("ready");
        expect(env.objectStore.get("https://ca/order/9").resource.status).toBe("valid");
    });

    test("a relative Location is resolved against the request, never stored as it is", async () => {
        const env = await seededEnv();
        stubFetch(env, {status: 201, body: '{"status":"pending"}', headers: {Location: "/order/7"}});
        const result = await newOrder(env);
        expect(result).toMatchObject({ok: true, targetUrl: "https://ca/order/7"});
        expect(load(env, "https://ca/order/7").request("reload").url).toBe("https://ca/order/7");
        expect(env.objectStore.get("/order/7")).toBeUndefined();
    });

    test("a created object with no Location, or one that isn't a URL, is not stored at the endpoint", async () => {
        const env = await seededEnv();
        for (const headers of [{}, {Location: "http://"}]) {
            stubFetch(env, {status: 201, body: '{"status":"pending"}', headers});
            const result = await newOrder(env);
            expect(result.ok).toBe(false);
            expect(result.error).toContain("Location");
            expect(result.lastResponse.status).toBe(201);
        }
        expect(env.objectStore.get("https://ca/new-order")).toBeUndefined();
    });

    test("an error reply to a creation is just an error, with nothing said about its Location", async () => {
        const env = await seededEnv();
        stubFetch(env, {status: 400, body: "{}"});
        const result = await newOrder(env);
        expect(result.ok).toBe(false);
        expect(result.error).toBeUndefined();
    });

    test("children that aren't http(s) URLs are not stored: empty, relative, other schemes, other JSON", async () => {
        const env = await seededEnv();
        const before = urls(env);
        const order = {
            status: "pending",
            authorizations: ["", "/authz/5", "keys:", "key:k1", "javascript:alert(1)", null, 7, {a: 1}, ["x"]],
            certificate: {x: 1},
        };
        stubFetch(env, {body: JSON.stringify(order)});
        expect((await reload(env, ORDER, "order", ACCT)).ok).toBe(true);
        expect(urls(env)).toEqual(before);
        // Only strings are even offered as children; the page can still be drawn.
        expect(load(env, ORDER).children().map((ch) => ch.url)).toEqual(["", "/authz/5", "keys:", "key:k1", "javascript:alert(1)"]);

        stubFetch(env, {body: JSON.stringify({challenges: [null, 7, "x", {type: "http-01"}, {url: ""}, {url: 5}]})});
        expect((await reload(env, AUTHZ, "authorization", ORDER)).ok).toBe(true);
        expect(urls(env)).toEqual(before);
        expect(load(env, AUTHZ).children()).toEqual([{url: "", label: "challenge", type: "challenge", resource: {url: ""}}]);
    });

    test("an orders list or Link header can't name such children either", async () => {
        const env = await seededEnv();
        const list = "https://ca/acct/1/orders";
        const before = urls(env);
        stubFetch(env, {body: '{"orders":["", "nope"]}', headers: {Link: '<>;rel="next", <mailto:x@example.com>;rel="next"'}});
        expect((await reload(env, list, "orders", ACCT)).ok).toBe(true);
        expect(urls(env)).toEqual([...before, list]);
    });

    test("a challenge an authorization carries doesn't replace one that belongs to another authorization", async () => {
        const env = await seededEnv();
        env.objectStore.put({url: "https://ca/authz/2", type: "authorization", name: "", parent: ORDER, key: "k1", resource: {}});
        stubFetch(env, {body: JSON.stringify({challenges: [{type: "http-01", url: CHALL, status: "valid"}]})});
        expect((await reload(env, "https://ca/authz/2", "authorization", ORDER)).ok).toBe(true);
        expect(env.objectStore.get(CHALL)).toMatchObject({parent: AUTHZ, resource: {status: "pending", token: "tok123"}});
    });

    test("fields of the wrong shape are shown as they are, not thrown on", async () => {
        const env = await seededEnv();
        const put = (url, resource) => env.objectStore.put({...env.objectStore.get(url), resource});
        put(ORDER, {identifiers: [null, "x", {type: "dns", value: "a.test"}], authorizations: "nope"});
        expect(load(env, ORDER).displayFields()).toEqual([["identifiers", 'null, "x", dns:a.test']]);
        expect(load(env, ORDER).children()).toEqual([]);
        put(AUTHZ, {identifier: "x", challenges: {}});
        expect(load(env, AUTHZ).displayFields()).toEqual([["identifier", '"x"']]);
        put(ACCT, {contact: [{}, null]});
        expect(load(env, ACCT).displayFields()).toEqual([["contact", "[object Object], null"]]);
        for (const url of [DIR, ACCT, ORDER, AUTHZ, CHALL]) {
            for (const resource of ["text", 7, [1], true]) {
                put(url, resource);
                expect(() => [load(env, url).displayFields(), load(env, url).children()]).not.toThrow();
            }
        }
    });

    test("an order with no finalize URL says so", async () => {
        const env = await seededEnv();
        env.objectStore.put({...env.objectStore.get(ORDER), resource: null});
        expect(() => load(env, ORDER).request("finalize")).toThrow("order has no finalize URL");
    });

    test("a success whose body can't be read is returned with the exchange, and nothing is stored", async () => {
        const env = await seededEnv();
        stubFetch(env, {status: 201, body: "<html>oops", headers: {Location: "https://ca/order/2", "Replay-Nonce": "next"}});
        const result = await newOrder(env);
        expect(result.ok).toBe(false);
        expect(result.error).toContain("could not be read as type order");
        expect(result.lastResponse).toMatchObject({status: 201, body: "<html>oops"});
        expect(env.objectStore.get("https://ca/order/2")).toBeUndefined();
        expect(new NoncePool(env, DIR).take()).toBe("next");
    });

    test("an embedded child whose URL belongs to something else leaves that object alone", async () => {
        const env = await seededEnv();
        stubFetch(env, {body: JSON.stringify({challenges: [{type: "http-01", url: ACCT, status: "valid"}]})});
        const result = await submitRequest(
            {env, url: AUTHZ, method: "POST", body: "{}", type: "authorization", parent: ORDER, directoryUrl: DIR});
        expect(result.ok).toBe(true);
        expect(env.objectStore.get(ACCT)).toMatchObject({type: "account", resource: {status: "valid"}});
    });

    test("a parent cycle already in storage doesn't hang the ancestor walk", async () => {
        const env = await seededEnv();
        env.objectStore.put({...env.objectStore.get(ORDER), parent: AUTHZ});
        expect(findAncestor(env.objectStore, CHALL, "directory")).toBeNull();
        expect(load(env, CHALL).accountUrl).toBeNull();
    });
});

describe("sendRequest", () => {
    test("signs with the account key and the pool's nonce, and posts JOSE", async () => {
        const env = await seededEnv();
        new NoncePool(env, DIR).add("n1");
        const calls = stubFetch(env, {
            status: 201, body: '{"status":"pending"}',
            headers: {Location: "https://ca/order/2", "Replay-Nonce": "n2"},
        });
        const payload = {identifiers: [{type: "dns", value: "example.com"}]};
        const result = await sendRequest(env, load(env, ACCT).request("newOrder"), payload);

        expect(result.ok).toBe(true);
        expect(calls[0].url).toBe("https://ca/new-order");
        expect(calls[0].init.method).toBe("POST");
        expect(calls[0].init.headers).toEqual({"Content-Type": "application/jose+json"});
        const jws = JSON.parse(/** @type {string} */ (calls[0].init.body));
        expect(JSON.parse(unb64url(jws.protected))).toEqual(
            {alg: "ES256", nonce: "n1", url: "https://ca/new-order", kid: ACCT});
        expect(JSON.parse(unb64url(jws.payload))).toEqual(payload);
        expect(env.objectStore.get("https://ca/order/2")).toMatchObject({type: "order", parent: ACCT, key: "k1"});
        // n1 is spent; the reply's nonce is the only one left.
        expect(new NoncePool(env, DIR).entries.map((e) => e.nonce)).toEqual(["n2"]);
    });

    test("POST-as-GET has an empty payload, not an empty object", async () => {
        const env = await seededEnv();
        new NoncePool(env, DIR).add("n1");
        const calls = stubFetch(env, {body: "{}"});
        await sendRequest(env, load(env, AUTHZ).request("reload"));
        expect(JSON.parse(/** @type {string} */ (calls[0].init.body)).payload).toBe("");
    });

    test("checks the key before spending a nonce on it", async () => {
        const env = await seededEnv();
        env.keyStore.delete("k1");
        new NoncePool(env, DIR).add("n1");
        await expect(sendRequest(env, load(env, ORDER).request("reload"))).rejects.toThrow("no key named k1");
        expect(new NoncePool(env, DIR).take()).toBe("n1");
    });

    test("refuses to sign without a nonce rather than sending a request doomed to fail", async () => {
        const env = await seededEnv();
        await expect(sendRequest(env, load(env, ACCT).request("newOrder"))).rejects.toThrow(/no nonce/);
    });

    test("an unauthenticated request needs neither nonce nor key", async () => {
        const env = await seededEnv();
        const calls = stubFetch(env, {headers: {"Replay-Nonce": "fresh"}});
        await sendRequest(env, load(env, DIR).request("newNonce"));
        expect(calls[0]).toEqual({url: "https://ca/new-nonce", init: {method: "HEAD", headers: {}}});
        expect(new NoncePool(env, DIR).take()).toBe("fresh");
    });
});

describe("signText", () => {
    test("signs protected and payload text verbatim, valid JSON or not", async () => {
        const env = await seededEnv();
        const protectedText = '{"nonce": "n1",\n  not json at all';
        const payloadText = "plain text é ☃";
        const jws = JSON.parse(await signText({env, key: "k1", protectedText, payloadText}));
        expect(unb64url(jws.protected)).toBe(protectedText);
        expect(unb64url(jws.payload)).toBe(payloadText);

        const pair = await env.keyStore.get("k1");
        const ok = await env.subtle.verify(
            {name: "ECDSA", hash: {name: "SHA-256"}}, pair.publicKey,
            Buffer.from(jws.signature, "base64url"),
            new TextEncoder().encode(`${jws.protected}.${jws.payload}`));
        expect(ok).toBe(true);
    });

    test("never invents a key: signing with an unknown name fails and stores nothing", async () => {
        const env = fakeEnv();
        await expect(signText({env, key: "ghost", protectedText: "{}", payloadText: ""})).rejects.toThrow(/no key named ghost/);
        expect(env.keyStore.list()).toEqual([]);
    });
});

describe("AcmeOrder.normalizeCsr", () => {
    test("base64url DER passes through, trimmed", () => {
        expect(AcmeOrder.normalizeCsr("  abc-_123  ")).toBe("abc-_123");
    });

    test("only the first block of a pasted chain is used", () => {
        const chain = "-----BEGIN CERTIFICATE-----\nAAA+\n-----END CERTIFICATE-----\n"
            + "-----BEGIN CERTIFICATE-----\nBBBB\n-----END CERTIFICATE-----\n";
        expect(AcmeOrder.normalizeCsr(chain)).toBe("AAA-");
    });

    test("a PEM header too damaged to find leaves the text as typed, rather than throwing", () => {
        for (const text of ["-----BEGIN", "-----BEGIN CERTIFICATE", "-----BEGINCERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"]) {
            expect(AcmeOrder.normalizeCsr(` ${text}\n`)).toBe(text.replace(/\s+/g, ""));
        }
    });

    test("PEM becomes unpadded base64url", () => {
        const pem = "-----BEGIN CERTIFICATE REQUEST-----\nAB+/CD\nEF==\n-----END CERTIFICATE REQUEST-----";
        expect(AcmeOrder.normalizeCsr(pem)).toBe("AB-_CDEF");
    });
});

describe("certificates", () => {
    test("a body with no certificates in it is an empty chain", () => {
        expect(AcmeCertificate.ingest("garbage").chain).toEqual([]);
    });

    const CERT = "https://ca/cert/1";
    const ARI = "https://ca/renewal-info";
    const CERT_ID = "1qKHVfFjdJvRYbTF_9CVV2KHroQ.a8wq7EtmdYI";

    /** A seeded Env whose order has a real certificate, and whose directory may offer renewal information. */
    async function envWithCertificate({renewalInfo = ARI, leaf = PEBBLE_LEAF} = {}) {
        const env = await seededEnv();
        const dir = env.objectStore.get(DIR);
        env.objectStore.put({...dir, resource: {...dir.resource, renewalInfo}});
        env.objectStore.put({
            url: CERT, type: "certificate", name: "", parent: ORDER, key: "k1", resource: AcmeCertificate.ingest(leaf),
        });
        return env;
    }
    const cert = (env) => /** @type {AcmeCertificate} */ (load(env, CERT));

    test("a certificate shows what its leaf is for", async () => {
        const fields = Object.fromEntries(cert(await envWithCertificate()).displayFields());
        expect(fields).toMatchObject({
            names: "dns:fixture.example.test, dns:*.fixture.example.test",
            issuer: "CN=Pebble Intermediate CA 61a2dc",
            serial: "6bcc2aec4b667582",
            notBefore: "2026-12-14T02:19:13Z",
            notAfter: "2026-12-20T02:19:12Z",
            "chain length": "1",
        });
    });

    test("its renewal information is a child, at the directory's renewalInfo URL plus its ARI identifier", async () => {
        const env = await envWithCertificate();
        expect(cert(env).ariCertId).toBe(CERT_ID);
        expect(cert(env).children()).toEqual([{url: `${ARI}/${CERT_ID}`, label: "renewalInfo", type: "renewalInfo"}]);
        // A trailing slash on the directory's URL doesn't double up.
        expect(cert(await envWithCertificate({renewalInfo: `${ARI}/`})).renewalInfoUrl).toBe(`${ARI}/${CERT_ID}`);
        // No renewalInfo in the directory, no child.
        expect(cert(await envWithCertificate({renewalInfo: null})).children()).toEqual([]);
    });

    test("a certificate that can't be read is still shown, with nothing claimed about it", async () => {
        const garbage = "-----BEGIN CERTIFICATE-----\nMIIA\n-----END CERTIFICATE-----";
        const c = cert(await envWithCertificate({leaf: garbage}));
        expect(c.leaf).toBeNull();
        expect(c.ariCertId).toBeNull();
        expect(c.displayFields()).toEqual([["chain length", "1"]]);
        expect(c.children()).toEqual([]);
    });

    test("fetching a certificate files its renewal information under it, to be fetched with a plain GET", async () => {
        const env = await envWithCertificate();
        stubFetch(env, {body: PEBBLE_LEAF});
        await submitRequest({env, url: CERT, method: "POST", body: "{}", type: "certificate", parent: ORDER, key: "k1", directoryUrl: DIR});
        const url = `${ARI}/${CERT_ID}`;
        expect(env.objectStore.get(url)).toMatchObject({type: "renewalInfo", parent: CERT, resource: null});
        expect(load(env, url).request("reload")).toMatchObject({
            url, authenticated: false, method: "GET", payload: "", type: "renewalInfo", parent: CERT, directoryUrl: DIR,
        });

        const calls = stubFetch(env, {
            body: '{"suggestedWindow":{"start":"2026-12-17T00:00:00Z","end":"2026-12-18T00:00:00Z"},"explanationURL":"https://ca/why"}',
            headers: {"Retry-After": "21600"},
        });
        expect((await sendRequest(env, load(env, url).request("reload"))).ok).toBe(true);
        expect(calls[0].init).toMatchObject({method: "GET", headers: {}});
        expect(load(env, url).displayFields()).toEqual([
            ["window start", "2026-12-17T00:00:00Z"], ["window end", "2026-12-18T00:00:00Z"],
            ["explanationURL", "https://ca/why"], ["retry after", "21600"],
        ]);
    });

    test("Link headers: a rel may list several relation types, and a quoted comma doesn't start a new link", async () => {
        expect(parseLinkHeaders([["link", '<https://x/c>; title="x, <y>"; rel=next, <https://x/d>;rel="up"']])).toEqual([
            {url: "https://x/c", params: {title: "x, <y>", rel: "next"}},
            {url: "https://x/d", params: {rel: "up"}},
        ]);

        const env = await seededEnv();
        env.objectStore.put({
            url: "https://ca/cert/9", type: "certificate", name: "", parent: ORDER, resource: {pem: "", chain: []},
            lastResponse: {status: 200, statusText: "", body: "", contentType: null, headers: [
                ["link", '<https://ca/cert/9/alt>;rel="alternate duplicate", </cert/9/alt2>;rel=ALTERNATE, <https://ca/dir>;rel="index"'],
            ]},
        });
        // Relative targets are resolved against the certificate's own URL.
        expect(/** @type {AcmeCertificate} */ (load(env, "https://ca/cert/9")).alternateLinks())
            .toEqual(["https://ca/cert/9/alt", "https://ca/cert/9/alt2"]);
    });

    test("a body of unfinished certificates is read in one pass", () => {
        const body = "-----BEGIN CERTIFICATE-----\n".repeat(200000);
        const started = performance.now();
        expect(AcmeCertificate.ingest(body).chain).toEqual([]);
        // This took minutes when each BEGIN searched the rest of the body for an END.
        expect(performance.now() - started).toBeLessThan(1000);
        const leaf = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----";
        expect(AcmeCertificate.ingest(`junk\n${leaf}\n${leaf}\n-----BEGIN CERTIFICATE-----\nBBBB`).chain).toEqual([leaf, leaf]);
    });

    test("Link headers: several per header, quoted or bare parameters, any header-name case", () => {
        expect(parseLinkHeaders([
            ["Link", "<https://x/a>; rel=alternate"],
            ["link", '<https://x/b>;rel="up", <https://x/c>;rel="alternate";title="a, b"'],
            ["content-type", "text/plain"],
        ])).toEqual([
            {url: "https://x/a", params: {rel: "alternate"}},
            {url: "https://x/b", params: {rel: "up"}},
            {url: "https://x/c", params: {rel: "alternate", title: "a, b"}},
        ]);
    });

    test("a certificate stored by an old version as {value, contentType} is read as a PEM chain", () => {
        const env = fakeEnv();
        const pem = "-----BEGIN CERTIFICATE-----\nABC\n-----END CERTIFICATE-----";
        env.objectStore.put({
            url: "https://ca/cert/1", type: "certificate", name: "", parent: ORDER,
            resource: {value: pem, contentType: "application/pem-certificate-chain"},
        });
        expect(load(env, "https://ca/cert/1").resource).toEqual({pem, chain: [pem]});
        expect(env.objectStore.get("https://ca/cert/1").resource).toEqual({pem, chain: [pem]});
    });
});

describe("challenge instructions", () => {
    /** The copiable strings of a challenge's instructions, plus its expected key authorization. */
    async function instructionsFor(/** @type {string} */ type) {
        const env = await seededEnv(type);
        const thumbprint = await jwkThumbprint(env.subtle, (await env.keyStore.get("k1")).publicKey);
        const challenge = /** @type {AcmeChallenge} */ (load(env, CHALL));
        const items = await challenge.instructions();
        return {env, challenge, keyAuthz: `tok123.${thumbprint}`, copiables: items.map((i) => i.copiable).filter(Boolean)};
    }

    const sha256 = (/** @type {string} */ s) => new Bun.CryptoHasher("sha256").update(s);

    test("http-01: serve the key authorization at the well-known path", async () => {
        const {copiables, keyAuthz} = await instructionsFor("http-01");
        expect(copiables).toEqual(["http://example.com/.well-known/acme-challenge/tok123", keyAuthz]);
    });

    test("dns-01: a TXT record holding the base64url SHA-256 of the key authorization", async () => {
        const {copiables, keyAuthz} = await instructionsFor("dns-01");
        expect(copiables).toEqual(["_acme-challenge.example.com", sha256(keyAuthz).digest("base64url")]);
    });

    test("tls-alpn-01: the hex SHA-256 of the key authorization for the acme extension", async () => {
        const {copiables, keyAuthz} = await instructionsFor("tls-alpn-01");
        expect(copiables).toEqual(["example.com", sha256(keyAuthz).digest("hex")]);
    });

    test("dns-persist-01: the CA's CAA identity and the account URI, with the wildcard policy when needed", async () => {
        const {env, challenge, copiables} = await instructionsFor("dns-persist-01");
        expect(copiables).toEqual(["_validation-persist.example.com", `example-ca.org; accounturi=${ACCT}`]);

        const authz = env.objectStore.get(AUTHZ);
        env.objectStore.put({...authz, resource: {...authz.resource, wildcard: true}});
        expect((await challenge.instructions()).at(-1).copiable)
            .toBe(`example-ca.org; accounturi=${ACCT}; policy=wildcard`);
    });

    test("without the account key there is nothing to show, and no key is made up", async () => {
        const {env, challenge} = await instructionsFor("http-01");
        env.keyStore.delete("k1");
        expect(await challenge.instructions()).toEqual([]);
        expect(env.keyStore.list()).toEqual([]);
    });
});

describe("deleting", () => {
    const urls = (env) => Array.from(env.objectStore.list(), ([u]) => u).sort();

    async function seed() {
        const env = await seededEnv();
        env.objectStore.put({url: "https://ca/cert/1", type: "certificate", name: "", parent: ORDER, resource: {}});
        env.objectStore.put({url: "https://b/dir", type: "directory", name: "", parent: "", resource: {}});
        env.objectStore.put({url: "https://b/acct", type: "account", name: "", parent: "https://b/dir", resource: {}});
        new NoncePool(env, DIR).add("n1");
        return env;
    }

    test("an order takes its authorizations, challenges and certificate with it, and nothing else", async () => {
        const env = await seed();
        expect(deleteObjectTree(env, ORDER)).toBe(4);
        expect(urls(env)).toEqual(["https://b/acct", "https://b/dir", ACCT, DIR, `${DIR}/nonces`]);
    });

    test("a directory takes everything under it, nonce pool included, and leaves other directories alone", async () => {
        const env = await seed();
        deleteObjectTree(env, DIR);
        expect(urls(env)).toEqual(["https://b/acct", "https://b/dir"]);
        expect(new NoncePool(env, DIR).entries).toEqual([]);
    });

    test("deleting just the nonce pool empties it and keeps the directory", async () => {
        const env = await seed();
        deleteObjectTree(env, new NoncePool(env, DIR).url);
        expect(new NoncePool(env, DIR).entries).toEqual([]);
        expect(env.objectStore.get(DIR)).toBeDefined();
    });

    test("objectTree previews a delete: parents before children, with depths", async () => {
        const env = await seed();
        expect(objectTree(env, ACCT).map((e) => [e.object.type, e.depth])).toEqual([
            ["account", 0], ["order", 1], ["authorization", 2], ["challenge", 3], ["certificate", 2]]);
    });

    test("a URL that isn't stored removes nothing", async () => {
        const env = await seed();
        const before = urls(env);
        expect(deleteObjectTree(env, "https://nope")).toBe(0);
        expect(deleteObjectTree(env, "")).toBe(0);
        expect(urls(env)).toEqual(before);
    });
});
