import {test, expect, describe} from "bun:test";
import {Composer} from "./composer.js";
import {NoncePool, AcmeDirectory} from "./acme.js";
import {generateKeyPair} from "./keys.js";
import {DIR, ACCT, ORDER, seededEnv, fakeEnv, load, stubFetch, unb64url} from "./testEnv.js";

/**
 * Open a method of a stored object in a composer, with `nonces` in the pool,
 * and wait for it to settle.
 * @param {import("./browserEnv.js").Env} env
 * @param {string} url
 * @param {string} method
 * @param {{nonces?: string[], autoNonce?: boolean, payload?: any}} [opts]
 */
async function compose(env, url, method, {nonces = ["n1"], ...opts} = {}) {
    for (const n of nonces) new NoncePool(env, DIR).add(n);
    const composer = new Composer({env, request: load(env, url).request(method), ...opts});
    await composer.start();
    return composer;
}

/** The decoded parts of the composer's Signed JWS. @param {Composer} composer */
function jws(composer) {
    const {protected: prot, payload, signature} = JSON.parse(composer.signed);
    return {protectedText: unb64url(prot), payloadText: unb64url(payload), signature};
}

const poolOf = (env) => new NoncePool(env, DIR).entries.map((e) => e.nonce);

/**
 * Wrap an async function so that its first call waits to be released before
 * `then` runs; later calls go straight through.
 * @template {(...args: any[]) => any} F
 * @param {F} fn
 * @param {(result: any) => any} [then] - what the held call does once released, given fn's result
 * @returns {{fn: F, release: () => void}}
 */
function holdFirst(fn, then = (result) => result) {
    /** @type {() => void} */
    let release;
    const held = new Promise((resolve) => { release = () => resolve(undefined); });
    let first = true;
    const wrapped = async (...args) => {
        if (!first) return fn(...args);
        first = false;
        const result = await fn(...args);
        await held;
        return then(result);
    };
    return {fn: /** @type {any} */ (wrapped), release};
}

describe("opening a request", () => {
    test("a signed request is filled in from the object and signed once there is a nonce", async () => {
        const env = await seededEnv();
        const c = await compose(env, ACCT, "newOrder");
        expect(c).toMatchObject({
            authenticated: true, method: "POST", hasPayload: true,
            url: "https://ca/new-order", key: "k1", kid: ACCT, nonce: "n1", payload: "{}",
        });
        expect(JSON.parse(c.protectedHeader)).toEqual({nonce: "n1", url: "https://ca/new-order", alg: "ES256", kid: ACCT});
        expect(jws(c)).toMatchObject({protectedText: c.protectedHeader, payloadText: "{}"});
        expect(c.canSubmit).toBe(true);
    });

    test("the payload is there even with no nonce; only the header and signature wait for one", async () => {
        const env = await seededEnv();
        const c = await compose(env, ACCT, "newOrder", {nonces: [], autoNonce: false, payload: {identifiers: []}});
        expect(c.payload).toBe('{\n  "identifiers": []\n}');
        expect(c).toMatchObject({nonce: "", protectedHeader: "", signed: "", canSubmit: false});
        expect(c.blocker).toBe("Needs a nonce to sign.");

        await c.setNonce("typed");
        expect(JSON.parse(c.protectedHeader).nonce).toBe("typed");
        expect(c.canSubmit).toBe(true);
    });

    test("POST-as-GET has an empty payload", async () => {
        const env = await seededEnv();
        const c = await compose(env, ORDER, "reload");
        expect(c.payload).toBe("");
        expect(jws(c).payloadText).toBe("");
    });

    test("a directory reload is an unauthenticated GET: no payload, no nonce, nothing to sign", async () => {
        const env = await seededEnv();
        const c = await compose(env, DIR, "reload", {nonces: []});
        expect(c).toMatchObject({authenticated: false, method: "GET", hasPayload: false, nonce: "", signed: ""});
        expect(c.canSubmit).toBe(true);
    });

    test("newAccount embeds the key rather than naming an account", async () => {
        const env = await seededEnv();
        const c = await compose(env, DIR, "newAccount");
        expect(c.kid).toBe("");
        await c.setKey("k1");
        const prot = JSON.parse(c.protectedHeader);
        expect(prot.kid).toBeUndefined();
        expect(prot.jwk).toMatchObject({kty: "EC", crv: "P-256"});
    });

    test("without a stored key nothing is signed, and a key we don't hold can't be chosen", async () => {
        const env = await seededEnv();
        env.keyStore.delete("k1");
        const c = await compose(env, ACCT, "newOrder");
        expect(c).toMatchObject({key: "", signed: "", canSubmit: false, blocker: "Needs a signing key."});

        await c.setKey("nope");
        expect(c.key).toBe("");

        await env.keyStore.put("k2", await generateKeyPair(env.subtle));
        await c.setKey("k2");
        expect(c.canSubmit).toBe(true);
    });

    test("a request with no URL can't be sent", async () => {
        const env = await seededEnv();
        const c = await compose(env, DIR, "reload");
        await c.setUrl("");
        expect(c).toMatchObject({canSubmit: false, blocker: "Needs a URL."});
    });
});

describe("edits cascade downstream, and the last edit wins", () => {
    test("URL, Key ID, key and nonce each rebuild the protected header and the signature", async () => {
        const env = await seededEnv();
        await env.keyStore.put("rsa", await generateKeyPair(env.subtle, "rsa-2048"));
        const c = await compose(env, ACCT, "newOrder");

        await c.setUrl("https://elsewhere/new-order");
        await c.setKid("https://ca/acct/other");
        await c.setNonce("n2");
        await c.setKey("rsa");
        expect(JSON.parse(c.protectedHeader)).toEqual(
            {nonce: "n2", url: "https://elsewhere/new-order", alg: "RS256", kid: "https://ca/acct/other"});
        expect(jws(c).protectedText).toBe(c.protectedHeader);
    });

    test("a hand-edited payload is signed verbatim, valid JSON or not", async () => {
        const env = await seededEnv();
        const c = await compose(env, ACCT, "newOrder");
        const header = c.protectedHeader;
        await c.setPayload('{"identifiers": [');
        expect(jws(c).payloadText).toBe('{"identifiers": [');
        expect(c.protectedHeader).toBe(header);
        expect(c.canSubmit).toBe(true);
    });

    test("a hand-edited protected header is signed verbatim, until a field above it changes", async () => {
        const env = await seededEnv();
        const c = await compose(env, ACCT, "newOrder");
        await c.setProtectedHeader('{"alg": "none"');
        expect(jws(c).protectedText).toBe('{"alg": "none"');

        await c.setNonce("n2");
        expect(JSON.parse(c.protectedHeader).nonce).toBe("n2");
        expect(jws(c).protectedText).toBe(c.protectedHeader);
    });

    test("a hand-edited signed JWS stands until the payload or header changes", async () => {
        const env = await seededEnv();
        const c = await compose(env, ACCT, "newOrder");
        c.setSigned("not a JWS at all");
        expect(c).toMatchObject({signed: "not a JWS at all", canSubmit: true});

        await c.setPayload('{"a": 1}');
        expect(jws(c).payloadText).toBe('{"a": 1}');
    });

    test("emptying the signed JWS by hand leaves nothing to send", async () => {
        const env = await seededEnv();
        const c = await compose(env, ACCT, "newOrder");
        c.setSigned("");
        expect(c).toMatchObject({canSubmit: false, blocker: "Nothing signed yet."});
    });

    test("the form replaces the payload when the form changes, and not otherwise", async () => {
        const env = await seededEnv();
        const c = await compose(env, ACCT, "newOrder", {payload: {identifiers: []}});
        await c.setPayload("hand-edited");

        // The form is asked again (a click inside it, say) but reads the same.
        await c.setFormPayload({identifiers: []});
        expect(c.payload).toBe("hand-edited");

        await c.setFormPayload({identifiers: [{type: "dns", value: "example.com"}]});
        expect(JSON.parse(c.payload)).toEqual({identifiers: [{type: "dns", value: "example.com"}]});
        expect(jws(c).payloadText).toBe(c.payload);
    });

    test("knows whether what it will send is still what the form made", async () => {
        const env = await seededEnv();
        const c = await compose(env, ORDER, "finalize", {payload: {csr: "AAAA"}});
        expect(c.sendsFormPayload).toBe(true);
        await c.setPayload('{"csr":"BBBB"}');
        expect(c.sendsFormPayload).toBe(false);
        await c.setFormPayload({csr: "CCCC"});
        expect(c.sendsFormPayload).toBe(true);
        // The nonce, key and signature can change freely; the URL can't.
        await c.setNonce("other");
        expect(c.sendsFormPayload).toBe(true);
        await c.setUrl("https://ca/elsewhere");
        expect(c.sendsFormPayload).toBe(false);
    });

    test("a slow signature can't overwrite the one for a newer edit", async () => {
        const env = await seededEnv();
        const c = await compose(env, ACCT, "newOrder");
        // Hold the next signature back until told to let go.
        const real = env.subtle;
        /** @type {() => void} */
        let release;
        const held = new Promise((resolve) => { release = () => resolve(undefined); });
        let first = true;
        env.subtle = /** @type {any} */ ({
            sign: async (...args) => {
                const wait = first ? held : null;
                first = false;
                const sig = await real.sign(.../** @type {[any, any, any]} */ (args));
                await wait;
                return sig;
            },
        });
        const slow = c.setPayload("one");
        await c.setPayload("two");
        expect(jws(c).payloadText).toBe("two");
        release();
        await slow;
        expect(jws(c).payloadText).toBe("two");
    });

    test("a slow protected header can't overwrite the one for a newer edit", async () => {
        const env = await seededEnv();
        const c = await compose(env, ACCT, "newOrder");
        // Hold the next key lookup back until told to let go.
        const realGet = env.keyStore.get;
        /** @type {() => void} */
        let release;
        const held = new Promise((resolve) => { release = () => resolve(undefined); });
        let first = true;
        env.keyStore.get = async (name) => {
            const wait = first ? held : null;
            first = false;
            await wait;
            return realGet(name);
        };
        const slow = c.setNonce("first");
        await c.setNonce("second");
        expect(JSON.parse(c.protectedHeader).nonce).toBe("second");
        release();
        await slow;
        expect(JSON.parse(c.protectedHeader).nonce).toBe("second");
        expect(jws(c).protectedText).toBe(c.protectedHeader);
    });

    test("a slow signature that fails can't wipe out the one for a newer edit", async () => {
        const env = await seededEnv();
        const c = await compose(env, ACCT, "newOrder");
        const real = env.subtle;
        const {fn, release} = holdFirst((...args) => real.sign(.../** @type {[any, any, any]} */ (args)),
            () => { throw new Error("too late"); });
        env.subtle = /** @type {any} */ ({sign: fn});
        const slow = c.setPayload("one");
        await c.setPayload("two");
        release();
        await slow;
        expect(jws(c).payloadText).toBe("two");
        expect(c).toMatchObject({signError: "", canSubmit: true});
    });

    test("a slow protected header that fails can't wipe out the one for a newer edit", async () => {
        const env = await seededEnv();
        const c = await compose(env, ACCT, "newOrder");
        const realGet = env.keyStore.get.bind(env.keyStore);
        const {fn, release} = holdFirst(realGet, () => null);
        env.keyStore.get = fn;
        const slow = c.setNonce("first");
        await c.setNonce("second");
        release();
        await slow;
        expect(JSON.parse(c.protectedHeader).nonce).toBe("second");
        expect(c).toMatchObject({signError: "", canSubmit: true});
    });

    test("an error is forgotten once the next edit signs", async () => {
        const env = await seededEnv();
        const c = await compose(env, ACCT, "newOrder");
        const real = env.subtle;
        env.subtle = /** @type {any} */ ({sign: async () => { throw new Error("broken"); }});
        await c.setPayload("one");
        expect(c).toMatchObject({signed: "", signError: "Could not sign: broken", canSubmit: false});
        env.subtle = real;
        await c.setPayload("two");
        expect(c).toMatchObject({signError: "", canSubmit: true});

        const realGet = env.keyStore.get.bind(env.keyStore);
        env.keyStore.get = async () => null;
        await c.setNonce("x");
        expect(c.signError).toContain("Could not build the protected header");
        expect(c).toMatchObject({protectedHeader: "", signed: ""});
        // Nor does it linger when what is wrong has changed.
        await c.setNonce("");
        expect(c).toMatchObject({signError: "", blocker: "Needs a nonce to sign."});
        env.keyStore.get = realGet;
        await c.setNonce("y");
        expect(c).toMatchObject({signError: "", canSubmit: true});
    });

    test("every change is announced, the last one after the signature is in", async () => {
        const env = await seededEnv();
        new NoncePool(env, DIR).add("n1");
        /** @type {string[]} */
        const seen = [];
        const c = new Composer({
            env, request: load(env, ACCT).request("newOrder"),
            onChange: () => seen.push(c.signed),
        });
        await c.start();
        expect(seen.length).toBeGreaterThan(0);
        expect(seen.at(-1)).toBe(c.signed);
        expect(c.signed).not.toBe("");
    });
});

describe("authenticated or not", () => {
    test("switching to unauthenticated sends a plain request by the chosen method", async () => {
        const env = await seededEnv();
        const c = await compose(env, ACCT, "newOrder");
        await c.setAuthenticated(false);
        expect(c).toMatchObject({method: "GET", hasPayload: false, canSubmit: true});
        c.setPlainMethod("POST");
        expect(c).toMatchObject({method: "POST", hasPayload: true});
    });

    test("switching to authenticated picks a nonce and signs what is there", async () => {
        const env = await seededEnv();
        const c = await compose(env, DIR, "reload");
        await c.setKey("k1");
        expect(c.signed).toBe("");

        await c.setAuthenticated(true);
        expect(c).toMatchObject({method: "POST", nonce: "n1"});
        expect(JSON.parse(c.protectedHeader)).toMatchObject({url: DIR, nonce: "n1"});
        expect(jws(c).payloadText).toBe("");
    });

    test("Add Directory draws nonces from the directory whose URL is being typed", async () => {
        const env = fakeEnv();
        const blank = new AcmeDirectory({url: "https://old/dir", type: "directory", name: "", parent: "", resource: null}, env);
        const c = new Composer({env, request: blank.request("reload")});
        await c.setUrl(DIR);
        expect(c.directoryUrl).toBe(DIR);
        expect(c.pool.url).toBe(new NoncePool(env, DIR).url);
    });
});

describe("nonces", () => {
    test("automatic: the newest in the pool, which stays there until the request is sent", async () => {
        const env = await seededEnv();
        const c = await compose(env, ACCT, "newOrder", {nonces: ["old", "new"]});
        expect(c.nonce).toBe("new");
        expect(c.nonces.map((e) => e.nonce)).toEqual(["old", "new"]);
        expect(poolOf(env)).toEqual(["old", "new"]);
    });

    test("automatic: an empty pool is refilled with newNonce", async () => {
        const env = await seededEnv();
        const calls = stubFetch(env, {headers: {"Replay-Nonce": "fetched"}});
        let fetched = 0;
        const c = new Composer({env, request: load(env, ACCT).request("newOrder"), onNonceFetched: () => fetched++});
        await c.start();
        expect(calls).toMatchObject([{url: "https://ca/new-nonce", init: {method: "HEAD"}}]);
        expect(c).toMatchObject({nonce: "fetched", nonceHint: "", canSubmit: true});
        expect(fetched).toBe(1);
        expect(poolOf(env)).toEqual(["fetched"]);
    });

    test("automatic: says why when no nonce can be had", async () => {
        const env = await seededEnv();
        const c = await compose(env, ACCT, "newOrder", {nonces: []});
        expect(c.nonce).toBe("");
        expect(c.nonceHint).toContain("Could not fetch a nonce");
        expect(c.canSubmit).toBe(false);

        env.objectStore.put({...env.objectStore.get(DIR), resource: {}});
        await c.pickNonce();
        expect(c.nonceHint).toBe("No nonce available for this directory.");
    });

    test("manual: whatever was typed is kept, and nothing is fetched", async () => {
        const env = await seededEnv();
        const c = await compose(env, ACCT, "newOrder", {nonces: [], autoNonce: false});
        await c.setNonce("made-up");
        await c.pickNonce();
        expect(c).toMatchObject({nonce: "made-up", nonceHint: ""});
    });

    test("a nonce typed while newNonce was out is not replaced by the one it brings", async () => {
        const env = await seededEnv();
        stubFetch(env, {headers: {"Replay-Nonce": "fetched"}});
        const {fn, release} = holdFirst(env.fetch);
        env.fetch = fn;
        const c = new Composer({env, request: load(env, ACCT).request("newOrder")});
        const starting = c.start();
        expect(c.nonceHint).toBe("Pool is empty, fetching a nonce…");
        await c.setAutoNonce(false);
        await c.setNonce("mine");
        release();
        await starting;
        expect(c).toMatchObject({nonce: "mine", nonceHint: ""});
        expect(JSON.parse(c.protectedHeader).nonce).toBe("mine");
        // The fetched one is there to choose.
        expect(c.nonces.map((e) => e.nonce)).toEqual(["fetched"]);
    });

    test("a newNonce that comes back after signing was turned off signs nothing", async () => {
        const env = await seededEnv();
        stubFetch(env, {headers: {"Replay-Nonce": "fetched"}});
        const {fn, release} = holdFirst(env.fetch);
        env.fetch = fn;
        const c = new Composer({env, request: load(env, ACCT).request("newOrder")});
        const starting = c.start();
        await c.setAuthenticated(false);
        release();
        await starting;
        expect(c).toMatchObject({nonce: "", nonceHint: "", signed: "", authenticated: false});
    });

    test("picking twice at once leaves the later pick's answer", async () => {
        const env = await seededEnv();
        stubFetch(env, {headers: {"Replay-Nonce": "fetched"}});
        const {fn, release} = holdFirst(env.fetch, () => { throw new Error("offline"); });
        env.fetch = fn;
        const c = new Composer({env, request: load(env, ACCT).request("newOrder")});
        const slow = c.start();
        await c.pickNonce();
        expect(c).toMatchObject({nonce: "fetched", nonceHint: ""});
        release();
        await slow;
        expect(c).toMatchObject({nonce: "fetched", nonceHint: "", canSubmit: true});
    });

    test("turning automatic back on picks from the pool again", async () => {
        const env = await seededEnv();
        const c = await compose(env, ACCT, "newOrder", {autoNonce: false});
        await c.setNonce("made-up");
        await c.setAutoNonce(true);
        expect(c.nonce).toBe("n1");
        expect(JSON.parse(c.protectedHeader).nonce).toBe("n1");
    });
});

describe("submit", () => {
    test("sends the signed JWS as it reads, spends the nonce, and reports the stored reply", async () => {
        const env = await seededEnv();
        const c = await compose(env, ACCT, "newOrder");
        const signed = c.signed;
        const calls = stubFetch(env, {
            status: 201, body: '{"status":"pending"}', headers: {Location: "https://ca/order/2", "Replay-Nonce": "next"},
        });
        const outcome = await c.submit();
        expect(outcome).toMatchObject({stored: true, badNonceRetry: false, result: {targetUrl: "https://ca/order/2"}});
        expect(calls[0]).toMatchObject({
            url: "https://ca/new-order",
            init: {method: "POST", body: signed, headers: {"Content-Type": "application/jose+json"}},
        });
        expect(env.objectStore.get("https://ca/order/2")).toMatchObject({type: "order", parent: ACCT, key: "k1"});
        expect(poolOf(env)).toEqual(["next"]);
        expect(c).toMatchObject({busy: false, lastResult: null});
    });

    test("a reply with no Location replaces the object the request was about", async () => {
        const env = await seededEnv();
        const c = await compose(env, ORDER, "finalize");
        stubFetch(env, {body: '{"status":"processing"}'});
        expect(await c.submit()).toMatchObject({stored: true, result: {targetUrl: ORDER}});
        expect(env.objectStore.get(ORDER).resource.status).toBe("processing");
    });

    test("a request sent somewhere else by hand is stored as what that URL returned, not over the object", async () => {
        const env = await seededEnv();
        const c = await compose(env, ORDER, "finalize");
        await c.setUrl("https://ca/order/1/other");
        stubFetch(env, {body: '{"status":"processing"}'});
        expect(await c.submit()).toMatchObject({stored: true, result: {targetUrl: "https://ca/order/1/other"}});
        expect(env.objectStore.get(ORDER).resource.status).toBe("pending");
    });

    test("order reuse: newOrder answered with an order already held reopens that order", async () => {
        const env = await seededEnv();
        const c = await compose(env, ACCT, "newOrder");
        stubFetch(env, {status: 201, body: '{"status":"ready"}', headers: {Location: ORDER}});
        expect(await c.submit()).toMatchObject({stored: true, result: {targetUrl: ORDER}});
        expect(env.objectStore.get(ORDER)).toMatchObject({parent: ACCT, key: "k1", resource: {status: "ready"}});
    });

    test("a hand-edited signed JWS is what goes out", async () => {
        const env = await seededEnv();
        const c = await compose(env, ACCT, "newOrder");
        c.setSigned("garbage");
        const calls = stubFetch(env, {status: 400, body: "{}"});
        await c.submit();
        expect(calls[0].init.body).toBe("garbage");
    });

    test("can't be pressed twice: busy while the request is out", async () => {
        const env = await seededEnv();
        const c = await compose(env, ACCT, "newOrder");
        stubFetch(env, {status: 400, body: "{}"});
        const pending = c.submit();
        expect(c).toMatchObject({busy: true, canSubmit: false});
        await pending;
        expect(c.busy).toBe(false);
    });

    test("a second submit while the first is out sends nothing", async () => {
        const env = await seededEnv();
        const c = await compose(env, ACCT, "newOrder", {nonces: ["n1", "n2"]});
        const calls = stubFetch(env, {status: 201, body: "{}", headers: {Location: "https://ca/order/2"}});
        const first = c.submit();
        await expect(c.submit()).rejects.toThrow("already on its way");
        expect(await first).toMatchObject({stored: true});
        expect(calls.length).toBe(1);
        expect(poolOf(env)).toEqual(["n1"]);
        expect(c.busy).toBe(false);
    });

    test("the stored reply keeps the key of the account it belongs to, whatever key signed this request", async () => {
        const env = await seededEnv();
        await env.keyStore.put("other", await generateKeyPair(env.subtle));
        const c = await compose(env, ORDER, "reload");
        await c.setKey("other");
        stubFetch(env, {body: '{"status":"ready"}'});
        expect((await c.submit()).stored).toBe(true);
        expect(env.objectStore.get(ORDER)).toMatchObject({key: "k1", resource: {status: "ready"}});

        // Unauthenticated, too: nobody signed, and it is still that account's order.
        const plain = await compose(env, ORDER, "reload");
        await plain.setKey("other");
        await plain.setAuthenticated(false);
        expect((await plain.submit()).stored).toBe(true);
        expect(env.objectStore.get(ORDER).key).toBe("k1");
    });

    test("a new account is the one request whose chosen key is recorded: it becomes the account's", async () => {
        const env = await seededEnv();
        await env.keyStore.put("other", await generateKeyPair(env.subtle));
        const c = await compose(env, DIR, "newAccount");
        await c.setKey("other");
        stubFetch(env, {status: 201, body: '{"status":"valid"}', headers: {Location: "https://ca/acct/2"}});
        expect((await c.submit()).stored).toBe(true);
        expect(env.objectStore.get("https://ca/acct/2")).toMatchObject({parent: DIR, key: "other"});
        // The directory itself, fetched with no signature, has no key.
        const dir = await compose(env, DIR, "reload");
        stubFetch(env, {body: JSON.stringify(env.objectStore.get(DIR).resource)});
        expect((await dir.submit()).stored).toBe(true);
        expect(env.objectStore.get(DIR).key).toBeUndefined();
    });

    test("an error reply is kept to show, and a fresh nonce is signed in ready to go again", async () => {
        const env = await seededEnv();
        const c = await compose(env, ACCT, "newOrder");
        stubFetch(env, {
            status: 400, body: '{"type":"urn:ietf:params:acme:error:malformed"}', headers: {"Replay-Nonce": "next"},
        });
        const outcome = await c.submit();
        expect(outcome).toMatchObject({stored: false, badNonceRetry: false});
        expect(c.lastResult.lastResponse.status).toBe(400);
        expect(c).toMatchObject({nonce: "next", canSubmit: true});
        expect(JSON.parse(c.protectedHeader).nonce).toBe("next");
        expect(poolOf(env)).toEqual(["next"]);
    });

    test("badNonce with automatic nonces is a retry; with manual nonces it is just an error", async () => {
        const reply = {
            status: 400, body: '{"type":"urn:ietf:params:acme:error:badNonce"}', headers: {"Replay-Nonce": "next"},
        };
        const auto = await seededEnv();
        const a = await compose(auto, ACCT, "newOrder");
        stubFetch(auto, reply);
        expect(await a.submit()).toMatchObject({stored: false, badNonceRetry: true});
        expect(a.nonce).toBe("next");

        const manual = await seededEnv();
        const m = await compose(manual, ACCT, "newOrder", {autoNonce: false});
        await m.setNonce("n1");
        stubFetch(manual, reply);
        expect(await m.submit()).toMatchObject({stored: false, badNonceRetry: false});
        expect(m.nonce).toBe("n1");
    });

    test("a success that can't be stored is kept to show, with why", async () => {
        const env = await seededEnv();
        const c = await compose(env, ACCT, "newOrder");
        stubFetch(env, {status: 201, body: "<html>", headers: {Location: "https://ca/order/2"}});
        const outcome = await c.submit();
        expect(outcome.stored).toBe(false);
        expect(c.lastResult.error).toContain("could not be read");
    });

    test("a request that stores nothing (newNonce) shows its reply and refills the pool", async () => {
        const env = await seededEnv();
        const c = await compose(env, DIR, "newNonce", {nonces: []});
        expect(c).toMatchObject({authenticated: false, method: "HEAD"});
        const calls = stubFetch(env, {headers: {"Replay-Nonce": "fresh"}});
        const outcome = await c.submit();
        expect(calls[0].init).toMatchObject({method: "HEAD", headers: {}});
        expect(outcome).toMatchObject({stored: false, result: {ok: true}});
        expect(poolOf(env)).toEqual(["fresh"]);
    });

    test("unauthenticated: a GET has no body, a POST sends the payload raw as JSON", async () => {
        const env = await seededEnv();
        const c = await compose(env, ACCT, "newOrder", {payload: {identifiers: []}});
        await c.setAuthenticated(false);
        const calls = stubFetch(env, {status: 405, body: "{}"});
        await c.submit();
        expect(calls[0].init).toMatchObject({method: "GET", headers: {}});
        expect(calls[0].init.body).toBeUndefined();

        c.setPlainMethod("POST");
        await c.submit();
        expect(calls[1].init).toMatchObject({
            method: "POST", body: c.payload, headers: {"Content-Type": "application/json"},
        });
        // No nonce was spent on either.
        expect(poolOf(env)).toEqual(["n1"]);
    });

    test("the stored reply takes the name it is given (Add Directory)", async () => {
        const env = fakeEnv();
        const blank = new AcmeDirectory({url: DIR, type: "directory", name: "", parent: "", resource: null}, env);
        const c = new Composer({env, request: blank.request("reload")});
        await c.start();
        stubFetch(env, {body: '{"newNonce":"https://ca/new-nonce"}'});
        expect((await c.submit({name: "My CA"})).stored).toBe(true);
        expect(env.objectStore.get(DIR)).toMatchObject({type: "directory", name: "My CA"});
    });

    test("a network failure is thrown, and the composer can be used again", async () => {
        const env = await seededEnv();
        const c = await compose(env, ACCT, "newOrder", {nonces: ["n1", "n2"]});
        await expect(c.submit()).rejects.toThrow("unexpected fetch");
        expect(c.busy).toBe(false);
        // The nonce that went out with it is gone all the same.
        expect(poolOf(env)).toEqual(["n1"]);
    });
});
