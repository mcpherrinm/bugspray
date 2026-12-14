// Integration test against a local Pebble instance (https://github.com/letsencrypt/pebble).
//
// Start pebble first, e.g.:
//   docker run --rm -p 14000:14000 -p 15000:15000 ghcr.io/letsencrypt/pebble:latest \
//     pebble -dnsserver host.docker.internal:8053
// Then `bun test acme.integration.test.js` (or just `bun test`).
//
// If pebble isn't reachable the suite skips itself. Override the directory URL
// with PEBBLE_DIRECTORY_URL=... if you run pebble somewhere other than the
// default https://localhost:14000/dir.
//
// Issuing a certificate needs validation to succeed for a made-up name. Start
// pebble with PEBBLE_VA_ALWAYS_VALID=1 (and PEBBLE_VA_NOSLEEP=1 so it doesn't
// dawdle) and set PEBBLE_ALWAYS_VALID=1 here to run those tests too; CI does.

import {test, expect, describe, beforeAll, afterAll} from "bun:test";
import {mkdtempSync, rmSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {buildNodeEnv} from "./nodeEnv.js";
import {AcmeDirectory, NoncePool, fromStored, sendRequest, rekeyAccount} from "./acme.js";
import {generateKeyPair} from "./keys.js";
import {generateKeyAndCsr} from "./csr.js";

// Pebble uses a self-signed cert; trust it for the duration of these tests.
process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";

const PEBBLE_URL = process.env.PEBBLE_DIRECTORY_URL || "https://localhost:14000/dir";
const ALWAYS_VALID = process.env.PEBBLE_ALWAYS_VALID === "1";

const reachable = await fetch(PEBBLE_URL, {signal: AbortSignal.timeout(2000)}).then((r) => r.ok, () => false);
if (!reachable) {
    console.log(`(skipping pebble integration tests — ${PEBBLE_URL} unreachable)`);
}

describe.skipIf(!reachable)("ACME flow against pebble", () => {
    /** @type {string} */ let tmpDir;
    /** @type {import("./browserEnv.js").Env} */ let env;
    /** Set by the first test, which the rest build on. */
    /** @type {string} */ let accountUrl;

    beforeAll(() => {
        tmpDir = mkdtempSync(join(tmpdir(), "bugspray-itest-"));
        env = buildNodeEnv({statePath: join(tmpDir, "state.json")});
    });

    afterAll(() => {
        rmSync(tmpDir, {recursive: true, force: true});
    });

    /**
     * Run a method on a stored object, the way the CLI does. Pebble rejects a
     * share of valid nonces on purpose, so retry on badNonce like a real
     * client: the rejection carries a fresh nonce.
     * @param {string} url
     * @param {string} method
     * @param {any} [payload]
     * @param {string} [key] - sign with this key rather than the object's own
     */
    async function call(url, method, payload, key) {
        const request = fromStored(env.objectStore.get(url), env).request(method);
        if (key) request.key = key;
        for (let attempt = 0; ; attempt++) {
            const result = await sendRequest(env, request, payload);
            const badNonce = !result.ok && result.lastResponse.body.includes("badNonce");
            if (!badNonce || attempt === 5) return result;
        }
    }

    test("directory → nonce → newAccount → newOrder → reload authz", async () => {
        // 1. Add the directory with a plain GET, as Add Directory and `cli.js directory` do.
        const blank = new AcmeDirectory({url: PEBBLE_URL, type: 'directory', name: '', parent: '', resource: null}, env);
        expect((await sendRequest(env, blank.request('reload'))).ok).toBe(true);
        const directory = env.objectStore.get(PEBBLE_URL).resource;
        for (const method of ['newNonce', 'newAccount', 'newOrder']) expect(directory[method]).toBeString();

        // 2. newNonce fills the pool.
        expect((await call(PEBBLE_URL, 'newNonce')).ok).toBe(true);
        expect(new NoncePool(env, PEBBLE_URL).entries.length).toBeGreaterThan(0);

        // 3. newAccount, signed by a key the server hasn't seen.
        await env.keyStore.put('test-key', await generateKeyPair(env.subtle));
        const acctResult = await call(PEBBLE_URL, 'newAccount',
            {termsOfServiceAgreed: true, contact: ['mailto:test@example.com']}, 'test-key');
        expect(acctResult.ok).toBe(true);
        accountUrl = acctResult.targetUrl;
        expect(env.objectStore.get(accountUrl)).toMatchObject({
            type: 'account', parent: PEBBLE_URL, key: 'test-key', resource: {status: 'valid'},
        });

        // 4. newOrder for an arbitrary identifier; pebble accepts anything.
        const domain = `example-${Date.now()}.test`;
        const orderResult = await call(accountUrl, 'newOrder', {identifiers: [{type: 'dns', value: domain}]});
        expect(orderResult.ok).toBe(true);
        const orderUrl = orderResult.targetUrl;
        const order = env.objectStore.get(orderUrl);
        expect(order).toMatchObject({type: 'order', parent: accountUrl});
        expect(['pending', 'ready']).toContain(order.resource.status);
        expect(order.resource.authorizations).toHaveLength(1);

        // The order's authorization is in the tree already, waiting to be fetched.
        const [authzUrl] = order.resource.authorizations;
        expect(env.objectStore.get(authzUrl)).toMatchObject({type: 'authorization', parent: orderUrl, resource: null});

        // 5. Reload the authorization (POST-as-GET) to fetch its challenges.
        expect((await call(authzUrl, 'reload')).ok).toBe(true);
        const authz = env.objectStore.get(authzUrl);
        expect(authz.resource).toMatchObject({identifier: {type: 'dns', value: domain}, status: 'pending'});
        expect(authz.resource.challenges.length).toBeGreaterThan(0);
        for (const ch of authz.resource.challenges) {
            expect(env.objectStore.get(ch.url)).toMatchObject({type: 'challenge', parent: authzUrl, key: 'test-key'});
        }

        // 6. A challenge reloads on its own, signed by the same account. Pebble
        // offers its challenges in no fixed order and not every type has a
        // token, so ask for one by type.
        const challengeUrl = authz.resource.challenges.find((ch) => ch.type === 'http-01').url;
        expect((await call(challengeUrl, 'reload')).ok).toBe(true);
        const challenge = env.objectStore.get(challengeUrl).resource;
        expect(challenge).toMatchObject({type: 'http-01', status: 'pending'});
        expect(challenge.token).toBeString();

        // 7. The authorization can be given up.
        expect((await call(authzUrl, 'deactivate')).ok).toBe(true);
        expect(env.objectStore.get(authzUrl).resource.status).toBe('deactivated');
    }, 30000);

    /**
     * Reload `url` until its status is one of `wanted`.
     * @param {string} url
     * @param {string[]} wanted
     */
    async function waitFor(url, wanted) {
        for (let attempt = 0; attempt < 50; attempt++) {
            const result = await call(url, 'reload');
            expect(result.ok).toBe(true);
            if (wanted.includes(result.resource.status)) return result.resource;
            await Bun.sleep(100);
        }
        throw new Error(`${url} never became ${wanted.join(' or ')}`);
    }

    test("an account changes its contacts", async () => {
        const request = fromStored(env.objectStore.get(accountUrl), env).request('update');
        expect(request.payload).toEqual({contact: ['mailto:test@example.com']});
        expect((await call(accountUrl, 'update', {contact: ['mailto:changed@example.com']})).ok).toBe(true);
        expect(env.objectStore.get(accountUrl)).toMatchObject({
            type: 'account', parent: PEBBLE_URL, key: 'test-key', resource: {contact: ['mailto:changed@example.com']},
        });
    }, 30000);

    test.skipIf(!ALWAYS_VALID)("respond → finalize → certificate → revokeCert", async () => {
        const identifiers = [{type: 'dns', value: `issue-${Date.now()}.test`}];
        const orderUrl = (await call(accountUrl, 'newOrder', {identifiers})).targetUrl;
        const [authzUrl] = env.objectStore.get(orderUrl).resource.authorizations;
        const authz = (await call(authzUrl, 'reload')).resource;

        expect((await call(authz.challenges.find((ch) => ch.type === 'http-01').url, 'respond')).ok).toBe(true);
        await waitFor(authzUrl, ['valid']);
        await waitFor(orderUrl, ['ready']);

        const {base64url} = await generateKeyAndCsr(env.subtle, identifiers);
        // Pebble's finalize reply has no Location: it is still this order.
        expect((await call(orderUrl, 'finalize', {csr: base64url})).targetUrl).toBe(orderUrl);
        expect(env.objectStore.get(env.objectStore.get(orderUrl).resource.finalize)).toBeUndefined();
        const order = await waitFor(orderUrl, ['valid']);

        // The certificate was filed under the order as a stub; fetch it.
        expect(env.objectStore.get(order.certificate)).toMatchObject({type: 'certificate', parent: orderUrl});
        expect((await call(order.certificate, 'reload')).ok).toBe(true);
        const cert = /** @type {import("./acme.js").AcmeCertificate} */ (fromStored(env.objectStore.get(order.certificate), env));
        expect(cert.resource.chain.length).toBeGreaterThan(0);
        expect(cert.methodEnabled('revokeCert')).toBe(true);

        // Its renewal information was filed under it, at a URL the server recognises.
        const [renewalInfo] = cert.children().filter((ch) => ch.type === 'renewalInfo');
        expect(env.objectStore.get(renewalInfo.url)).toMatchObject({type: 'renewalInfo', parent: order.certificate, resource: null});
        expect((await call(renewalInfo.url, 'reload')).ok).toBe(true);
        expect(env.objectStore.get(renewalInfo.url).resource.suggestedWindow.start).toBeString();

        // And a new order can say it replaces this certificate.
        const replacement = await call(accountUrl, 'newOrder', {identifiers, replaces: cert.ariCertId});
        expect(replacement.ok).toBe(true);
        expect(replacement.resource.replaces).toBe(cert.ariCertId);

        // Revoke it as the account, and again to see the server noticed.
        expect((await call(order.certificate, 'revokeCert')).ok).toBe(true);
        const again = await call(order.certificate, 'revokeCert');
        expect(again.ok).toBe(false);
        expect(again.lastResponse.body).toContain('alreadyRevoked');
    }, 60000);

    test.skipIf(!ALWAYS_VALID)("a later order reuses a valid authorization, which stays where it was first filed", async () => {
        const identifiers = [{type: 'dns', value: `reuse-${Date.now()}.test`}];
        const firstOrder = (await call(accountUrl, 'newOrder', {identifiers})).targetUrl;
        const [authzUrl] = env.objectStore.get(firstOrder).resource.authorizations;
        const authz = (await call(authzUrl, 'reload')).resource;
        const challengeUrl = authz.challenges.find((ch) => ch.type === 'http-01').url;
        expect((await call(challengeUrl, 'respond')).ok).toBe(true);
        await waitFor(authzUrl, ['valid']);

        // Pebble reuses a valid authorization for only a share of new orders
        // (PEBBLE_AUTHZREUSE, half by default), so ask until it does.
        let reusing;
        for (let attempt = 0; attempt < 30 && !reusing; attempt++) {
            const result = await call(accountUrl, 'newOrder', {identifiers});
            expect(result.ok).toBe(true);
            // Every order is a new one, and each names its authorization.
            expect(result.targetUrl).not.toBe(firstOrder);
            const [named] = result.resource.authorizations;
            expect(env.objectStore.get(named)).toMatchObject({type: 'authorization'});
            if (named === authzUrl) reusing = result;
        }
        expect(reusing).toBeDefined();

        // Nothing to do for the new order: its authorization was already valid.
        expect(reusing.resource.status).toBe('ready');
        // The authorization and its challenges are the ones we had, under the first order.
        expect(env.objectStore.get(authzUrl)).toMatchObject({parent: firstOrder, resource: {status: 'valid'}});
        expect(env.objectStore.get(challengeUrl)).toMatchObject({parent: authzUrl, resource: {status: 'valid'}});
        expect(fromStored(env.objectStore.get(reusing.targetUrl), env).children().map((ch) => ch.url)).toEqual([authzUrl]);
        // And it still reloads from there.
        expect((await call(authzUrl, 'reload')).ok).toBe(true);
        expect(env.objectStore.get(authzUrl).parent).toBe(firstOrder);
        expect(env.objectStore.get(challengeUrl)).toMatchObject({parent: authzUrl, resource: {status: 'valid'}});
    }, 60000);

    test("the account's orders list names an order just placed", async () => {
        const account = fromStored(env.objectStore.get(accountUrl), env);
        const [list] = account.children().filter((ch) => ch.type === 'orders');
        expect(env.objectStore.get(list.url)).toMatchObject({type: 'orders', parent: accountUrl, resource: null});

        const placed = await call(accountUrl, 'newOrder', {identifiers: [{type: 'dns', value: `listed-${Date.now()}.test`}]});
        // Pebble gives the list a few orders at a time, each page linking to the
        // next, which is filed under the page that named it.
        const listed = [];
        let parent = accountUrl;
        for (let page = list.url; page; ) {
            expect(env.objectStore.get(page)).toMatchObject({type: 'orders', parent});
            expect((await call(page, 'reload')).ok).toBe(true);
            listed.push(...env.objectStore.get(page).resource.orders);
            parent = page;
            page = fromStored(env.objectStore.get(page), env).children().find((ch) => ch.type === 'orders')?.url;
        }
        expect(listed).toContain(placed.targetUrl);
        // It was already filed under the account, and still is.
        expect(env.objectStore.get(placed.targetUrl).parent).toBe(accountUrl);
    }, 30000);

    test("an account changes its key, and the old key stops working", async () => {
        await env.keyStore.put('second-key', await generateKeyPair(env.subtle, 'ec-p384'));
        const account = /** @type {import("./acme.js").AcmeAccount} */ (fromStored(env.objectStore.get(accountUrl), env));
        expect((await call(accountUrl, 'keyChange', await account.keyChangePayload('second-key'))).ok).toBe(true);

        // We haven't recorded the change yet, so this is signed with the old key.
        const stale = await call(accountUrl, 'reload');
        expect(stale.ok).toBe(false);

        rekeyAccount(env, accountUrl, 'second-key');
        expect((await call(accountUrl, 'reload')).ok).toBe(true);
        expect(env.objectStore.get(accountUrl)).toMatchObject({key: 'second-key', resource: {status: 'valid'}});
    }, 30000);

    test("an account deactivates itself, and can do nothing afterwards", async () => {
        expect((await call(accountUrl, 'deactivate')).ok).toBe(true);
        expect(env.objectStore.get(accountUrl).resource.status).toBe('deactivated');
        expect((await call(accountUrl, 'newOrder', {identifiers: [{type: 'dns', value: 'late.test'}]})).ok).toBe(false);
    }, 30000);
});
