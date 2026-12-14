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

import {test, expect, describe, beforeAll, afterAll} from "bun:test";
import {mkdtempSync, rmSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {buildNodeEnv} from "./nodeEnv.js";
import {AcmeDirectory, NoncePool, fromStored, sendRequest} from "./acme.js";
import {generateKeyPair} from "./keys.js";

// Pebble uses a self-signed cert; trust it for the duration of these tests.
process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";

const PEBBLE_URL = process.env.PEBBLE_DIRECTORY_URL || "https://localhost:14000/dir";

const reachable = await fetch(PEBBLE_URL, {signal: AbortSignal.timeout(2000)}).then((r) => r.ok, () => false);
if (!reachable) {
    console.log(`(skipping pebble integration tests — ${PEBBLE_URL} unreachable)`);
}

describe.skipIf(!reachable)("ACME flow against pebble", () => {
    /** @type {string} */ let tmpDir;
    /** @type {import("./browserEnv.js").Env} */ let env;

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
        const accountUrl = acctResult.targetUrl;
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
    }, 30000);
});
