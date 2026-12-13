import {test, expect, describe} from "bun:test";
import {spawnSync} from "node:child_process";
import {mkdtempSync, writeFileSync, rmSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {
    KEY_TYPES, supportedKeyTypes, generateKeyPair, keyTypeOf, jwkThumbprint,
    serializeKeyPair, deserializeKeyPair, importKeyPair, describeKeyPair,
} from "./keys.js";
import {protect, signRaw} from "./jws.js";
import {buildCsrDer, derToPem} from "./csr.js";

const subtle = globalThis.crypto.subtle;

// RSA key generation is slow; one size exercises the RSA code paths.
const SLOW = new Set(["rsa-3072", "rsa-4096"]);
const types = (await supportedKeyTypes(subtle)).filter(t => !SLOW.has(t.id));

/** @param {Uint8Array} bytes @param {number} offset */
function readTLV(bytes, offset) {
    let pos = offset + 1;
    let len = bytes[pos++];
    if (len & 0x80) {
        const n = len & 0x7f;
        len = 0;
        for (let i = 0; i < n; i++) len = len * 256 + bytes[pos++];
    }
    return {tag: bytes[offset], contentStart: pos, end: pos + len};
}

/** DER `SEQUENCE { INTEGER r, INTEGER s }` back to fixed-width r‖s. */
function ecdsaDerToRaw(/** @type {Uint8Array} */ der, /** @type {number} */ width) {
    const seq = readTLV(der, 0);
    const r = readTLV(der, seq.contentStart);
    const s = readTLV(der, r.end);
    const out = new Uint8Array(width * 2);
    const put = (/** @type {Uint8Array} */ v, /** @type {number} */ at) => {
        let i = 0;
        while (i < v.length - 1 && v[i] === 0) i++;
        const t = v.subarray(i);
        out.set(t, at + width - t.length);
    };
    put(der.subarray(r.contentStart, r.end), 0);
    put(der.subarray(s.contentStart, s.end), width);
    return out;
}

describe("key type table", () => {
    test("baseline types are always offered", async () => {
        const ids = (await supportedKeyTypes(subtle)).map(t => t.id);
        for (const id of ["ec-p256", "ec-p384", "ec-p521", "rsa-2048", "rsa-3072", "rsa-4096"]) {
            expect(ids).toContain(id);
        }
    });

    test("ids are unique", () => {
        expect(new Set(KEY_TYPES.map(t => t.id)).size).toBe(KEY_TYPES.length);
    });
});

describe.each(types.map(t => [t.id, t]))("%s", (_id, type) => {
    test("generate, identify, sign a JWS that verifies", async () => {
        const pair = await generateKeyPair(subtle, type.id);
        expect(keyTypeOf(pair.privateKey).id).toBe(type.id);

        const prot = await protect(subtle, pair, null, "nonce", "https://ca/x");
        expect(prot.alg).toBe(type.jwsAlg);
        expect(prot.jwk.kty).toBeDefined();
        expect("d" in prot.jwk || "priv" in prot.jwk).toBe(false);

        const jws = JSON.parse(await signRaw(subtle, pair, JSON.stringify(prot), '{"a":1}'));
        const ok = await subtle.verify(
            type.sign, pair.publicKey, Buffer.from(jws.signature, "base64url"),
            new TextEncoder().encode(`${jws.protected}.${jws.payload}`));
        expect(ok).toBe(true);
    });

    test("survives storage, PEM and JWK round trips", async () => {
        const pair = await generateKeyPair(subtle, type.id);
        const thumb = await jwkThumbprint(subtle, pair.publicKey);

        const stored = JSON.parse(JSON.stringify(await serializeKeyPair(subtle, pair)));
        const restored = await deserializeKeyPair(subtle, stored);
        expect(await jwkThumbprint(subtle, restored.publicKey)).toBe(thumb);

        const info = await describeKeyPair(subtle, pair);
        expect(info.type.id).toBe(type.id);
        expect(info.thumbprint).toBe(thumb);

        const fromPem = await importKeyPair(subtle, info.privatePem);
        expect(await jwkThumbprint(subtle, fromPem.publicKey)).toBe(thumb);
        const fromJwk = await importKeyPair(subtle, JSON.stringify(info.privateJwk));
        expect(await jwkThumbprint(subtle, fromJwk.publicKey)).toBe(thumb);

        // A key restored from PEM signs things the original public key accepts.
        const data = new TextEncoder().encode("hello");
        const sig = await subtle.sign(type.sign, fromPem.privateKey, data);
        expect(await subtle.verify(type.sign, pair.publicKey, sig, data)).toBe(true);
    });

    test("signs a CSR that verifies under its own public key", async () => {
        const pair = await generateKeyPair(subtle, type.id);
        const der = await buildCsrDer(subtle, pair, [{type: "dns", value: "k.example"}]);
        const outer = readTLV(der, 0);
        const cri = readTLV(der, outer.contentStart);
        const sigAlg = readTLV(der, cri.end);
        const bits = readTLV(der, sigAlg.end);
        expect(bits.tag).toBe(0x03);
        let sig = der.subarray(bits.contentStart + 1, bits.end);
        if (type.ecdsa) {
            const width = {"P-256": 32, "P-384": 48, "P-521": 66}[type.generate.namedCurve];
            sig = ecdsaDerToRaw(sig, width);
        }
        const ok = await subtle.verify(
            type.sign, pair.publicKey, sig, der.subarray(outer.contentStart, cri.end));
        expect(ok).toBe(true);
    });
});

describe("importKeyPair errors", () => {
    test("rejects a public-only JWK", async () => {
        const pair = await generateKeyPair(subtle, "ec-p256");
        const info = await describeKeyPair(subtle, pair);
        await expect(importKeyPair(subtle, JSON.stringify(info.publicJwk))).rejects.toThrow(/public key/);
    });

    test("explains non-PKCS#8 PEM and garbage", async () => {
        await expect(importKeyPair(subtle,
            "-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----")).rejects.toThrow(/PKCS#8/);
        await expect(importKeyPair(subtle, "hello")).rejects.toThrow(/private JWK or a PEM/);
        await expect(importKeyPair(subtle, "")).rejects.toThrow(/nothing to import/);
    });
});

// Independent cross-check with the system openssl, for the key types it knows.
const opensslAvailable = (() => {
    try {
        return spawnSync("openssl", ["version"]).status === 0;
    } catch {
        return false;
    }
})();

describe.skipIf(!opensslAvailable)("openssl verifies non-default CSRs", () => {
    test.each(["ec-p384", "ec-p521", "rsa-2048"])("%s", async (id) => {
        const pair = await generateKeyPair(subtle, id);
        const der = await buildCsrDer(subtle, pair, [{type: "dns", value: "openssl.example.com"}]);
        const dir = mkdtempSync(join(tmpdir(), "bugspray-keys-"));
        const csrPath = join(dir, "req.pem");
        try {
            writeFileSync(csrPath, derToPem(der, "CERTIFICATE REQUEST"));
            const res = spawnSync(
                "openssl", ["req", "-in", csrPath, "-noout", "-verify", "-text"], {encoding: "utf8"});
            const combined = `${res.stdout || ""}${res.stderr || ""}`;
            expect(combined).toMatch(/verify OK/i);
            expect(combined).toContain("openssl.example.com");
        } finally {
            rmSync(dir, {recursive: true, force: true});
        }
    });
});
