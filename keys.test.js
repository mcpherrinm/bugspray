import {test, expect, describe} from "bun:test";
import {
    KEY_TYPES, supportedKeyTypes, generateKeyPair, keyTypeOf, jwkThumbprint,
    serializeKeyPair, deserializeKeyPair, importKeyPair, describeKeyPair,
} from "./keys.js";
import {protect, sign} from "./jws.js";

const subtle = globalThis.crypto.subtle;

// RSA key generation is slow; one size exercises the RSA code paths.
const SLOW = new Set(["rsa-3072", "rsa-4096"]);
const types = (await supportedKeyTypes(subtle)).filter(t => !SLOW.has(t.id));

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

        const jws = JSON.parse(await sign(subtle, pair, JSON.stringify(prot), '{"a":1}'));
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
