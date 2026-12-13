import {test, expect, describe} from "bun:test";
import {spawnSync} from "node:child_process";
import {mkdtempSync, writeFileSync, rmSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {generateKeyAndCsr, buildCsrDer, ipToBytes} from "./csr.js";
import {supportedKeyTypes, generateKeyPair} from "./keys.js";
import {b64url, toPem} from "./encoding.js";

const subtle = globalThis.crypto.subtle;

// RSA key generation is slow; one size exercises the RSA code paths.
const SLOW = new Set(["rsa-3072", "rsa-4096"]);
const types = (await supportedKeyTypes(subtle)).filter(t => !SLOW.has(t.id));

// A minimal DER reader, just enough to pull a CSR apart for verification.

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

/**
 * Whether a CSR's signature verifies over its own request info.
 * @param {Uint8Array<ArrayBuffer>} der
 * @param {CryptoKey} publicKey
 * @param {import("./keys.js").KeyType} type
 */
async function csrVerifies(der, publicKey, type) {
    const outer = readTLV(der, 0);
    const cri = readTLV(der, outer.contentStart);
    const sigAlg = readTLV(der, cri.end);
    const bits = readTLV(der, sigAlg.end);
    expect(bits.tag).toBe(0x03); // BIT STRING, after one unused-bits octet
    let sig = der.subarray(bits.contentStart + 1, bits.end);
    if (type.ecdsa) {
        sig = ecdsaDerToRaw(sig, {"P-256": 32, "P-384": 48, "P-521": 66}[type.generate.namedCurve]);
    }
    return subtle.verify(type.sign, publicKey, sig, der.subarray(outer.contentStart, cri.end));
}

/** True if `needle` appears as a contiguous run inside `hay`. */
function contains(/** @type {Uint8Array} */ hay, /** @type {Uint8Array} */ needle) {
    return Buffer.from(hay).includes(Buffer.from(needle));
}

describe("CSR signatures", () => {
    test.each(types.map(t => [t.id, t]))("%s: verifies under its own public key", async (_id, type) => {
        const pair = await generateKeyPair(subtle, type.id);
        const der = await buildCsrDer(subtle, pair, [{type: "dns", value: "k.example"}]);
        expect(await csrVerifies(der, pair.publicKey, type)).toBe(true);
    });

    test("a CSR with no identifiers is still well-formed and signed", async () => {
        const pair = await generateKeyPair(subtle, "ec-p256");
        const der = await buildCsrDer(subtle, pair, []);
        expect(await csrVerifies(der, pair.publicKey, types.find(t => t.id === "ec-p256"))).toBe(true);
    });
});

describe("generateKeyAndCsr", () => {
    test("returns the same CSR as DER, base64url and PEM, with the key as PKCS#8 PEM", async () => {
        const {der, base64url, pem, privateKeyPem} = await generateKeyAndCsr(subtle, [
            {type: "dns", value: "example.com"},
        ]);
        expect(new Uint8Array(Buffer.from(base64url, "base64url"))).toEqual(der);
        expect(base64url).toBe(b64url(der));
        expect(pem).toBe(toPem(der, "CERTIFICATE REQUEST"));
        expect(privateKeyPem.startsWith("-----BEGIN PRIVATE KEY-----\n")).toBe(true);
    });

    test("puts dns and ip identifiers in the SAN as dNSName and iPAddress", async () => {
        const {der} = await generateKeyAndCsr(subtle, [
            {type: "dns", value: "san.example.com"},
            {type: "ip", value: "192.0.2.7"},
        ]);
        expect(contains(der, new TextEncoder().encode("san.example.com"))).toBe(true);
        expect(contains(der, Uint8Array.of(0x87, 0x04, 192, 0, 2, 7))).toBe(true); // [7] OCTET STRING, 4 bytes
    });

    test("rejects identifier types a CSR can't express", async () => {
        await expect(
            generateKeyAndCsr(subtle, [{type: "email", value: "a@b.com"}]),
        ).rejects.toThrow(/unsupported identifier type/);
    });
});

describe("ipToBytes", () => {
    test("IPv4", () => {
        expect(Array.from(ipToBytes("192.0.2.7"))).toEqual([192, 0, 2, 7]);
        expect(Array.from(ipToBytes("255.255.255.255"))).toEqual([255, 255, 255, 255]);
    });

    test("IPv6 full and compressed forms", () => {
        const expected = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        expect(Array.from(ipToBytes("2001:db8::1"))).toEqual(expected);
        expect(Array.from(ipToBytes("2001:0db8:0000:0000:0000:0000:0000:0001"))).toEqual(expected);
        expect(Array.from(ipToBytes("::1"))).toEqual([...new Array(15).fill(0), 1]);
    });

    test("rejects malformed addresses", () => {
        expect(() => ipToBytes("1.2.3")).toThrow();
        expect(() => ipToBytes("256.0.0.1")).toThrow();
        expect(() => ipToBytes("1.2.3.x")).toThrow();
        expect(() => ipToBytes("2001:db8::1::2")).toThrow(); // two "::"
        expect(() => ipToBytes("12345::1")).toThrow(); // group too long
    });
});

describe("encoding", () => {
    test("b64url is unpadded and url-safe", () => {
        // 0xfb 0xff -> base64 "+/8=" -> base64url "-_8"
        expect(b64url(Uint8Array.of(0xfb, 0xff))).toBe("-_8");
    });

    test("toPem wraps the base64 at 64 columns between its markers", () => {
        const lines = toPem(new Uint8Array(100).fill(0x41), "TEST").trimEnd().split("\n");
        expect(lines[0]).toBe("-----BEGIN TEST-----");
        expect(lines.at(-1)).toBe("-----END TEST-----");
        expect(lines.slice(1, -1).map(l => l.length)).toEqual([64, 64, 8]);
    });
});

// Independent cross-check: ask the system openssl to verify our CSRs, for the
// key types it is sure to know. Skipped when openssl isn't installed.
const opensslAvailable = spawnSync("openssl", ["version"]).status === 0;
if (!opensslAvailable) console.log("(skipping openssl CSR cross-check — openssl not found)");

describe.skipIf(!opensslAvailable)("openssl accepts our CSRs", () => {
    test.each(["ec-p256", "ec-p384", "ec-p521", "rsa-2048"])("%s", async (id) => {
        const {pem} = await generateKeyAndCsr(subtle, [
            {type: "dns", value: "openssl.example.com"},
            {type: "ip", value: "192.0.2.9"},
        ], id);
        const dir = mkdtempSync(join(tmpdir(), "bugspray-csr-"));
        const csrPath = join(dir, "req.pem");
        try {
            writeFileSync(csrPath, pem);
            const res = spawnSync(
                "openssl", ["req", "-in", csrPath, "-noout", "-verify", "-text"], {encoding: "utf8"});
            const combined = `${res.stdout || ""}${res.stderr || ""}`;
            expect(combined).toMatch(/verify OK/i);
            expect(combined).toContain("openssl.example.com");
            expect(combined).toContain("192.0.2.9");
        } finally {
            rmSync(dir, {recursive: true, force: true});
        }
    });
});
