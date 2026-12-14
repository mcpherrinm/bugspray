import {test, expect, describe} from "bun:test";
import {parseCertificate, ariCertId} from "./x509.js";
import {pemToDer} from "./encoding.js";
import {PEBBLE_LEAF, OPENSSL_SELF_SIGNED} from "./testEnv.js";

const b64urlOfHex = (/** @type {string} */ hex) => Buffer.from(hex, "hex").toString("base64url");

describe("parseCertificate", () => {
    test("reads what openssl reads from a certificate Pebble issued", () => {
        const cert = parseCertificate(pemToDer(PEBBLE_LEAF));
        expect(cert).toMatchObject({
            serialHex: "6bcc2aec4b667582",
            issuer: "CN=Pebble Intermediate CA 61a2dc",
            subject: "",
            notBefore: "2026-12-14T02:19:13Z",
            notAfter: "2026-12-20T02:19:12Z",
            names: [{type: "dns", value: "fixture.example.test"}, {type: "dns", value: "*.fixture.example.test"}],
        });
        expect(Buffer.from(cert.authorityKeyIdentifier).toString("hex")).toBe("d6a28755f163749bd161b4c5ffd095576287ae84");
    });

    test("names: a multi-part subject, IPv4, IPv6 and email", () => {
        const cert = parseCertificate(pemToDer(OPENSSL_SELF_SIGNED));
        expect(cert).toMatchObject({
            issuer: "C=US, O=Bugspray Test, CN=leaf.example",
            subject: "C=US, O=Bugspray Test, CN=leaf.example",
            notBefore: "2026-12-14T02:18:20Z",
            notAfter: "2027-03-14T02:18:20Z",
            names: [
                {type: "dns", value: "leaf.example"}, {type: "dns", value: "*.leaf.example"},
                {type: "ip", value: "192.0.2.7"}, {type: "ip", value: "2001:db8::1"},
                {type: "email", value: "a@leaf.example"},
            ],
            authorityKeyIdentifier: null,
        });
    });

    test("the serial keeps the leading zero its encoding has", () => {
        expect(parseCertificate(pemToDer(OPENSSL_SELF_SIGNED)).serialHex).toBe("0087654321");
    });

    test("bytes that aren't a certificate are an error, not a guess", () => {
        expect(() => parseCertificate(new Uint8Array([]))).toThrow("truncated");
        expect(() => parseCertificate(new Uint8Array([0x30, 0x82, 0x01]))).toThrow();
        expect(() => parseCertificate(new Uint8Array([0x04, 0x01, 0x00]))).toThrow("not a certificate");
        const der = pemToDer(PEBBLE_LEAF);
        expect(() => parseCertificate(der.subarray(0, der.length - 10))).toThrow("truncated");
        // A CSR is DER too, but not this.
        expect(() => parseCertificate(new Uint8Array([0x30, 0x03, 0x02, 0x01, 0x00]))).toThrow("not a certificate");
    });
});

describe("ariCertId", () => {
    test("is the authority key identifier and the serial, each base64url, joined by a dot", () => {
        const id = ariCertId(parseCertificate(pemToDer(PEBBLE_LEAF)));
        expect(id).toBe(`${b64urlOfHex("d6a28755f163749bd161b4c5ffd095576287ae84")}.${b64urlOfHex("6bcc2aec4b667582")}`);
        expect(id).toBe("1qKHVfFjdJvRYbTF_9CVV2KHroQ.a8wq7EtmdYI");
    });

    test("the serial part is the encoded INTEGER, leading zero included (RFC 9773's own example serial)", () => {
        const cert = parseCertificate(pemToDer(OPENSSL_SELF_SIGNED));
        expect(ariCertId({...cert, authorityKeyIdentifier: new Uint8Array([1, 2, 3])})).toBe("AQID.AIdlQyE");
    });

    test("a certificate with no authority key identifier has none", () => {
        expect(ariCertId(parseCertificate(pemToDer(OPENSSL_SELF_SIGNED)))).toBeNull();
    });
});
