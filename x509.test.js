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

/** A DER element. @param {number} tag @param {...(Uint8Array | number[] | string)} parts */
function der(tag, ...parts) {
    const content = Buffer.concat(parts.map((part) => typeof part === "string" ? Buffer.from(part) : Buffer.from(part)));
    const length = content.length < 0x80 ? [content.length] : [0x82, content.length >> 8, content.length & 0xff];
    return new Uint8Array([tag, ...length, ...content]);
}
const seq = (...parts) => der(0x30, ...parts);
const name = (cn) => seq(der(0x31, seq(der(0x06, [0x55, 0x04, 0x03]), der(0x0c, cn))));
const extension = (oid, value) => seq(der(0x06, oid), der(0x04, value));
const AKI = extension([0x55, 0x1d, 0x23], seq(der(0x80, [0xaa, 0xbb])));
const SAN = extension([0x55, 0x1d, 0x11], seq(der(0x82, "a.example")));

/**
 * A certificate's worth of structure (no real key or signature: nothing here checks them).
 * @param {{version?: Uint8Array | null, issuer?: Uint8Array, validity?: Uint8Array, subject?: Uint8Array, extensions?: Uint8Array[] | null}} [parts]
 */
function certificate({
    version = der(0xa0, der(0x02, [2])), issuer = name("issuer"), subject = name("subject"),
    validity = seq(der(0x17, "260102030405Z"), der(0x18, "20500102030405Z")), extensions = [SAN, AKI],
} = {}) {
    return seq(seq(
        ...(version ? [version] : []), der(0x02, [0x01, 0x02]), seq(), issuer, validity, subject, seq(),
        ...(extensions ? [der(0xa3, seq(...extensions))] : []),
    ), seq(), der(0x03, [0]));
}

describe("a certificate with something odd in it is still read", () => {
    const whole = {
        serialHex: "0102", issuer: "CN=issuer", subject: "CN=subject",
        notBefore: "2026-01-02T03:04:05Z", notAfter: "2050-01-02T03:04:05Z",
        names: [{type: "dns", value: "a.example"}], authorityKeyIdentifier: new Uint8Array([0xaa, 0xbb]),
    };

    test("the test's own certificate reads in full, GeneralizedTime included", () => {
        expect(parseCertificate(certificate())).toMatchObject(whole);
        expect(ariCertId(parseCertificate(certificate()))).toBe("qrs.AQI");
    });

    test("version 1: no version field and no extensions", () => {
        expect(parseCertificate(certificate({version: null, extensions: null})))
            .toMatchObject({...whole, names: [], authorityKeyIdentifier: null});
    });

    test("a time not written as RFC 5280 says is shown as written", () => {
        const validity = seq(der(0x17, "2601020304Z"), der(0x18, "20500102030405.5+0100"));
        expect(parseCertificate(certificate({validity})))
            .toMatchObject({...whole, notBefore: "2601020304Z", notAfter: "20500102030405.5+0100"});
        expect(parseCertificate(certificate({validity: seq(der(0x0c, "soon"))})))
            .toMatchObject({...whole, notBefore: "soon", notAfter: ""});
    });

    test("a name that isn't built as a Name is shown in hex", () => {
        const cert = parseCertificate(certificate({subject: seq(der(0x31, seq(der(0x06, [0x55, 0x04, 0x03])))), issuer: seq([0x31, 0x05])}));
        expect(cert).toMatchObject({...whole, subject: "310730050603550403", issuer: "3105"});
    });

    test("a Merkle Tree Certificate's issuer is its CA's trust anchor ID", () => {
        // id-rdna-trustAnchorID (1.3.6.1.5.5.7.25.3) = RELATIVE-OID 32473.1
        const issuer = seq(der(0x31, seq(der(0x06, [0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x19, 0x03]), der(0x0d, [0x81, 0xfd, 0x59, 0x01]))));
        expect(parseCertificate(certificate({issuer}))).toMatchObject({...whole, issuer: "trustAnchorID=32473.1"});
    });

    test("an extension that can't be read doesn't hide the ones that can", () => {
        const badSan = extension([0x55, 0x1d, 0x11], [0x30, 0x7f]);
        const badAki = extension([0x55, 0x1d, 0x23], [0x04]);
        expect(parseCertificate(certificate({extensions: [badSan, seq(), AKI]}))).toMatchObject({...whole, names: []});
        expect(parseCertificate(certificate({extensions: [badAki, SAN]}))).toMatchObject({...whole, authorityKeyIdentifier: null});
        // Nor does an extensions field that isn't a list at all.
        const tbsWithJunk = parseCertificate(seq(seq(der(0x02, [7]), seq(), name("i"), seq(), name("s"), seq(), der(0xa3, [0xff])), seq()));
        expect(tbsWithJunk).toMatchObject({serialHex: "07", issuer: "CN=i", subject: "CN=s", notBefore: "", names: []});
    });

    test("what makes it a certificate at all is still required", () => {
        expect(() => parseCertificate(seq(seq(der(0x04, [1]))))).toThrow("expected a serial number");
        expect(() => parseCertificate(seq(seq(der(0x02, [1]), seq(), der(0x04, [1]))))).toThrow("expected an issuer");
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
