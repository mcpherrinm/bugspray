// Reading X.509 certificates: just enough to show what a certificate is for
// and to name it to the server (RFC 9773 renewal information).
//
// csr.js writes DER; this is the reader. It checks no signatures and trusts
// nothing: it only reports what the bytes say, and throws on bytes that aren't
// a certificate. A certificate with one odd field is still a certificate: a
// name, time or extension it can't decode is shown raw or left out, so the
// serial and key identifier that name the certificate to the server survive.

import {b64url} from "./encoding.js";

/**
 * One DER element: its tag and the bytes of its content.
 * @typedef {Object} Der
 * @property {number} tag
 * @property {Uint8Array} content
 * @property {number} end - offset just past this element in the buffer it was read from
 */

/**
 * Read the element at `offset`.
 * @param {Uint8Array} bytes
 * @param {number} [offset]
 * @returns {Der}
 */
function readDer(bytes, offset = 0) {
    if (offset + 2 > bytes.length) throw new Error('truncated DER');
    const tag = bytes[offset];
    if ((tag & 0x1f) === 0x1f) throw new Error('multi-byte DER tags are not supported');
    let length = bytes[offset + 1];
    let start = offset + 2;
    if (length & 0x80) {
        const count = length & 0x7f;
        if (count === 0 || count > 4 || start + count > bytes.length) throw new Error('bad DER length');
        length = 0;
        for (let i = 0; i < count; i++) length = length * 256 + bytes[start + i];
        start += count;
    }
    const end = start + length;
    if (end > bytes.length) throw new Error('truncated DER');
    return {tag, content: bytes.subarray(start, end), end};
}

/** The elements inside a constructed element (SEQUENCE, SET, [n] EXPLICIT). @param {Der} parent @returns {Der[]} */
function childrenOf(parent) {
    /** @type {Der[]} */
    const out = [];
    for (let offset = 0; offset < parent.content.length;) {
        const child = readDer(parent.content, offset);
        out.push(child);
        offset = child.end;
    }
    return out;
}

/** What `read` returns, or `otherwise` if it throws. @template T @param {() => T} read @param {T} otherwise @returns {T} */
function softly(read, otherwise) {
    try {
        return read();
    } catch {
        return otherwise;
    }
}

/** @param {Der} der @param {number} tag @param {string} what */
function expectTag(der, tag, what) {
    if (!der || der.tag !== tag) throw new Error(`not a certificate: expected ${what}`);
    return der;
}

/**
 * Dotted-decimal form of an OBJECT IDENTIFIER's content, or of a RELATIVE-OID's,
 * whose first byte isn't two arcs packed into one.
 * @param {Uint8Array} content
 * @param {boolean} [relative]
 */
function decodeOid(content, relative = false) {
    /** @type {number[]} */
    const parts = [];
    let value = 0;
    for (const b of content) {
        value = value * 128 + (b & 0x7f);
        if (b & 0x80) continue;
        if (parts.length === 0 && !relative) {
            const first = Math.min(Math.floor(value / 40), 2);
            parts.push(first, value - 40 * first);
        } else {
            parts.push(value);
        }
        value = 0;
    }
    return parts.join('.');
}

/** @param {Uint8Array} bytes */
function hex(bytes) {
    return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

/** The text of a string type (UTF8String, PrintableString, IA5String, BMPString, …). @param {Der} der */
function decodeString(der) {
    return new TextDecoder(der.tag === 0x1e ? 'utf-16be' : 'utf-8').decode(der.content);
}

/**
 * UTCTime or GeneralizedTime, as an ISO 8601 string. One written some other
 * way than RFC 5280 allows (no seconds, a fraction, an offset) is given as it
 * is written; a missing one is ''.
 * @param {Der | undefined} der
 */
function decodeTime(der) {
    if (!der) return '';
    const text = new TextDecoder().decode(der.content);
    const m = der.tag === 0x17
        ? text.match(/^(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)Z$/)
        : der.tag === 0x18 ? text.match(/^(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)Z$/) : null;
    if (!m) return text;
    // RFC 5280 §4.1.2.5.1: two-digit years below 50 are 20YY.
    const year = der.tag === 0x17 ? (Number(m[1]) < 50 ? 2000 : 1900) + Number(m[1]) : Number(m[1]);
    return `${year}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6]}Z`;
}

/** Short names for the attribute types that turn up in subjects and issuers. */
const ATTRIBUTE_NAMES = {
    '2.5.4.3': 'CN', '2.5.4.5': 'serialNumber', '2.5.4.6': 'C', '2.5.4.7': 'L', '2.5.4.8': 'ST',
    '2.5.4.10': 'O', '2.5.4.11': 'OU', '0.9.2342.19200300.100.1.25': 'DC', '1.2.840.113549.1.9.1': 'emailAddress',
    // Merkle Tree Certificates: the issuer is the CA's trust anchor ID, a RELATIVE-OID.
    '1.3.6.1.5.5.7.25.3': 'trustAnchorID',
};

/**
 * An attribute's value as text: a string as it reads, an OBJECT IDENTIFIER or
 * RELATIVE-OID (a trust anchor ID) in dotted decimal.
 * @param {Der} der
 */
function decodeAttributeValue(der) {
    if (der.tag === 0x06 || der.tag === 0x0d) return decodeOid(der.content, der.tag === 0x0d);
    return decodeString(der);
}

/**
 * A Name as "C=US, O=Example, CN=example.com"; '' for an empty one, and its
 * bytes in hex for one that isn't put together as a Name should be.
 * @param {Der} name
 */
function decodeName(name) {
    try {
        return childrenOf(name).flatMap((rdn) => childrenOf(rdn).map((attribute) => {
            const [type, value] = childrenOf(attribute);
            const oid = decodeOid(type.content);
            return `${ATTRIBUTE_NAMES[oid] || oid}=${decodeAttributeValue(value)}`;
        })).join(', ');
    } catch {
        return hex(name.content);
    }
}

/** @param {Uint8Array} bytes */
function decodeIp(bytes) {
    if (bytes.length === 4) return bytes.join('.');
    if (bytes.length !== 16) return hex(bytes);
    /** @type {string[]} */
    const groups = [];
    for (let i = 0; i < 16; i += 2) groups.push(((bytes[i] << 8) | bytes[i + 1]).toString(16));
    // Collapse the longest run of zero groups, as RFC 5952 writes addresses.
    let best = {start: -1, length: 1};
    for (let i = 0; i < 8; i++) {
        let j = i;
        while (j < 8 && groups[j] === '0') j++;
        if (j - i > best.length) best = {start: i, length: j - i};
    }
    if (best.start < 0) return groups.join(':');
    return `${groups.slice(0, best.start).join(':')}::${groups.slice(best.start + best.length).join(':')}`;
}

/** GeneralName tags (context-specific) we can show, by the ACME identifier type where there is one. */
const GENERAL_NAMES = {0x81: 'email', 0x82: 'dns', 0x86: 'uri', 0x87: 'ip'};

/** @param {Der} extnValue - the SubjectAltName extension's value @returns {Array<{type: string, value: string}>} */
function decodeSubjectAltName(extnValue) {
    return childrenOf(readDer(extnValue.content)).map((name) => {
        const type = GENERAL_NAMES[name.tag];
        if (!type) return {type: `[${name.tag & 0x1f}]`, value: hex(name.content)};
        return {type, value: type === 'ip' ? decodeIp(name.content) : new TextDecoder().decode(name.content)};
    });
}

/**
 * What we read out of a certificate.
 * @typedef {Object} ParsedCertificate
 * @property {Uint8Array} serial - the serial number INTEGER's content, exactly as encoded
 * @property {string} serialHex
 * @property {string} issuer
 * @property {string} subject
 * @property {string} notBefore - ISO 8601
 * @property {string} notAfter - ISO 8601
 * @property {Array<{type: string, value: string}>} names - subjectAltName entries; `type` is "dns", "ip", "email", "uri", …
 * @property {Uint8Array | null} authorityKeyIdentifier - the AKI extension's keyIdentifier, if it has one
 */

/**
 * Parse a DER certificate (RFC 5280 §4.1).
 * @param {Uint8Array} der
 * @returns {ParsedCertificate}
 */
export function parseCertificate(der) {
    const certificate = expectTag(readDer(der), 0x30, 'a SEQUENCE');
    const tbs = childrenOf(expectTag(childrenOf(certificate)[0], 0x30, 'a TBSCertificate'));
    // version is [0] EXPLICIT and optional (absent means v1).
    let i = tbs[0]?.tag === 0xa0 ? 1 : 0;
    const serial = expectTag(tbs[i++], 0x02, 'a serial number').content;
    i++; // signature algorithm
    const issuer = decodeName(expectTag(tbs[i++], 0x30, 'an issuer'));
    const validity = childrenOf(expectTag(tbs[i++], 0x30, 'a validity'));
    const subject = decodeName(expectTag(tbs[i++], 0x30, 'a subject'));

    /** @type {ParsedCertificate} */
    const out = {
        serial, serialHex: hex(serial), issuer, subject,
        notBefore: decodeTime(validity[0]), notAfter: decodeTime(validity[1]),
        names: [], authorityKeyIdentifier: null,
    };

    // extensions are [3] EXPLICIT SEQUENCE OF Extension, after the public key and any unique IDs.
    const extensions = tbs.slice(i).find((field) => field.tag === 0xa3);
    for (const extension of extensions ? softly(() => childrenOf(readDer(extensions.content)), []) : []) {
        // One extension we can't read doesn't hide the others.
        softly(() => {
            // Extension ::= SEQUENCE { extnID, critical BOOLEAN DEFAULT FALSE, extnValue OCTET STRING }
            const fields = childrenOf(extension);
            const oid = decodeOid(fields[0].content);
            const value = fields[fields.length - 1];
            if (oid === '2.5.29.17') {
                out.names = decodeSubjectAltName(value);
            } else if (oid === '2.5.29.35') {
                // AuthorityKeyIdentifier ::= SEQUENCE { keyIdentifier [0] IMPLICIT OCTET STRING OPTIONAL, … }
                const keyIdentifier = childrenOf(readDer(value.content)).find((field) => field.tag === 0x80);
                out.authorityKeyIdentifier = keyIdentifier ? keyIdentifier.content : null;
            }
        }, undefined);
    }
    return out;
}

/**
 * The certificate's identifier for renewal information (RFC 9773 §4.1):
 * base64url of the authority key identifier, ".", base64url of the serial
 * number as it is encoded. Null for a certificate with no key identifier.
 * @param {ParsedCertificate} certificate
 * @returns {string | null}
 */
export function ariCertId(certificate) {
    if (!certificate.authorityKeyIdentifier) return null;
    return `${b64url(certificate.authorityKeyIdentifier)}.${b64url(certificate.serial)}`;
}
