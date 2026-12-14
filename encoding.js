// Byte <-> text encodings shared by the crypto modules.

/** @param {ArrayBuffer | Uint8Array} bytes */
function base64(bytes) {
    let s = '';
    for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b);
    return btoa(s);
}

/**
 * Unpadded base64url, the encoding JOSE and ACME use throughout.
 * @param {ArrayBuffer | Uint8Array} bytes
 */
export function b64url(bytes) {
    return base64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/**
 * The bytes of a base64url string. Padding and the standard alphabet are
 * accepted too, since keys handed out by other tools come either way.
 * @param {string} text
 * @returns {Uint8Array<ArrayBuffer>}
 */
export function b64urlToBytes(text) {
    const standard = text.trim().replace(/-/g, '+').replace(/_/g, '/').replace(/=+$/, '');
    if (!/^[A-Za-z0-9+/]*$/.test(standard) || standard.length % 4 === 1) throw new Error('not valid base64url');
    return Uint8Array.from(atob(standard), (c) => c.charCodeAt(0));
}

/**
 * Wrap DER bytes in a PEM block with 64-character lines.
 * @param {ArrayBuffer | Uint8Array} der
 * @param {string} label - e.g. "CERTIFICATE REQUEST" or "PRIVATE KEY"
 */
export function toPem(der, label) {
    const body = base64(der).replace(/(.{64})/g, '$1\n').replace(/\n$/, '');
    return `-----BEGIN ${label}-----\n${body}\n-----END ${label}-----\n`;
}

/**
 * Unpadded base64url DER from what a user might paste for a CSR or a
 * certificate: a PEM block (the first, if there are several) or base64url DER
 * already, which passes through trimmed.
 * @param {string} text
 */
export function pemToB64url(text) {
    const v = text.trim();
    if (!v.startsWith('-----BEGIN')) return v;
    // A header too damaged to find leaves the text as it is: what is sent always follows what was typed.
    const body = v.match(/-----BEGIN [^-]+-----([\s\S]*?)(-----END|$)/)?.[1] ?? v;
    return body.replace(/\s+/g, '').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/**
 * The DER bytes of the first block in a PEM file.
 * @param {string} pem
 */
export function pemToDer(pem) {
    const m = pem.match(/-----BEGIN [^-]+-----([\s\S]*?)-----END/);
    if (!m) throw new Error('not PEM');
    return pemBodyToDer(m[1]);
}

/**
 * The DER bytes inside a PEM block's base64 body.
 * @param {string} body - base64, whitespace allowed
 * @returns {Uint8Array<ArrayBuffer>}
 */
export function pemBodyToDer(body) {
    return Uint8Array.from(atob(body.replace(/\s+/g, '')), (c) => c.charCodeAt(0));
}
