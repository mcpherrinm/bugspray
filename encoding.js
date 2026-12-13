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
 * Wrap DER bytes in a PEM block with 64-character lines.
 * @param {ArrayBuffer | Uint8Array} der
 * @param {string} label - e.g. "CERTIFICATE REQUEST" or "PRIVATE KEY"
 */
export function toPem(der, label) {
    const body = base64(der).replace(/(.{64})/g, '$1\n').replace(/\n$/, '');
    return `-----BEGIN ${label}-----\n${body}\n-----END ${label}-----\n`;
}

/**
 * The DER bytes inside a PEM block's base64 body.
 * @param {string} body - base64, whitespace allowed
 * @returns {Uint8Array<ArrayBuffer>}
 */
export function pemBodyToDer(body) {
    return Uint8Array.from(atob(body.replace(/\s+/g, '')), (c) => c.charCodeAt(0));
}
