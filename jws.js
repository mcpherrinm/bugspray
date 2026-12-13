import {keyTypeOf, publicJwk} from "./keys.js";
import {b64url} from "./encoding.js";

/**
 * @typedef {Object} KeyStore
 * @property {(name: string) => Promise<CryptoKeyPair | null>} get
 * @property {(name: string, pair: CryptoKeyPair) => Promise<void>} put
 * @property {() => string[]} list - names of every stored key
 * @property {(name: string) => void} delete
 */

/**
 * @typedef {Object} JwsProtected
 * @property {string} nonce
 * @property {string} url
 * @property {string} alg
 * @property {string} [kid]
 * @property {object} [jwk]
 */

/**
 * Build the protected part of a JWS. `alg` follows from the key's type.
 * If kid is null, a jwk field will be added (used for newAccount and certificate-key revokeCert).
 * @param {SubtleCrypto} subtle
 * @param {CryptoKeyPair} key
 * @param {string | null} kid
 * @param {string} nonce
 * @param {string} url
 * @returns {Promise<JwsProtected>}
 */
export async function protect(subtle, key, kid, nonce, url) {
    /** @type {JwsProtected} */
    const prot = {nonce, url, alg: keyTypeOf(key.privateKey).jwsAlg};
    if (kid === null) {
        prot.jwk = await publicJwk(subtle, key.publicKey);
    } else {
        prot.kid = kid;
    }
    return prot;
}

/**
 * Sign the protected header and payload exactly as given, byte for byte, and
 * return the flattened JWS. Neither has to be valid JSON: this is what lets a
 * caller hand-edit either part and still get a correctly signed (if
 * deliberately malformed) JWS.
 * @param {SubtleCrypto} subtle
 * @param {CryptoKeyPair} key
 * @param {string} protectedText
 * @param {string} payloadText - "" for an empty payload (POST-as-GET)
 * @returns {Promise<string>}
 */
export async function sign(subtle, key, protectedText, payloadText) {
    const encoder = new TextEncoder();
    const encodedProtected = b64url(encoder.encode(protectedText));
    const encodedPayload = b64url(encoder.encode(payloadText));

    const sig = await subtle.sign(
        keyTypeOf(key.privateKey).sign,
        key.privateKey,
        encoder.encode(encodedProtected + "." + encodedPayload)
    );

    return JSON.stringify({
        "protected": encodedProtected,
        "payload": encodedPayload,
        "signature": b64url(sig),
    }, null, 2);
}
