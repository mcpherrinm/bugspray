import {keyTypeOf, publicJwk} from "./keys.js";
import {b64url, b64urlToBytes} from "./encoding.js";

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
 * An external account binding (RFC 8555 §7.3.4): a JWS over the account's
 * public key, MACed with a key the CA handed out by some other means, which
 * ties a new ACME account to an account the CA already knows. It goes in the
 * newAccount payload as `externalAccountBinding`.
 * @param {SubtleCrypto} subtle
 * @param {CryptoKey} accountPublicKey
 * @param {{kid: string, macKey: string, url: string}} opts - the CA's key identifier, its MAC key
 *   (base64url) and the newAccount URL
 * @returns {Promise<{protected: string, payload: string, signature: string}>}
 */
export async function externalAccountBinding(subtle, accountPublicKey, {kid, macKey, url}) {
    const keyBytes = b64urlToBytes(macKey);
    if (keyBytes.length === 0) throw new Error('the MAC key is empty');
    const key = await subtle.importKey('raw', keyBytes, {name: 'HMAC', hash: 'SHA-256'}, false, ['sign']);
    const encoder = new TextEncoder();
    const encodedProtected = b64url(encoder.encode(JSON.stringify({alg: 'HS256', kid, url})));
    const encodedPayload = b64url(encoder.encode(JSON.stringify(await publicJwk(subtle, accountPublicKey))));
    const mac = await subtle.sign('HMAC', key, encoder.encode(`${encodedProtected}.${encodedPayload}`));
    return {protected: encodedProtected, payload: encodedPayload, signature: b64url(mac)};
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
