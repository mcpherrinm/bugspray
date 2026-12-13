import {generateKeyPair, jwkThumbprint, keyTypeOf, publicJwk} from "./keys.js";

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

/** @param {string} string */
function b64(string) {
    return btoa(string)
        .replace(/\+/g, '-')
        .replace(/\//g, '_')
        .replace(/=+$/, '');
}

/** @param {ArrayBuffer | Uint8Array} array */
function b64array(array) {
    let asString = '';
    const bytes = new Uint8Array(array);
    const len = bytes.byteLength;
    for (let i = 0; i < len; i++) {
        asString += String.fromCharCode(bytes[i]);
    }

    return b64(asString);
}

/**
 * Returns a key identified by `name`. If it doesn't exist already, it is created and saved.
 * @param {KeyStore} keyStore
 * @param {SubtleCrypto} subtle
 * @param {string} name
 * @param {string} [typeId] - key type to create if the key doesn't exist yet
 * @returns {Promise<CryptoKeyPair>}
 */
async function getOrCreateKey(keyStore, subtle, name, typeId) {
    const existing = await keyStore.get(name);
    if (existing !== null) {
        return existing;
    }

    const newPair = await generateKeyPair(subtle, typeId);
    await keyStore.put(name, newPair);
    return newPair;
}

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
async function protect(subtle, key, kid, nonce, url) {
    /** @type {JwsProtected} */
    const prot = {
        nonce: nonce,
        url: url,
        alg: keyTypeOf(key.privateKey).jwsAlg,
    };

    if (kid === null) {
        prot.jwk = await publicJwk(subtle, key.publicKey);
    } else {
        prot.kid = kid;
    }

    return prot;
}

/**
 * Compute a JWS for ACME.
 * payload is an object that will be JSON-encoded, or "" for an empty payload (POST-as-GET).
 * @param {SubtleCrypto} subtle
 * @param {CryptoKeyPair} key
 * @param {JwsProtected} prot
 * @param {object | string} payload
 * @returns {Promise<string>}
 */
async function sign(subtle, key, prot, payload) {
    return signRaw(subtle, key, JSON.stringify(prot), payload === "" ? "" : JSON.stringify(payload));
}

/**
 * Sign the protected header and payload exactly as given, byte for byte.
 * Neither has to be valid JSON: this is what lets a caller hand-edit either
 * part and still get a correctly signed (if deliberately malformed) JWS.
 * @param {SubtleCrypto} subtle
 * @param {CryptoKeyPair} key
 * @param {string} protectedText
 * @param {string} payloadText - "" for an empty payload (POST-as-GET)
 * @returns {Promise<string>}
 */
async function signRaw(subtle, key, protectedText, payloadText) {
    const encoder = new TextEncoder();
    const encodedProtected = b64array(encoder.encode(protectedText));
    const encodedPayload = b64array(encoder.encode(payloadText));

    const sig = await subtle.sign(
        keyTypeOf(key.privateKey).sign,
        key.privateKey,
        encoder.encode(encodedProtected + "." + encodedPayload)
    );

    return JSON.stringify({
        "protected": encodedProtected,
        "payload": encodedPayload,
        "signature": b64array(sig),
    }, null, 2);
}

/**
 * RFC 7638 thumbprint of the key's public half.
 * @param {SubtleCrypto} subtle
 * @param {CryptoKeyPair} key
 * @returns {Promise<string>}
 */
function thumbprint(subtle, key) {
    return jwkThumbprint(subtle, key.publicKey);
}

export {getOrCreateKey, protect, sign, signRaw, thumbprint};
