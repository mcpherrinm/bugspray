// Key types and key (de)serialization.
//
// Everything that depends on what kind of key we hold lives here: how to
// generate it, how to sign with it, what JWS `alg` and CSR signature algorithm
// it implies, and how to turn it into and out of JWK / PKCS#8. jws.js and
// csr.js ask this module rather than hardcoding one algorithm.
//
// Like jws.js, `SubtleCrypto` is an explicit parameter, so this runs unchanged
// in the browser and under Bun.

/**
 * @typedef {Object} KeyType
 * @property {string} id - stable identifier, e.g. "ec-p256"
 * @property {string} label - human-readable name
 * @property {any} generate - `generateKey` algorithm parameters
 * @property {any} importAlg - `importKey` algorithm parameters
 * @property {any} sign - `sign` / `verify` algorithm parameters
 * @property {string} jwsAlg - JWS `alg` header value
 * @property {string} csrSigOid - PKCS#10 signatureAlgorithm OID
 * @property {boolean} [csrSigNull] - signatureAlgorithm carries NULL parameters (RSA)
 * @property {boolean} [ecdsa] - signatures are raw r‖s and need DER wrapping in X.509 structures
 * @property {boolean} [probe] - not universally supported: check with `supportedKeyTypes`
 */

const RSA_EXPONENT = new Uint8Array([1, 0, 1]);

/** @param {string} curve @param {string} hash @param {string} jwsAlg @param {string} oid @returns {KeyType} */
function ecType(curve, hash, jwsAlg, oid) {
    return {
        id: `ec-${curve.toLowerCase().replace('-', '')}`,
        label: `ECDSA ${curve}`,
        generate: {name: 'ECDSA', namedCurve: curve},
        importAlg: {name: 'ECDSA', namedCurve: curve},
        sign: {name: 'ECDSA', hash: {name: hash}},
        jwsAlg,
        csrSigOid: oid,
        ecdsa: true,
    };
}

/** @param {number} bits @returns {KeyType} */
function rsaType(bits) {
    return {
        id: `rsa-${bits}`,
        label: `RSA ${bits}`,
        generate: {name: 'RSASSA-PKCS1-v1_5', modulusLength: bits, publicExponent: RSA_EXPONENT, hash: 'SHA-256'},
        importAlg: {name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256'},
        sign: {name: 'RSASSA-PKCS1-v1_5'},
        jwsAlg: 'RS256',
        csrSigOid: '1.2.840.113549.1.1.11', // sha256WithRSAEncryption
        csrSigNull: true,
    };
}

/** @param {string} name @param {string} oid @returns {KeyType} */
function mldsaType(name, oid) {
    return {
        id: name.toLowerCase(),
        label: name,
        generate: {name},
        importAlg: {name},
        sign: {name},
        jwsAlg: name,
        csrSigOid: oid,
        probe: true,
    };
}

/** Every key type we know how to use, in the order they are offered. */
export const KEY_TYPES = [
    ecType('P-256', 'SHA-256', 'ES256', '1.2.840.10045.4.3.2'),
    ecType('P-384', 'SHA-384', 'ES384', '1.2.840.10045.4.3.3'),
    ecType('P-521', 'SHA-512', 'ES512', '1.2.840.10045.4.3.4'),
    rsaType(2048),
    rsaType(3072),
    rsaType(4096),
    {
        id: 'ed25519',
        label: 'Ed25519',
        generate: {name: 'Ed25519'},
        importAlg: {name: 'Ed25519'},
        sign: {name: 'Ed25519'},
        jwsAlg: 'EdDSA',
        csrSigOid: '1.3.101.112',
        probe: true,
    },
    mldsaType('ML-DSA-44', '2.16.840.1.101.3.4.3.17'),
    mldsaType('ML-DSA-65', '2.16.840.1.101.3.4.3.18'),
    mldsaType('ML-DSA-87', '2.16.840.1.101.3.4.3.19'),
];

export const DEFAULT_KEY_TYPE = 'ec-p256';

/** @param {string} id @returns {KeyType} */
export function keyTypeById(id) {
    const t = KEY_TYPES.find(k => k.id === id);
    if (!t) throw new Error(`unknown key type: ${id}`);
    return t;
}

/**
 * Work out the key type from a CryptoKey's own algorithm description.
 * @param {CryptoKey} key
 * @returns {KeyType}
 */
export function keyTypeOf(key) {
    const alg = /** @type {any} */ (key.algorithm);
    if (alg.name === 'ECDSA') {
        const t = KEY_TYPES.find(k => k.ecdsa && k.generate.namedCurve === alg.namedCurve);
        if (t) return t;
    } else if (alg.name === 'RSASSA-PKCS1-v1_5') {
        // Imported keys can have any modulus length, not just the ones we generate.
        return KEY_TYPES.find(k => k.id === `rsa-${alg.modulusLength}`) || rsaType(alg.modulusLength);
    } else {
        const t = KEY_TYPES.find(k => k.generate.name === alg.name);
        if (t) return t;
    }
    throw new Error(`unsupported key algorithm: ${alg.name}${alg.namedCurve ? ' ' + alg.namedCurve : ''}`);
}

/** @type {WeakMap<object, Promise<KeyType[]>>} */
const supportCache = new WeakMap();

/**
 * The key types this runtime can actually generate. ECDSA and RSA are part of
 * baseline WebCrypto; the newer ones (Ed25519, ML-DSA) are tried once.
 * @param {SubtleCrypto} subtle
 * @returns {Promise<KeyType[]>}
 */
export function supportedKeyTypes(subtle) {
    let cached = supportCache.get(subtle);
    if (!cached) {
        cached = (async () => {
            /** @type {KeyType[]} */
            const out = [];
            for (const t of KEY_TYPES) {
                if (t.probe) {
                    try {
                        await subtle.generateKey(t.generate, false, ['sign', 'verify']);
                    } catch {
                        continue;
                    }
                }
                out.push(t);
            }
            return out;
        })();
        supportCache.set(subtle, cached);
    }
    return cached;
}

/**
 * @param {SubtleCrypto} subtle
 * @param {string} [typeId]
 * @returns {Promise<CryptoKeyPair>}
 */
export async function generateKeyPair(subtle, typeId = DEFAULT_KEY_TYPE) {
    return /** @type {CryptoKeyPair} */ (
        await subtle.generateKey(keyTypeById(typeId).generate, true, ['sign', 'verify']));
}

/** JWK members that identify a public key, per `kty` (RFC 7638 required members). */
const PUBLIC_MEMBERS = {
    EC: ['kty', 'crv', 'x', 'y'],
    RSA: ['kty', 'n', 'e'],
    OKP: ['kty', 'crv', 'x'],
    AKP: ['kty', 'alg', 'pub'],
};

/** JWK members that only a private key has. */
const PRIVATE_MEMBERS = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'priv'];

/**
 * The minimal public JWK: what goes in a JWS `jwk` header.
 * @param {SubtleCrypto} subtle
 * @param {CryptoKey} publicKey
 * @returns {Promise<Record<string, string>>}
 */
export async function publicJwk(subtle, publicKey) {
    const jwk = /** @type {Record<string, any>} */ (await subtle.exportKey('jwk', publicKey));
    const members = PUBLIC_MEMBERS[jwk.kty];
    if (!members) throw new Error(`unsupported JWK key type: ${jwk.kty}`);
    /** @type {Record<string, string>} */
    const out = {};
    for (const m of members) out[m] = jwk[m];
    return out;
}

/** @param {ArrayBuffer | Uint8Array} bytes */
function b64url(bytes) {
    let s = '';
    for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b);
    return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/**
 * RFC 7638 JWK thumbprint (SHA-256, base64url) of the public key.
 * @param {SubtleCrypto} subtle
 * @param {CryptoKey} publicKey
 * @returns {Promise<string>}
 */
export async function jwkThumbprint(subtle, publicKey) {
    const jwk = await publicJwk(subtle, publicKey);
    /** @type {Record<string, string>} */
    const sorted = {};
    for (const k of Object.keys(jwk).sort()) sorted[k] = jwk[k];
    const hash = await subtle.digest('SHA-256', new TextEncoder().encode(JSON.stringify(sorted)));
    return b64url(hash);
}

/**
 * `importKey` parameters implied by a JWK.
 * @param {Record<string, any>} jwk
 */
function importAlgForJwk(jwk) {
    if (jwk.kty === 'EC') {
        const t = KEY_TYPES.find(k => k.ecdsa && k.generate.namedCurve === jwk.crv);
        if (t) return t.importAlg;
    } else if (jwk.kty === 'RSA') {
        return rsaType(0).importAlg;
    } else if (jwk.kty === 'OKP' && jwk.crv === 'Ed25519') {
        return keyTypeById('ed25519').importAlg;
    } else if (jwk.kty === 'AKP') {
        const t = KEY_TYPES.find(k => k.generate.name === jwk.alg);
        if (t) return t.importAlg;
    }
    throw new Error(`unsupported JWK: kty=${jwk.kty}${jwk.crv ? ' crv=' + jwk.crv : ''}${jwk.alg ? ' alg=' + jwk.alg : ''}`);
}

/**
 * Strip the members WebCrypto is strict about, so a JWK written by another
 * tool (different `alg`, `use`, `key_ops`) still imports.
 * @param {Record<string, any>} jwk
 */
function cleanJwk(jwk) {
    const {key_ops: _ops, ext: _ext, use: _use, ...rest} = jwk;
    if (rest.kty === 'RSA') delete rest.alg; // we always use it as RS256
    return rest;
}

/**
 * Rebuild a key pair from a private JWK (the public half is derived from it).
 * @param {SubtleCrypto} subtle
 * @param {Record<string, any>} privateJwk
 * @returns {Promise<CryptoKeyPair>}
 */
export async function keyPairFromPrivateJwk(subtle, privateJwk) {
    if (!PRIVATE_MEMBERS.some(m => m in privateJwk)) {
        throw new Error('this JWK is a public key; a private key is needed');
    }
    const alg = importAlgForJwk(privateJwk);
    const priv = cleanJwk(privateJwk);
    /** @type {Record<string, any>} */
    const pub = {...priv};
    for (const m of PRIVATE_MEMBERS) delete pub[m];
    const privateKey = await subtle.importKey('jwk', priv, alg, true, ['sign']);
    const publicKey = await subtle.importKey('jwk', pub, alg, true, ['verify']);
    return {privateKey, publicKey};
}

/** @param {string} b64 @returns {Uint8Array<ArrayBuffer>} */
function fromBase64(b64) {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
}

/** @param {ArrayBuffer} der @param {string} label */
function toPem(der, label) {
    let s = '';
    for (const b of new Uint8Array(der)) s += String.fromCharCode(b);
    const body = btoa(s).replace(/(.{64})/g, '$1\n').replace(/\n$/, '');
    return `-----BEGIN ${label}-----\n${body}\n-----END ${label}-----\n`;
}

/**
 * Import a private key someone pasted: a private JWK, or a PKCS#8 PEM
 * ("BEGIN PRIVATE KEY"). PKCS#8 doesn't say which WebCrypto algorithm to use,
 * so each known type is tried in turn.
 * @param {SubtleCrypto} subtle
 * @param {string} text
 * @returns {Promise<CryptoKeyPair>}
 */
export async function importKeyPair(subtle, text) {
    const trimmed = text.trim();
    if (trimmed === '') throw new Error('nothing to import');

    if (trimmed.startsWith('{')) {
        let jwk;
        try {
            jwk = JSON.parse(trimmed);
        } catch (e) {
            throw new Error(`not valid JSON: ${e.message}`);
        }
        return await keyPairFromPrivateJwk(subtle, jwk);
    }

    const m = trimmed.match(/-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----/);
    if (!m) throw new Error('expected a private JWK or a PEM "BEGIN PRIVATE KEY" block');
    if (m[1] !== 'PRIVATE KEY') {
        throw new Error(`"${m[1]}" PEM is not supported; convert it to PKCS#8 first `
            + '(openssl pkcs8 -topk8 -nocrypt -in key.pem)');
    }
    const der = fromBase64(m[2].replace(/\s+/g, ''));

    /** @type {any[]} */
    const tried = [];
    for (const t of KEY_TYPES) {
        if (tried.some(a => JSON.stringify(a) === JSON.stringify(t.importAlg))) continue;
        tried.push(t.importAlg);
        let privateKey;
        try {
            privateKey = await subtle.importKey('pkcs8', der, t.importAlg, true, ['sign']);
        } catch {
            continue;
        }
        // PKCS#8 carries only the private half; round-trip through JWK for the public one.
        const jwk = /** @type {Record<string, any>} */ (await subtle.exportKey('jwk', privateKey));
        return await keyPairFromPrivateJwk(subtle, jwk);
    }
    throw new Error('could not import this PKCS#8 key as any supported key type');
}

/**
 * @typedef {Object} StoredKey
 * @property {Record<string, any>} private - private JWK
 * @property {Record<string, any>} public - public JWK
 */

/**
 * The storage form of a key pair. The JWKs are self-describing, so no separate
 * type field is needed (and pre-existing P-256 records load unchanged).
 * @param {SubtleCrypto} subtle
 * @param {CryptoKeyPair} pair
 * @returns {Promise<StoredKey>}
 */
export async function serializeKeyPair(subtle, pair) {
    return {
        private: /** @type {Record<string, any>} */ (await subtle.exportKey('jwk', pair.privateKey)),
        public: /** @type {Record<string, any>} */ (await subtle.exportKey('jwk', pair.publicKey)),
    };
}

/**
 * @param {SubtleCrypto} subtle
 * @param {StoredKey} stored
 * @returns {Promise<CryptoKeyPair>}
 */
export async function deserializeKeyPair(subtle, stored) {
    return await keyPairFromPrivateJwk(subtle, stored.private);
}

/**
 * Everything the key page shows or exports for one key.
 * @param {SubtleCrypto} subtle
 * @param {CryptoKeyPair} pair
 */
export async function describeKeyPair(subtle, pair) {
    const type = keyTypeOf(pair.privateKey);
    return {
        type,
        thumbprint: await jwkThumbprint(subtle, pair.publicKey),
        publicJwk: await publicJwk(subtle, pair.publicKey),
        privateJwk: /** @type {Record<string, any>} */ (await subtle.exportKey('jwk', pair.privateKey)),
        privatePem: toPem(await subtle.exportKey('pkcs8', pair.privateKey), 'PRIVATE KEY'),
        publicPem: toPem(await subtle.exportKey('spki', pair.publicKey), 'PUBLIC KEY'),
    };
}
