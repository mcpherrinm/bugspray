import {protect, sign, externalAccountBinding} from "./jws.js";
import {jwkThumbprint, keyTypeOf, publicJwk} from "./keys.js";
import {b64url, pemToB64url, pemToDer} from "./encoding.js";
import {parseCertificate, ariCertId} from "./x509.js";

/**
 * @typedef {import("./browserEnv.js").Env} Env
 * @typedef {import("./storage.js").StoredObject} StoredObject
 * @typedef {import("./storage.js").ObjectStore} ObjectStore
 * @typedef {import("./jws.js").JwsProtected} JwsProtected
 */

// ---------------------------------------------------------------------------
// Nonces
// ---------------------------------------------------------------------------

/**
 * @typedef {Object} NonceEntry
 * @property {string} nonce
 * @property {number | null} timestamp
 */

/**
 * A directory's pool of replay nonces. The pool is a view over one synthetic
 * `nonces` object in the ObjectStore (`{resource: {nonces: NonceEntry[]}}`,
 * parented to the directory), which is what puts it in the treeview and keeps
 * it across reloads. It holds no state of its own, so any two instances for
 * the same directory agree.
 */
export class NoncePool {
    /** @param {Env} env @param {string} directoryUrl */
    constructor(env, directoryUrl) {
        this.env = env;
        this.directoryUrl = directoryUrl;
    }

    /** Where the pool lives in the ObjectStore. */
    get url() { return `${this.directoryUrl}/nonces`; }

    /** Oldest first. Entries stored before timestamps existed are bare strings. @returns {NonceEntry[]} */
    get entries() {
        const nonces = this.env.objectStore.get(this.url)?.resource?.nonces;
        if (!Array.isArray(nonces)) return [];
        return nonces.map((n) => typeof n === 'string' ? {nonce: n, timestamp: null} : n);
    }

    /** @param {NonceEntry[]} entries */
    #write(entries) {
        this.env.objectStore.put({
            url: this.url,
            type: 'nonces',
            name: `Nonce Pool (${entries.length})`,
            parent: this.directoryUrl,
            resource: {nonces: entries},
        });
    }

    /** @param {string} nonce @param {number} [timestamp] */
    add(nonce, timestamp = Date.now()) {
        this.#write([...this.entries, {nonce, timestamp}]);
    }

    /** Remove and return the newest nonce, or null if the pool is empty. */
    take() {
        const entries = this.entries;
        const newest = entries.pop();
        if (!newest) return null;
        this.#write(entries);
        return newest.nonce;
    }

    /** @param {string} nonce @returns {boolean} whether it was in the pool */
    delete(nonce) {
        const entries = this.entries;
        const rest = entries.filter((e) => e.nonce !== nonce);
        if (rest.length === entries.length) return false;
        this.#write(rest);
        return true;
    }
}

// ---------------------------------------------------------------------------
// The object tree
// ---------------------------------------------------------------------------

/**
 * URL of the nearest object of `type` at or above `url` in the parent tree.
 * @param {ObjectStore} store
 * @param {string} url
 * @param {string} type
 * @returns {string | null}
 */
export function findAncestor(store, url, type) {
    // Stored state is whatever servers have told us, so don't trust it to be a tree.
    const seen = new Set();
    for (let cur = store.get(url); cur && !seen.has(cur.url); cur = store.get(cur.parent)) {
        if (cur.type === type) return cur.url;
        seen.add(cur.url);
    }
    return null;
}

/**
 * Whether `value` is an absolute http(s) URL: the only thing an object is ever
 * stored at. URLs in replies are whatever the server sent, of any JSON type.
 * @param {any} value
 * @returns {value is string}
 */
export function isHttpUrl(value) {
    if (typeof value !== 'string') return false;
    try {
        const {protocol} = new URL(value);
        return protocol === 'http:' || protocol === 'https:';
    } catch {
        return false;
    }
}

/**
 * A URL from a response header (Location, Link), which may be relative to
 * the request it answers. An absolute one is kept exactly as the server wrote
 * it, since that is what the server will expect back (as a `kid`, say).
 * @param {any} value
 * @param {string} base - the URL the request was sent to
 * @returns {string | null} null if it isn't an http(s) URL either way
 */
export function resolveUrl(value, base) {
    if (isHttpUrl(value)) return value;
    if (typeof value !== 'string' || value === '') return null;
    try {
        const resolved = new URL(value, base).href;
        return isHttpUrl(resolved) ? resolved : null;
    } catch {
        return null;
    }
}

/**
 * The account an object under `parent` belongs to, or failing that its
 * directory: what has to match for two requests to be about the same object.
 * @param {ObjectStore} store
 * @param {string} parent
 */
function ownerOf(store, parent) {
    return findAncestor(store, parent, 'account') ?? findAncestor(store, parent, 'directory') ?? '';
}

/**
 * Why a reply of `type` can't be stored at `url` under `parent`, or null if it
 * can. The URL may come from the server (a Location header), so it may name
 * something we already hold. That is normal when it is the same thing: a
 * server may answer newOrder with an order it already gave this account, or
 * newAccount with the account a key already has. Storing over an object of
 * another type, one belonging to another account or directory, or one of the
 * new object's own ancestors, would corrupt the tree.
 * @param {ObjectStore} store
 * @param {string} url
 * @param {string} type
 * @param {string} parent
 * @returns {string | null}
 */
function placementError(store, url, type, parent) {
    if (!isHttpUrl(url)) return `not stored: ${JSON.stringify(url)} is not an http(s) URL`;
    const existing = store.get(url);
    if (existing && existing.type !== type) {
        return `not stored: the reply (type ${type}) is at ${url}, which is already stored with type ${existing.type}`;
    }
    if (existing && ownerOf(store, existing.parent) !== ownerOf(store, parent)) {
        return `not stored: the reply (type ${type}) is at ${url}, which is already stored under ${ownerOf(store, existing.parent) || 'nothing'}`;
    }
    const seen = new Set();
    for (let cur = parent; cur && !seen.has(cur); cur = store.get(cur)?.parent) {
        if (cur === url) return `not stored: the reply (type ${type}) is at ${url}, which is one of its own ancestors`;
        seen.add(cur);
    }
    return null;
}

/**
 * A stored object and everything beneath it in the parent tree, parents before
 * children, each with its depth below the starting object.
 * @param {Env} env
 * @param {string} url
 * @returns {Array<{object: StoredObject, depth: number}>}
 */
export function objectTree(env, url) {
    /** @type {Array<{object: StoredObject, depth: number}>} */
    const out = [];
    if (url === '') return out;
    const all = Array.from(env.objectStore.list(), ([, o]) => o);
    const seen = new Set();
    const walk = (/** @type {string} */ u, /** @type {number} */ depth) => {
        if (seen.has(u)) return;
        seen.add(u);
        const object = env.objectStore.get(u);
        if (object) out.push({object, depth});
        for (const child of all) {
            if (child.parent === u) walk(child.url, depth + 1);
        }
    };
    walk(url, 0);
    return out;
}

/**
 * Delete a stored object and everything beneath it in the parent tree (a
 * directory takes its accounts, orders and nonce pool with it; an order its
 * authorizations and certificate; and so on). Keys are not objects and are
 * never touched.
 * @param {Env} env
 * @param {string} url
 * @returns {number} how many objects were removed
 */
export function deleteObjectTree(env, url) {
    const doomed = objectTree(env, url);
    for (const {object} of doomed) env.objectStore.delete(object.url);
    return doomed.length;
}

// ---------------------------------------------------------------------------
// Requests
// ---------------------------------------------------------------------------

/**
 * What one method on one object sends, and where the reply goes in the tree.
 * `AcmeObject.request(method)` builds these; the browser composer, the CLI and
 * `sendRequest` all start from one.
 * @typedef {Object} AcmeRequest
 * @property {string} url
 * @property {boolean} authenticated - a signed JWS POST, or a plain HTTP request
 * @property {string} method - HTTP method ('POST' whenever authenticated)
 * @property {any} payload - the least the server accepts: '' for POST-as-GET, else an object to fill in
 * @property {string} key - name of the signing key; '' if the object doesn't know one
 * @property {string | null} kid - account URL, or null to embed the public JWK
 * @property {string | null} directoryUrl - whose nonce pool to draw from and refill
 * @property {string | null} type - storage type of the reply; null when there is nothing to store
 * @property {string} parent - parent of the stored reply
 * @property {string} name - name of the stored reply
 * @property {boolean} [creates] - the reply is a new object, stored at the URL its Location header gives
 *   (newAccount, newOrder, newAuthz); a server may answer with one it made earlier
 * @property {string} [storeAt] - otherwise, the URL the reply is stored at: the object the request is about.
 *   Defaults to the request URL
 */

/** @param {Env} env @param {string} name */
async function loadKey(env, name) {
    const key = name ? await env.keyStore.get(name) : null;
    if (!key) throw new Error(name ? `no key named ${name}` : 'no signing key chosen');
    return key;
}

/**
 * Build the protected header for a request. The composer shows this as
 * editable text and signs whatever the text ends up being via `signText`.
 * @param {{env: Env, url: string, key: string, kid: string | null, nonce: string}} opts
 * @returns {Promise<JwsProtected>}
 */
export async function buildProtected({env, url, key, kid, nonce}) {
    return protect(env.subtle, await loadKey(env, key), kid, nonce, url);
}

/**
 * Sign a protected header and payload verbatim (neither needs to be valid
 * JSON), returning the flattened JWS body.
 * @param {{env: Env, key: string, protectedText: string, payloadText: string}} opts
 * @returns {Promise<string>}
 */
export async function signText({env, key, protectedText, payloadText}) {
    return sign(env.subtle, await loadKey(env, key), protectedText, payloadText);
}

/**
 * @typedef {Object} SubmitOpts
 * @property {Env} env
 * @property {string} url
 * @property {string} method
 * @property {Record<string, string>} [headers]
 * @property {string} [body] - ignored for GET and HEAD
 * @property {string | null} type - storage type for the reply; null to send without storing (e.g. newNonce)
 * @property {string} parent
 * @property {string} [name]
 * @property {boolean} [creates] - store the reply at its Location, which it must have
 * @property {string} [storeAt] - otherwise, where to store the reply; defaults to `url`
 * @property {string} [key] - signing key name to record on the stored object
 * @property {string | null} [directoryUrl] - directory whose nonce pool gets the reply's Replay-Nonce
 */

/**
 * @typedef {Object} SubmitResult
 * @property {boolean} ok - the server accepted the request and, if there was a reply to store, it was stored
 * @property {string} [error] - why a reply the server sent with a success status was not stored
 * @property {string} targetUrl - where the reply was (or would have been) stored
 * @property {any} resource
 * @property {import("./storage.js").HttpRequestRecord} lastRequest
 * @property {import("./storage.js").HttpResponseRecord} lastResponse
 */

/**
 * Send one HTTP request, signed or not: capture the exchange, harvest any
 * Replay-Nonce, and on success store the reply (parsed by its type's `ingest`)
 * along with each child it names (a stub, unless the reply embeds the child).
 * A successful reply that can't be stored (its body doesn't parse, it should
 * have a Location and has none, or the Location collides with another object)
 * is returned with `error` set, so the exchange can still be shown. A reply
 * that isn't creating anything is stored where the request says, whatever
 * Location it carries. Every request goes through here.
 * @param {SubmitOpts} opts
 * @returns {Promise<SubmitResult>}
 */
export async function submitRequest({env, url, method, headers = {}, body = '', type, parent, name = '', creates = false, storeAt = url, key, directoryUrl}) {
    const hasBody = method !== 'GET' && method !== 'HEAD';
    const lastRequest = {method, url, headers, body: hasBody ? body : ''};
    const response = await env.fetch(url, hasBody ? {method, headers, body} : {method, headers});

    const nonce = response.headers.get('Replay-Nonce');
    if (nonce !== null && directoryUrl) new NoncePool(env, directoryUrl).add(nonce);

    const text = await response.text();
    const lastResponse = {
        status: response.status,
        statusText: response.statusText,
        headers: [...response.headers],
        body: text,
        contentType: response.headers.get('Content-Type'),
    };

    let targetUrl = storeAt;
    let resource = null;
    /** @type {string | undefined} */
    let error;
    if (creates) {
        const location = response.headers.get('Location');
        const resolved = resolveUrl(location, url);
        if (location === null) error = `not stored: the reply has no Location to say where the new ${type} is`;
        else if (resolved === null) error = `not stored: the reply's Location is not a URL: ${location}`;
        targetUrl = resolved ?? url;
    }
    if (response.ok && type) {
        error = error ?? placementError(env.objectStore, targetUrl, type, parent) ?? undefined;
        if (!error) {
            try {
                resource = classFor(type).ingest(text);
            } catch (e) {
                error = `not stored: the reply could not be read as type ${type}: ${e.message || e}`;
            }
        }
    }
    if (response.ok && type && !error) {
        // `csrKey` (which key signed this order's CSR) isn't part of any
        // response, so carry it over from the object being replaced.
        const replaced = env.objectStore.get(targetUrl);
        /** @type {StoredObject} */
        const stored = {
            // An object we already hold stays where it is in the tree.
            url: targetUrl, type, name, parent: replaced ? replaced.parent : parent, resource, key, lastRequest, lastResponse,
            ...(replaced?.csrKey ? {csrKey: replaced.csrKey} : {}),
        };
        env.objectStore.put(stored);
        for (const child of fromStored(stored, env).children()) {
            // The reply may name anything at all as a child.
            if (!isHttpUrl(child.url)) continue;
            const childParent = child.parent ?? targetUrl;
            const existing = env.objectStore.get(child.url);
            // A child we hold is left as it is (a server may reuse an authorization
            // for a second order, and it stays under the first). It is only touched
            // when this reply carries a newer copy of it, and then only if it really
            // is this object's child and not something else the reply's URL belongs to.
            if (existing && (child.resource === undefined || existing.type !== child.type || existing.parent !== childParent)) continue;
            env.objectStore.put({
                url: child.url, type: child.type, name: '', parent: childParent, key,
                ...existing, resource: child.resource ?? null,
            });
        }
    }
    if (!response.ok) error = undefined;

    return {ok: response.ok && !error, targetUrl, resource, lastRequest, lastResponse, ...(error ? {error} : {})};
}

/** Headers for a body of signed JWS. */
export const JOSE_HEADERS = {'Content-Type': 'application/jose+json'};

/**
 * Send a request as described, with no hand-editing: sign it with the newest
 * nonce in the pool if it is authenticated. For the CLI and tests; the browser
 * composer does these steps one at a time so each can be edited.
 * @param {Env} env
 * @param {AcmeRequest} request
 * @param {any} [payload] - defaults to the request's own
 * @returns {Promise<SubmitResult>}
 */
export async function sendRequest(env, request, payload = request.payload) {
    if (!request.authenticated) return submitRequest({env, ...request});
    // Before a nonce is spent on it.
    await loadKey(env, request.key);
    const nonce = new NoncePool(env, request.directoryUrl).take();
    if (nonce === null) throw new Error(`no nonce for ${request.directoryUrl}: run newNonce first`);
    const prot = await buildProtected({env, ...request, nonce});
    const body = await signText({
        env, key: request.key,
        protectedText: JSON.stringify(prot),
        payloadText: payload === '' ? '' : JSON.stringify(payload),
    });
    return submitRequest({env, ...request, headers: JOSE_HEADERS, body});
}

// ---------------------------------------------------------------------------
// AcmeObject hierarchy
// ---------------------------------------------------------------------------

/**
 * A resource named by another: listed on its parent's page, and stored when
 * the parent arrives, as an unfetched stub unless the parent carries it whole.
 * @typedef {Object} ChildRef
 * @property {string} url
 * @property {string} label
 * @property {string} type - storage type of the child
 * @property {any} [resource] - the child itself, when the parent's reply embeds it
 * @property {string} [parent] - where a new stub goes in the tree, if not under the object naming it
 */

/** @typedef {Array<[string, string]>} Fields */

/**
 * [name, value] rows for whichever of `names` the resource has.
 * @param {any} resource
 * @param {string[]} names
 * @returns {Fields}
 */
function fields(resource, names) {
    return names.filter((n) => resource?.[n] !== undefined).map((n) => [n, String(resource[n])]);
}

/** @param {{type: string, value: string}} identifier - or whatever a server put where one belongs */
export function formatIdentifier(identifier) {
    if (!identifier || typeof identifier !== 'object') return JSON.stringify(identifier) ?? '';
    return `${identifier.type}:${identifier.value}`;
}

/** Whether a Link header entry has `rel` among its (space-separated) relation types. @param {LinkHeader} link @param {string} rel */
function hasRel(link, rel) {
    return (link.params.rel || '').toLowerCase().split(/\s+/).includes(rel);
}

/**
 * Base class for every ACME resource (directory, account, order, etc.).
 * Subclasses say what to show (`displayFields`, `children`), what can be done
 * (`methodNames`, `request`) and how the wire format is read (`ingest`).
 */
export class AcmeObject {
    /** @param {StoredObject} stored @param {Env} env */
    constructor(stored, env) {
        this.stored = stored;
        this.env = env;
    }

    get url() { return this.stored.url; }
    get type() { return this.stored.type; }
    get name() { return this.stored.name; }
    get parent() { return this.stored.parent; }
    get resource() { return this.stored.resource; }
    get keyName() { return this.stored.key; }

    /**
     * Parse a response body into a JSON-serializable resource.
     * @param {string} text
     * @returns {any}
     */
    static ingest(text) { return text === '' ? null : JSON.parse(text); }

    get directoryUrl() { return findAncestor(this.env.objectStore, this.url, 'directory'); }

    /** The owning account, which is what signed requests about this object use as `kid`. */
    get accountUrl() { return findAncestor(this.env.objectStore, this.url, 'account'); }

    /** @returns {AcmeDirectory | null} */
    get directory() {
        const stored = this.env.objectStore.get(this.directoryUrl || '');
        return stored ? new AcmeDirectory(stored, this.env) : null;
    }

    /** @returns {Fields} */
    displayFields() { return []; }

    /** @returns {ChildRef[]} */
    children() { return []; }

    /** Methods beyond `reload`, which everything has. @returns {string[]} */
    methodNames() { return []; }

    /**
     * Whether the server offers this method.
     * @param {string} _name
     * @returns {boolean}
     */
    methodEnabled(_name) { return true; }

    /**
     * The request a method makes. `reload` is a POST-as-GET of the object.
     * @param {string} method
     * @returns {AcmeRequest}
     */
    request(method) {
        if (method === 'reload') return this.signedRequest(this.url, this.type, '');
        throw new Error(`${this.type} has no ${method} method`);
    }

    /**
     * A JWS POST from this object's account whose reply replaces this object
     * (or, with no `type`, is not stored).
     * @param {string} url
     * @param {string | null} type
     * @param {any} payload
     * @returns {AcmeRequest}
     */
    signedRequest(url, type, payload) {
        return {
            // The reply is this object, whatever URL the request went to (an order's finalize URL, say).
            url, type, payload, parent: this.parent, name: this.name, storeAt: this.url,
            authenticated: true, method: 'POST',
            key: this.keyName || '', kid: this.accountUrl, directoryUrl: this.directoryUrl,
        };
    }
}

/**
 * The ACME directory resource (RFC 8555 §7.1.1): the URLs of the operations
 * that don't belong to an existing object.
 */
export class AcmeDirectory extends AcmeObject {
    displayFields() {
        return Object.entries(this.resource?.meta || {}).map(
            /** @returns {[string, string]} */
            ([k, v]) => [k, typeof v === 'string' ? v : JSON.stringify(v, null, 2)]);
    }

    /** The methods that need no account; the rest are on AcmeAccount. */
    methodNames() { return ['newNonce', 'newAccount']; }

    methodEnabled(name) { return this.resource?.[name] !== undefined; }

    /**
     * The `externalAccountBinding` for a newAccount payload (RFC 8555 §7.3.4):
     * the account key, bound to the CA's key identifier with its MAC key.
     * @param {string} keyName - the new account's key
     * @param {string} kid - the key identifier the CA handed out
     * @param {string} macKey - the MAC key the CA handed out, base64url
     */
    async externalAccountBinding(keyName, kid, macKey) {
        const url = this.resource?.newAccount;
        if (url === undefined) throw new Error('directory does not advertise newAccount');
        const {publicKey} = await loadKey(this.env, keyName);
        return externalAccountBinding(this.env.subtle, publicKey, {kid, macKey, url});
    }

    /**
     * @param {string} method
     * @param {AcmeAccount} [account] - who is asking, for the methods that need an account
     * @returns {AcmeRequest}
     */
    request(method, account) {
        const url = method === 'reload' ? this.url : this.resource?.[method];
        if (url === undefined) throw new Error(`directory does not advertise ${method}`);
        /** @type {AcmeRequest} */
        const signed = {
            url, authenticated: true, method: 'POST', payload: {},
            key: account?.keyName || '', kid: account?.url ?? null, directoryUrl: this.url,
            type: null, parent: account?.url ?? this.url, name: '',
        };
        switch (method) {
            // Directories and nonces are public: a plain GET and HEAD.
            case 'reload':
                return {...signed, authenticated: false, method: 'GET', payload: '', type: 'directory', parent: '', name: this.name};
            case 'newNonce':
                return {...signed, authenticated: false, method: 'HEAD', payload: ''};
            // No account yet, so the key introduces itself.
            case 'newAccount':
                return {...signed, kid: null, type: 'account', parent: this.url, creates: true};
            case 'newOrder':
                return {...signed, type: 'order', creates: true};
            case 'newAuthz':
                return {...signed, type: 'authorization', creates: true};
            // revokeCert and keyChange reply with nothing worth storing.
            default:
                return signed;
        }
    }
}

/** ACME account (RFC 8555 §7.1.2). */
export class AcmeAccount extends AcmeObject {
    displayFields() {
        const r = this.resource;
        const out = fields(r, ['status', 'termsOfServiceAgreed']);
        if (Array.isArray(r?.contact)) out.push(['contact', r.contact.map(String).join(', ')]);
        return out;
    }

    /** The list of the account's orders, if the server keeps one (RFC 8555 §7.1.2.1). */
    children() {
        const orders = this.resource?.orders;
        return typeof orders === 'string' ? [{url: orders, label: 'orders', type: 'orders'}] : [];
    }

    /** Directory operations, made as this account, then what can be done to the account itself. */
    methodNames() { return ['newNonce', 'newOrder', 'newAuthz', 'revokeCert', 'keyChange', 'update', 'deactivate']; }

    methodEnabled(name) {
        if (name === 'update' || name === 'deactivate') return true;
        return !!this.directory?.methodEnabled(name);
    }

    request(method) {
        if (method === 'reload') return super.request(method);
        // RFC 8555 §7.3.2 and §7.3.6: both are a POST of the changed fields to the account.
        if (method === 'update') return this.signedRequest(this.url, 'account', {contact: this.resource?.contact ?? []});
        if (method === 'deactivate') return this.signedRequest(this.url, 'account', {status: 'deactivated'});
        const directory = this.directory;
        if (!directory) throw new Error(`no directory stored for ${this.url}`);
        return directory.request(method, this);
    }

    /**
     * The two halves of the inner JWS of a key change (RFC 8555 §7.3.5), which
     * the new key signs to show it agrees: a header naming the new key and the
     * keyChange URL (and no nonce), and a payload naming this account and its
     * current key.
     * @param {string} newKeyName
     * @returns {Promise<{protected: object, payload: object}>}
     */
    async keyChangeInner(newKeyName) {
        const url = this.directory?.resource?.keyChange;
        if (url === undefined) throw new Error('directory does not advertise keyChange');
        const newKey = await loadKey(this.env, newKeyName);
        const oldKey = await loadKey(this.env, this.keyName || '');
        return {
            protected: {
                alg: keyTypeOf(newKey.privateKey).jwsAlg,
                jwk: await publicJwk(this.env.subtle, newKey.publicKey),
                url,
            },
            payload: {account: this.url, oldKey: await publicJwk(this.env.subtle, oldKey.publicKey)},
        };
    }

    /**
     * The payload of a keyChange request: the inner JWS, signed by the new
     * key. The request itself is signed by the current key, as usual.
     * @param {string} newKeyName
     * @returns {Promise<object>}
     */
    async keyChangePayload(newKeyName) {
        const inner = await this.keyChangeInner(newKeyName);
        return JSON.parse(await signText({
            env: this.env, key: newKeyName,
            protectedText: JSON.stringify(inner.protected), payloadText: JSON.stringify(inner.payload),
        }));
    }
}

/**
 * Record that an account now signs with another key, once the server has
 * accepted a key change: on the account and on everything stored under it
 * that signed with the old one.
 * @param {Env} env
 * @param {string} accountUrl
 * @param {string} newKeyName
 */
export function rekeyAccount(env, accountUrl, newKeyName) {
    const oldKeyName = env.objectStore.get(accountUrl)?.key;
    for (const {object} of objectTree(env, accountUrl)) {
        if (object.key === oldKeyName) env.objectStore.put({...object, key: newKeyName});
    }
}

/**
 * An account's list of orders (RFC 8555 §7.1.2.1): order URLs, possibly
 * continued on another page named by a Link: rel="next" header.
 */
export class AcmeOrderList extends AcmeObject {
    /** @returns {Fields} */
    displayFields() {
        const orders = this.resource?.orders;
        return Array.isArray(orders) ? [['orders', String(orders.length)]] : [];
    }

    /**
     * The orders belong to the account, so that is where ones we haven't seen
     * are filed, beside those made here with newOrder. A further page is filed
     * under this one.
     */
    children() {
        const orders = this.resource?.orders;
        /** @type {ChildRef[]} */
        const out = (Array.isArray(orders) ? orders : []).filter((url) => typeof url === 'string')
            .map((url) => ({url, label: 'order', type: 'order', parent: this.accountUrl ?? undefined}));
        for (const link of parseLinkHeaders(this.stored.lastResponse?.headers || [])) {
            const url = hasRel(link, 'next') ? resolveUrl(link.url, this.url) : null;
            if (url) out.push({url, label: 'next page', type: 'orders'});
        }
        return out;
    }
}

/** ACME order (RFC 8555 §7.1.3). */
export class AcmeOrder extends AcmeObject {
    displayFields() {
        const r = this.resource;
        const out = fields(r, ['status', 'expires', 'notBefore', 'notAfter', 'finalize', 'certificate']);
        if (Array.isArray(r?.identifiers)) out.push(['identifiers', r.identifiers.map(formatIdentifier).join(', ')]);
        if (r?.error) out.push(['error', JSON.stringify(r.error)]);
        return out;
    }

    children() {
        const r = this.resource;
        /** @type {ChildRef[]} */
        const out = [];
        if (Array.isArray(r?.authorizations)) {
            for (const url of r.authorizations) {
                if (typeof url === 'string') out.push({url, label: 'authorization', type: 'authorization'});
            }
        }
        if (typeof r?.certificate === 'string') out.push({url: r.certificate, label: 'certificate', type: 'certificate'});
        return out;
    }

    methodNames() { return ['finalize']; }

    methodEnabled(name) { return typeof this.resource?.[name] === 'string'; }

    request(method) {
        if (method !== 'finalize') return super.request(method);
        const url = this.resource?.finalize;
        if (typeof url !== 'string') throw new Error('order has no finalize URL');
        return this.signedRequest(url, 'order', {csr: ''});
    }

    /**
     * Accepts a PEM-encoded CSR or base64url-encoded DER. Returns base64url DER.
     * @param {string} csr
     */
    static normalizeCsr(csr) {
        return pemToB64url(csr);
    }
}

/** ACME authorization (RFC 8555 §7.1.4). */
export class AcmeAuthorization extends AcmeObject {
    displayFields() {
        const r = this.resource;
        const out = fields(r, ['status', 'expires', 'wildcard']);
        if (r?.identifier) out.push(['identifier', formatIdentifier(r.identifier)]);
        return out;
    }

    /** An authorization carries its challenges in full, so they need no fetch of their own. */
    children() {
        const challenges = this.resource?.challenges;
        if (!Array.isArray(challenges)) return [];
        return challenges.filter((ch) => ch && typeof ch === 'object' && typeof ch.url === 'string')
            .map((ch) => ({url: ch.url, label: typeof ch.type === 'string' ? ch.type : 'challenge', type: 'challenge', resource: ch}));
    }

    methodNames() { return ['deactivate']; }

    /** RFC 8555 §7.5.2. */
    request(method) {
        if (method === 'deactivate') return this.signedRequest(this.url, 'authorization', {status: 'deactivated'});
        return super.request(method);
    }
}

/**
 * @typedef {Object} ChallengeInstruction
 * @property {string} [text]
 * @property {string} [copiable]
 */

/** @param {SubtleCrypto} subtle @param {string} input */
async function sha256(subtle, input) {
    return new Uint8Array(await subtle.digest("SHA-256", new TextEncoder().encode(input)));
}

/** ACME challenge (RFC 8555 §8). */
export class AcmeChallenge extends AcmeObject {
    displayFields() {
        const r = this.resource;
        const out = fields(r, ['type', 'status', 'token', 'validated']);
        if (r?.error) out.push(['error', JSON.stringify(r.error)]);
        return out;
    }

    methodNames() { return ['respond']; }

    request(method) {
        if (method === 'respond') return this.signedRequest(this.url, 'challenge', {});
        return super.request(method);
    }

    /** `token.thumbprint` (RFC 8555 §8.1), or null without a token or the account key. */
    async keyAuthorization() {
        const token = this.resource?.token;
        const key = this.keyName ? await this.env.keyStore.get(this.keyName) : null;
        if (!token || !key) return null;
        return `${token}.${await jwkThumbprint(this.env.subtle, key.publicKey)}`;
    }

    /**
     * What to set up before responding, as paragraphs and copiable strings.
     * Pure data, no DOM, so the UI and CLI can both present it.
     * @returns {Promise<ChallengeInstruction[]>}
     */
    async instructions() {
        const r = this.resource || {};
        const authz = this.env.objectStore.get(this.parent)?.resource;
        const domain = authz?.identifier?.value || '<domain>';

        if (r.type === 'dns-persist-01') {
            const caDomain = this.directory?.resource?.meta?.caaIdentities?.[0] || '<ca-caa-domain>';
            let value = `${caDomain}; accounturi=${this.accountUrl || '<account-uri>'}`;
            if (authz?.wildcard === true) value += '; policy=wildcard';
            return [
                {text: 'Create a persistent TXT record (does not need to change between renewals):'},
                {copiable: `_validation-persist.${domain}`},
                {text: 'Value:'},
                {copiable: value},
            ];
        }

        const keyAuthz = await this.keyAuthorization();
        if (!keyAuthz) return [];

        if (r.type === 'http-01') {
            return [
                {text: 'Serve the following at:'},
                {copiable: `http://${domain}/.well-known/acme-challenge/${r.token}`},
                {text: 'Content:'},
                {copiable: keyAuthz},
            ];
        }

        if (r.type === 'dns-01' || r.type === 'dns-account-01') {
            return [
                {text: 'Create a TXT record:'},
                {copiable: `_acme-challenge.${domain}`},
                {text: 'Value:'},
                {copiable: b64url(await sha256(this.env.subtle, keyAuthz))},
            ];
        }

        if (r.type === 'tls-alpn-01') {
            const digest = await sha256(this.env.subtle, keyAuthz);
            return [
                {text: 'Serve a TLS connection on port 443 with ALPN protocol "acme-tls/1". The certificate must have:'},
                {text: 'Subject Alternative Name (dNSName):'},
                {copiable: domain},
                {text: 'A critical ACME extension (OID 1.3.6.1.5.5.7.1.31) containing an ASN.1 DER-encoded OctetString of the SHA-256 digest of the key authorization:'},
                {copiable: Array.from(digest, (b) => b.toString(16).padStart(2, '0')).join('')},
            ];
        }

        return [
            {text: 'Key Authorization:'},
            {copiable: keyAuthz},
        ];
    }
}

/**
 * Split a PEM bundle into an array of individual certificate blocks.
 * @param {string} pem
 * @returns {string[]}
 */
export function splitPemChain(pem) {
    const BEGIN = '-----BEGIN CERTIFICATE-----';
    const END = '-----END CERTIFICATE-----';
    /** @type {string[]} */
    const out = [];
    // One pass, whatever the server sent: a block with no end finishes the search.
    for (let from = 0; ;) {
        const begin = pem.indexOf(BEGIN, from);
        const end = begin < 0 ? -1 : pem.indexOf(END, begin + BEGIN.length);
        if (end < 0) return out;
        from = end + END.length;
        out.push(pem.slice(begin, from));
    }
}

/**
 * Split a header value on commas, except those inside "quoted strings" or <targets>.
 * @param {string} value
 * @returns {string[]}
 */
function splitOutsideQuotes(value) {
    /** @type {string[]} */
    const parts = [];
    let start = 0;
    let quoted = false;
    let target = false;
    for (let i = 0; i < value.length; i++) {
        const c = value[i];
        if (quoted) {
            if (c === '\\') i++;
            else if (c === '"') quoted = false;
        } else if (target) {
            if (c === '>') target = false;
        } else if (c === '"') {
            quoted = true;
        } else if (c === '<') {
            target = true;
        } else if (c === ',') {
            parts.push(value.slice(start, i));
            start = i + 1;
        }
    }
    parts.push(value.slice(start));
    return parts;
}

/**
 * @typedef {Object} LinkHeader
 * @property {string} url
 * @property {Record<string, string>} params
 */

/**
 * Parse a set of HTTP response headers (as stored in HttpResponseRecord) into
 * RFC 8288 Link entries. Handles multiple Link-header rows and comma-separated
 * values within one row. Unrecognized entries are silently skipped.
 * @param {Array<[string, string]>} headers
 * @returns {LinkHeader[]}
 */
export function parseLinkHeaders(headers) {
    /** @type {LinkHeader[]} */
    const out = [];
    for (const [name, value] of headers) {
        if (name.toLowerCase() !== 'link') continue;
        for (const part of splitOutsideQuotes(value)) {
            const m = part.match(/<([^>]+)>\s*(.*)/);
            if (!m) continue;
            /** @type {Record<string, string>} */
            const params = {};
            for (const [, key, quoted, bare] of m[2].matchAll(/;\s*([a-zA-Z][a-zA-Z0-9_-]*)\s*=\s*(?:"([^"]*)"|([^;\s]*))/g)) {
                params[key.toLowerCase()] = quoted ?? bare;
            }
            out.push({url: m[1], params});
        }
    }
    return out;
}

/** ACME certificate (RFC 8555 §7.4.2). Wire format is application/pem-certificate-chain. */
export class AcmeCertificate extends AcmeObject {
    /** @param {string} text */
    static ingest(text) {
        return {pem: text, chain: splitPemChain(text)};
    }

    /**
     * The leaf certificate, read: null if it hasn't been fetched or isn't a
     * certificate we can read (it is whatever the server sent).
     * @returns {import("./x509.js").ParsedCertificate | null}
     */
    get leaf() {
        try {
            return parseCertificate(pemToDer(this.resource.chain[0]));
        } catch {
            return null;
        }
    }

    /** The leaf's identifier for renewal information and for an order's `replaces` (RFC 9773 §4.1). */
    get ariCertId() {
        const leaf = this.leaf;
        return leaf ? ariCertId(leaf) : null;
    }

    /** Where the server keeps this certificate's renewal information, if it says it keeps any. */
    get renewalInfoUrl() {
        const base = this.directory?.resource?.renewalInfo;
        const id = this.ariCertId;
        return typeof base === 'string' && id ? `${base.replace(/\/$/, '')}/${id}` : null;
    }

    displayFields() {
        /** @type {Fields} */
        const out = [];
        const leaf = this.leaf;
        if (leaf) {
            out.push(
                ['names', leaf.names.map(formatIdentifier).join(', ')],
                ...(leaf.subject ? [/** @type {[string, string]} */ (['subject', leaf.subject])] : []),
                ['issuer', leaf.issuer],
                ['serial', leaf.serialHex],
                ['notBefore', leaf.notBefore],
                ['notAfter', leaf.notAfter]);
        }
        if (Array.isArray(this.resource?.chain)) out.push(['chain length', String(this.resource.chain.length)]);
        return out;
    }

    methodNames() { return ['revokeCert']; }

    methodEnabled(name) { return !!this.resource?.chain?.[0] && !!this.directory?.methodEnabled(name); }

    /**
     * RFC 8555 §7.6: the leaf goes to the directory's revokeCert URL, signed
     * by the account. (It may instead be signed by the certificate's own key,
     * with no `kid`: see `certificateKey`.)
     * @param {string} method
     */
    request(method) {
        if (method !== 'revokeCert') return super.request(method);
        const url = this.directory?.resource?.revokeCert;
        if (url === undefined) throw new Error('directory does not advertise revokeCert');
        return this.signedRequest(url, null, {certificate: pemToB64url(this.resource?.chain?.[0] ?? '')});
    }

    /** Name of the key this certificate is for (the one that signed its order's CSR), if we know it. */
    get certificateKey() {
        const order = this.env.objectStore.get(findAncestor(this.env.objectStore, this.url, 'order') || '');
        return order?.csrKey || '';
    }

    /** The alternate chains the server offered alongside this one, and its renewal information. */
    children() {
        /** @type {ChildRef[]} */
        const out = this.alternateLinks().map((url) => ({url, label: 'alternate chain', type: 'certificate'}));
        const renewalInfo = this.renewalInfoUrl;
        if (renewalInfo) out.push({url: renewalInfo, label: 'renewalInfo', type: 'renewalInfo'});
        return out;
    }

    /**
     * Alternate-chain URLs from the last fetch's Link: rel="alternate" headers
     * (RFC 8555 §7.4.2). Empty if the cert hasn't been fetched or the server
     * advertised no alternates.
     * @returns {string[]}
     */
    alternateLinks() {
        return parseLinkHeaders(this.stored.lastResponse?.headers || [])
            .filter((l) => hasRel(l, 'alternate'))
            .map((l) => resolveUrl(l.url, this.url))
            .filter((url) => url !== null);
    }
}

/**
 * A certificate's renewal information (RFC 9773 §4.2): when the server would
 * like it renewed. Public, so it is fetched with a plain GET.
 */
export class AcmeRenewalInfo extends AcmeObject {
    displayFields() {
        const r = this.resource;
        /** @type {Fields} */
        const out = [];
        if (r?.suggestedWindow?.start !== undefined) out.push(['window start', String(r.suggestedWindow.start)]);
        if (r?.suggestedWindow?.end !== undefined) out.push(['window end', String(r.suggestedWindow.end)]);
        out.push(...fields(r, ['explanationURL']));
        // How long to wait before asking again (§4.3.2).
        const retryAfter = this.stored.lastResponse?.headers.find(([name]) => name.toLowerCase() === 'retry-after');
        if (retryAfter) out.push(['retry after', retryAfter[1]]);
        return out;
    }

    request(method) {
        if (method !== 'reload') return super.request(method);
        return {...this.signedRequest(this.url, this.type, ''), authenticated: false, method: 'GET'};
    }
}

/** @type {Record<string, typeof AcmeObject>} */
const TYPE_REGISTRY = {
    directory: AcmeDirectory,
    account: AcmeAccount,
    orders: AcmeOrderList,
    order: AcmeOrder,
    authorization: AcmeAuthorization,
    challenge: AcmeChallenge,
    certificate: AcmeCertificate,
    renewalInfo: AcmeRenewalInfo,
};

/** @param {string} type */
function classFor(type) {
    return TYPE_REGISTRY[type] || AcmeObject;
}

/**
 * Map a StoredObject to its AcmeObject subclass instance. Migrates legacy
 * certificate `{value, contentType}` payloads to `{pem, chain}` in place.
 * @param {StoredObject} stored
 * @param {Env} env
 * @returns {AcmeObject}
 */
export function fromStored(stored, env) {
    const r = stored.resource;
    if (stored.type === 'certificate' && r && typeof r === 'object' && 'value' in r && !('pem' in r)) {
        stored = {...stored, resource: AcmeCertificate.ingest(String(r.value))};
        env.objectStore.put(stored);
    }
    return new (classFor(stored.type))(stored, env);
}
