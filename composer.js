// The request composer's state, with no DOM in it.
//
// ui.js draws a Composer and feeds it the user's edits; everything about what
// those edits mean lives here: which fields derive from which, when a request
// can be sent, where the nonce comes from, and what Submit sends.

import {
    AcmeDirectory, NoncePool, buildProtected, signText, submitRequest, sendRequest, JOSE_HEADERS,
} from "./acme.js";

/**
 * @typedef {import("./browserEnv.js").Env} Env
 * @typedef {import("./acme.js").AcmeRequest} AcmeRequest
 * @typedef {import("./acme.js").SubmitResult} SubmitResult
 * @typedef {import("./acme.js").NonceEntry} NonceEntry
 */

/**
 * What Submit did.
 * @typedef {Object} SubmitOutcome
 * @property {SubmitResult} result
 * @property {boolean} stored - the reply was stored (at `result.targetUrl`); otherwise the composer is ready to go again
 * @property {boolean} badNonceRetry - the server rejected the nonce and a fresh one is already filled in
 */

/** The text a payload starts as in the Payload box. @param {any} payload */
export function payloadText(payload) {
    return typeof payload === 'string' ? payload : JSON.stringify(payload, null, 2);
}

/** @param {import("./storage.js").HttpResponseRecord} resp */
function isBadNonce(resp) {
    try {
        return JSON.parse(resp.body).type === 'urn:ietf:params:acme:error:badNonce';
    } catch {
        return false;
    }
}

/**
 * One request being composed. The fields are plain text, as the user sees
 * them, and are only changed through the `set…` methods, each of which is one
 * kind of edit. Edits cascade downstream and the last edit wins:
 *
 *   form -> Payload
 *   URL / key / Key ID / nonce -> Protected Header
 *   Payload or Protected Header (generated or hand-edited) -> Signed JWS
 *   Signed JWS (hand-edited) -> sent as is
 *
 * Building the header and signing are asynchronous. Every `set…` method
 * returns a promise that settles once its own cascade has, and `onChange` is
 * called whenever there is something new to draw.
 */
export class Composer {
    /** Each async stage bumps its counter so a slow result can't overwrite a newer one. */
    #protectedSeq = 0;
    #signSeq = 0;
    #nonceSeq = 0;
    /** The form's last payload, as text, so that only a change to the form replaces the Payload. */
    #formPayload;

    /**
     * @param {Object} opts
     * @param {Env} opts.env
     * @param {AcmeRequest} opts.request - what to compose, as the object describes it
     * @param {any} [opts.payload] - the form's starting payload; defaults to the request's own
     * @param {string} [opts.url] - defaults to the request's own
     * @param {boolean} [opts.autoNonce] - whether the composer chooses nonces itself
     * @param {() => void} [opts.onChange] - there is something new to draw
     * @param {() => void} [opts.onNonceFetched] - the composer added to the nonce pool
     */
    constructor({env, request, payload = request.payload, url = request.url, autoNonce = true, onChange, onNonceFetched}) {
        this.env = env;
        this.request = request;
        this.onChange = onChange || (() => {});
        this.onNonceFetched = onNonceFetched || (() => {});

        /** A signed JWS POST, or a plain HTTP request. */
        this.authenticated = request.authenticated;
        /** The HTTP method used when unauthenticated. */
        this.plainMethod = request.authenticated ? 'GET' : request.method;
        this.url = url;
        /** Name of the signing key; '' if none is chosen. A key we don't hold can't be chosen. */
        this.key = this.#storedKey(request.key);
        /** Account URL; '' embeds the public JWK instead. */
        this.kid = request.kid ?? '';
        this.autoNonce = autoNonce;
        this.nonce = '';
        this.payload = this.#formPayload = payloadText(payload);
        this.protectedHeader = '';
        this.signed = '';

        /** Something to say about the nonce: being fetched, or why there isn't one. */
        this.nonceHint = '';
        /** The pool as of the last time the composer looked, for the nonce suggestions. @type {NonceEntry[]} */
        this.nonces = [];
        /** Why the header or signature couldn't be made. */
        this.signError = '';
        this.busy = false;
        /** The last reply that wasn't stored, which is what the Response tab shows. @type {SubmitResult | null} */
        this.lastResult = null;
    }

    /** @param {string} name */
    #storedKey(name) {
        return this.env.keyStore.list().includes(name) ? name : '';
    }

    /** The HTTP method that will be sent. */
    get method() { return this.authenticated ? 'POST' : this.plainMethod; }

    /** GET and HEAD carry no body, so there is no payload to show. */
    get hasPayload() { return this.method === 'POST'; }

    /** A directory is its own directory; everything else already knows which it belongs to. */
    get directoryUrl() { return this.request.type === 'directory' ? this.url : this.request.directoryUrl; }

    get pool() { return new NoncePool(this.env, this.directoryUrl); }

    /** Why the request can't be sent as it stands; '' when it can. */
    get blocker() {
        if (this.url === '') return 'Needs a URL.';
        if (this.authenticated && this.signed === '') {
            return this.signError || (this.nonce === '' ? 'Needs a nonce to sign.' : 'Nothing signed yet.');
        }
        return '';
    }

    get canSubmit() { return !this.busy && this.blocker === ''; }

    /**
     * Whether what is about to be sent is what the form made: its payload, to
     * the request's own URL. A form that keeps a record of what was sent (the
     * key behind a CSR, an account's new key) may only do so when this holds;
     * a payload or URL edited by hand is the user's, and the form knows
     * nothing about it.
     */
    get sendsFormPayload() { return this.payload === this.#formPayload && this.url === this.request.url; }

    /** Begin: the payload is there already; signing follows once there is a nonce. */
    start() {
        this.onChange();
        return this.pickNonce();
    }

    // ---- edits ----

    /** @param {boolean} authenticated */
    async setAuthenticated(authenticated) {
        this.authenticated = authenticated;
        this.onChange();
        if (authenticated) await this.pickNonce();
    }

    /** @param {string} method - GET, HEAD or POST, for an unauthenticated request */
    setPlainMethod(method) {
        this.plainMethod = method;
        this.onChange();
    }

    /** @param {string} url */
    setUrl(url) {
        this.url = url;
        return this.#regenProtected();
    }

    /** @param {string} name - a key that isn't stored chooses none */
    setKey(name) {
        this.key = this.#storedKey(name);
        return this.#regenProtected();
    }

    /** @param {string} kid */
    setKid(kid) {
        this.kid = kid;
        return this.#regenProtected();
    }

    /** @param {string} nonce */
    setNonce(nonce) {
        this.nonce = nonce;
        return this.#regenProtected();
    }

    /** @param {boolean} auto */
    async setAutoNonce(auto) {
        this.autoNonce = auto;
        this.onChange();
        if (auto) await this.pickNonce();
    }

    /** The Payload box was edited by hand. @param {string} text */
    setPayload(text) {
        this.payload = text;
        return this.#resign();
    }

    /**
     * The form's payload, offered whenever the form may have changed. It
     * replaces the Payload (hand edits included) only when it really has.
     * @param {any} payload
     */
    async setFormPayload(payload) {
        const text = payloadText(payload);
        if (text === this.#formPayload) return;
        this.#formPayload = text;
        await this.setPayload(text);
    }

    /** The Protected Header box was edited by hand. @param {string} text */
    setProtectedHeader(text) {
        this.protectedHeader = text;
        return this.#resign();
    }

    /** The Signed JWS box was edited by hand: it is sent as it is. @param {string} text */
    setSigned(text) {
        this.signed = text;
        this.onChange();
    }

    // ---- the cascade ----

    /** URL / key / Key ID / nonce -> Protected Header, then re-sign. */
    async #regenProtected() {
        if (!this.authenticated) {
            this.onChange();
            return;
        }
        const seq = ++this.#protectedSeq;
        this.signError = '';
        if (this.key === '') {
            this.protectedHeader = '';
            this.signError = 'Needs a signing key.';
        } else if (this.nonce === '') {
            this.protectedHeader = '';
        } else {
            try {
                const prot = await buildProtected({
                    env: this.env, url: this.url, key: this.key,
                    kid: this.kid === '' ? null : this.kid,
                    nonce: this.nonce,
                });
                if (seq !== this.#protectedSeq) return;
                this.protectedHeader = JSON.stringify(prot, null, 2);
            } catch (e) {
                if (seq !== this.#protectedSeq) return;
                this.protectedHeader = '';
                this.signError = `Could not build the protected header: ${e.message || e}`;
            }
        }
        await this.#resign();
    }

    /** Payload + Protected Header, exactly as they read now -> Signed JWS. */
    async #resign() {
        if (!this.authenticated) {
            this.onChange();
            return;
        }
        const seq = ++this.#signSeq;
        if (this.protectedHeader === '' || this.key === '') {
            this.signed = '';
            this.onChange();
            return;
        }
        try {
            const signed = await signText({
                env: this.env, key: this.key,
                protectedText: this.protectedHeader, payloadText: this.payload,
            });
            if (seq !== this.#signSeq) return;
            this.signed = signed;
            this.signError = '';
        } catch (e) {
            if (seq !== this.#signSeq) return;
            this.signed = '';
            this.signError = `Could not sign: ${e.message || e}`;
        }
        this.onChange();
    }

    // ---- nonces ----

    /**
     * Automatic nonce: use the newest in the pool, fetching one with newNonce
     * first if the pool is empty. The nonce stays in the pool until the
     * request is submitted. Manual: leave whatever the user picked or typed.
     */
    async pickNonce() {
        if (!this.authenticated) return;
        const seq = ++this.#nonceSeq;
        this.nonceHint = '';
        if (this.autoNonce) {
            const directory = this.env.objectStore.get(this.directoryUrl);
            if (this.pool.entries.length === 0 && directory?.resource?.newNonce) {
                this.nonceHint = 'Pool is empty, fetching a nonce…';
                this.onChange();
                let hint = '';
                try {
                    await sendRequest(this.env, new AcmeDirectory(directory, this.env).request('newNonce'));
                } catch (e) {
                    hint = `Could not fetch a nonce: ${e.message || e}`;
                }
                this.onNonceFetched();
                // While that was out the user may have picked again, typed a
                // nonce of their own, or stopped signing: theirs stands.
                if (seq !== this.#nonceSeq) return;
                if (!this.autoNonce || !this.authenticated) {
                    this.nonceHint = '';
                    this.refreshNonces();
                    this.onChange();
                    return;
                }
                this.nonceHint = hint;
            }
            this.nonce = this.pool.entries.at(-1)?.nonce ?? '';
            if (this.nonce === '' && this.nonceHint === '') {
                this.nonceHint = 'No nonce available for this directory.';
            }
        }
        this.refreshNonces();
        await this.#regenProtected();
    }

    /** Look at the pool again, for the nonce suggestions. */
    refreshNonces() {
        this.nonces = this.pool.entries;
    }

    // ---- sending ----

    /**
     * The key to record on the stored reply: whose object it is, which is not
     * always who signed. A request that embeds its key makes the account, so
     * the key chosen here is the account's; anything else belongs to the
     * account it already did, whatever key this one request was signed with.
     * @param {boolean} authenticated
     */
    #keyToRecord(authenticated) {
        if (authenticated && this.request.kid === null) return this.key;
        return this.request.key || (authenticated ? this.key : '');
    }

    /**
     * Send the request as it reads now: the Signed JWS, or unauthenticated, a
     * plain GET/HEAD or a POST of the Payload as the raw body. If the reply
     * isn't stored, it is kept as `lastResult` and a fresh nonce is picked,
     * ready to go again. Network failures are thrown.
     * @param {{name?: string}} [opts] - `name` for the stored reply, if not the request's own
     * @returns {Promise<SubmitOutcome>}
     */
    async submit({name = this.request.name} = {}) {
        if (this.busy) throw new Error('This request is already on its way.');
        this.busy = true;
        this.onChange();
        const auth = this.authenticated;
        const method = this.method;
        /** @type {Record<string, string>} */
        let headers = {};
        if (auth) headers = JOSE_HEADERS;
        else if (method === 'POST') headers = {'Content-Type': 'application/json'};
        try {
            // The nonce is spent once sent, whatever the server makes of the request.
            if (auth) this.pool.delete(this.nonce);
            const result = await submitRequest({
                env: this.env,
                url: this.url,
                method,
                headers,
                body: auth ? this.signed : this.payload,
                type: this.request.type,
                parent: this.request.parent,
                name,
                creates: this.request.creates,
                // Where the reply belongs is what the object said about its own request, not one whose URL was edited.
                storeAt: this.url === this.request.url ? this.request.storeAt : undefined,
                key: this.#keyToRecord(auth) || undefined,
                directoryUrl: this.directoryUrl,
            });
            if (result.ok && this.request.type) return {result, stored: true, badNonceRetry: false};

            this.lastResult = result;
            this.onChange();
            await this.pickNonce();
            const badNonceRetry = !result.ok && auth && this.autoNonce && this.nonce !== ''
                && isBadNonce(result.lastResponse);
            return {result, stored: false, badNonceRetry};
        } finally {
            this.busy = false;
            this.onChange();
        }
    }
}
