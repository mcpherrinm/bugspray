# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project

ACME (RFC 8555) client written in client-side JavaScript, intended for learning the protocol and testing ACME servers. Per the README: "intended for testing only"; keys live in the browser via WebCrypto/localStorage. No build step — `index.html` loads the modules directly.

## Commands

- `bun test` — run `acme.test.js` (pure-logic coverage for the `acme.js` domain).
- `bun run typecheck` — JSDoc-driven typecheck via `bunx tsc` against `jsconfig.json`. `noImplicitAny` and `strictNullChecks` are off so legacy DOM code in `ui.js`/`nav.js` passes without full annotation; new files in `acme.js` etc. carry JSDoc types for editor help.
- `bun run cli.js <directory-url>` — Node/Bun smoke test that fetches a directory and prints metadata, writing state to `./bugspray-state.json`.
- Browser: serve the repo over HTTP (e.g. `python3 -m http.server`) and open `index.html`. `file://` will not work — the modules need a real origin.

## Architecture

Four layers, all ES modules with no framework:

```
ui.js, nav.js   ← browser DOM (also: cli.js for Node)
     │
     ▼
  acme.js       ← domain: AcmeObject + Directory/Account/Order/
                  Authorization/Challenge/Certificate, NoncePool, postSigned
     │               │
     ▼               ▼
  jws.js         Env typedef (objectStore, keyStore, fetch, subtle)
  (pure crypto)       │
                ┌─────┴─────┐
                ▼           ▼
         browserEnv.js   nodeEnv.js
         (localStorage)  (JSON file)
```

- **`acme.js`** owns every ACME resource as a JSDoc-typed ES6 class. Each subclass provides `displayFields()`, `children()`, `methodNames()`, and — when the wire format isn't JSON — a `static ingest(response)`. `AcmeCertificate.ingest` parses `application/pem-certificate-chain` into `{pem, chain}`; the storage contract is therefore "`resource` is always JSON-serializable", with no content-type sniffing in the network layer. `fromStored` dispatches stored objects to the right class and migrates any legacy `{value, contentType}` certificate payloads in place.
- **`submitRequest`** (in `acme.js`) is the single chokepoint for network requests made by the UI, signed or not: it sends, harvests the reply nonce into the directory's `NoncePool`, runs the type's `ingest`, and persists the response and the captured exchange (`type: null` sends without storing a resource, e.g. `newNonce`). `submitSigned` is a thin JOSE-POST wrapper over it, and `postSigned` (take a nonce, sign, submit) remains for the class methods the CLI uses. `buildProtected` and `signText` are the composer's building blocks: `signText` signs the protected header and payload text verbatim, so hand-edited or invalid JSON still gets a correct signature.
- **`NoncePool`** is one-per-directory, memoized in an in-process registry, and mirrored to the `ObjectStore` as a synthetic `${directoryUrl}/nonces` entry (unchanged wire shape, so old localStorage works). `NoncePool.load` tolerates and migrates pre-timestamp string entries.
- **`storage.js`** persists a single `Map<url, StoredObject>` to `localStorage` under `bugspray`. `createObjectStore()` returns the `ObjectStore` typedef consumed by `acme.js`, so that module never imports `storage.js` directly.
- **`keys.js`** is the one place that knows about key types (ECDSA P-256/384/521, RSA 2048/3072/4096, Ed25519, ML-DSA-44/65/87). `KEY_TYPES` maps each to its WebCrypto generate/import/sign parameters, JWS `alg` and CSR signature OID; `keyTypeOf(cryptoKey)` recovers the type from a key, so nothing else stores it. `supportedKeyTypes` probes the runtime for the newer algorithms. It also owns JWK/PKCS#8 import and export and the storage form (`{private, public}` JWKs, self-describing, so old P-256 records load unchanged). To add a key type, add a `KEY_TYPES` entry.
- **`jws.js`** takes `SubtleCrypto` and a `KeyStore` as explicit parameters — no `window` references — so it works under both the browser (`buildBrowserEnv`) and Bun (`buildNodeEnv`). The `alg` and signing parameters come from the key's type via `keys.js`. `kid === null` embeds the public `jwk` (used for `newAccount` and certificate-key `revokeCert`); otherwise the account URL goes into `kid`. `KeyStore` is `get`/`put`/`list`/`delete`.
- **`csr.js`** is a standalone pure-crypto library (like `jws.js`, `SubtleCrypto` is an explicit parameter) that builds a PKCS#10 CSR from ACME identifiers for any key type in `keys.js`. `generateKeyAndCsr` returns the key plus the CSR as DER/base64url/PEM and the private key as PKCS#8 PEM; `buildCsrDer` is the lower-level "CSR from an existing key" entry point. It hand-rolls the minimal ASN.1 DER (SAN extension for dNSName/iPAddress, raw→DER ECDSA signature conversion) but defers the SubjectPublicKeyInfo and private-key encoding to WebCrypto's `exportKey`. The finalize UI (`runFinalizeOrder`) calls `buildCsrDer` with a key chosen from, or newly added to, the key store, and records that key's name as `csrKey` on the stored order; the CLI (`finalize --gen-csr`) uses `generateKeyAndCsr` and prints the key rather than storing it.
- **`ui.js`** owns layout only. It renders each object through a generic renderer (`displayFields` / `children` / `methodNames`) plus a small specialized renderer that consumes `AcmeChallenge.instructions()`. Every button in the centre pane (Reload, methods, `respond`, `finalize`, Add Directory) only opens a request in the composer via `renderRequester`; none of them send anything.
- **`style.css`** is built on the design tokens in `:root` (colours, one radius, spacing scale, font sizes). Use a token rather than a one-off value.

### Keys

Keys are named entries in the `KeyStore`, independent of any directory or account, and appear under their own "Keys" root in the treeview (`nav.js` builds that branch from `listKeyNames()`; it is not in the object store). The link between a key and what it was used for is recorded on the objects: `key` on an account (and its descendants) is the signing key, `csrKey` on an order is the key that signed its CSR. The key page (`renderKeyPage`) derives its "Used for" list from those fields, and offers PEM/JWK export; the Keys page (`renderKeysPage`) generates or imports keys. The composer's "Signing key" is a dropdown of stored keys defaulting to the account key; nothing in the UI creates a key implicitly.

### Object tree and `parent`

Directory → Account → Order → Authorization → Challenge, with Certificate hanging off Order. The `parent` field in every `StoredObject` is what drives both the treeview (`nav.js`) and the `directoryUrl` / `accountUrl` walks in `AcmeObject`. If you add a resource type, set `parent` correctly or the item ends up at the root and `nav.js` logs a warning.

### Deleting

Every object, nonce pool and key page has a Delete button at the top right (`pageHead` + `deleteButton` in `ui.js`), and every displayed list of children (an object's Children section, the nonce list, the Keys list) has a ✕ beside each row. Deleting an object goes through `deleteObjectTree` in `acme.js`, which removes it and everything beneath it in the `parent` tree and drops any live `NoncePool` it takes with it. Deletes are confirmed in a popover (`confirmPopover`, native `popover="auto"`, so clicking outside dismisses it) that lists everything that will go, children included (`objectTree`), and has its own Delete button, disabled for the first 100ms. Clear Storage uses the same popover and removes everything: all objects and all keys. Single nonces are disposable and delete immediately. Keys are not objects: deleting a directory or account never deletes a key (only Clear Storage and a key's own Delete do).

### Request flow end-to-end

1. User clicks a button in the centre pane. `renderRequester` opens the composer in the right-hand panel (`#poster`); requests with parameters also get a form in the centre pane, built by a per-method helper (`newAccountForm`, `newOrderForm`, …) that returns a `getData()` closure yielding the payload.
2. The composer shows an Authenticated/Unauthenticated toggle (defaulting to what is normal for the request: directory GET and `newNonce` are unauthenticated), URL, signing key, Key ID, nonce, Payload, Protected Header and Signed JWS. Edits cascade downstream and the last edit wins: centre form → Payload; URL/key/Key ID/nonce → Protected Header; Payload or Protected Header (generated or hand-edited) → Signed JWS; a hand-edited Signed JWS is sent as is. The Payload is filled in even with no nonce; only the Protected Header and Signed JWS wait for one. The Payload box is hidden for unauthenticated GET/HEAD, which send no body.
3. Nonces: with "Automatic nonce" checked (the default; the choice lasts for the page load and is not persisted) the composer uses the newest nonce in the pool, fetching one via `newNonce` if the pool is empty, and after a `badNonce` error fills in the fresh nonce for a retry. Unchecked, the nonce field is a free-text box with the pool as suggestions. A nonce leaves the pool when the request is submitted, not when the composer opens.
4. Submit, at the bottom of the composer's Request tab, is the only control that sends a request. It calls `submitRequest`; unauthenticated mode sends a plain GET/HEAD, or a POST with the Payload as the raw body. On success the stored object is written, any `postProcess` stitches child stubs into the tree (`newOrder` creates authz + cert children; `authorization.reload` creates challenge children; etc.), and the UI navigates to the object with the exchange shown on the right.
