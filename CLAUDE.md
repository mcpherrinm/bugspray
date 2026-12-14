# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project

ACME (RFC 8555) client written in client-side JavaScript, intended for learning the protocol and testing ACME servers. Per the README: "intended for testing only"; keys live in the browser via WebCrypto/localStorage. No build step — `index.html` loads the modules directly.

## Commands

- `bun test` — unit tests (`acme.test.js`, `composer.test.js`, `keys.test.js`, `csr.test.js`, `x509.test.js`, sharing the in-memory Env in `testEnv.js`) plus `acme.integration.test.js`, which runs the request flow against a local Pebble and skips itself when none is reachable. Its issuance test (finalize, certificate, renewal information, `replaces`, revokeCert) only runs with `PEBBLE_ALWAYS_VALID=1`, against a Pebble started with `PEBBLE_VA_ALWAYS_VALID=1 PEBBLE_VA_NOSLEEP=1`, as CI does.
- `bun run typecheck` — JSDoc-driven typecheck via `bunx tsc` against `jsconfig.json`. `noImplicitAny` and `strictNullChecks` are off so legacy DOM code in `ui.js`/`nav.js` passes without full annotation; new files in `acme.js` etc. carry JSDoc types for editor help.
- `bun run cli.js help` — the Bun CLI: the same objects and methods as the browser, one command at a time, with state in `./bugspray-state.json`.
- Browser: serve the repo over HTTP (e.g. `python3 -m http.server`) and open `index.html`. `file://` will not work — the modules need a real origin.

## Architecture

Layers, all ES modules with no framework:

```
ui.js, nav.js   ← browser DOM (also: cli.js for Bun)
     │
     ▼
 composer.js    ← the request composer's state, no DOM (browser only)
     │
     ▼
  acme.js       ← the protocol: AcmeObject + Directory/Account/Order/
                  Authorization/Challenge/Certificate, NoncePool,
                  submitRequest / sendRequest
     │               │
     ▼               ▼
  jws.js         Env typedef (objectStore, keyStore, fetch, subtle)
  keys.js, csr.js,    │
  x509.js             │
  (pure crypto) ┌─────┴─────┐
                ▼           ▼
         browserEnv.js   nodeEnv.js
         (localStorage)  (JSON file)
```

The division of labour: `acme.js` knows the protocol, the front ends know how to present it, and both follow whatever the server's objects say comes next. If a front end needs to know a URL, a `kid`, a storage type or a parent, it asks the object.

- **`acme.js`** owns every ACME resource as a JSDoc-typed ES6 class. Each subclass provides `displayFields()`, `children()`, `methodNames()` / `methodEnabled()`, `request(method)` and, when the wire format isn't JSON, a `static ingest(text)`. `AcmeCertificate.ingest` parses `application/pem-certificate-chain` into `{pem, chain}`; the storage contract is therefore "`resource` is always JSON-serializable", with no content-type sniffing in the network layer. `fromStored` dispatches stored objects to the right class and migrates any legacy `{value, contentType}` certificate payloads in place.
- **`request(method)`** returns an `AcmeRequest`: the URL, whether it is a signed POST or a plain GET/HEAD, the signing key and `kid`, the minimal payload, and where the reply goes in the tree (`type`, `parent`, `name`, and `storeAt`: the URL it is stored at when the reply has no `Location`, which for a request about an existing object is that object, e.g. Pebble's finalize reply). `reload` exists on everything (POST-as-GET; a plain GET for the directory). An account's methods are the directory's URLs requested as that account, so `AcmeAccount.request` delegates to `AcmeDirectory.request(method, account)`. Besides the directory's operations an account has `update` and `deactivate`, an authorization `deactivate`, and a certificate `revokeCert` (its leaf, to the directory's revokeCert URL; `certificateKey` names the key it could be signed with instead of the account's). The composer, the CLI and the integration test all start from these; nothing else spells out what a method sends.
- **`submitRequest`** is the single chokepoint for network requests, signed or not: it sends, harvests the reply's nonce into the directory's `NoncePool`, runs the type's `ingest`, and persists the reply with the captured exchange (`type: null` sends without storing, e.g. `newNonce`). It then stores each of the new object's `children()`: an unfetched stub (`resource: null`) if the child isn't stored yet, or the child itself when the reply embeds it. That is how an order's authorizations and a certificate's alternate chains get into the tree as stubs, and how an authorization's challenges arrive (and are refreshed on every reload of the authorization) without a request of their own. Replies are not trusted to keep the tree a tree: a successful reply whose body `ingest` can't read, or whose `Location` names an object of another type or one of its own ancestors, is not stored and comes back with `ok: false` and `error` set, exchange included, so the front ends can still show what the server sent. `sendRequest` is the no-hand-editing path for the CLI and tests (take a nonce, sign, submit). `buildProtected` and `signText` are the composer's building blocks: `signText` signs the protected header and payload text verbatim, so hand-edited or invalid JSON still gets a correct signature. Signing never creates a key: an unknown key name is an error.
- **`NoncePool`** is a stateless view over a synthetic `${directoryUrl}/nonces` entry in the `ObjectStore` (so it shows in the treeview, survives reloads, and old localStorage works). Construct one wherever it's needed; it tolerates pre-timestamp string entries.
- **`storage.js`** holds the storage typedefs and `createObjectStore()`, the browser `ObjectStore`: one `Map<url, StoredObject>` written whole to `localStorage` under `bugspray`. Only `browserEnv.js` imports it; everything else goes through `env.objectStore`.
- **`encoding.js`** is base64url and PEM, shared by the crypto modules.
- **`keys.js`** is the one place that knows about key types (ECDSA P-256/384/521, RSA 2048/3072/4096, Ed25519, ML-DSA-44/65/87). `KEY_TYPES` maps each to its WebCrypto generate/import/sign parameters, JWS `alg` and CSR signature OID; `keyTypeOf(cryptoKey)` recovers the type from a key, so nothing else stores it. `supportedKeyTypes` probes the runtime for the newer algorithms. It also owns JWK/PKCS#8 import and export and the storage form (`{private, public}` JWKs, self-describing, so old P-256 records load unchanged). To add a key type, add a `KEY_TYPES` entry.
- **`jws.js`** is `protect` (build the protected header) and `sign` (sign header and payload text verbatim). `SubtleCrypto` and the key are explicit parameters — no `window` references — so it works under both the browser (`buildBrowserEnv`) and Bun (`buildNodeEnv`). The `alg` and signing parameters come from the key's type via `keys.js`. `kid === null` embeds the public `jwk` (used for `newAccount` and certificate-key `revokeCert`); otherwise the account URL goes into `kid`. `KeyStore` is `get`/`put`/`list`/`delete`.
- **`csr.js`** is a standalone pure-crypto library (like `jws.js`, `SubtleCrypto` is an explicit parameter) that builds a PKCS#10 CSR from ACME identifiers for any key type in `keys.js`. `generateKeyAndCsr` returns the key plus the CSR as DER/base64url/PEM and the private key as PKCS#8 PEM; `buildCsrDer` is the lower-level "CSR from an existing key" entry point. It hand-rolls the minimal ASN.1 DER (SAN extension for dNSName/iPAddress, raw→DER ECDSA signature conversion) but defers the SubjectPublicKeyInfo and private-key encoding to WebCrypto's `exportKey`. The finalize form (`finalizeForm`) calls `buildCsrDer` with a key chosen from, or newly added to, the key store, and records that key's name as `csrKey` on the stored order; the CLI (`finalize --gen-csr`) uses `generateKeyAndCsr` and prints the key rather than storing it.
- **`x509.js`** is the DER reader to `csr.js`'s writer: `parseCertificate` reads a certificate's serial, issuer, subject, validity, subjectAltName and authority key identifier, and `ariCertId` builds the RFC 9773 identifier from them. It verifies nothing and throws on bytes that aren't a certificate. `AcmeCertificate` uses it for `leaf` (null when unreadable), its display fields, `ariCertId` (also what the newOrder form's Replaces offers) and `renewalInfoUrl`. Renewal information is its own object type (`AcmeRenewalInfo`, a plain GET), listed among the certificate's `children()` when the directory advertises `renewalInfo`, so it is filed under the certificate as a stub like any other child.
- **`ui.js`** owns layout only. Every object page is the same renderer (`displayFields` / `children` / `methodNames`), plus `AcmeChallenge.instructions()` for challenges and the PEM for certificates. Every button in the centre pane (Reload, the methods, Add Directory) calls `openMethod`, which hands `obj.request(method)` to the composer (`renderRequester`); none of them send anything. `FORMS` maps the methods that have a payload form to its builder; the rest start from the request's own payload. DOM is built with `el(tag, props, ...children)`.
- **`composer.js`** is the composer's state with no DOM in it: a `Composer` holds the fields as text (URL, key, Key ID, nonce, Payload, Protected Header, Signed JWS), and each `set…` method is one kind of edit, cascading downstream with the last edit winning. It also owns the sequence guards that stop a slow signature overwriting a newer one, nonce picking (`pickNonce`), `blocker` / `canSubmit`, and `submit()`, which returns whether the reply was stored and whether a badNonce retry is ready. `renderRequester` in `ui.js` only builds the controls, copies them from the `Composer` in `draw()` (via `onChange`) and passes edits in. Composer behaviour is tested in `composer.test.js` without a browser; change it there, not in `ui.js`.
- **`nav.js`** draws the treeview from a flat list of `{id, parent, label, cls, open}` nodes and remembers which are collapsed. It knows nothing about objects or keys: `renderTree` in `ui.js` builds the list.
- Text from a server is only ever shown as text. The one URL the UI turns into a link is the directory's `termsOfService` on the newAccount form, and only when it starts with `https://`; otherwise it is shown raw (`termsOfService()` in `ui.js`).
- **`style.css`** is built on the design tokens in `:root` (colours, one radius, spacing scale, font sizes). Use a token rather than a one-off value.

### Keys

Keys are named entries in the `KeyStore`, independent of any directory or account, and appear under their own "Keys" root in the treeview (`renderTree` adds that branch from the key store; it is not in the object store). The link between a key and what it was used for is recorded on the objects: `key` on an account (and its descendants) is the signing key, `csrKey` on an order is the key that signed its CSR. The key page (`renderKeyPage`) derives its "Used for" list from those fields, and offers PEM/JWK export; the Keys page (`renderKeysPage`) generates or imports keys. An account changes key with `keyChange`: its payload is an inner JWS signed by the new key (`AcmeAccount.keyChangeInner` gives the two halves, which `keyChangeForm` shows for editing and signs; `keyChangePayload` does it in one step), and once the server accepts, `rekeyAccount` moves `key` to the new name on the account and everything under it (the form's `onAccepted` hook). The composer's "Signing key" is a dropdown of stored keys defaulting to the account key; nothing creates a key implicitly: the forms' `keyPicker` generates one only when asked, and the CLI only for `newAccount`.

### Object tree and `parent`

Directory → Account → Order → Authorization → Challenge, with Certificate hanging off Order. The `parent` field in every `StoredObject` is what drives both the treeview and the `directoryUrl` / `accountUrl` walks in `AcmeObject` (`findAncestor`). If you add a resource type, have its parent list it in `children()` and give its `request()` the right `parent`, or the item ends up at the root and `nav.js` logs a warning.

### Deleting

Every object, nonce pool and key page has a Delete button at the top right (`pageHead` + `deleteButton` in `ui.js`), and every displayed list of children (an object's Children section, the nonce list, the Keys list) has a ✕ beside each row. Deleting an object goes through `deleteObjectTree` in `acme.js`, which removes it and everything beneath it in the `parent` tree. Deletes are confirmed in a popover (`confirmPopover`, native `popover="auto"`, so clicking outside dismisses it) that lists everything that will go, children included (`objectTree`), and has its own Delete button, disabled for the first 100ms. Clear Storage uses the same popover and removes everything: all objects and all keys. Single nonces are disposable and delete immediately. Keys are not objects: deleting a directory or account never deletes a key (only Clear Storage and a key's own Delete do).

### Request flow end-to-end

1. User clicks a button in the centre pane. `openMethod` asks the object for the request and `renderRequester` opens it in the composer in the right-hand panel (`#poster`); methods in `FORMS` also get a form in the centre pane (`newAccountForm`, `newOrderForm`, `finalizeForm`, `revokeCertForm`, `keyChangeForm`), whose builder returns a closure yielding the payload.
2. The composer shows an Authenticated/Unauthenticated toggle (defaulting to what is normal for the request: directory GET and `newNonce` are unauthenticated), URL, signing key, Key ID, nonce, Payload, Protected Header and Signed JWS. Edits cascade downstream and the last edit wins: centre form → Payload (only when the form's own output changes, so a click in the form doesn't discard a hand-edited Payload); URL/key/Key ID/nonce → Protected Header; Payload or Protected Header (generated or hand-edited) → Signed JWS; a hand-edited Signed JWS is sent as is. The Payload is filled in even with no nonce; only the Protected Header and Signed JWS wait for one. The Payload box is hidden for unauthenticated GET/HEAD, which send no body.
3. Nonces: with "Automatic nonce" checked (the default; the choice lasts for the page load and is not persisted) the composer uses the newest nonce in the pool, fetching one via `newNonce` if the pool is empty, and after a `badNonce` error fills in the fresh nonce for a retry. Unchecked, the nonce field is a free-text box with the pool as suggestions. A nonce leaves the pool when the request is submitted, not when the composer opens.
4. Submit, at the bottom of the composer's Request tab, is the only control that sends a request. It calls `Composer.submit`, which calls `submitRequest`; unauthenticated mode sends a plain GET/HEAD, or a POST with the Payload as the raw body. On success the reply is stored along with the children it names, and the UI navigates to the object with the exchange shown on the right; otherwise the composer stays open on the Response tab with a fresh nonce picked.
