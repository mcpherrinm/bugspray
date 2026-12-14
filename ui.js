import {renderTreeview} from "./nav.js";
import {buildBrowserEnv} from "./browserEnv.js";
import {
    NoncePool, fromStored, formatIdentifier,
    AcmeDirectory, AcmeOrder, AcmeChallenge, AcmeCertificate,
    buildProtected, signText, submitRequest, sendRequest, JOSE_HEADERS,
    deleteObjectTree, objectTree,
} from "./acme.js";
import {buildCsrDer} from "./csr.js";
import {toPem} from "./encoding.js";
import {
    supportedKeyTypes, generateKeyPair, importKeyPair, describeKeyPair, keyTypeOf, DEFAULT_KEY_TYPE,
} from "./keys.js";

/**
 * @typedef {import("./acme.js").AcmeObject} AcmeObject
 * @typedef {import("./acme.js").AcmeRequest} AcmeRequest
 * @typedef {import("./storage.js").StoredObject} StoredObject
 */

const env = buildBrowserEnv();
const store = env.objectStore;

const poker = () => document.getElementById('poker');
const poster = () => document.getElementById('poster');

export function setup() {
    initSplitters();
    document.getElementById('new-directory').addEventListener('click', newDirectory);
    const clearBtn = document.getElementById('clear-storage');
    clearBtn.addEventListener('click', () => {
        const roots = Array.from(store.list()).filter(([, o]) => !o.parent || !store.get(o.parent));
        const keys = env.keyStore.list();
        const items = [
            ...roots.flatMap(([url]) => objectDeletePlan(url).items),
            ...keys.map((name) => ({kind: 'key', detail: name})),
        ];
        confirmPopover(clearBtn, {
            heading: items.length ? 'Clear all stored objects and keys?' : 'Clear storage?',
            items,
            note: keys.length ? "Private keys can't be recovered." : undefined,
            confirmText: 'Clear',
        }, () => {
            for (const name of keys) env.keyStore.delete(name);
            store.clear();
            newDirectory();
        });
    });
    newDirectory();
}

// ---------------------------------------------------------------------------
// Treeview
// ---------------------------------------------------------------------------

/** Tree ids for the key pages. Objects are keyed by URL, so these can't clash. */
const KEYS_ID = 'keys:';
const keyId = (/** @type {string} */ name) => `key:${name}`;

/** Tree id of the page in the centre pane, if it has one. */
let selected = null;

/** Redraw the treeview; call after anything stored changes. */
function renderTree() {
    /** @type {import("./nav.js").TreeNode[]} */
    const nodes = Array.from(store.list(), ([url, o]) => ({
        id: url, parent: o.parent, label: o.name || shortLabel(url), title: url,
        cls: `${o.type}Nav`, open: () => viewObject(url),
    }));
    // Keys live in the KeyStore and belong to no directory, so they get their own root.
    nodes.push({id: KEYS_ID, parent: '', label: 'Keys', cls: 'keysNav', open: renderKeysPage});
    for (const name of env.keyStore.list()) {
        nodes.push({id: keyId(name), parent: KEYS_ID, label: name, cls: 'keyNav', open: () => renderKeyPage(name)});
    }
    renderTreeview(nodes, selected);
}

/** @param {string | null} id */
function select(id) {
    selected = id;
    renderTree();
}

/**
 * Unnamed objects are identified by URL; the last path segment is enough to
 * tell siblings apart (the full URL is in the tooltip and on the page).
 * @param {string} url
 */
function shortLabel(url) {
    try {
        return new URL(url).pathname.split('/').filter(Boolean).pop() || url;
    } catch {
        return url;
    }
}

// ---------------------------------------------------------------------------
// DOM helpers
// ---------------------------------------------------------------------------

/**
 * Create an element, assign `props` to it, and append `children`.
 * @template {keyof HTMLElementTagNameMap} K
 * @param {K} tag
 * @param {Partial<HTMLElementTagNameMap[K]>} [props]
 * @param {...(Node | string)} children
 * @returns {HTMLElementTagNameMap[K]}
 */
function el(tag, props = {}, ...children) {
    const e = document.createElement(tag);
    Object.assign(e, props);
    e.append(...children);
    return e;
}

/** @param {string} className @param {...(Node | string)} children */
function div(className, ...children) {
    return el('div', {className}, ...children);
}

/** @param {string} text @param {(e: MouseEvent) => void} onclick @param {string} [className] */
function button(text, onclick, className = '') {
    return el('button', {type: 'button', className, onclick}, text);
}

/** Navigation rendered as a link-styled button. */
function linkButton(/** @type {string} */ text, /** @type {() => void} */ onclick) {
    return button(text, onclick, 'linkBtn');
}

function option(/** @type {string} */ value, text = value) {
    return el('option', {value}, text);
}

function hintText(/** @type {string} */ text) {
    return el('p', {className: 'hint'}, text);
}

function errorText(/** @type {string} */ text) {
    return el('p', {className: 'errorText'}, text);
}

function textarea(/** @type {string} */ className, value = '', readOnly = false) {
    return el('textarea', {className, value, readOnly});
}

/** A titled block: h2 followed by its content, evenly spaced. */
function section(/** @type {string} */ title, /** @type {Node[]} */ ...nodes) {
    return div('section', el('h2', {}, title), ...nodes);
}

/**
 * Two-column label/value grid.
 * @param {Array<[string, string | Node]>} rows
 */
function fieldList(rows) {
    return el('dl', {className: 'fields'}, ...rows.flatMap(([k, v]) => [el('dt', {}, k), el('dd', {}, v)]));
}

/**
 * A control under an uppercase field label. `grow` is for the textarea rows
 * that share the composer's spare height.
 * @param {string} name
 * @param {HTMLElement} control
 * @param {boolean} [grow]
 */
function labeled(name, control, grow = false) {
    return div(grow ? 'field grow' : 'field', div('fieldLabel', name), control);
}

/** A form row: a <label> for `control`, then whatever goes under it. */
function formRow(/** @type {string} */ labelText, /** @type {HTMLElement} */ control, /** @type {Node[]} */ ...rest) {
    return div('inputWrapper', el('label', {htmlFor: control.id}, labelText), ...rest.length ? rest : [control]);
}

function textInput(/** @type {string} */ id, value = '', placeholder = '') {
    return el('input', {type: 'text', id, value, placeholder});
}

function checkbox(/** @type {string} */ id, /** @type {string} */ labelText, /** @type {Node | string} */ beside) {
    const box = el('input', {type: 'checkbox', id});
    return {box, row: div('checkboxWrapper', el('label', {htmlFor: id}, labelText), div('', box, beside))};
}

/**
 * A list of rows the user can add to and remove from.
 * @template T
 * @param {string} title
 * @param {() => {elt: HTMLElement, getValue: () => T}} createRow
 */
function multi(title, createRow) {
    /** @type {Map<HTMLElement, () => T>} */
    const rows = new Map();
    const list = el('ul', {className: 'multi-list'});
    const add = button('Add', () => {
        const {elt, getValue} = createRow();
        const li = el('li', {className: 'multi-row'}, elt, button('Remove', () => {
            li.remove();
            rows.delete(li);
        }, 'multi-remove danger'));
        rows.set(li, getValue);
        list.appendChild(li);
    }, 'multi-add');
    return {
        elt: div('inputWrapper', el('p', {className: 'fieldLabel'}, title), list, add),
        values: () => Array.from(rows.values(), (getValue) => getValue()),
    };
}

/** Page title block on the left, the page's Delete button on the right. */
function pageHead(/** @type {Node} */ title, /** @type {Node} */ del) {
    return div('pageHead', title, del);
}

function plural(/** @type {number} */ n, /** @type {string} */ noun) {
    return `${n} ${noun}${n === 1 ? '' : 's'}`;
}

// ---------------------------------------------------------------------------
// Deleting
// ---------------------------------------------------------------------------

/**
 * @typedef {Object} DeletePlan
 * @property {string} heading - the question the popover asks
 * @property {Array<{kind: string, detail: string, depth?: number}>} items - everything that will go
 * @property {string} [note] - a consequence worth stating (e.g. what is kept)
 * @property {string} [confirmText] - label for the popover's button; defaults to "Delete"
 */

/**
 * Ask before deleting, in a popover anchored to the button that was clicked.
 * It lists exactly what will be removed and has its own Delete button, which
 * sits away from the original click and is disabled for a moment so a
 * double-click can't go straight through. Clicking elsewhere or pressing
 * Escape dismisses it (native `popover` light-dismiss).
 * @param {HTMLElement} anchor
 * @param {DeletePlan} plan
 * @param {() => void} onConfirm
 */
function confirmPopover(anchor, plan, onConfirm) {
    const go = button(plan.confirmText || 'Delete', () => {
        pop.hidePopover();
        onConfirm();
    }, 'danger solid');
    go.disabled = true;
    setTimeout(() => { go.disabled = false; }, 100);

    const list = el('ul', {className: 'confirmList'}, ...plan.items.map((item) => {
        const li = el('li', {}, el('span', {className: 'confirmKind'}, item.kind), el('span', {}, item.detail));
        li.style.paddingLeft = `${item.depth || 0}rem`;
        return li;
    }));
    const pop = div('confirmPop', el('h2', {}, plan.heading), list);
    pop.setAttribute('popover', 'auto');
    if (plan.note) pop.appendChild(hintText(plan.note));
    pop.appendChild(div('btnRow', go));
    pop.addEventListener('toggle', (e) => {
        if (/** @type {ToggleEvent} */ (e).newState === 'closed') pop.remove();
    });
    document.body.appendChild(pop);
    pop.showPopover();

    // Below the anchor, flipped above or nudged left when it would leave the window.
    const gap = 6;
    const edge = 8;
    const a = anchor.getBoundingClientRect();
    const p = pop.getBoundingClientRect();
    let top = a.bottom + gap;
    if (top + p.height > window.innerHeight - edge) top = Math.max(edge, a.top - gap - p.height);
    const left = Math.max(edge, Math.min(a.left, window.innerWidth - edge - p.width));
    pop.style.top = `${top}px`;
    pop.style.left = `${left}px`;
}

/**
 * A delete control. Unless `plan` is null (single nonces: disposable), a
 * click opens the confirmation popover rather than deleting.
 * @param {string} text - label; pass '✕' with `small` for the per-row form
 * @param {(() => DeletePlan) | null} plan - describes what would be deleted, evaluated at click time
 * @param {() => void} onDelete
 * @param {{small?: boolean, title?: string}} [opts]
 */
function deleteButton(text, plan, onDelete, opts = {}) {
    const b = button(text, (e) => {
        e.stopPropagation();
        if (plan) confirmPopover(b, plan(), onDelete);
        else onDelete();
    }, opts.small ? 'danger small' : 'danger');
    b.title = opts.title || 'Delete';
    return b;
}

/** What deleting this object would remove: itself and everything under it. @returns {DeletePlan} */
function objectDeletePlan(/** @type {string} */ url) {
    const kindOf = (/** @type {StoredObject} */ o) => o.type === 'nonces' ? 'nonce pool' : o.type;
    const tree = objectTree(env, url);
    const items = tree.map(({object, depth}) => ({
        kind: kindOf(object),
        detail: object.type === 'nonces' ? plural(object.resource.nonces.length, 'nonce')
            : object.name ? `${object.name} (${object.url})` : object.url,
        depth,
    }));
    const what = tree.length ? kindOf(tree[0].object) : 'object';
    return {
        heading: items.length > 1 ? `Delete this ${what} and ${items.length - 1} beneath it?` : `Delete this ${what}?`,
        items,
    };
}

/** What deleting a key would remove, and who would be left unable to sign. @returns {DeletePlan} */
function keyDeletePlan(/** @type {string} */ name) {
    const uses = keyUsage(name).length;
    const lost = "The private key can't be recovered.";
    return {
        heading: `Delete key ${name}?`,
        items: [{kind: 'key', detail: name}],
        note: uses ? `Still used by ${plural(uses, 'stored object')}, which won't be able to sign without it. ${lost}` : lost,
    };
}

/**
 * Delete a stored object and everything beneath it, then show its parent (or
 * the Add Directory page if there isn't one).
 */
function deleteObjectAndLeave(/** @type {string} */ url) {
    const parent = store.get(url)?.parent;
    deleteObjectTree(env, url);
    if (parent && store.get(parent)) viewObject(parent);
    else newDirectory();
}

// ---------------------------------------------------------------------------
// Object pages
// ---------------------------------------------------------------------------

/** Show a stored object in the centre pane, and its last exchange on the right. */
async function viewObject(/** @type {string} */ url) {
    const stored = store.get(url);
    if (!stored) return;
    select(url);

    if (stored.type === 'nonces') {
        renderNoncePage(url);
        hidePoster();
        return;
    }

    const obj = fromStored(stored, env);
    const type = obj.type.charAt(0).toUpperCase() + obj.type.slice(1);
    const head = pageHead(
        div('objHeader', el('h1', {}, obj.name ? `${obj.name} ${type}` : type), objUrl(url)),
        deleteButton('Delete', () => objectDeletePlan(url), () => deleteObjectAndLeave(url),
            {title: `Delete this ${obj.type} and everything under it`}));
    const reload = div('btnRow', button('Reload', () => openMethod(obj, 'reload')));

    if (!obj.resource) {
        poker().replaceChildren(head, reload, hintText('Not fetched yet.'));
        hidePoster();
        return;
    }

    const body = renderGeneric(obj);
    if (obj instanceof AcmeChallenge) {
        const items = await obj.instructions();
        if (selected !== url) return; // the user moved on while we were hashing
        if (items.length > 0) {
            body.appendChild(section('Instructions', ...items.map((item) =>
                item.copiable !== undefined
                    ? el('input', {type: 'text', readOnly: true, value: item.copiable, className: 'copiable mono'})
                    : hintText(item.text))));
        }
    }
    const raw = obj instanceof AcmeCertificate
        ? section('PEM', textarea('rawObject', obj.resource.pem ?? ''))
        : section('Resource JSON', textarea('rawObject', JSON.stringify(obj.resource, null, 2)));

    poker().replaceChildren(head, reload, body, raw);
    showLastExchange(obj.stored);
}

/** The object's URL, shown under the page title. */
function objUrl(/** @type {string} */ url) {
    return el('pre', {className: 'objUrl'}, url);
}

/**
 * The part of an object's page every type shares, driven by the AcmeObject:
 * its fields, its children and its methods.
 * @param {AcmeObject} obj
 */
function renderGeneric(obj) {
    const d = div('stack');

    /** @type {Array<[string, string | Node]>} */
    const fields = [...obj.displayFields()];
    if (obj.type === 'account' && obj.keyName) fields.push(['account key', keyLink(obj.keyName)]);
    if (obj.stored.csrKey) fields.push(['certificate key', keyLink(obj.stored.csrKey)]);
    if (fields.length > 0) d.appendChild(fieldList(fields));

    const kids = obj.children();
    if (kids.length > 0) {
        d.appendChild(section('Children', fieldList(kids.map((ch) => {
            // The resource still names a child after we've deleted our copy of it.
            if (!store.get(ch.url)) return [ch.label, `${ch.url} (not stored)`];
            return [ch.label, div('btnRow',
                linkButton(ch.url, () => viewObject(ch.url)),
                deleteButton('✕', () => objectDeletePlan(ch.url), () => {
                    deleteObjectTree(env, ch.url);
                    viewObject(obj.url);
                }, {small: true, title: `Delete this ${ch.label} and everything under it`}))];
        }))));
    }

    const methods = obj.methodNames();
    if (methods.length > 0) {
        d.appendChild(section('Methods', div('btnRow', ...methods.map((m) => {
            const b = button(m, () => openMethod(obj, m), 'method');
            b.disabled = !obj.methodEnabled(m);
            return b;
        }))));
    }
    return d;
}

/**
 * A directory's nonce pool. Leaves the right-hand panel alone so the page can
 * be redrawn under a newNonce response without hiding it.
 * @param {string} url - the pool's storage URL
 */
function renderNoncePage(url) {
    const object = store.get(url);
    if (!object) return;
    const pool = new NoncePool(env, object.parent);
    const directory = store.get(object.parent);

    const head = pageHead(
        div('objHeader', el('h1', {}, 'Nonce Pool'), objUrl(object.parent)),
        deleteButton('Delete', () => objectDeletePlan(url), () => deleteObjectAndLeave(url),
            {title: 'Delete every nonce in this pool'}));

    const newBtn = button('newNonce', () => openMethod(new AcmeDirectory(directory, env), 'newNonce'), 'method');
    newBtn.disabled = !directory?.resource?.newNonce;

    const entries = pool.entries;
    const list = entries.length === 0
        ? hintText('No nonces in the pool.')
        : el('ul', {className: 'nonceList'}, ...entries.map(({nonce, timestamp}) => el('li', {className: 'nonceRow'},
            el('span', {className: 'nonceValue mono'}, nonce),
            el('span', {className: 'nonceTime'}, timestamp ? new Date(timestamp).toLocaleString() : 'unknown time'),
            deleteButton('✕', null, () => {
                pool.delete(nonce);
                renderTree();
                renderNoncePage(url);
            }, {small: true, title: 'Delete nonce'}))));

    poker().replaceChildren(head, div('btnRow', newBtn), list);
}

// ---------------------------------------------------------------------------
// Opening requests
// ---------------------------------------------------------------------------

/**
 * What a centre-pane form can do to the composer beside it.
 * @typedef {Object} FormCtx
 * @property {(name: string) => void} setKey - choose the signing key (e.g. one the form just generated)
 * @property {((name: string) => void) | null} onKeyChange - set by a form that mirrors the signing key
 * @property {((url: string) => void) | null} onStored - set by a form with something to record on the stored reply
 */

/**
 * Builds a method's form into `form` and returns a function yielding the payload.
 * @typedef {(form: HTMLFormElement, obj: AcmeObject, ctx: FormCtx) => () => any} FormBuilder
 */

/** Methods whose payload has a form. The rest start from the request's own payload. @type {Record<string, FormBuilder>} */
const FORMS = {
    newAccount: newAccountForm,
    newOrder: newOrderForm,
    finalize: finalizeForm,
};

/**
 * Open one of an object's methods in the composer. Nothing is sent until the
 * user presses Submit there.
 * @param {AcmeObject} obj
 * @param {string} method
 */
function openMethod(obj, method) {
    const form = FORMS[method];
    renderRequester({
        title: method === 'reload' ? `Reload ${obj.type}` : `Run ${method}`,
        request: obj.request(method),
        buildForm: form && ((f, ctx) => form(f, obj, ctx)),
    });
}

/** Add Directory is a reload of a directory we don't have yet, at a URL the form supplies. */
function newDirectory() {
    select(null);
    const name = textInput('name', "Let's Encrypt Staging");
    const url = textInput('directory-url', "https://acme-staging-v02.api.letsencrypt.org/directory");
    url.className = 'mono';
    const blank = new AcmeDirectory({url: url.value, type: 'directory', name: '', parent: '', resource: null}, env);
    renderRequester({
        title: 'Add Directory',
        request: blank.request('reload'),
        getUrl: () => url.value,
        getName: () => name.value,
        buildForm: (f) => {
            f.append(formRow('Name', name), formRow('URL', url));
            return () => '';
        },
    });
}

/**
 * The directory's termsOfService exactly as the server gave it. It is only a
 * link when it is an https:// URL: anything else (javascript:, data:, http:)
 * is shown but can't be followed from here.
 * @param {any} value
 */
function termsOfService(value) {
    if (value === undefined) return '';
    const raw = typeof value === 'string' ? value : JSON.stringify(value);
    const https = typeof value === 'string' && /^https:\/\//i.test(value);
    return el('pre', {className: 'tosUrl'},
        https ? el('a', {href: value, target: '_blank', rel: 'noopener noreferrer'}, raw) : raw);
}

/** New Account. RFC 8555 §7.3. @type {FormBuilder} */
function newAccountForm(f, obj, ctx) {
    const meta = obj.directory?.resource?.meta || {};

    // The account key mirrors the composer's "Signing key"; the two are kept in step.
    const picker = keyPicker('account-key', 'key');
    const status = hintText('');
    const genBtn = button('Generate key', async () => {
        genBtn.disabled = true;
        try {
            ctx.setKey(await picker.resolve());
            status.innerText = '';
        } catch (e) {
            status.innerText = `${e.message || e}`;
        } finally {
            genBtn.disabled = false;
        }
    });
    picker.onChange = () => { genBtn.hidden = picker.value !== ''; };
    picker.select.addEventListener('change', () => ctx.setKey(picker.value));
    ctx.onKeyChange = picker.choose;
    picker.row.appendChild(genBtn);

    const contact = multi('Contacts (optional)', () => {
        const elt = textInput('', '', 'mailto:admin@example.com');
        return {elt, getValue: () => elt.value};
    });
    const tos = checkbox('tosAgreed', 'Agree to Terms of Service', termsOfService(meta.termsOfService));
    const existing = checkbox('onlyReturnExisting', 'Only return existing', 'Look up the account for this key');

    f.append(formRow('Account key', picker.select, picker.row, status), contact.elt, tos.row, existing.row);
    if (meta.externalAccountRequired) {
        f.appendChild(el('p', {className: 'warnText'}, 'External Account Binding is required, but not implemented.'));
    }

    return () => ({
        termsOfServiceAgreed: tos.box.checked,
        contact: contact.values(),
        onlyReturnExisting: existing.box.checked ? true : undefined,
    });
}

/** New Order. RFC 8555 §7.4. @type {FormBuilder} */
function newOrderForm(f, obj) {
    const profiles = Object.keys(obj.directory?.resource?.meta?.profiles || {});
    const profile = el('select', {id: 'profile'}, option('', 'Default (None)'), ...profiles.map((p) => option(p)));
    if (profiles.length > 0) f.appendChild(formRow('Profile (optional)', profile));

    const identifiers = multi('Identifiers', () => {
        const type = el('select', {}, option('dns'), option('ip'));
        const value = textInput('', '', 'example.com');
        return {elt: div('multi-fields', type, value), getValue: () => ({type: type.value, value: value.value})};
    });
    const notBefore = el('input', {type: 'datetime-local', id: 'notBefore'});
    const notAfter = el('input', {type: 'datetime-local', id: 'notAfter'});
    f.append(identifiers.elt, formRow('Not Before (optional)', notBefore), formRow('Not After (optional)', notAfter));

    const isoTime = (/** @type {HTMLInputElement} */ input) => input.value ? new Date(input.value).toISOString() : undefined;
    return () => ({
        identifiers: identifiers.values(),
        profile: profile.value || undefined,
        notBefore: isoTime(notBefore),
        notAfter: isoTime(notAfter),
    });
}

/** Finalize an order with a CSR: pasted in, or generated here from a stored key. @type {FormBuilder} */
function finalizeForm(f, order, ctx) {
    /** @type {Array<{type: string, value: string}>} */
    const identifiers = order.resource.identifiers || [];
    /** Name of the stored key that signed the CSR now in the form, if we made it. */
    let csrKeyName = null;

    const picker = keyPicker('csr-key', 'cert',
        (name) => name === order.keyName ? `${name} (the account key)` : name);
    const csrInput = textarea('rawObject');
    csrInput.id = 'csr-input';
    csrInput.placeholder = '-----BEGIN CERTIFICATE REQUEST-----\n...\n-----END CERTIFICATE REQUEST-----';
    // A CSR typed or pasted by hand isn't known to be from one of our keys.
    csrInput.addEventListener('input', () => { csrKeyName = null; });

    const status = hintText(identifiers.length
        ? `Will cover: ${identifiers.map(formatIdentifier).join(', ')}`
        : 'This order has no identifiers to put in a CSR.');
    const genBtn = button('Generate CSR', async () => {
        genBtn.disabled = true;
        try {
            const name = await picker.resolve();
            const pair = await env.keyStore.get(name);
            if (!pair) throw new Error(`key ${name} not found`);
            csrInput.value = toPem(await buildCsrDer(env.subtle, pair, identifiers), 'CERTIFICATE REQUEST');
            // Let the composer rebuild the payload and signature.
            csrInput.dispatchEvent(new Event('input', {bubbles: true}));
            csrKeyName = name;
            status.innerText = `CSR signed with ${name} (${keyTypeOf(pair.privateKey).label}).`
                + (name === order.keyName ? ' That is the account key: expect the CA to reject it.' : '');
        } catch (e) {
            status.innerText = `Could not generate the CSR: ${e.message || e}`;
        } finally {
            genBtn.disabled = false;
        }
    });
    genBtn.disabled = identifiers.length === 0;
    picker.row.appendChild(genBtn);

    f.append(
        formRow('Certificate key', picker.select, picker.row, status),
        formRow('CSR (PEM or Base64url-encoded DER)', csrInput));

    // Remember which key the certificate will be for (shown on the key's page).
    ctx.onStored = (url) => {
        if (csrKeyName) store.put({...store.get(url), csrKey: csrKeyName});
    };
    return () => ({csr: AcmeOrder.normalizeCsr(csrInput.value)});
}

// ---------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------

/** First unused name of the form `${prefix}${n}`. */
function nextKeyName(/** @type {string} */ prefix) {
    const names = env.keyStore.list();
    let n = 1;
    while (names.includes(`${prefix}${n}`)) n++;
    return `${prefix}${n}`;
}

function keyLink(/** @type {string} */ name) {
    return linkButton(name, () => renderKeyPage(name));
}

/** A <select> of the key types this browser can generate, filled in asynchronously. */
function keyTypeSelect() {
    const sel = el('select', {title: 'Key type'});
    supportedKeyTypes(env.subtle).then((types) => {
        sel.append(...types.map((t) => option(t.id, t.label)));
        sel.value = DEFAULT_KEY_TYPE;
    });
    return sel;
}

/** Validate a name for a key about to be stored; returns it trimmed. */
function checkNewKeyName(/** @type {string} */ raw) {
    const name = raw.trim();
    if (name === '') throw new Error('Give the key a name.');
    if (env.keyStore.list().includes(name)) throw new Error(`A key named ${name} already exists.`);
    return name;
}

/** Generate a key and store it under a new name. */
async function createKey(/** @type {string} */ rawName, /** @type {string} */ typeId) {
    const name = checkNewKeyName(rawName);
    await env.keyStore.put(name, await generateKeyPair(env.subtle, typeId || DEFAULT_KEY_TYPE));
    renderTree();
    return name;
}

const NEW_KEY = '\u0000new';

/**
 * Choose a stored key or make a new one: a <select> of the stored keys plus
 * "New key…", which reveals name and type inputs. Nothing is generated until
 * `resolve()` is called.
 * @param {string} id - id for the <select>
 * @param {string} prefix - new keys are suggested the names `${prefix}1`, `${prefix}2`, …
 * @param {(name: string) => string} [optionText]
 */
function keyPicker(id, prefix, optionText = (name) => name) {
    const sel = el('select', {id});
    const nameInput = el('input', {type: 'text', placeholder: 'key name', title: 'Key name', value: nextKeyName(prefix)});
    const typeSel = keyTypeSelect();
    const newFields = div('multi-fields', nameInput, typeSel);
    const picker = {
        select: sel,
        /** The select and the new-key inputs, side by side. */
        row: div('multi-row', sel, newFields),
        /** Called whenever the choice changes, by the user or by `choose`. */
        onChange: () => {},
        /** Name of the chosen stored key; '' while "New key…" is chosen. */
        get value() { return sel.value === NEW_KEY ? '' : sel.value; },
        /** Refill from the key store and choose `name` ("New key…" if there is no such key). */
        choose(/** @type {string} */ name) {
            const names = env.keyStore.list();
            sel.replaceChildren(option(NEW_KEY, 'New key…'), ...names.map((n) => option(n, optionText(n))));
            sel.value = names.includes(name) ? name : NEW_KEY;
            newFields.hidden = sel.value !== NEW_KEY;
            picker.onChange();
        },
        /** The chosen key's name, generating and storing it first if it is a new one. */
        async resolve() {
            if (picker.value !== '') return picker.value;
            const name = await createKey(nameInput.value, typeSel.value);
            nameInput.value = nextKeyName(prefix);
            picker.choose(name);
            return name;
        },
    };
    sel.addEventListener('change', () => picker.choose(sel.value));
    picker.choose('');
    return picker;
}

/**
 * What a key has been used for: the accounts it signs for, and the orders
 * whose CSR it signed (shown as the certificate once there is one).
 * @param {string} name
 * @returns {Array<[string, string]>} [label, url] pairs
 */
function keyUsage(name) {
    const objects = Array.from(store.list(), ([, o]) => o);
    /** @type {Array<[string, string]>} */
    const out = objects.filter((o) => o.type === 'account' && o.key === name).map((o) => ['account', o.url]);
    for (const o of objects) {
        if (o.type !== 'order' || o.csrKey !== name) continue;
        const certUrl = o.resource?.certificate;
        if (certUrl && store.get(certUrl)) out.push(['certificate', certUrl]);
        else out.push(['order (no certificate yet)', o.url]);
    }
    return out;
}

function deleteKey(/** @type {string} */ name) {
    env.keyStore.delete(name);
    renderKeysPage();
}

/** The Keys overview: every stored key, plus a form to generate or import one. */
async function renderKeysPage() {
    select(KEYS_ID);
    hidePoster();

    const rows = [];
    for (const name of env.keyStore.list()) {
        let what;
        try {
            what = keyTypeOf((await env.keyStore.get(name)).privateKey).label;
        } catch (e) {
            what = `unreadable: ${e.message || e}`;
        }
        const uses = keyUsage(name).length;
        rows.push(el('li', {}, div('btnRow',
            keyLink(name),
            hintText(`${what}, ${uses ? plural(uses, 'use') : 'unused'}`),
            deleteButton('✕', () => keyDeletePlan(name), () => deleteKey(name), {small: true, title: `Delete key ${name}`}))));
    }
    const list = rows.length ? el('ul', {className: 'linkList'}, ...rows) : hintText('No keys yet.');

    // Add key: generate one, or import a pasted one.
    const nameInput = textInput('key-name', nextKeyName('key'));
    const typeSel = keyTypeSelect();
    typeSel.id = 'key-type';
    const typeRow = formRow('Key type', typeSel);
    const importArea = textarea('short');
    importArea.id = 'key-import';
    importArea.placeholder = '-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----\n\nor a private JWK: {"kty": ...}';
    const importRow = formRow('Private key (PKCS#8 PEM or JWK)', importArea);

    let importing = false;
    const setMode = (/** @type {boolean} */ imp) => {
        importing = imp;
        genBtn.classList.toggle('active', !importing);
        impBtn.classList.toggle('active', importing);
        typeRow.hidden = importing;
        importRow.hidden = !importing;
    };
    const genBtn = button('Generate', () => setMode(false));
    const impBtn = button('Import', () => setMode(true));
    setMode(false);

    const status = hintText('');
    const addBtn = button('Add key', async () => {
        addBtn.disabled = true;
        status.className = 'hint';
        status.innerText = importing ? 'Importing…' : 'Generating…';
        try {
            let name;
            if (importing) {
                name = checkNewKeyName(nameInput.value);
                await env.keyStore.put(name, await importKeyPair(env.subtle, importArea.value));
            } else {
                name = await createKey(nameInput.value, typeSel.value);
            }
            renderKeyPage(name);
        } catch (e) {
            status.className = 'errorText';
            status.innerText = `${e.message || e}`;
            addBtn.disabled = false;
        }
    }, 'go');

    const form = el('form', {},
        formRow('Name', nameInput), div('btnRow', div('segmented', genBtn, impBtn)), typeRow, importRow, addBtn, status);
    poker().replaceChildren(el('h1', {}, 'Keys'), list, section('Add key', form));
}

/** One key: its type and fingerprint, what it's been used for, and exports. */
async function renderKeyPage(/** @type {string} */ name) {
    select(keyId(name));
    hidePoster();
    const head = pageHead(el('h1', {}, `${name} Key`),
        deleteButton('Delete', () => keyDeletePlan(name), () => deleteKey(name), {title: `Delete key ${name}`}));

    let info;
    try {
        const pair = await env.keyStore.get(name);
        if (!pair) throw new Error('no such key');
        info = await describeKeyPair(env.subtle, pair);
    } catch (e) {
        poker().replaceChildren(head, errorText(`Could not load this key: ${e.message || e}`));
        return;
    }

    const uses = keyUsage(name);
    const usage = section('Used for', uses.length
        ? fieldList(uses.map(([what, url]) => [what, linkButton(url, () => viewObject(url))]))
        : hintText('Not used for any account or certificate yet.'));

    // Exports: the private key only appears when asked for.
    const exportArea = textarea('short', '', true);
    exportArea.hidden = true;
    const exports = /** @type {Array<[string, string]>} */ ([
        ['Private key (PEM)', info.privatePem],
        ['Private key (JWK)', JSON.stringify(info.privateJwk, null, 2)],
        ['Public key (PEM)', info.publicPem],
    ]).map(([text, value]) => button(text, () => {
        exportArea.value = value;
        exportArea.hidden = false;
    }));

    poker().replaceChildren(
        head,
        fieldList([['type', info.type.label], ['JWS alg', info.type.jwsAlg], ['thumbprint', info.thumbprint]]),
        usage,
        section('Public key (JWK)', textarea('short', JSON.stringify(info.publicJwk, null, 2), true)),
        section('Export', div('btnRow', ...exports), exportArea),
    );
}

// ---------------------------------------------------------------------------
// The right-hand panel: composer and last exchange
// ---------------------------------------------------------------------------

function hidePoster() {
    poster().hidden = true;
    poster().replaceChildren();
}

/**
 * Fill the right-hand panel: a title row with a close button, then Request and
 * Response tabs over the two panes.
 * @param {string} title
 * @param {HTMLElement} reqPane
 * @param {HTMLElement} respPane
 * @returns {(which: 'req' | 'resp') => void} switches tab
 */
function showPoster(title, reqPane, respPane) {
    const activate = (/** @type {'req' | 'resp'} */ which) => {
        reqTab.classList.toggle('active', which === 'req');
        respTab.classList.toggle('active', which === 'resp');
        reqPane.hidden = which !== 'req';
        respPane.hidden = which !== 'resp';
    };
    const reqTab = button('Request', () => activate('req'), 'tabBtn');
    const respTab = button('Response', () => activate('resp'), 'tabBtn');
    const close = button('✕', hidePoster, 'posterClose');
    close.title = 'Close';
    poster().replaceChildren(
        div('posterHead', el('h2', {}, title), close), div('tabBar', reqTab, respTab), reqPane, respPane);
    poster().hidden = false;
    return activate;
}

/** Pretty-print a JSON body if it parses, else return it as it is. */
function prettyBody(/** @type {string} */ body) {
    try {
        return JSON.stringify(JSON.parse(body), null, 2);
    } catch {
        return body;
    }
}

function headerLines(/** @type {Array<[string, string]>} */ headers) {
    return el('pre', {}, headers.map(([k, v]) => `${k}: ${v}`).join('\n'));
}

/** Status, headers and body of a response. @param {import("./storage.js").HttpResponseRecord} resp */
function responseView(resp) {
    const ok = resp.status >= 200 && resp.status < 300;
    return [
        labeled('Status', el('p', {className: ok ? 'statusOk' : 'statusErr'}, `${resp.status} ${resp.statusText}`)),
        labeled('Headers', headerLines(resp.headers)),
        labeled('Body', el('pre', {}, prettyBody(resp.body))),
    ];
}

/** The stored object's last HTTP exchange, if it has one, in the right-hand panel. */
function showLastExchange(/** @type {StoredObject} */ stored) {
    const {lastRequest: req, lastResponse: resp} = stored;
    if (!req || !resp) {
        hidePoster();
        return;
    }
    const reqPane = div('tabPane',
        labeled('Request Line', el('pre', {}, `${req.method} ${req.url}`)),
        labeled('Headers', headerLines(Object.entries(req.headers))),
        labeled('Body', el('pre', {}, prettyBody(req.body))));
    showPoster('Last exchange', reqPane, div('tabPane', ...responseView(resp)))('resp');
}

/**
 * Whether the composer chooses nonces itself. Lives for this page load only:
 * unchecking "Automatic nonce" sticks until it is re-checked or the page is
 * reloaded, and is deliberately not persisted.
 */
let autoNonce = true;

/** @param {import("./storage.js").HttpResponseRecord} resp */
function isBadNonce(resp) {
    try {
        return JSON.parse(resp.body).type === 'urn:ietf:params:acme:error:badNonce';
    } catch {
        return false;
    }
}

/**
 * @typedef {Object} RequesterCfg
 * @property {string} title
 * @property {AcmeRequest} request - what to compose, as the object describes it
 * @property {(form: HTMLFormElement, ctx: FormCtx) => () => any} [buildForm] - a centre-pane form for the
 *   payload, returning a function that yields it; without one the centre pane stays as it is
 * @property {() => string} [getUrl] - when the form owns the URL (Add Directory)
 * @property {() => string} [getName] - when the form owns the stored object's name
 */

/**
 * Open a request in the composer (right-hand panel). Every request the UI can
 * make goes through here, and the composer's Submit button is the only thing
 * that sends one.
 *
 * Edits cascade downstream and the last edit wins:
 *   centre form -> Payload
 *   URL / key / Key ID / nonce -> Protected Header
 *   Payload or Protected Header (generated or hand-edited) -> Signed JWS
 *   Signed JWS (hand-edited) -> sent as is
 *
 * @param {RequesterCfg} cfg
 */
function renderRequester(cfg) {
    const {request} = cfg;

    // ---- centre pane: the form only edits the payload ----
    const form = el('form');
    /** @type {FormCtx} */
    const ctx = {setKey: () => {}, onKeyChange: null, onStored: null};
    const getPayload = cfg.buildForm ? cfg.buildForm(form, ctx) : () => request.payload;
    if (cfg.buildForm) poker().replaceChildren(el('h1', {}, cfg.title), form);

    // ---- right pane: composer ----
    // Mode: signed JWS, or a plain unauthenticated request.
    let authenticated = request.authenticated;
    let plainMethod = request.authenticated ? 'GET' : request.method;
    const authBtn = button('Authenticated', () => setMode(true));
    const unauthBtn = button('Unauthenticated', () => setMode(false));
    const methodSelect = el('select', {title: 'HTTP method'}, option('GET'), option('HEAD'), option('POST'));

    const urlInput = textInput('', cfg.getUrl ? cfg.getUrl() : request.url);
    // A directory is its own directory; everything else already knows which it belongs to.
    const dirUrl = () => request.type === 'directory' ? urlInput.value : request.directoryUrl;
    const pool = () => new NoncePool(env, dirUrl());

    const keySelect = el('select');
    /** Offer every stored key; `chosen` wins if it exists, else nothing is chosen. */
    const refreshKeyOptions = (/** @type {string} */ chosen) => {
        const names = env.keyStore.list();
        keySelect.replaceChildren(...names.map((n) => option(n)));
        if (!names.includes(chosen)) {
            keySelect.prepend(option('', names.length ? 'choose a key…' : 'no keys yet'));
            chosen = '';
        }
        keySelect.value = chosen;
    };
    refreshKeyOptions(request.key);
    const kidInput = textInput('', request.kid ?? '', 'empty: embed the public JWK');
    const keyRow = div('fieldRow', labeled('Signing key', keySelect), labeled('Key ID (account URL)', kidInput));

    const autoBox = el('input', {type: 'checkbox', id: 'auto-nonce', checked: autoNonce});
    const nonceInput = textInput('');
    nonceInput.setAttribute('list', 'nonce-options');
    const nonceOptions = el('datalist', {id: 'nonce-options'});
    const nonceHint = hintText('');
    const nonceField = div('field',
        div('fieldHead', div('fieldLabel', 'Nonce'),
            div('btnRow', autoBox, el('label', {htmlFor: 'auto-nonce', className: 'checkLabel'}, 'Automatic nonce'))),
        nonceInput, nonceOptions, nonceHint);

    const notice = div('notice');
    notice.hidden = true;

    const payloadArea = el('textarea');
    const protectedArea = el('textarea');
    const signedArea = el('textarea');
    const payloadField = labeled('Payload', payloadArea, true);
    const protectedField = labeled('Protected Header', protectedArea, true);
    const signedField = labeled('Signed JWS', signedArea, true);

    const submitBtn = button('Submit', () => doSubmit(), 'go');
    const submitHint = hintText('');

    const reqPane = div('tabPane composer',
        div('composerBody',
            div('btnRow', div('segmented', authBtn, unauthBtn), methodSelect),
            labeled('URL', urlInput), keyRow, nonceField, notice,
            payloadField, protectedField, signedField),
        div('composerFooter', submitBtn, submitHint));
    const respPane = div('tabPane', hintText('Nothing sent yet.'));
    const activate = showPoster(cfg.title, reqPane, respPane);
    activate('req');

    // ---- state ----
    let busy = false;
    let signError = '';
    // Each async stage bumps its counter so a slow result can't overwrite a newer one.
    let protectedSeq = 0;
    let signSeq = 0;

    function updateSubmit() {
        let why = '';
        if (urlInput.value === '') {
            why = 'Needs a URL.';
        } else if (authenticated && signedArea.value === '') {
            why = signError || (nonceInput.value === '' ? 'Needs a nonce to sign.' : 'Nothing signed yet.');
        }
        submitBtn.disabled = busy || why !== '';
        submitHint.innerText = why;
    }

    function applyMode() {
        authBtn.classList.toggle('active', authenticated);
        unauthBtn.classList.toggle('active', !authenticated);
        keyRow.hidden = nonceField.hidden = protectedField.hidden = signedField.hidden = !authenticated;
        methodSelect.disabled = authenticated;
        methodSelect.value = authenticated ? 'POST' : plainMethod;
        // GET and HEAD carry no body, so there is no payload to show.
        payloadField.hidden = methodSelect.value !== 'POST';
        updateSubmit();
    }

    function setMode(/** @type {boolean} */ auth) {
        authenticated = auth;
        applyMode();
        if (auth) pickNonce();
    }

    function applyNonceMode() {
        nonceInput.readOnly = autoNonce;
        nonceInput.placeholder = autoNonce ? '' : 'pick from the pool or type one';
    }

    function refreshNonceOptions() {
        nonceOptions.replaceChildren(...pool().entries.map(({nonce, timestamp}) => {
            const opt = option(nonce, '');
            if (timestamp) opt.label = new Date(timestamp).toLocaleTimeString();
            return opt;
        }));
    }

    /** Centre form -> Payload. */
    function syncPayloadFromForm() {
        const payload = getPayload();
        payloadArea.value = typeof payload === 'string' ? payload : JSON.stringify(payload, null, 2);
    }

    /** URL / key / Key ID / nonce -> Protected Header, then re-sign. */
    async function regenProtected() {
        if (!authenticated) {
            updateSubmit();
            return;
        }
        const seq = ++protectedSeq;
        signError = '';
        if (keySelect.value === '') {
            protectedArea.value = '';
            signError = 'Needs a signing key.';
        } else if (nonceInput.value === '') {
            protectedArea.value = '';
        } else {
            try {
                const prot = await buildProtected({
                    env, url: urlInput.value, key: keySelect.value,
                    kid: kidInput.value === '' ? null : kidInput.value,
                    nonce: nonceInput.value,
                });
                if (seq !== protectedSeq) return;
                protectedArea.value = JSON.stringify(prot, null, 2);
            } catch (e) {
                if (seq !== protectedSeq) return;
                protectedArea.value = '';
                signError = `Could not build the protected header: ${e.message || e}`;
            }
        }
        await resign();
    }

    /** Payload + Protected Header, exactly as they read now -> Signed JWS. */
    async function resign() {
        if (!authenticated) {
            updateSubmit();
            return;
        }
        const seq = ++signSeq;
        if (protectedArea.value === '' || keySelect.value === '') {
            signedArea.value = '';
            updateSubmit();
            return;
        }
        try {
            const signedBody = await signText({
                env, key: keySelect.value,
                protectedText: protectedArea.value, payloadText: payloadArea.value,
            });
            if (seq !== signSeq) return;
            signedArea.value = signedBody;
            signError = '';
        } catch (e) {
            if (seq !== signSeq) return;
            signedArea.value = '';
            signError = `Could not sign: ${e.message || e}`;
        }
        updateSubmit();
    }

    /**
     * Automatic nonce: use the newest in the pool, fetching one with newNonce
     * first if the pool is empty. The nonce stays in the pool until the
     * request is submitted. Manual: leave whatever the user picked or typed.
     */
    async function pickNonce() {
        if (!authenticated) return;
        nonceHint.innerText = '';
        if (autoNonce) {
            const directory = store.get(dirUrl());
            if (pool().entries.length === 0 && directory?.resource?.newNonce) {
                nonceHint.innerText = 'Pool is empty, fetching a nonce…';
                try {
                    await sendRequest(env, new AcmeDirectory(directory, env).request('newNonce'));
                    nonceHint.innerText = '';
                } catch (e) {
                    nonceHint.innerText = `Could not fetch a nonce: ${e.message || e}`;
                }
                renderTree();
            }
            nonceInput.value = pool().entries.at(-1)?.nonce ?? '';
            if (nonceInput.value === '' && nonceHint.innerText === '') {
                nonceHint.innerText = 'No nonce available for this directory.';
            }
        }
        refreshNonceOptions();
        await regenProtected();
    }

    // ---- wiring ----
    const onFormEdit = () => {
        syncPayloadFromForm();
        if (cfg.getUrl && urlInput.value !== cfg.getUrl()) {
            urlInput.value = cfg.getUrl();
            regenProtected();
        } else {
            resign();
        }
    };
    // 'click' covers the Add / Remove row buttons, which fire no input event.
    for (const ev of ['input', 'change', 'click']) form.addEventListener(ev, onFormEdit);

    urlInput.addEventListener('input', regenProtected);
    kidInput.addEventListener('input', regenProtected);
    nonceInput.addEventListener('input', regenProtected);
    nonceInput.addEventListener('focus', refreshNonceOptions);
    keySelect.addEventListener('change', () => {
        ctx.onKeyChange?.(keySelect.value);
        regenProtected();
    });
    ctx.setKey = (name) => {
        refreshKeyOptions(name);
        regenProtected();
    };
    payloadArea.addEventListener('input', resign);
    protectedArea.addEventListener('input', resign);
    signedArea.addEventListener('input', updateSubmit);
    autoBox.addEventListener('change', () => {
        autoNonce = autoBox.checked;
        applyNonceMode();
        if (autoNonce) pickNonce();
    });
    methodSelect.addEventListener('change', () => {
        plainMethod = methodSelect.value;
        applyMode();
    });

    async function doSubmit() {
        busy = true;
        updateSubmit();
        notice.hidden = true;
        const auth = authenticated;
        const method = methodSelect.value;
        /** @type {Record<string, string>} */
        let headers = {};
        if (auth) headers = JOSE_HEADERS;
        else if (method === 'POST') headers = {'Content-Type': 'application/json'};
        try {
            // The nonce is spent once sent, whatever the server makes of the request.
            if (auth) pool().delete(nonceInput.value);
            const result = await submitRequest({
                env,
                url: urlInput.value,
                method,
                headers,
                body: auth ? signedArea.value : payloadArea.value,
                type: request.type,
                parent: request.parent,
                name: cfg.getName ? cfg.getName() : request.name,
                key: keySelect.value || undefined,
                directoryUrl: dirUrl(),
            });

            if (result.ok && request.type) {
                ctx.onStored?.(result.targetUrl);
                viewObject(result.targetUrl); // shows the stored exchange in the right-hand panel
                return;
            }

            // Nothing was stored, so stay here with the response, ready to go again.
            renderTree();
            if (store.get(selected)?.type === 'nonces') renderNoncePage(selected);
            respPane.replaceChildren(
                ...(result.error ? [errorText(result.error)] : []), ...responseView(result.lastResponse));
            await pickNonce();
            if (!result.ok && auth && autoNonce && nonceInput.value !== '' && isBadNonce(result.lastResponse)) {
                notice.innerText = 'The server rejected the nonce (badNonce). A fresh one is filled in: submit again.';
                notice.hidden = false;
                activate('req');
            } else {
                activate('resp');
            }
        } catch (e) {
            renderTree();
            respPane.replaceChildren(errorText(`Request failed: ${e.message || e}`));
            activate('resp');
        } finally {
            busy = false;
            updateSubmit();
        }
    }

    // Kick off: the payload is there immediately; signing follows once a nonce is.
    syncPayloadFromForm();
    applyNonceMode();
    applyMode();
    pickNonce();
}

// ---------------------------------------------------------------------------
// Column splitters
// ---------------------------------------------------------------------------

/**
 * Let the user drag the dividers between the columns. Each `.splitter` names
 * the column it resizes (`data-resizes`) and which side of it that column is
 * on (`data-side`).
 */
function initSplitters() {
    for (const sp of /** @type {NodeListOf<HTMLElement>} */ (document.querySelectorAll('.splitter'))) {
        sp.addEventListener('mousedown', (e) => {
            const target = document.getElementById(sp.dataset.resizes);
            e.preventDefault();
            sp.classList.add('dragging');
            const startX = e.clientX;
            const startWidth = target.offsetWidth;
            // A column to the right of its splitter grows as the mouse moves left.
            const direction = sp.dataset.side === 'right' ? -1 : 1;

            const onMove = (/** @type {MouseEvent} */ mv) => {
                target.style.width = `${Math.max(120, startWidth + direction * (mv.clientX - startX))}px`;
            };
            const onUp = () => {
                sp.classList.remove('dragging');
                document.removeEventListener('mousemove', onMove);
                document.removeEventListener('mouseup', onUp);
            };
            document.addEventListener('mousemove', onMove);
            document.addEventListener('mouseup', onUp);
        });
    }
}
