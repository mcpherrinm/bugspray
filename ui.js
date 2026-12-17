import {renderTreeview, pageHash, hashPage} from "./nav.js";
import {buildBrowserEnv} from "./browserEnv.js";
import {
    NoncePool, fromStored, formatIdentifier,
    AcmeDirectory, AcmeOrder, AcmeChallenge, AcmeCertificate,
    deleteObjectTree, objectTree, signText, rekeyAccount,
} from "./acme.js";
import {Composer} from "./composer.js";
import {buildCsrDer} from "./csr.js";
import {toPem, pemToB64url} from "./encoding.js";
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
    // Back, Forward and a hand-edited fragment all arrive here.
    window.addEventListener('popstate', route);
    route();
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
        id: url, parent: o.parent, label: o.name || TYPE_LABELS[o.type] || shortLabel(url), title: url,
        cls: `${o.type}Nav`, open: () => viewObject(url),
    }));
    // Keys live in the KeyStore and belong to no directory, so they get their own root.
    nodes.push({id: KEYS_ID, parent: '', label: 'Keys', cls: 'keysNav', open: renderKeysPage});
    for (const name of env.keyStore.list()) {
        nodes.push({id: keyId(name), parent: KEYS_ID, label: name, cls: 'keyNav', open: () => renderKeyPage(name)});
    }
    renderTreeview(nodes, selected);
}

/** True while `route` is showing the page the address bar already names. */
let routing = false;

/**
 * Mark a page as the one in the centre pane, and put it in the address bar.
 * Going somewhere new is a history entry, so Back returns from it; a page
 * shown in place of one the address named but we don't have replaces that entry.
 * @param {string | null} id
 */
function select(id) {
    selected = id;
    if (hashPage(location.hash) !== id) {
        const url = pageHash(id) || location.pathname + location.search;
        if (routing) history.replaceState(null, '', url);
        else history.pushState(null, '', url);
    }
    renderTree();
}

/** Show the page the address bar's fragment names, or Add Directory if we have no such page. */
function route() {
    const id = hashPage(location.hash);
    const key = id?.startsWith('key:') ? id.slice('key:'.length) : null;
    routing = true;
    try {
        if (id === KEYS_ID) renderKeysPage();
        else if (key !== null && env.keyStore.list().includes(key)) renderKeyPage(key);
        else if (id !== null && store.get(id)) viewObject(id);
        else newDirectory();
    } finally {
        routing = false;
    }
}

/** What to call the types whose URL says nothing useful: there is only one of each under its parent. */
const TYPE_LABELS = {orders: 'Orders', renewalInfo: 'Renewal info'};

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
    const type = TYPE_LABELS[obj.type] || obj.type.charAt(0).toUpperCase() + obj.type.slice(1);
    const head = pageHead(
        div('objHeader', el('h1', {}, obj.name ? `${obj.name} ${type}` : type), objUrl(url)),
        deleteButton('Delete', () => objectDeletePlan(url), () => deleteObjectAndLeave(url),
            {title: `Delete this ${obj.type} and everything under it`}));
    const reload = div('btnRow', button('Reload', () => openMethod(obj, 'reload')));

    if (!obj.resource) {
        // A stub has never been asked for; anything else was, and the answer is on the right.
        poker().replaceChildren(head, reload, ...(stored.lastResponse ? [] : [hintText('Not fetched yet.')]));
        showLastExchange(stored);
        return;
    }

    // Whatever the server sent, the page still has its title, Delete, Reload
    // and the raw resource: enough to see what is wrong and get rid of it.
    let body;
    try {
        body = renderGeneric(obj);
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
    } catch (e) {
        if (selected !== url) return;
        console.error(e);
        body = errorText(`Could not display this ${obj.type}: ${e.message || e}`);
    }
    const pem = obj instanceof AcmeCertificate ? obj.resource.pem : undefined;
    const raw = typeof pem === 'string'
        ? section('PEM', textarea('rawObject', pem))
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
    const certKey = obj.type === 'certificate' ? /** @type {AcmeCertificate} */ (obj).certificateKey : obj.stored.csrKey;
    if (certKey) fields.push(['certificate key', keyLink(certKey)]);
    if (fields.length > 0) d.appendChild(fieldList(fields));

    const kids = obj.children();
    if (kids.length > 0) {
        d.appendChild(section('Children', fieldList(kids.map((ch) => {
            // The resource still names a child after we've deleted our copy of it.
            const kid = store.get(ch.url);
            if (!kid) return [ch.label, `${ch.url} (not stored)`];
            // Something else we hold has that URL: it isn't this object's child to open or delete.
            if (kid.type !== ch.type) return [ch.label, `${ch.url} (stored as ${kid.type})`];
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
 * @property {(kid: string) => void} setKid - set the Key ID; '' embeds the signing key's public JWK
 * @property {() => void} keysChanged - the form added a key to the key store
 * @property {((name: string) => void) | null} onKeyChange - set by a form that mirrors the signing key
 * @property {(() => (result: import("./acme.js").SubmitResult, stored: boolean) => void) | null} onSubmit - set by a
 *   form that keeps a record of what was sent. Called at Submit, and only when the form's own payload is what is
 *   going to the request's own URL; it notes what the form holds at that moment and returns what to do with the
 *   outcome, so that edits to the form while the request is out change nothing.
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
    revokeCert: revokeCertForm,
    keyChange: keyChangeForm,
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
    const directory = obj.directory;
    const meta = directory?.resource?.meta || {};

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
    // External account binding: the account key, MACed with a key the CA handed out.
    const eabKid = textInput('eab-kid');
    const eabMacKey = textInput('eab-mac-key');
    eabKid.className = eabMacKey.className = 'mono';
    const eabStatus = hintText('');
    /** The binding for the fields and account key as they are now, if they make one. */
    let binding;
    let bindingSeq = 0;
    const bind = async () => {
        const seq = ++bindingSeq;
        let made;
        let problem = '';
        if (eabKid.value !== '' && eabMacKey.value !== '' && picker.value !== '') {
            try {
                made = await directory.externalAccountBinding(picker.value, eabKid.value, eabMacKey.value);
            } catch (e) {
                problem = `${e.message || e}`;
            }
        }
        if (seq !== bindingSeq) return;
        binding = made;
        eabStatus.innerText = problem;
        f.dispatchEvent(new Event('change'));
    };
    eabKid.addEventListener('input', bind);
    eabMacKey.addEventListener('input', bind);

    picker.onChange = () => {
        genBtn.hidden = picker.value !== '';
        bind();
    };
    picker.select.addEventListener('change', () => ctx.setKey(picker.value));
    ctx.onKeyChange = picker.choose;
    picker.row.appendChild(genBtn);

    const contact = multi('Contacts (optional)', () => {
        const elt = textInput('', '', 'mailto:admin@example.com');
        return {elt, getValue: () => elt.value};
    });
    const tos = checkbox('tosAgreed', 'Agree to Terms of Service', termsOfService(meta.termsOfService));
    const existing = checkbox('onlyReturnExisting', 'Only return existing', 'Look up the account for this key');

    const optional = meta.externalAccountRequired ? '' : ' (optional)';
    f.append(
        formRow('Account key', picker.select, picker.row, status), contact.elt, tos.row, existing.row,
        formRow(`External account key ID${optional}`, eabKid),
        formRow(`External account MAC key, base64url${optional}`, eabMacKey, eabMacKey, eabStatus));

    return () => ({
        termsOfServiceAgreed: tos.box.checked,
        contact: contact.values(),
        onlyReturnExisting: existing.box.checked ? true : undefined,
        externalAccountBinding: binding,
    });
}

/**
 * The certificates stored under an account that a new order could replace:
 * each one's ARI identifier, and a label to pick it by.
 * @param {string} accountUrl
 * @returns {Array<{id: string, label: string}>}
 */
function replaceableCertificates(accountUrl) {
    /** @type {Map<string, string>} */
    const byId = new Map();
    for (const {object} of objectTree(env, accountUrl)) {
        if (object.type !== 'certificate' || !object.resource) continue;
        const cert = /** @type {AcmeCertificate} */ (fromStored(object, env));
        const id = cert.ariCertId;
        if (!id || byId.has(id)) continue;
        const leaf = cert.leaf;
        byId.set(id, `${leaf.names.map((n) => n.value).join(', ') || leaf.subject} (serial ${leaf.serialHex})`);
    }
    return Array.from(byId, ([id, label]) => ({id, label}));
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
    // RFC 9773 §5: an order can say which certificate it renews, by that certificate's ARI identifier.
    const replaceable = obj.directory?.resource?.renewalInfo ? replaceableCertificates(obj.accountUrl) : [];
    const replaces = el('select', {id: 'replaces'},
        option('', 'None'), ...replaceable.map(({id, label}) => option(id, label)));
    if (replaceable.length > 0) f.appendChild(formRow('Replaces (optional)', replaces));

    const notBefore = el('input', {type: 'datetime-local', id: 'notBefore'});
    const notAfter = el('input', {type: 'datetime-local', id: 'notAfter'});
    f.append(identifiers.elt, formRow('Not Before (optional)', notBefore), formRow('Not After (optional)', notAfter));

    const isoTime = (/** @type {HTMLInputElement} */ input) => input.value ? new Date(input.value).toISOString() : undefined;
    return () => ({
        identifiers: identifiers.values(),
        profile: profile.value || undefined,
        replaces: replaces.value || undefined,
        notBefore: isoTime(notBefore),
        notAfter: isoTime(notAfter),
    });
}

/** Finalize an order with a CSR: pasted in, or generated here from a stored key. @type {FormBuilder} */
function finalizeForm(f, order, ctx) {
    /** @type {Array<{type: string, value: string}>} */
    const identifiers = Array.isArray(order.resource?.identifiers) ? order.resource.identifiers : [];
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
            ctx.keysChanged();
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
    ctx.onSubmit = () => {
        const sentWith = csrKeyName;
        return (result, stored) => {
            if (stored && sentWith) store.put({...store.get(result.targetUrl), csrKey: sentWith});
        };
    };
    return () => ({csr: AcmeOrder.normalizeCsr(csrInput.value)});
}

/**
 * Change an account's key. RFC 8555 §7.3.5. The payload is itself a JWS, signed
 * by the new key: its two halves are filled in for the key chosen here and can
 * be edited, and whatever they read is signed with that key to make the payload.
 * @type {FormBuilder}
 */
function keyChangeForm(f, obj, ctx) {
    const account = /** @type {import("./acme.js").AcmeAccount} */ (obj);
    const picker = keyPicker('new-account-key', 'key',
        (name) => name === account.keyName ? `${name} (the current key)` : name);
    const status = hintText('');
    const innerProtected = textarea('short');
    innerProtected.id = 'inner-protected';
    const innerPayload = textarea('short');
    innerPayload.id = 'inner-payload';

    /** The inner JWS as it was last signed, and the key that signed it. */
    let inner = null;
    let innerKey = '';
    // Each async step bumps this so a slow one can't overwrite a newer one.
    let seq = 0;

    /** Sign the two halves as they read now, and hand the composer its new payload. */
    const sign = async (problem = '') => {
        const mine = ++seq;
        const key = picker.value;
        let signed = null;
        status.innerText = problem;
        if (key !== '' && innerProtected.value !== '') {
            try {
                signed = JSON.parse(await signText({
                    env, key, protectedText: innerProtected.value, payloadText: innerPayload.value,
                }));
            } catch (e) {
                status.innerText = `Could not sign with ${key}: ${e.message || e}`;
            }
        }
        if (mine !== seq) return;
        inner = signed;
        innerKey = key;
        f.dispatchEvent(new Event('change'));
    };

    /** Fill both halves in for the chosen key. */
    const fill = async () => {
        const mine = ++seq;
        let parts = null;
        let problem = '';
        if (picker.value !== '') {
            try {
                parts = await account.keyChangeInner(picker.value);
            } catch (e) {
                problem = `${e.message || e}`;
            }
        }
        if (mine !== seq) return;
        innerProtected.value = parts ? JSON.stringify(parts.protected, null, 2) : '';
        innerPayload.value = parts ? JSON.stringify(parts.payload, null, 2) : '';
        await sign(problem);
    };

    const genBtn = button('Generate key', async () => {
        genBtn.disabled = true;
        try {
            await picker.resolve();
            ctx.keysChanged();
        } catch (e) {
            status.innerText = `${e.message || e}`;
        } finally {
            genBtn.disabled = false;
        }
    });
    picker.onChange = () => {
        genBtn.hidden = picker.value !== '';
        fill();
    };
    picker.row.appendChild(genBtn);
    innerProtected.addEventListener('input', () => sign());
    innerPayload.addEventListener('input', () => sign());

    f.append(
        formRow('New account key', picker.select, picker.row, status),
        formRow('Inner protected header', innerProtected),
        formRow('Inner payload', innerPayload));

    // The server has switched keys, so our record of the account must too.
    ctx.onSubmit = () => {
        const newKey = innerKey;
        return (result) => {
            if (!result.ok || newKey === '') return;
            rekeyAccount(env, account.url, newKey);
            if (!f.isConnected) return;
            // The account as it is now, beside the exchange that changed it.
            viewObject(account.url);
            showLastExchange(result);
        };
    };
    picker.onChange();
    return () => inner ?? {};
}

/** CRLReason codes (RFC 5280 §5.3.1) a revocation request may carry. */
const REVOCATION_REASONS = [
    [0, 'unspecified'], [1, 'keyCompromise'], [2, 'cACompromise'], [3, 'affiliationChanged'], [4, 'superseded'],
    [5, 'cessationOfOperation'], [6, 'certificateHold'], [8, 'removeFromCRL'], [9, 'privilegeWithdrawn'],
    [10, 'aACompromise'],
];

/**
 * Revoke a certificate. RFC 8555 §7.6. On a certificate the leaf is filled
 * in, and if we hold the certificate's own key the request can be signed with
 * that instead of the account key; on an account any certificate can be pasted.
 * @type {FormBuilder}
 */
function revokeCertForm(f, obj, ctx) {
    const cert = obj instanceof AcmeCertificate ? obj : null;
    const certInput = textarea('rawObject', cert?.resource.chain[0] ?? '');
    certInput.id = 'revoke-certificate';
    certInput.placeholder = '-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----';
    const reason = el('select', {id: 'revoke-reason'},
        option('', 'None'), ...REVOCATION_REASONS.map(([code, name]) => option(String(code), `${code}: ${name}`)));
    f.append(formRow('Certificate (PEM or Base64url-encoded DER)', certInput), formRow('Reason (optional)', reason));

    const certKey = cert?.certificateKey;
    if (certKey && env.keyStore.list().includes(certKey)) {
        const account = obj.request('revokeCert');
        const signer = el('select', {id: 'revoke-signer'},
            option('account', `Account key (${account.key})`), option('certificate', `Certificate key (${certKey})`));
        signer.addEventListener('change', () => {
            // The certificate's key belongs to no account, so it introduces itself.
            ctx.setKey(signer.value === 'certificate' ? certKey : account.key);
            ctx.setKid(signer.value === 'certificate' ? '' : account.kid ?? '');
        });
        // The other way round: a key chosen in the composer is one of these two, or neither.
        ctx.onKeyChange = (name) => {
            if (name === certKey) signer.value = 'certificate';
            else if (name === account.key) signer.value = 'account';
        };
        f.appendChild(formRow('Sign with', signer));
    }

    return () => ({
        certificate: pemToB64url(certInput.value),
        reason: reason.value === '' ? undefined : Number(reason.value),
    });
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
    if (selected !== KEYS_ID) return; // the user moved on while the keys were loading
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
            // Unless the user has gone elsewhere meanwhile: then just let the tree show it.
            if (form.isConnected) renderKeyPage(name);
            else renderTree();
        } catch (e) {
            status.className = 'errorText';
            status.innerText = `${e.message || e}`;
            addBtn.disabled = false;
        }
    }, 'go');

    const form = el('form', {},
        formRow('Name', nameInput), div('btnRow', div('segmented', genBtn, impBtn)), typeRow, importRow, addBtn, status);
    // Enter in the name box adds the key; it never submits the form to the server.
    form.addEventListener('submit', (e) => {
        e.preventDefault();
        if (!addBtn.disabled) addBtn.click();
    });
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
        if (selected === keyId(name)) poker().replaceChildren(head, errorText(`Could not load this key: ${e.message || e}`));
        return;
    }
    if (selected !== keyId(name)) return; // the user moved on while the key was loading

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

/**
 * An HTTP exchange in the right-hand panel: a stored object's last one, if it has one, or a reply's.
 * @param {Pick<StoredObject, 'lastRequest' | 'lastResponse'>} stored
 */
function showLastExchange(stored) {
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
 * What the fields mean and how an edit to one changes the others is the
 * `Composer` in composer.js. This draws one and passes it the user's edits.
 *
 * @param {RequesterCfg} cfg
 */
function renderRequester(cfg) {
    const {request} = cfg;

    // ---- centre pane: the form only edits the payload ----
    const form = el('form');
    // Enter in one of the form's inputs must not submit it: that reloads the page.
    form.addEventListener('submit', (e) => e.preventDefault());
    /** @type {FormCtx} */
    const ctx = {setKey: () => {}, setKid: () => {}, keysChanged: () => {}, onKeyChange: null, onSubmit: null};
    const getPayload = cfg.buildForm ? cfg.buildForm(form, ctx) : () => request.payload;
    if (cfg.buildForm) poker().replaceChildren(el('h1', {}, cfg.title), form);

    const composer = new Composer({
        env, request, autoNonce,
        payload: getPayload(),
        url: cfg.getUrl ? cfg.getUrl() : request.url,
        onChange: () => draw(),
        onNonceFetched: renderTree,
    });

    // ---- right pane: composer ----
    // Mode: signed JWS, or a plain unauthenticated request.
    const authBtn = button('Authenticated', () => composer.setAuthenticated(true));
    const unauthBtn = button('Unauthenticated', () => composer.setAuthenticated(false));
    const methodSelect = el('select', {title: 'HTTP method'}, option('GET'), option('HEAD'), option('POST'));

    const urlInput = textInput('');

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
    refreshKeyOptions(composer.key);
    const kidInput = textInput('', '', 'empty: embed the public JWK');
    const keyRow = div('fieldRow', labeled('Signing key', keySelect), labeled('Key ID (account URL)', kidInput));

    const autoBox = el('input', {type: 'checkbox', id: 'auto-nonce'});
    const nonceInput = textInput('');
    nonceInput.setAttribute('list', 'nonce-options');
    const nonceOptions = el('datalist', {id: 'nonce-options'});
    const nonceHint = hintText('');
    const nonceField = div('field',
        div('fieldHead', div('fieldLabel', 'Nonce'),
            div('btnRow', autoBox, el('label', {htmlFor: 'auto-nonce', className: 'checkLabel'}, 'Automatic nonce'))),
        nonceInput, nonceOptions, nonceHint);

    const notice = div('notice', 'The server rejected the nonce (badNonce). A fresh one is filled in: submit again.');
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

    // ---- composer -> DOM ----
    /** What the nonce suggestions and the Response tab were last drawn from. */
    let shownNonces = null;
    let shownResult = null;

    /** Leaves a field the user is typing in alone: it already reads what the composer holds. */
    const setValue = (/** @type {HTMLInputElement | HTMLTextAreaElement} */ input, /** @type {string} */ value) => {
        if (input.value !== value) input.value = value;
    };

    function draw() {
        const auth = composer.authenticated;
        authBtn.classList.toggle('active', auth);
        unauthBtn.classList.toggle('active', !auth);
        keyRow.hidden = nonceField.hidden = protectedField.hidden = signedField.hidden = !auth;
        methodSelect.disabled = auth;
        methodSelect.value = composer.method;
        payloadField.hidden = !composer.hasPayload;

        autoBox.checked = composer.autoNonce;
        nonceInput.readOnly = composer.autoNonce;
        nonceInput.placeholder = composer.autoNonce ? '' : 'pick from the pool or type one';
        nonceHint.innerText = composer.nonceHint;
        if (composer.nonces !== shownNonces) {
            shownNonces = composer.nonces;
            nonceOptions.replaceChildren(...shownNonces.map(({nonce, timestamp}) => {
                const opt = option(nonce, '');
                if (timestamp) opt.label = new Date(timestamp).toLocaleTimeString();
                return opt;
            }));
        }

        setValue(urlInput, composer.url);
        setValue(kidInput, composer.kid);
        setValue(nonceInput, composer.nonce);
        setValue(payloadArea, composer.payload);
        setValue(protectedArea, composer.protectedHeader);
        setValue(signedArea, composer.signed);

        submitBtn.disabled = !composer.canSubmit;
        submitHint.innerText = composer.blocker;

        if (composer.lastResult !== shownResult) {
            shownResult = composer.lastResult;
            respPane.replaceChildren(
                ...(shownResult.error ? [errorText(shownResult.error)] : []), ...responseView(shownResult.lastResponse));
        }
    }

    // ---- DOM -> composer ----
    // The form's URL replaces the composer's only when the form's changes, like its payload.
    let formUrl = cfg.getUrl?.();
    const onFormEdit = () => {
        composer.setFormPayload(getPayload());
        if (cfg.getUrl && cfg.getUrl() !== formUrl) {
            formUrl = cfg.getUrl();
            composer.setUrl(formUrl);
        }
    };
    // 'click' covers the Add / Remove row buttons, which fire no input event.
    for (const ev of ['input', 'change', 'click']) form.addEventListener(ev, onFormEdit);

    urlInput.addEventListener('input', () => composer.setUrl(urlInput.value));
    kidInput.addEventListener('input', () => composer.setKid(kidInput.value));
    nonceInput.addEventListener('input', () => composer.setNonce(nonceInput.value));
    nonceInput.addEventListener('focus', () => {
        composer.refreshNonces();
        draw();
    });
    keySelect.addEventListener('change', () => {
        ctx.onKeyChange?.(keySelect.value);
        composer.setKey(keySelect.value);
    });
    ctx.setKey = (name) => {
        refreshKeyOptions(name);
        composer.setKey(name);
    };
    ctx.setKid = (kid) => composer.setKid(kid);
    ctx.keysChanged = () => refreshKeyOptions(composer.key);
    payloadArea.addEventListener('input', () => composer.setPayload(payloadArea.value));
    protectedArea.addEventListener('input', () => composer.setProtectedHeader(protectedArea.value));
    signedArea.addEventListener('input', () => composer.setSigned(signedArea.value));
    autoBox.addEventListener('change', () => {
        autoNonce = autoBox.checked;
        composer.setAutoNonce(autoNonce);
    });
    methodSelect.addEventListener('change', () => composer.setPlainMethod(methodSelect.value));

    async function doSubmit() {
        notice.hidden = true;
        // What the form wants done with the outcome, settled now: by the time
        // the reply is in, the form may read differently.
        const afterwards = composer.sendsFormPayload ? ctx.onSubmit?.() : null;
        try {
            const {result, stored, badNonceRetry} = await composer.submit(
                {name: cfg.getName ? cfg.getName() : request.name});
            // The user may have gone to look at something else while the
            // request was out. The reply is stored all the same, and the tree
            // shows it, but it doesn't take them away from where they are.
            const here = reqPane.isConnected;
            afterwards?.(result, stored);
            if (!here) {
                renderTree();
                return;
            }
            if (stored) {
                viewObject(result.targetUrl); // shows the stored exchange in the right-hand panel
                return;
            }
            if (!reqPane.isConnected) return; // the form has taken it from here (keyChange)
            // Nothing was stored, so stay here with the response, ready to go again.
            renderTree();
            if (store.get(selected)?.type === 'nonces') renderNoncePage(selected);
            notice.hidden = !badNonceRetry;
            activate(badNonceRetry ? 'req' : 'resp');
        } catch (e) {
            renderTree();
            respPane.replaceChildren(errorText(`Request failed: ${e.message || e}`));
            activate('resp');
        }
    }

    composer.start();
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
