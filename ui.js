import {clearStorage, getObject, listObjects} from "./storage.js";
import {renderTreeview, setSelectedUrl} from "./nav.js";
import {buildBrowserEnv} from "./browserEnv.js";
import {
    getNoncePool, resetNoncePools, fromStored,
    AcmeDirectory, AcmeOrder, AcmeChallenge, AcmeCertificate,
    buildProtected, signText, submitRequest, deleteObjectTree, objectTree,
} from "./acme.js";
import {buildCsrDer, derToPem} from "./csr.js";
import {
    supportedKeyTypes, generateKeyPair, importKeyPair, describeKeyPair, keyTypeOf, DEFAULT_KEY_TYPE,
} from "./keys.js";

const env = buildBrowserEnv();

export function setup() {
    // NoncePool.load is lazy; touching each directory's pool here primes the
    // registry so listObjects already shows the correct names in the treeview.
    for (const [, object] of listObjects()) {
        if (object.type === 'nonces') {
            getNoncePool(env, object.parent);
        }
    }
    renderTreeview();
    initSplitters();
    document.querySelector('button#new-directory').addEventListener('click', () => {
        setSelectedUrl(null);
        renderTreeview();
        newDirectory();
    });
    const clearBtn = /** @type {HTMLElement} */ (document.querySelector('button#clear-storage'));
    clearBtn.addEventListener('click', () => {
        const roots = Array.from(listObjects()).filter(([, o]) => !o.parent || !getObject(o.parent));
        const keys = listKeyNames();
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
            clearStorage();
            resetNoncePools();
            setSelectedUrl(null);
            renderTreeview();
            newDirectory();
        });
    });
    newDirectory();
}

function div(...obj) {
    let d = document.createElement('div')
    d.replaceChildren(...obj)
    return d
}

function element(tag, innerText) {
    let e = document.createElement(tag);
    e.innerText = innerText;
    return e;
}

function copiable(value) {
    let e = document.createElement('input');
    e.type = 'text';
    e.readOnly = true;
    e.value = value;
    e.className = 'copiable mono';
    return e;
}

/** A titled block: h2 followed by its content, evenly spaced. */
function section(title, ...nodes) {
    const s = div(element('h2', title), ...nodes);
    s.className = 'section';
    return s;
}

/**
 * Two-column label/value grid. Values may be strings or DOM nodes.
 * @param {Array<[string, string | Node]>} rows
 */
function fieldList(rows) {
    const dl = document.createElement('dl');
    dl.className = 'fields';
    for (const [k, v] of rows) {
        const dd = document.createElement('dd');
        dd.append(v);
        dl.append(element('dt', k), dd);
    }
    return dl;
}

/** Navigation rendered as a link-styled button. */
function linkButton(text, onClick) {
    const b = element('button', text);
    b.type = 'button';
    b.className = 'linkBtn';
    b.onclick = onClick;
    return b;
}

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
    const pop = document.createElement('div');
    pop.className = 'confirmPop';
    pop.setAttribute('popover', 'auto');

    const list = document.createElement('ul');
    list.className = 'confirmList';
    for (const item of plan.items) {
        const li = document.createElement('li');
        li.style.paddingLeft = `${(item.depth || 0) * 1}rem`;
        const kind = element('span', item.kind);
        kind.className = 'confirmKind';
        li.append(kind, element('span', item.detail));
        list.appendChild(li);
    }

    const go = element('button', plan.confirmText || 'Delete');
    go.type = 'button';
    go.className = 'danger solid';
    go.disabled = true;
    setTimeout(() => { go.disabled = false; }, 100);
    go.onclick = () => {
        pop.hidePopover();
        onConfirm();
    };
    const actions = div(go);
    actions.className = 'btnRow';

    pop.append(element('h2', plan.heading), list);
    if (plan.note) pop.appendChild(hintText(plan.note));
    pop.appendChild(actions);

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
 * A delete control. Unless `plan` is omitted (single nonces: disposable), a
 * click opens the confirmation popover rather than deleting.
 * @param {string} text - label; pass '✕' with `small` for the per-row form
 * @param {(() => DeletePlan) | null} plan - describes what would be deleted, evaluated at click time
 * @param {() => void} onDelete
 * @param {{small?: boolean, title?: string}} [opts]
 */
function deleteButton(text, plan, onDelete, opts = {}) {
    const b = element('button', text);
    b.type = 'button';
    b.className = opts.small ? 'danger small' : 'danger';
    b.title = opts.title || 'Delete';
    b.onclick = (e) => {
        e.stopPropagation();
        if (plan) confirmPopover(b, plan(), onDelete);
        else onDelete();
    };
    return b;
}

/** What deleting this object would remove: itself and everything under it. */
function objectDeletePlan(/** @type {string} */ url) {
    const tree = objectTree(env, url);
    const items = tree.map(({object, depth}) => {
        if (object.type === 'nonces') {
            const n = (object.resource && object.resource.nonces || []).length;
            return {kind: 'nonce pool', detail: `${n} nonce${n === 1 ? '' : 's'}`, depth};
        }
        return {kind: object.type, detail: object.name ? `${object.name} (${object.url})` : object.url, depth};
    });
    const root = tree.length ? tree[0].object : null;
    const what = !root ? 'object' : (root.type === 'nonces' ? 'nonce pool' : root.type);
    return {
        heading: items.length > 1 ? `Delete this ${what} and ${items.length - 1} beneath it?` : `Delete this ${what}?`,
        items,
    };
}

/** What deleting a key would remove, and who would be left unable to sign. */
function keyDeletePlan(/** @type {string} */ name) {
    const uses = keyUsage(name).length;
    return {
        heading: `Delete key ${name}?`,
        items: [{kind: 'key', detail: name}],
        note: uses
            ? `Still used by ${uses} stored object${uses === 1 ? '' : 's'}, which won't be able to sign without it. The private key can't be recovered.`
            : "The private key can't be recovered.",
    };
}

/** Page title block on the left, the page's Delete button on the right. */
function pageHead(/** @type {Node} */ title, /** @type {Node} */ del) {
    const head = div(title, del);
    head.className = 'pageHead';
    return head;
}

/**
 * Delete a stored object and everything beneath it, then show its parent (or
 * the Add Directory page if there isn't one).
 */
function deleteObjectAndLeave(/** @type {string} */ url) {
    const stored = getObject(url);
    const parent = stored ? stored.parent : '';
    deleteObjectTree(env, url);
    setSelectedUrl(null);
    renderTreeview();
    if (parent && getObject(parent)) viewObject(parent);
    else newDirectory();
}

function capitalize(/** @type {string} */ s) {
    return s.charAt(0).toUpperCase() + s.slice(1);
}

function label(id, text) {
    let e = document.createElement('label');
    e.htmlFor = id;
    e.innerText = text;
    return e;
}

function input(form, id, labelText, value) {
    let inputElement = document.createElement('input');
    inputElement.id = id;
    inputElement.name = id;
    inputElement.value = value;

    let r = div(label(id, labelText), inputElement);
    r.className = "inputWrapper";

    form.appendChild(r)

    return inputElement
}

function select(form, id, labelText, options) {
    let selectElement = document.createElement('select');
    selectElement.id = id;
    selectElement.name = id;

    for (const [val, text] of Object.entries(options)) {
        let opt = document.createElement('option');
        opt.value = val;
        opt.text = text;
        selectElement.appendChild(opt);
    }

    let r = div(label(id, labelText), selectElement);
    r.className = "inputWrapper";

    form.appendChild(r)

    return selectElement
}

function multi(form, id, name, createRow) {
    let multiList = document.createElement("ul");
    multiList.id = id;
    multiList.className = 'multi-list';

    let rows = [];

    const addRow = () => {
        const li = document.createElement('li');
        li.className = 'multi-row';

        const rowData = createRow();
        const rowElt = rowData.elt || rowData;
        const getValue = rowData.getValue || (() => rowElt.value);

        const removeButton = element('button', 'Remove');
        removeButton.type = 'button';
        removeButton.className = 'multi-remove danger';
        removeButton.onclick = () => {
            multiList.removeChild(li);
            rows = rows.filter(r => r.li !== li);
        };

        li.appendChild(rowElt);
        li.appendChild(removeButton);
        multiList.appendChild(li);
        rows.push({li, getValue});
    };

    const addButton = element('button', 'Add');
    addButton.type = 'button';
    addButton.className = 'multi-add';
    addButton.onclick = addRow;

    const heading = element('p', name);
    heading.className = 'fieldLabel';
    const container = div(heading, multiList, addButton);
    container.className = "inputWrapper";
    form.appendChild(container);

    return {
        elt: container,
        values: function () {
            return rows.map(r => r.getValue());
        }
    }
}

function checkbox(form, id, labelText, nextToCheckbox) {
    let checkboxElement = document.createElement('input');
    checkboxElement.id = id;
    checkboxElement.name = id;
    checkboxElement.type = 'checkbox';

    let r = div(label(id, labelText), div(checkboxElement, nextToCheckbox));
    r.className = "checkboxWrapper";

    form.appendChild(r)

    return checkboxElement;
}

function viewObject(url) {
    const object = getObject(url);
    if (object) renderObject(url, object);
}

/**
 * Generic renderer driven by AcmeObject methods. Used for account, order,
 * authorization, certificate. Directory and challenge have specialized renderers.
 * @param {import("./acme.js").AcmeObject} obj
 */
function renderGeneric(obj) {
    const d = div();
    d.className = 'stack';
    /** @type {Array<[string, string | Node]>} */
    const fields = [...obj.displayFields()];
    if (obj.type === 'account' && obj.stored.key) {
        fields.push(['account key', keyLink(obj.stored.key)]);
    }
    if (obj.stored.csrKey) {
        fields.push(['certificate key', keyLink(obj.stored.csrKey)]);
    }
    if (fields.length > 0) {
        d.appendChild(fieldList(fields));
    }
    const kids = obj.children();
    if (kids.length > 0) {
        d.appendChild(section('Children', fieldList(kids.map((ch) => {
            // The resource still names a child after we've deleted our copy of it.
            if (!getObject(ch.url)) return [ch.label, `${ch.url} (not stored)`];
            const row = div(
                linkButton(ch.url, () => viewObject(ch.url)),
                deleteButton('✕', () => objectDeletePlan(ch.url), () => {
                    deleteObjectTree(env, ch.url);
                    renderTreeview();
                    viewObject(obj.url);
                }, {small: true, title: `Delete this ${ch.label} and everything under it`}),
            );
            row.className = 'btnRow';
            return [ch.label, row];
        }))));
    }
    const methods = obj.methodNames();
    if (methods.length > 0) {
        const row = div();
        row.className = 'btnRow';
        for (const m of methods) {
            const btn = element('button', m);
            btn.type = 'button';
            btn.className = 'method';
            if (obj.methodEnabled(m)) {
                btn.onclick = () => dispatchObjectMethod(obj, m);
            } else {
                btn.disabled = true;
            }
            row.appendChild(btn);
        }
        d.appendChild(section('Methods', row));
    }
    return d;
}

/**
 * @param {import("./acme.js").AcmeObject} obj
 * @param {string} method
 */
function dispatchObjectMethod(obj, method) {
    if (obj instanceof AcmeDirectory) {
        runMethod(method, obj.stored, undefined);
        return;
    }
    if (obj.type === 'account') {
        const directoryStored = getObject(obj.directoryUrl);
        if (directoryStored) {
            runMethod(method, directoryStored, {kid: obj.url, key: obj.keyName});
        }
        return;
    }
    if (obj instanceof AcmeOrder && method === 'finalize') {
        runFinalizeOrder(obj.url, obj.stored);
        return;
    }
    if (obj instanceof AcmeChallenge && method === 'respond') {
        renderRequester({
            title: 'Respond to challenge',
            keepCentre: true,
            url: obj.url,
            type: obj.type,
            parent: obj.parent,
            name: obj.stored.name,
            keyName: obj.keyName || '',
            kid: obj.accountUrl || '',
            directoryUrl: obj.directoryUrl || obj.parent,
            buildForm: () => () => ({}),
        });
        return;
    }
}

/**
 * Renders a challenge: generic header + per-type instructions panel.
 * @param {AcmeChallenge} ch
 */
async function renderChallenge(ch) {
    const d = renderGeneric(ch);
    const items = await ch.instructions();
    if (items.length > 0) {
        const sec = section('Instructions');
        for (const item of items) {
            if (item.text !== undefined) {
                const p = element('p', item.text);
                p.className = 'hint';
                sec.appendChild(p);
            }
            if (item.copiable !== undefined) sec.appendChild(copiable(item.copiable));
        }
        d.appendChild(sec);
    }
    return d;
}

/**
 * Certificate-specific body: PEM textarea (not synthetic JSON) plus any
 * alternate chain URLs advertised via RFC 8555 §7.4.2 Link headers.
 * @param {AcmeCertificate} cert
 */
function renderCertificateBody(cert) {
    const d = div();
    d.className = 'stack';

    const pemArea = document.createElement('textarea');
    pemArea.className = 'rawObject';
    pemArea.value = cert.resource?.pem ?? '';
    d.appendChild(section('PEM', pemArea));

    const alts = cert.alternateLinks();
    if (alts.length > 0) {
        const list = document.createElement('ul');
        list.className = 'linkList';
        for (const altUrl of alts) {
            const li = document.createElement('li');
            li.appendChild(linkButton(altUrl, () => openAlternateChain(cert, altUrl)));
            list.appendChild(li);
        }
        d.appendChild(section('Alternate Chains', list));
    }

    return d;
}

/**
 * Navigate to an alternate-chain URL, creating a stub certificate object
 * parented to the same order if it doesn't exist yet. The user can then click
 * Reload to POST-as-GET the alternate chain.
 * @param {AcmeCertificate} cert
 * @param {string} altUrl
 */
function openAlternateChain(cert, altUrl) {
    if (!env.objectStore.get(altUrl)) {
        env.objectStore.put({
            url: altUrl, type: 'certificate', name: 'alternate',
            parent: cert.parent, resource: null, key: cert.keyName,
        });
        renderTreeview();
    }
    viewObject(altUrl);
}

function renderNonces(url, object) {
    const directoryUrl = object.parent;
    const pool = getNoncePool(env, directoryUrl);
    if (pool.entries.length === 0) {
        const empty = element('p', 'No nonces in the pool. Use newNonce on the directory to fetch one.');
        empty.className = 'hint';
        return empty;
    }
    let list = document.createElement('ul');
    list.className = 'nonceList';
    pool.entries.forEach((item) => {
        let li = document.createElement('li');
        li.className = 'nonceRow';

        let nonceText = element('span', item.nonce);
        nonceText.className = 'nonceValue mono';

        let timeText = element('span', item.timestamp ? new Date(item.timestamp).toLocaleString() : 'unknown time');
        timeText.className = 'nonceTime';

        const del = deleteButton('✕', null, () => {
            pool.delete(item.nonce);
            renderTreeview();
            renderNoncePage(url);
        }, {small: true, title: 'Delete nonce'});

        li.append(nonceText, timeText, del);
        list.appendChild(li);
    });
    return list;
}

/**
 * Centre pane for a directory's nonce pool: header, a newNonce button and the
 * list. Leaves the right-hand panel alone so it can be redrawn after a
 * newNonce response without hiding that response.
 * @param {string} url - the pool's synthetic storage URL
 */
function renderNoncePage(url) {
    const object = getObject(url);
    if (!object) return;
    const directory = getObject(object.parent);

    const title = div(element('h1', 'Nonce Pool'), objUrl(object.parent));
    title.className = 'objHeader';
    const head = pageHead(title, deleteButton('Delete', () => objectDeletePlan(url),
        () => deleteObjectAndLeave(url), {title: 'Delete every nonce in this pool'}));

    const newBtn = element('button', 'newNonce');
    newBtn.type = 'button';
    newBtn.className = 'method';
    if (directory && directory.resource && directory.resource.newNonce) {
        newBtn.onclick = () => openNewNonceRequester(directory, undefined, () => {
            // Only redraw if the user is still looking at this pool.
            if (document.querySelector('.noncesNav.selected')) renderNoncePage(url);
        });
    } else {
        newBtn.disabled = true;
    }
    const row = div(newBtn);
    row.className = 'btnRow';

    document.getElementById('poker').replaceChildren(head, row, renderNonces(url, object));
}

/**
 * Compose the directory's newNonce request. Unauthenticated and nothing to
 * store: the Replay-Nonce header of the response lands in the pool.
 * @param {import("./storage.js").StoredObject} directory
 * @param {{kid: string, key: string}} [signer]
 * @param {() => void} [afterSubmit]
 */
function openNewNonceRequester(directory, signer, afterSubmit) {
    renderRequester({
        title: 'Run newNonce',
        keepCentre: true,
        url: directory.resource.newNonce,
        type: null,
        parent: directory.url,
        keyName: (signer && signer.key) || '',
        kid: (signer && signer.kid) || '',
        directoryUrl: directory.url,
        authenticated: false,
        method: 'HEAD',
        buildForm: () => () => '',
        afterSubmit,
    });
}

// View an object. Will dispatch to the correct view* function based on type
export async function renderObject(url, object) {
    setSelectedUrl(url);
    renderTreeview();
    const poker = document.getElementById('poker');

    if (object.type === 'nonces') {
        renderNoncePage(url);
        hidePoster();
        return;
    }

    let text = capitalize(object.type);
    if (object.name !== '') {
        text = `${object.name} ${text}`
    }
    const titleBlock = div(element('h1', text), objUrl(url));
    titleBlock.className = 'objHeader';
    const header = pageHead(titleBlock, deleteButton('Delete', () => objectDeletePlan(url),
        () => deleteObjectAndLeave(url), {title: `Delete this ${object.type} and everything under it`}));

    const obj = fromStored(object, env);

    let reloadBtn = element('button', 'Reload');
    reloadBtn.type = 'button';
    reloadBtn.onclick = () => openReloadRequester(obj);

    const reloadRow = div(reloadBtn);
    reloadRow.className = 'btnRow';

    if (!object.resource) {
        let msg = element('p', 'Resource not yet fetched. Reload it to fetch.');
        msg.className = 'hint';
        poker.replaceChildren(header, reloadRow, msg);
        return;
    }

    let resource;
    if (obj instanceof AcmeChallenge) {
        resource = await renderChallenge(obj);
    } else {
        resource = renderGeneric(obj);
    }

    let rawBlock;
    if (obj instanceof AcmeCertificate) {
        rawBlock = renderCertificateBody(obj);
    } else {
        const raw = document.createElement('textarea');
        raw.className = 'rawObject';
        raw.value = JSON.stringify(object.resource, null, 2);
        rawBlock = section('Resource JSON', raw);
    }

    poker.replaceChildren(header, reloadRow, resource, rawBlock);

    showLastExchangeForObject(url);
}

/** The object's URL, shown under the page title. */
function objUrl(/** @type {string} */ url) {
    const e = element('pre', url);
    e.className = 'objUrl';
    return e;
}

/**
 * Compose a reload of this object in the right-hand panel: a signed
 * POST-as-GET for ACME resources, a plain GET for the directory. Nothing is
 * sent until the user presses Submit there.
 * @param {import("./acme.js").AcmeObject} obj
 */
function openReloadRequester(obj) {
    const isDirectory = obj instanceof AcmeDirectory;
    renderRequester({
        title: `Reload ${obj.type}`,
        keepCentre: true,
        url: obj.url,
        type: obj.type,
        parent: obj.parent,
        name: obj.stored.name,
        keyName: obj.keyName || '',
        kid: obj.accountUrl || '',
        directoryUrl: obj.directoryUrl || (isDirectory ? obj.url : obj.parent),
        authenticated: !isDirectory,
        buildForm: () => () => '',
        postProcess: (resource, targetUrl) => obj.postReload(resource, targetUrl),
    });
}

function goButton(id, label, onClick) {
    let go = document.createElement('button');
    go.type = 'button';
    go.id = id;
    go.className = 'go';
    go.innerText = label;
    go.onclick = onClick;
    return go;
}

// Add Directory composes a plain GET of the directory URL. Like every other
// request it is only sent when the user presses Submit in the composer.
function newDirectory() {
    /** @type {HTMLInputElement} */ let name;
    /** @type {HTMLInputElement} */ let urlInput;
    renderRequester({
        title: 'Add Directory',
        url: '',
        getUrl: () => urlInput.value,
        type: 'directory',
        parent: '',
        getName: () => name.value,
        keyName: '',
        kid: '',
        directoryUrl: '',
        getDirectoryUrl: () => urlInput.value,
        authenticated: false,
        buildForm: (f) => {
            name = input(f, 'name', 'Name', "Let's Encrypt Staging");
            urlInput = input(f, 'directory-url', 'URL', "https://acme-staging-v02.api.letsencrypt.org/directory");
            urlInput.className = 'mono';
            return () => '';
        },
    });
}

// New Account. RFC 8555 Section 7.3
function newAccountForm(f, directory, ctx) {
    // Account key: an existing stored key, or a new one. Mirrors the composer's
    // "Signing key" dropdown; the two are kept in step.
    const NEW_KEY = '\u0000new';
    const keySel = document.createElement('select');
    keySel.id = 'account-key';
    const gen = newKeyFields('key');
    const genBtn = element('button', 'Generate key');
    genBtn.type = 'button';
    const genStatus = hintText('');
    const fillKeyOptions = (/** @type {string} */ selected) => {
        keySel.replaceChildren();
        const fresh = document.createElement('option');
        fresh.value = NEW_KEY;
        fresh.text = 'New key…';
        keySel.add(fresh);
        for (const name of env.keyStore.list()) {
            const opt = document.createElement('option');
            opt.value = opt.text = name;
            keySel.add(opt);
        }
        keySel.value = selected;
        if (keySel.value !== selected) keySel.value = NEW_KEY;
        gen.elt.hidden = genBtn.hidden = keySel.value !== NEW_KEY;
    };
    fillKeyOptions(NEW_KEY);
    keySel.addEventListener('change', () => {
        fillKeyOptions(keySel.value);
        ctx.setKey(keySel.value === NEW_KEY ? '' : keySel.value);
    });
    // Picking a key in the composer shows here too.
    ctx.onKeyChange = (name) => fillKeyOptions(name === '' ? NEW_KEY : name);

    genBtn.onclick = async () => {
        genBtn.disabled = true;
        try {
            const name = await gen.create();
            gen.reset();
            fillKeyOptions(name);
            ctx.setKey(name);
            genStatus.innerText = '';
        } catch (e) {
            genStatus.innerText = `${e.message || e}`;
        } finally {
            genBtn.disabled = false;
        }
    };
    const genRow = div(keySel, gen.elt, genBtn);
    genRow.className = 'multi-row';
    const keyWrap = div(label('account-key', 'Account key'), genRow, genStatus);
    keyWrap.className = 'inputWrapper';
    f.appendChild(keyWrap);

    const contact = multi(f, 'contact', 'Contacts (optional)', () => {
        const i = document.createElement('input');
        i.type = 'text';
        i.placeholder = 'mailto:admin@example.com';
        return i;
    });

    let tosLink = element('a', 'Terms of Service');
    tosLink.href = directory.resource?.meta?.termsOfService;
    const tosAgreed = checkbox(f, 'tosAgreed', 'Agree to Terms of Service', tosLink);

    const onlyReturnExisting = checkbox(f, 'onlyReturnExisting', 'Only return existing', 'Don\'t create a new account: Look up by account key');

    // Warn that EAB isn't implemented if required
    if (directory.resource?.meta?.externalAccountRequired) {
        f.appendChild(element('p', "⚠️ External Account Binding is required, but not implemented."));
    }

    return () => ({
        termsOfServiceAgreed: tosAgreed.checked,
        contact: contact.values(),
        onlyReturnExisting: onlyReturnExisting.checked ? true : undefined,
    });
}

function newOrderForm(f, directory) {
    let profiles = directory.resource?.meta?.profiles;
    let profileSelect = null;
    if (profiles) {
        let options = {'': 'Default (None)'};
        for (const p of Object.keys(profiles)) {
            options[p] = p;
        }
        profileSelect = select(f, 'profile', 'Profile (optional)', options);
    }

    const identifiers = multi(f, 'identifiers', 'Identifiers', () => {
        const type = document.createElement('select');
        const dns = document.createElement('option');
        dns.text = 'dns';
        dns.value = 'dns';
        type.add(dns);
        const ip = document.createElement('option');
        ip.text = 'ip';
        ip.value = 'ip';
        type.add(ip);

        const val = document.createElement('input');
        val.type = 'text';
        val.placeholder = 'example.com';

        const elt = div(type, val);
        elt.className = 'multi-fields';

        return {
            elt,
            getValue: () => {
                return {
                    type: type.value,
                    value: val.value
                }
            }
        }
    });

    const notBefore = input(f, 'notBefore', 'Not Before (optional)', '');
    notBefore.type = 'datetime-local';
    const notAfter = input(f, 'notAfter', 'Not After (optional)', '');
    notAfter.type = 'datetime-local';

    return () => {
        const msg = {
            identifiers: identifiers.values(),
        };

        if (profileSelect && profileSelect.value) {
            msg.profile = profileSelect.value;
        }

        if (notBefore.value) {
            msg.notBefore = new Date(notBefore.value).toISOString();
        }

        if (notAfter.value) {
            msg.notAfter = new Date(notAfter.value).toISOString();
        }

        return msg;
    };
}


function newAuthzForm(f, directory) {
    f.appendChild(element('p', "Where did you even find a server that supports this?"));
    return () => ({});
}

function revokeCert(f, directory, kidInput) {
    f.appendChild(element('p', "TODO: Implement me."));

    const useKID = checkbox(f, 'useKID', 'Use KID', 'we need to allow providing a key for revoking with a key');

    return () => {
        return {
            msg: {},
            kid: useKID.checked ? kidInput.value : null,
        }
    }
}

function keyChange(f, directory) {
    f.appendChild(element('p', "TODO: Implement me."));
    return () => {
        return {
            msg: {},
        }
    }
}

function renewalInfo(f, url) {
    f.appendChild(element('p', "TODO: Implement me."));
}

function runFinalizeOrder(url, object) {
    const kid = findAccountUrl(url);
    const NEW_KEY = '\u0000new';
    /** Name of the stored key that signed the CSR now in the form, if we made it. */
    let csrKeyName = null;

    renderRequester({
        title: 'Run finalize',
        url: object.resource.finalize,
        type: 'order',
        parent: object.parent,
        keyName: object.key || '',
        kid,
        directoryUrl: findDirectoryUrl(url),
        buildForm: (f) => {
            /** @type {Array<{type: string, value: string}>} */
            const identifiers = (object.resource && object.resource.identifiers) || [];

            // Certificate key: an existing stored key, or a new one.
            const keySel = document.createElement('select');
            keySel.id = 'csr-key';
            const gen = newKeyFields('cert');
            const fillKeyOptions = (/** @type {string} */ selected) => {
                keySel.replaceChildren();
                const fresh = document.createElement('option');
                fresh.value = NEW_KEY;
                fresh.text = 'New key…';
                keySel.add(fresh);
                for (const name of env.keyStore.list()) {
                    const opt = document.createElement('option');
                    opt.value = name;
                    opt.text = name === object.key ? `${name} (the account key)` : name;
                    keySel.add(opt);
                }
                keySel.value = selected;
                gen.elt.hidden = keySel.value !== NEW_KEY;
            };
            fillKeyOptions(NEW_KEY);
            keySel.addEventListener('change', () => { gen.elt.hidden = keySel.value !== NEW_KEY; });

            const csrInput = document.createElement('textarea');
            csrInput.id = 'csr-input';
            csrInput.placeholder = '-----BEGIN CERTIFICATE REQUEST-----\n...\n-----END CERTIFICATE REQUEST-----';
            csrInput.className = 'rawObject';
            // A CSR typed or pasted by hand isn't known to be from one of our keys.
            csrInput.addEventListener('input', (e) => { if (e.isTrusted) csrKeyName = null; });

            const genBtn = element('button', 'Generate CSR');
            genBtn.type = 'button';
            const genStatus = hintText(identifiers.length
                ? `Will cover: ${identifiers.map(i => `${i.type}:${i.value}`).join(', ')}`
                : 'This order has no identifiers to put in a CSR.');
            if (identifiers.length === 0) genBtn.disabled = true;

            genBtn.onclick = async () => {
                genBtn.disabled = true;
                try {
                    let name = keySel.value;
                    if (name === NEW_KEY) {
                        genStatus.innerText = 'Generating key…';
                        name = await gen.create();
                        gen.reset();
                        fillKeyOptions(name);
                    }
                    const pair = await env.keyStore.get(name);
                    if (!pair) throw new Error(`key ${name} not found`);
                    const der = await buildCsrDer(env.subtle, pair, identifiers);
                    csrInput.value = derToPem(der, 'CERTIFICATE REQUEST');
                    // Let the composer rebuild the live payload and signature.
                    csrInput.dispatchEvent(new Event('input', {bubbles: true}));
                    csrKeyName = name;
                    genStatus.innerText = `CSR signed with ${name} (${keyTypeOf(pair.privateKey).label}).`
                        + (name === object.key ? ' That is the account key: expect the CA to reject it.' : '');
                } catch (e) {
                    genStatus.innerText = `Could not generate the CSR: ${e.message || e}`;
                } finally {
                    genBtn.disabled = identifiers.length === 0;
                }
            };

            const keyRow = div(keySel, gen.elt, genBtn);
            keyRow.className = 'multi-row';
            const keyWrap = div(label('csr-key', 'Certificate key'), keyRow, genStatus);
            keyWrap.className = 'inputWrapper';

            const csrWrap = div(label('csr-input', 'CSR (PEM or Base64url-encoded DER)'), csrInput);
            csrWrap.className = 'inputWrapper';
            f.append(keyWrap, csrWrap);
            return () => ({csr: AcmeOrder.normalizeCsr(csrInput.value)});
        },
        postProcess: (resource, targetUrl) => {
            new AcmeOrder({...object, key: undefined, url: targetUrl}, env)
                .postReload(resource, targetUrl);
            // Remember which key the certificate will be for (shown on the key's page).
            const stored = env.objectStore.get(targetUrl);
            if (stored && csrKeyName) env.objectStore.put({...stored, csrKey: csrKeyName});
        },
    });
}

function runMethod(method, directory, signer) {
    const h1 = element('h1', `Run ${method}`);
    let f = document.createElement('form');

    if (method === 'newNonce') {
        openNewNonceRequester(directory, signer);
        return;
    }
    if (method === 'revokeCert' || method === 'keyChange' || method === 'renewalInfo') {
        f.appendChild(element('p', 'TODO: Implement me.'));
        hidePoster();
        document.getElementById('poker').replaceChildren(h1, f);
        return;
    }

    const accountUrl = (signer && signer.kid) || '';
    const initialKey = (signer && signer.key) || '';

    if (method === 'newAccount') {
        renderRequester({
            title: `Run ${method}`,
            url: directory.resource.newAccount,
            type: 'account',
            parent: directory.url,
            keyName: initialKey,
            kid: '', // newAccount embeds JWK; KID empty means kid=null
            directoryUrl: directory.url,
            buildForm: (form, ctx) => newAccountForm(form, directory, ctx),
        });
        return;
    }

    if (method === 'newOrder') {
        renderRequester({
            title: `Run ${method}`,
            url: directory.resource.newOrder,
            type: 'order',
            parent: accountUrl,
            keyName: initialKey,
            kid: accountUrl,
            directoryUrl: directory.url,
            buildForm: (form) => newOrderForm(form, directory),
            postProcess: (resource, targetUrl) => {
                if (Array.isArray(resource.authorizations)) {
                    for (const authzUrl of resource.authorizations) {
                        if (env.objectStore.get(authzUrl)) continue;
                        env.objectStore.put({
                            url: authzUrl, type: 'authorization', name: '',
                            parent: targetUrl, resource: null, key: initialKey,
                        });
                    }
                }
                if (resource.certificate && !env.objectStore.get(resource.certificate)) {
                    env.objectStore.put({
                        url: resource.certificate, type: 'certificate', name: '',
                        parent: targetUrl, resource: null, key: initialKey,
                    });
                }
            },
        });
        return;
    }

    if (method === 'newAuthz') {
        renderRequester({
            title: `Run ${method}`,
            url: directory.resource.newAuthz,
            type: 'authorization',
            parent: accountUrl,
            keyName: initialKey,
            kid: accountUrl,
            directoryUrl: directory.url,
            buildForm: (form) => newAuthzForm(form, directory),
        });
        return;
    }

    document.getElementById('poker').replaceChildren(h1, 'Unknown? How did you get here?');
}

// ---------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------

/** Treeview ids for the key pages. Real objects are keyed by URL, so these can't clash. */
export const KEYS_ID = 'keys:';
export const keyId = (/** @type {string} */ name) => `key:${name}`;

/** Names of every stored key, for the treeview. */
export function listKeyNames() {
    return env.keyStore.list();
}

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
    const sel = document.createElement('select');
    sel.title = 'Key type';
    supportedKeyTypes(env.subtle).then((types) => {
        for (const t of types) {
            const opt = document.createElement('option');
            opt.value = t.id;
            opt.text = t.label;
            sel.add(opt);
        }
        sel.value = DEFAULT_KEY_TYPE;
    });
    return sel;
}

/**
 * Name + key type inputs for making a new key. Shared by the Keys page, the
 * newAccount form and the finalize (CSR) form.
 * @param {string} prefix - default names are `${prefix}1`, `${prefix}2`, …
 */
function newKeyFields(prefix) {
    const nameInput = document.createElement('input');
    nameInput.type = 'text';
    nameInput.placeholder = 'key name';
    nameInput.title = 'Key name';
    nameInput.value = nextKeyName(prefix);
    const typeSel = keyTypeSelect();
    const elt = div(nameInput, typeSel);
    elt.className = 'multi-fields';
    return {
        elt,
        nameInput,
        reset: () => { nameInput.value = nextKeyName(prefix); },
        /** Generate and store the key; resolves to its name. */
        create: async () => {
            const name = checkNewKeyName(nameInput.value);
            const pair = await generateKeyPair(env.subtle, typeSel.value || DEFAULT_KEY_TYPE);
            await env.keyStore.put(name, pair);
            renderTreeview();
            return name;
        },
    };
}

/** Validate a name for a key about to be stored; returns it trimmed. */
function checkNewKeyName(/** @type {string} */ raw) {
    const name = raw.trim();
    if (name === '') throw new Error('Give the key a name.');
    if (env.keyStore.list().includes(name)) throw new Error(`A key named ${name} already exists.`);
    return name;
}

/**
 * What a key has been used for: the accounts it signs for, and the orders
 * whose CSR it signed (shown as the certificate once there is one).
 * @param {string} name
 * @returns {Array<[string, string]>} [label, url] pairs
 */
function keyUsage(name) {
    /** @type {Array<[string, string]>} */
    const out = [];
    for (const [url, o] of listObjects()) {
        if (o.type === 'account' && o.key === name) out.push(['account', url]);
    }
    for (const [url, o] of listObjects()) {
        if (o.type !== 'order' || o.csrKey !== name) continue;
        const certUrl = o.resource && o.resource.certificate;
        if (certUrl && getObject(certUrl)) out.push(['certificate', certUrl]);
        else out.push(['order (no certificate yet)', url]);
    }
    return out;
}

/** The Keys overview: every stored key, plus a form to generate or import one. */
export async function renderKeysPage() {
    setSelectedUrl(KEYS_ID);
    renderTreeview();
    hidePoster();

    const names = env.keyStore.list();
    const list = document.createElement('ul');
    list.className = 'linkList';
    for (const name of names) {
        let what;
        try {
            what = keyTypeOf((await env.keyStore.get(name)).privateKey).label;
        } catch (e) {
            what = `unreadable: ${e.message || e}`;
        }
        const uses = keyUsage(name).length;
        const row = div(
            keyLink(name),
            hintText(uses ? `${what}, ${uses} use${uses === 1 ? '' : 's'}` : `${what}, unused`),
            deleteButton('✕', () => keyDeletePlan(name), () => {
                env.keyStore.delete(name);
                renderKeysPage();
            }, {small: true, title: `Delete key ${name}`}),
        );
        row.className = 'btnRow';
        const li = document.createElement('li');
        li.appendChild(row);
        list.appendChild(li);
    }
    const listBlock = names.length ? list : hintText('No keys yet.');

    // ---- Add key: generate or import ----
    const form = document.createElement('form');
    const nameInput = input(form, 'key-name', 'Name', nextKeyName('key'));

    let importing = false;
    const genBtn = element('button', 'Generate');
    genBtn.type = 'button';
    const impBtn = element('button', 'Import');
    impBtn.type = 'button';
    const modeToggle = div(genBtn, impBtn);
    modeToggle.className = 'segmented';
    const modeRow = div(modeToggle);
    modeRow.className = 'btnRow';
    form.appendChild(modeRow);

    const typeSel = keyTypeSelect();
    typeSel.id = 'key-type';
    const typeWrap = div(label('key-type', 'Key type'), typeSel);
    typeWrap.className = 'inputWrapper';

    const importArea = document.createElement('textarea');
    importArea.id = 'key-import';
    importArea.className = 'short';
    importArea.placeholder = '-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----\n\nor a private JWK: {"kty": ...}';
    const importWrap = div(label('key-import', 'Private key (PKCS#8 PEM or JWK)'), importArea);
    importWrap.className = 'inputWrapper';
    form.append(typeWrap, importWrap);

    const applyMode = () => {
        genBtn.classList.toggle('active', !importing);
        impBtn.classList.toggle('active', importing);
        typeWrap.hidden = importing;
        importWrap.hidden = !importing;
    };
    genBtn.onclick = () => { importing = false; applyMode(); };
    impBtn.onclick = () => { importing = true; applyMode(); };
    applyMode();

    const status = hintText('');
    const addBtn = goButton('add-key', 'Add key', async () => {
        addBtn.disabled = true;
        status.className = 'hint';
        status.innerText = importing ? 'Importing…' : 'Generating…';
        try {
            const name = checkNewKeyName(nameInput.value);
            const pair = importing
                ? await importKeyPair(env.subtle, importArea.value)
                : await generateKeyPair(env.subtle, typeSel.value || DEFAULT_KEY_TYPE);
            await env.keyStore.put(name, pair);
            renderKeyPage(name);
        } catch (e) {
            status.className = 'errorText';
            status.innerText = `${e.message || e}`;
            addBtn.disabled = false;
        }
    });
    form.append(addBtn, status);

    document.getElementById('poker').replaceChildren(
        element('h1', 'Keys'), listBlock, section('Add key', form));
}

/** One key: its type and fingerprint, what it's been used for, and exports. */
export async function renderKeyPage(/** @type {string} */ name) {
    setSelectedUrl(keyId(name));
    renderTreeview();
    hidePoster();
    const poker = document.getElementById('poker');
    const h1 = pageHead(element('h1', `${name} Key`), deleteButton('Delete', () => keyDeletePlan(name), () => {
        env.keyStore.delete(name);
        renderKeysPage();
    }, {title: `Delete key ${name}`}));

    let info;
    try {
        const pair = await env.keyStore.get(name);
        if (!pair) throw new Error('no such key');
        info = await describeKeyPair(env.subtle, pair);
    } catch (e) {
        const err = element('p', `Could not load this key: ${e.message || e}`);
        err.className = 'errorText';
        poker.replaceChildren(h1, err);
        return;
    }

    const fields = fieldList([
        ['type', info.type.label],
        ['JWS alg', info.type.jwsAlg],
        ['thumbprint', info.thumbprint],
    ]);

    const uses = keyUsage(name);
    const usage = section('Used for', uses.length
        ? fieldList(uses.map(([what, url]) => [what, linkButton(url, () => viewObject(url))]))
        : hintText('Not used for any account or certificate yet.'));

    const pubArea = document.createElement('textarea');
    pubArea.className = 'short';
    pubArea.readOnly = true;
    pubArea.value = JSON.stringify(info.publicJwk, null, 2);

    // Exports: the private key only appears when asked for.
    const exportArea = document.createElement('textarea');
    exportArea.className = 'short';
    exportArea.readOnly = true;
    exportArea.hidden = true;
    const exportRow = div();
    exportRow.className = 'btnRow';
    for (const [text, value] of /** @type {Array<[string, string]>} */ ([
        ['Private key (PEM)', info.privatePem],
        ['Private key (JWK)', JSON.stringify(info.privateJwk, null, 2)],
        ['Public key (PEM)', info.publicPem],
    ])) {
        const b = element('button', text);
        b.type = 'button';
        b.onclick = () => {
            exportArea.value = value;
            exportArea.hidden = false;
        };
        exportRow.appendChild(b);
    }

    poker.replaceChildren(
        h1, fields, usage,
        section('Public key (JWK)', pubArea),
        section('Export', exportRow, exportArea),
    );
}

// ---------------------------------------------------------------------------
// Requester + Poster
// ---------------------------------------------------------------------------

/**
 * @typedef {Object} RequesterCfg
 * @property {string} title
 * @property {string} url - initial target URL
 * @property {() => string} [getUrl] - when the centre form owns the URL (Add Directory)
 * @property {string | null} type - storage type; null sends without storing a resource
 * @property {string} parent
 * @property {string} [name]
 * @property {() => string} [getName] - when the centre form owns the name
 * @property {string} keyName
 * @property {string} kid - empty string means kid=null (embed JWK)
 * @property {string} directoryUrl
 * @property {() => string} [getDirectoryUrl]
 * @property {boolean} [authenticated] - initial mode; defaults to true (signed JWS)
 * @property {string} [method] - initial method when unauthenticated; defaults to GET
 * @property {boolean} [keepCentre] - request has no form: leave the centre pane as it is
 * @property {(form: HTMLFormElement, ctx: {setKey: (name: string) => void, onKeyChange: ((name: string) => void) | null}) => () => any} buildForm
 * @property {(resource: any, targetUrl: string) => void} [postProcess]
 * @property {() => void} [afterSubmit] - called after any response that doesn't navigate away
 */

/**
 * Wire up the column splitters so the user can drag the dividers. Each
 * `.splitter` element names the target column to resize and which side it
 * sits on. Dragging adjusts the target's width in pixels.
 */
function initSplitters() {
    document.querySelectorAll('.splitter').forEach((sp) => {
        sp.addEventListener('mousedown', (/** @type {Event} */ ev) => {
            const e = /** @type {MouseEvent} */ (ev);
            const targetId = /** @type {HTMLElement} */ (sp).dataset.resizes;
            const side = /** @type {HTMLElement} */ (sp).dataset.side;
            if (!targetId) return;
            const target = document.getElementById(targetId);
            if (!target) return;

            e.preventDefault();
            sp.classList.add('dragging');
            const startX = e.clientX;
            const startWidth = target.offsetWidth;

            function onMove(/** @type {MouseEvent} */ mv) {
                const dx = mv.clientX - startX;
                // 'left' side splitter shrinks/grows the target leftward.
                const newWidth = side === 'right' ? startWidth - dx : startWidth + dx;
                target.style.width = `${Math.max(120, newWidth)}px`;
            }
            function onUp() {
                sp.classList.remove('dragging');
                document.removeEventListener('mousemove', onMove);
                document.removeEventListener('mouseup', onUp);
            }
            document.addEventListener('mousemove', onMove);
            document.addEventListener('mouseup', onUp);
        });
    });
}

function hidePoster() {
    const p = document.getElementById('poster');
    p.hidden = true;
    p.replaceChildren();
}

/**
 * Whether the composer chooses nonces itself. Lives for this page load only:
 * unchecking "Automatic nonce" sticks until it is re-checked or the page is
 * reloaded, and is deliberately not persisted.
 */
let autoNonce = true;

const BAD_NONCE = 'urn:ietf:params:acme:error:badNonce';

/** @param {import("./storage.js").HttpResponseRecord} resp */
function isBadNonce(resp) {
    try {
        return JSON.parse(resp.body).type === BAD_NONCE;
    } catch {
        return false;
    }
}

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
    const dirUrl = () => cfg.getDirectoryUrl ? cfg.getDirectoryUrl() : cfg.directoryUrl;

    // ---- centre pane: the form only edits the payload ----
    const form = document.createElement('form');
    // Lets a form hand a key it just generated to the composer, built below.
    const ctx = {
        setKey: (/** @type {string} */ _name) => {},
        /** @type {((name: string) => void) | null} set by a form that mirrors the key choice */
        onKeyChange: null,
    };
    const getMsg = cfg.buildForm(form, ctx);
    if (!cfg.keepCentre) {
        document.getElementById('poker').replaceChildren(element('h1', cfg.title), form);
    }

    // ---- right pane: composer ----
    const poster = document.getElementById('poster');
    poster.hidden = false;

    const reqTab = makeTabBtn('Request');
    const respTab = makeTabBtn('Response');
    const tabBar = div(reqTab, respTab);
    tabBar.className = 'tabBar';

    const reqPane = document.createElement('div');
    reqPane.className = 'tabPane composer';
    const respPane = document.createElement('div');
    respPane.className = 'tabPane';
    respPane.hidden = true;
    respPane.appendChild(hintText('Nothing sent yet.'));

    function activate(/** @type {'req'|'resp'} */ which) {
        reqTab.classList.toggle('active', which === 'req');
        respTab.classList.toggle('active', which === 'resp');
        reqPane.hidden = which !== 'req';
        respPane.hidden = which !== 'resp';
    }
    reqTab.onclick = () => activate('req');
    respTab.onclick = () => activate('resp');
    activate('req');

    // Mode: signed JWS, or a plain unauthenticated request.
    let authenticated = cfg.authenticated !== false;
    let plainMethod = cfg.method || 'GET';
    const authBtn = element('button', 'Authenticated');
    authBtn.type = 'button';
    const unauthBtn = element('button', 'Unauthenticated');
    unauthBtn.type = 'button';
    const modeToggle = div(authBtn, unauthBtn);
    modeToggle.className = 'segmented';

    const methodSelect = document.createElement('select');
    methodSelect.title = 'HTTP method';
    for (const m of ['GET', 'HEAD', 'POST']) {
        const opt = document.createElement('option');
        opt.value = opt.text = m;
        methodSelect.add(opt);
    }
    const modeRow = div(modeToggle, methodSelect);
    modeRow.className = 'btnRow';

    const urlInput = document.createElement('input');
    urlInput.type = 'text';
    urlInput.value = cfg.getUrl ? cfg.getUrl() : cfg.url;

    const keySelect = document.createElement('select');
    /** Offer every stored key; `selected` wins if it exists, else nothing is chosen. */
    const refreshKeyOptions = (/** @type {string} */ selected) => {
        const names = env.keyStore.list();
        keySelect.replaceChildren();
        if (!names.includes(selected)) {
            const none = document.createElement('option');
            none.value = '';
            none.text = names.length ? 'choose a key…' : 'no keys yet';
            keySelect.add(none);
        }
        for (const name of names) {
            const opt = document.createElement('option');
            opt.value = opt.text = name;
            keySelect.add(opt);
        }
        keySelect.value = names.includes(selected) ? selected : '';
    };
    refreshKeyOptions(cfg.keyName);
    const kidInput = document.createElement('input');
    kidInput.type = 'text';
    kidInput.value = cfg.kid;
    kidInput.placeholder = 'empty: embed the public JWK';
    const keyRow = div(labeled('Signing key', keySelect), labeled('Key ID (account URL)', kidInput));
    keyRow.className = 'fieldRow';

    const autoBox = document.createElement('input');
    autoBox.type = 'checkbox';
    autoBox.id = 'auto-nonce';
    autoBox.checked = autoNonce;
    const autoLabel = label('auto-nonce', 'Automatic nonce');
    autoLabel.className = 'checkLabel';
    const autoWrap = div(autoBox, autoLabel);
    autoWrap.className = 'btnRow';
    const nonceLabel = element('div', 'Nonce');
    nonceLabel.className = 'fieldLabel';
    const nonceHead = div(nonceLabel, autoWrap);
    nonceHead.className = 'fieldHead';
    const nonceInput = document.createElement('input');
    nonceInput.type = 'text';
    nonceInput.setAttribute('list', 'nonce-options');
    nonceInput.placeholder = 'pick from the pool or type one';
    const nonceOptions = document.createElement('datalist');
    nonceOptions.id = 'nonce-options';
    const nonceHint = hintText('');
    const nonceField = div(nonceHead, nonceInput, nonceOptions, nonceHint);
    nonceField.className = 'field';

    const notice = document.createElement('div');
    notice.className = 'notice';
    notice.hidden = true;

    const payloadArea = document.createElement('textarea');
    const protectedArea = document.createElement('textarea');
    const signedArea = document.createElement('textarea');
    const payloadField = labeled('Payload', payloadArea, true);
    const protectedField = labeled('Protected Header', protectedArea, true);
    const signedField = labeled('Signed JWS', signedArea, true);

    const body = div(
        modeRow, labeled('URL', urlInput), keyRow, nonceField, notice,
        payloadField, protectedField, signedField,
    );
    body.className = 'composerBody';

    const submitBtn = goButton('submit', 'Submit', () => doSubmit());
    const submitHint = hintText('');
    const footer = div(submitBtn, submitHint);
    footer.className = 'composerFooter';

    reqPane.append(body, footer);
    poster.replaceChildren(posterHead(cfg.title), tabBar, reqPane, respPane);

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

    function applyNonceMode() {
        nonceInput.readOnly = autoNonce;
        nonceInput.placeholder = autoNonce ? '' : 'pick from the pool or type one';
    }

    function refreshNonceOptions() {
        nonceOptions.replaceChildren();
        for (const entry of getNoncePool(env, dirUrl()).entries) {
            const opt = document.createElement('option');
            opt.value = entry.nonce;
            if (entry.timestamp) opt.label = new Date(entry.timestamp).toLocaleTimeString();
            nonceOptions.appendChild(opt);
        }
    }

    /** Centre form -> Payload. */
    function syncPayloadFromForm() {
        const msg = getMsg();
        payloadArea.value = typeof msg === 'string' ? msg : JSON.stringify(msg, null, 2);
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
                signError = `Could not build the protected header: ${e}`;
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
            signError = `Could not sign: ${e}`;
        }
        updateSubmit();
    }

    /**
     * Automatic nonce: use one from the pool, or fetch one with newNonce if
     * the pool is empty. The nonce stays in the pool until the request is
     * actually submitted. Manual: leave whatever the user picked or typed.
     */
    async function pickNonce() {
        if (!authenticated) return;
        refreshNonceOptions();
        if (autoNonce) {
            const pool = getNoncePool(env, dirUrl());
            nonceHint.innerText = '';
            if (pool.entries.length === 0) {
                const dirStored = env.objectStore.get(dirUrl());
                if (dirStored && dirStored.resource && dirStored.resource.newNonce) {
                    nonceHint.innerText = 'Pool is empty, fetching a nonce…';
                    try {
                        await new AcmeDirectory(dirStored, env).newNonce();
                        nonceHint.innerText = '';
                    } catch (e) {
                        nonceHint.innerText = `Could not fetch a nonce: ${e}`;
                    }
                    renderTreeview();
                    refreshNonceOptions();
                }
            }
            const newest = pool.entries[pool.entries.length - 1];
            nonceInput.value = newest ? newest.nonce : '';
            if (!newest && nonceHint.innerText === '') {
                nonceHint.innerText = 'No nonce available for this directory.';
            }
        } else {
            nonceHint.innerText = '';
        }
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

    urlInput.addEventListener('input', () => regenProtected());
    keySelect.addEventListener('change', () => {
        if (ctx.onKeyChange) ctx.onKeyChange(keySelect.value);
        regenProtected();
    });
    ctx.setKey = (name) => {
        refreshKeyOptions(name);
        regenProtected();
    };
    kidInput.addEventListener('input', () => regenProtected());
    nonceInput.addEventListener('input', () => regenProtected());
    nonceInput.addEventListener('focus', refreshNonceOptions);
    payloadArea.addEventListener('input', () => resign());
    protectedArea.addEventListener('input', () => resign());
    signedArea.addEventListener('input', updateSubmit);

    autoBox.addEventListener('change', () => {
        autoNonce = autoBox.checked;
        applyNonceMode();
        if (autoNonce) pickNonce();
    });

    const setMode = (/** @type {boolean} */ auth) => {
        authenticated = auth;
        applyMode();
        if (auth) pickNonce();
    };
    authBtn.onclick = () => setMode(true);
    unauthBtn.onclick = () => setMode(false);
    methodSelect.addEventListener('change', () => {
        plainMethod = methodSelect.value;
        applyMode();
    });

    async function doSubmit() {
        busy = true;
        updateSubmit();
        notice.hidden = true;
        const auth = authenticated;
        const method = auth ? 'POST' : methodSelect.value;
        const sendsBody = method === 'POST';
        /** @type {Record<string, string>} */
        let headers = {};
        if (auth) headers = {'Content-Type': 'application/jose+json'};
        else if (sendsBody) headers = {'Content-Type': 'application/json'};
        const usedNonce = nonceInput.value;
        try {
            const result = await submitRequest({
                env,
                url: urlInput.value,
                method,
                headers,
                body: auth ? signedArea.value : payloadArea.value,
                type: cfg.type,
                parent: cfg.parent,
                name: cfg.getName ? cfg.getName() : (cfg.name || ''),
                key: cfg.type === 'directory' ? undefined : (keySelect.value || undefined),
                directoryUrl: dirUrl(),
                postProcess: cfg.postProcess,
            });
            // The nonce is spent whether or not the server liked the request.
            if (auth && usedNonce !== '') getNoncePool(env, dirUrl()).delete(usedNonce);
            renderTreeview();

            if (result.ok && cfg.type) {
                viewObject(result.targetUrl); // shows the stored exchange in #poster
                return;
            }

            renderResponseInto(respPane, result.lastResponse);
            if (cfg.afterSubmit) cfg.afterSubmit();
            await pickNonce(); // ready to go again
            if (!result.ok && auth && autoNonce && nonceInput.value !== '' && isBadNonce(result.lastResponse)) {
                notice.innerText = 'The server rejected the nonce (badNonce). A fresh one is filled in: submit again.';
                notice.hidden = false;
                activate('req');
            } else {
                activate('resp');
            }
        } catch (e) {
            const err = element('p', `Network error: ${e}`);
            err.className = 'errorText';
            respPane.replaceChildren(err);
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

function hintText(/** @type {string} */ text) {
    const p = element('p', text);
    p.className = 'hint';
    return p;
}

/** Title row of the right-hand panel, with its close button. */
function posterHead(/** @type {string} */ title) {
    const closeBtn = element('button', '✕');
    closeBtn.type = 'button';
    closeBtn.className = 'posterClose';
    closeBtn.title = 'Close';
    closeBtn.onclick = hidePoster;
    const head = div(element('h2', title), closeBtn);
    head.className = 'posterHead';
    return head;
}

/** Build a tab button with `.tabBtn` styling and a data-tab attribute. */
function makeTabBtn(/** @type {string} */ text) {
    const b = document.createElement('button');
    b.type = 'button';
    b.className = 'tabBtn';
    b.innerText = text;
    b.dataset.tab = text.toLowerCase().slice(0, 4); // 'requ' | 'resp' — only used for resp lookup
    return b;
}

/**
 * Wrap a control with an uppercase field-label div. Pass grow=true for
 * textarea rows that should expand to fill available vertical space.
 * @param {string} name
 * @param {HTMLElement} control
 * @param {boolean} [grow]
 */
function labeled(name, control, grow = false) {
    const lbl = document.createElement('div');
    lbl.className = 'fieldLabel';
    lbl.innerText = name;
    const wrapper = div(lbl, control);
    wrapper.className = grow ? 'field grow' : 'field';
    return wrapper;
}

/**
 * Render an HTTP response into a tab pane (status, headers, body).
 * @param {HTMLElement} pane
 * @param {import("./storage.js").HttpResponseRecord} resp
 */
function renderResponseInto(pane, resp) {
    const status = element('p', `${resp.status} ${resp.statusText}`);
    status.className = (resp.status >= 200 && resp.status < 300) ? 'statusOk' : 'statusErr';

    const headers = element('pre', resp.headers.map(([k, v]) => `${k}: ${v}`).join('\n'));
    const body = element('pre', prettyBody(resp.body, resp.contentType));

    pane.replaceChildren(
        labeled('Status', status),
        labeled('Headers', headers),
        labeled('Body', body),
    );
}

/**
 * Render an HTTP request into a tab pane (method+url, headers, body).
 * @param {HTMLElement} pane
 * @param {import("./storage.js").HttpRequestRecord} req
 */
function renderRequestInto(pane, req) {
    const line = element('pre', `${req.method} ${req.url}`);
    const headers = element('pre',
        Object.entries(req.headers).map(([k, v]) => `${k}: ${v}`).join('\n'));
    const body = element('pre', prettyBody(req.body, 'application/jose+json'));
    pane.replaceChildren(
        labeled('Request Line', line),
        labeled('Headers', headers),
        labeled('Body', body),
    );
}

/** Pretty-print a JSON body if it parses, else return as-is. */
function prettyBody(/** @type {string} */ body, /** @type {string | null} */ _ct) {
    if (!body) return '';
    try {
        return JSON.stringify(JSON.parse(body), null, 2);
    } catch {
        return body;
    }
}

/** If the stored object has a recorded HTTP exchange, show it in #poster. */
function showLastExchangeForObject(/** @type {string} */ url) {
    const stored = getObject(url);
    if (!stored || !stored.lastResponse || !stored.lastRequest) {
        hidePoster();
        return;
    }

    const poster = document.getElementById('poster');
    poster.hidden = false;

    const reqTab = makeTabBtn('Request');
    const respTab = makeTabBtn('Response');
    const tabBar = div(reqTab, respTab);
    tabBar.className = 'tabBar';

    const reqPane = document.createElement('div');
    reqPane.className = 'tabPane';
    const respPane = document.createElement('div');
    respPane.className = 'tabPane';

    renderRequestInto(reqPane, stored.lastRequest);
    renderResponseInto(respPane, stored.lastResponse);

    function activate(/** @type {'req'|'resp'} */ which) {
        reqTab.classList.toggle('active', which === 'req');
        respTab.classList.toggle('active', which === 'resp');
        reqPane.hidden = which !== 'req';
        respPane.hidden = which !== 'resp';
    }
    reqTab.onclick = () => activate('req');
    respTab.onclick = () => activate('resp');
    activate('resp'); // default to response when viewing past exchange

    poster.replaceChildren(posterHead('Last exchange'), tabBar, reqPane, respPane);
}

/** Walk parent chain to find the directory URL (for nonce pool lookups). */
function findDirectoryUrl(/** @type {string} */ url) {
    let obj = getObject(url);
    let here = url;
    while (obj && obj.type !== 'directory') {
        here = obj.parent;
        obj = getObject(here);
    }
    return obj ? obj.url : here;
}

/** Walk parent chain to find the account URL (for KID). */
function findAccountUrl(/** @type {string} */ url) {
    let obj = getObject(url);
    let here = url;
    while (obj && obj.type !== 'account') {
        here = obj.parent;
        obj = getObject(here);
    }
    return obj ? obj.url : here;
}

