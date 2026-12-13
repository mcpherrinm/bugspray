import {clearStorage, getObject, listObjects} from "./storage.js";
import {renderTreeview, setSelectedUrl} from "./nav.js";
import {buildBrowserEnv} from "./browserEnv.js";
import {
    getNoncePool, resetNoncePools, fromStored,
    AcmeDirectory, AcmeOrder, AcmeChallenge, AcmeCertificate,
    buildProtected, signText, submitRequest,
} from "./acme.js";
import {generateKeyAndCsr} from "./csr.js";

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
    document.querySelector('button#clear-storage').addEventListener('click', () => {
        if (!confirm("Are you sure you want to clear all data?")) {
            return
        }
        clearStorage();
        resetNoncePools();
        setSelectedUrl(null);
        renderTreeview();
        newDirectory();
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
    renderObject(url, getObject(url));
}

/**
 * Generic renderer driven by AcmeObject methods. Used for account, order,
 * authorization, certificate. Directory and challenge have specialized renderers.
 * @param {import("./acme.js").AcmeObject} obj
 */
function renderGeneric(obj) {
    const d = div();
    d.className = 'stack';
    const fields = obj.displayFields();
    if (fields.length > 0) {
        d.appendChild(fieldList(fields));
    }
    const kids = obj.children();
    if (kids.length > 0) {
        d.appendChild(section('Children', fieldList(kids.map(
            ch => [ch.label, linkButton(ch.url, () => viewObject(ch.url))]))));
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
            keyName: obj.keyName || 'key1',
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

        let del = element('button', '✕');
        del.className = 'nonceDelete danger small';
        del.title = 'Delete nonce';
        del.onclick = () => {
            pool.delete(item.nonce);
            renderTreeview();
            renderObject(url, getObject(url));
        };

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

    const head = div(element('h1', 'Nonce Pool'), objUrl(object.parent));
    head.className = 'objHeader';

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
        keyName: (signer && signer.key) || 'key1',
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
    const header = div(element('h1', text), objUrl(url));
    header.className = 'objHeader';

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
        keyName: obj.keyName || 'key1',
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
        keyName: 'key1',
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
function newAccountForm(f, directory) {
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
    renderRequester({
        title: 'Run finalize',
        url: object.resource.finalize,
        type: 'order',
        parent: object.parent,
        keyName: object.key || 'key1',
        kid,
        directoryUrl: findDirectoryUrl(url),
        buildForm: (f) => {
            /** @type {Array<{type: string, value: string}>} */
            const identifiers = (object.resource && object.resource.identifiers) || [];

            const csrInput = document.createElement('textarea');
            csrInput.id = 'csr-input';
            csrInput.placeholder = '-----BEGIN CERTIFICATE REQUEST-----\n...\n-----END CERTIFICATE REQUEST-----';
            csrInput.className = 'rawObject';

            // "Generate key and CSR" — for users who don't already have a CSR.
            // It builds an EC P-256 key + CSR covering the order's identifiers,
            // drops the CSR into the field above, and surfaces the private key
            // so the user can save it (it is not persisted anywhere).
            const genBtn = element('button', 'Generate key and CSR');
            genBtn.type = 'button';
            const genStatus = element('p', identifiers.length
                ? `Will cover: ${identifiers.map(i => `${i.type}:${i.value}`).join(', ')}`
                : 'This order has no identifiers to put in a CSR.');
            genStatus.className = 'genStatus hint';
            if (identifiers.length === 0) genBtn.disabled = true;

            const keyOut = document.createElement('textarea');
            keyOut.className = 'rawObject';
            keyOut.readOnly = true;
            const keyWarning = element('h3', '⚠️ Generated private key — save it now, it is not stored');
            keyWarning.className = 'warnText';
            const keyOutWrap = div(keyWarning, keyOut);
            keyOutWrap.className = 'section';
            keyOutWrap.hidden = true;

            genBtn.onclick = async () => {
                genBtn.disabled = true;
                genStatus.innerText = 'Generating key and CSR…';
                try {
                    const {pem, privateKeyPem} = await generateKeyAndCsr(env.subtle, identifiers);
                    csrInput.value = pem;
                    // Let the requester rebuild the live payload/signed preview.
                    csrInput.dispatchEvent(new Event('input', {bubbles: true}));
                    keyOut.value = privateKeyPem;
                    keyOutWrap.hidden = false;
                    genStatus.innerText = 'Generated an EC P-256 key and CSR. Save the private key below.';
                } catch (e) {
                    genStatus.innerText = `Error generating CSR: ${e}`;
                } finally {
                    genBtn.disabled = identifiers.length === 0;
                }
            };

            const genRow = div(genBtn, genStatus);
            genRow.className = 'btnRow';
            const csrWrap = div(
                label('csr-input', 'CSR (PEM or Base64url-encoded DER)'),
                csrInput,
                genRow,
            );
            csrWrap.className = 'inputWrapper';
            f.append(csrWrap, keyOutWrap);
            return () => ({csr: AcmeOrder.normalizeCsr(csrInput.value)});
        },
        postProcess: (resource, targetUrl) => {
            new AcmeOrder({...object, key: undefined, url: targetUrl}, env)
                .postReload(resource, targetUrl);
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
    const initialKey = (signer && signer.key) || 'key1';

    if (method === 'newAccount') {
        renderRequester({
            title: `Run ${method}`,
            url: directory.resource.newAccount,
            type: 'account',
            parent: directory.url,
            keyName: initialKey,
            kid: '', // newAccount embeds JWK; KID empty means kid=null
            directoryUrl: directory.url,
            buildForm: (form) => newAccountForm(form, directory),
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
 * @property {(form: HTMLFormElement) => () => any} buildForm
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
    const getMsg = cfg.buildForm(form);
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

    const keyInput = document.createElement('input');
    keyInput.type = 'text';
    keyInput.value = cfg.keyName;
    const kidInput = document.createElement('input');
    kidInput.type = 'text';
    kidInput.value = cfg.kid;
    kidInput.placeholder = 'empty: embed the public JWK';
    const keyRow = div(labeled('Signing key', keyInput), labeled('Key ID (account URL)', kidInput));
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
        if (nonceInput.value === '') {
            protectedArea.value = '';
        } else {
            try {
                const prot = await buildProtected({
                    env, url: urlInput.value, key: keyInput.value,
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
        if (protectedArea.value === '') {
            signedArea.value = '';
            updateSubmit();
            return;
        }
        try {
            const signedBody = await signText({
                env, key: keyInput.value,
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
    keyInput.addEventListener('input', () => regenProtected());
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
                key: cfg.type === 'directory' ? undefined : keyInput.value,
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

