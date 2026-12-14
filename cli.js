#!/usr/bin/env bun
import {readFileSync, writeFileSync, rmSync} from "node:fs";
import {spawnSync} from "node:child_process";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {parseArgs} from "node:util";
import {buildNodeEnv} from "./nodeEnv.js";
import {
    AcmeDirectory, AcmeOrder, AcmeChallenge, NoncePool,
    fromStored, formatIdentifier, sendRequest,
} from "./acme.js";
import {generateKeyAndCsr} from "./csr.js";
import {generateKeyPair} from "./keys.js";

/**
 * @typedef {import("./browserEnv.js").Env} Env
 * @typedef {import("./storage.js").StoredObject} StoredObject
 * @typedef {import("./acme.js").AcmeObject} AcmeObject
 */

const CLI = 'bun run cli.js';

/** @param {string} msg @returns {never} */
function die(msg) {
    console.error(msg);
    process.exit(1);
}

/** @param {Env} env @param {string} url */
function mustGet(env, url) {
    return env.objectStore.get(url) || die(`unknown URL: ${url}`);
}

/** @param {Env} env @param {string} parentUrl @param {string} type */
function childrenOfType(env, parentUrl, type) {
    return Array.from(env.objectStore.list(), ([, o]) => o)
        .filter((o) => o.parent === parentUrl && o.type === type);
}

/** Pretty-print a JSON body if it parses, else return it as it is. @param {string} body */
function prettyBody(body) {
    try {
        return JSON.stringify(JSON.parse(body), null, 2);
    } catch {
        return body;
    }
}

/** @param {import("./acme.js").SubmitResult} result */
function printExchange({ok, error, lastRequest: req, lastResponse: resp}) {
    console.log(`${req.method} ${req.url}`);
    for (const [k, v] of Object.entries(req.headers)) console.log(`${k}: ${v}`);
    console.log();
    if (req.body) {
        const jws = JSON.parse(req.body);
        const decode = (/** @type {string} */ part) => prettyBody(Buffer.from(part, 'base64url').toString('utf8'));
        console.log(`--- payload ---\n${decode(jws.payload)}\n`);
        console.log(`--- protected ---\n${decode(jws.protected)}\n`);
        console.log(`--- signed ---\n${req.body}\n`);
    }
    console.log(`${ok ? '✓' : '✗'} ${resp.status} ${resp.statusText}`);
    for (const [k, v] of resp.headers) console.log(`${k}: ${v}`);
    console.log();
    if (resp.body) console.log(`${prettyBody(resp.body)}\n`);
    if (error) console.error(error);
}

// ---------------------------------------------------------------------------
// directory / list / tree / raw / view / nonce / clear
// ---------------------------------------------------------------------------

/** @param {Env} env @param {string} url @param {string} name */
async function cmdDirectory(env, url, name) {
    const directory = new AcmeDirectory({url, name, type: 'directory', parent: '', resource: null}, env);
    const result = await sendRequest(env, directory.request('reload'));
    if (!result.ok) {
        printExchange(result);
        process.exit(1);
    }
    console.log(`directory stored: ${url}`);
    console.log(`Next: ${CLI} view ${url}`);
}

/** @param {StoredObject} o */
function describe(o) {
    return `[${o.type}] ${o.url}${o.name ? ` (${o.name})` : ''}`;
}

/** @param {Env} env @param {string | undefined} type */
function cmdList(env, type) {
    const lines = Array.from(env.objectStore.list(), ([, o]) => o)
        .filter((o) => !type || o.type === type)
        .map(describe);
    console.log(lines.length ? lines.join('\n') : '(empty)');
}

/** @param {Env} env */
function cmdTree(env) {
    const all = Array.from(env.objectStore.list(), ([, o]) => o);
    const render = (/** @type {string} */ parentUrl, /** @type {number} */ depth) => {
        for (const o of all.filter((o) => o.parent === parentUrl)) {
            console.log(`${'  '.repeat(depth)}${describe(o)}`);
            render(o.url, depth + 1);
        }
    };
    render('', 0);
}

/** @param {Env} env @param {string} url */
function cmdRaw(env, url) {
    const {resource, lastRequest, lastResponse} = mustGet(env, url);
    console.log(JSON.stringify({resource, lastRequest, lastResponse}, null, 2));
}

/** @param {Env} env @param {string} url */
async function cmdView(env, url) {
    const stored = mustGet(env, url);
    console.log(describe(stored));

    if (stored.type === 'nonces') {
        const {entries} = new NoncePool(env, stored.parent);
        console.log(`  pool size: ${entries.length}`);
        for (const e of entries) {
            console.log(`    ${e.nonce}  (${e.timestamp ? new Date(e.timestamp).toISOString() : 'unknown'})`);
        }
        return;
    }

    if (!stored.resource) {
        console.log('  (resource not yet fetched)');
        console.log(`Next: ${CLI} call ${url} reload`);
        return;
    }

    const obj = fromStored(stored, env);
    for (const [k, v] of obj.displayFields()) console.log(`  ${k}: ${v}`);
    const kids = obj.children();
    if (kids.length > 0) {
        console.log('children:');
        for (const ch of kids) console.log(`  ${ch.label}: ${ch.url}`);
    }
    const methods = obj.methodNames().filter((m) => obj.methodEnabled(m));
    if (methods.length > 0) console.log(`methods: ${methods.join(' ')}`);

    if (obj instanceof AcmeChallenge) {
        const items = await obj.instructions();
        if (items.length > 0) console.log('instructions:');
        for (const item of items) {
            if (item.text) console.log(`  ${item.text}`);
            if (item.copiable) console.log(`    ${item.copiable}`);
        }
    }

    printNextSteps(env, obj);
}

/** @param {Env} env @param {string} url */
async function cmdNonce(env, url) {
    const directory = fromStored(mustGet(env, url), env).directory || die(`no directory found for ${url}`);
    const result = await sendRequest(env, directory.request('newNonce'));
    const nonce = result.lastResponse.headers.find(([k]) => k.toLowerCase() === 'replay-nonce');
    console.log(nonce ? `Added nonce: ${nonce[1]}` : 'No replay-nonce header in response');
    console.log(`Pool size: ${new NoncePool(env, directory.url).entries.length}`);
}

/** @param {Env} env @param {boolean} yes */
function cmdClear(env, yes) {
    if (!yes) {
        const ans = prompt('Clear all stored objects? [y/N]');
        if (!ans || !ans.toLowerCase().startsWith('y')) {
            console.log('Aborted.');
            return;
        }
    }
    env.objectStore.clear();
    console.log('Cleared.');
}

// ---------------------------------------------------------------------------
// call <url> <method>
// ---------------------------------------------------------------------------

/** Payloads to start editing from, where the bare minimum isn't a useful example. */
const TEMPLATES = {
    newAccount: {termsOfServiceAgreed: true, contact: ["mailto:you@example.com"], onlyReturnExisting: false},
    newOrder: {identifiers: [{type: "dns", value: "example.com"}]},
    newAuthz: {identifier: {type: "dns", value: "example.com"}},
};

/**
 * The object a method belongs to. Account methods may be called on the
 * directory when it is clear which account is meant.
 * @param {Env} env
 * @param {string} url
 * @param {string} method
 * @param {string | undefined} accountUrl - from --account
 * @returns {AcmeObject}
 */
function resolveTarget(env, url, method, accountUrl) {
    const obj = fromStored(mustGet(env, url), env);
    if (!(obj instanceof AcmeDirectory) || method === 'reload' || obj.methodNames().includes(method)) return obj;
    if (!accountUrl) {
        const accounts = childrenOfType(env, url, 'account');
        if (accounts.length === 0) die(`no account exists for ${url}\nRun: ${CLI} call ${url} newAccount --edit`);
        if (accounts.length > 1) {
            die(`multiple accounts available; pass --account <url>:\n${accounts.map((a) => `  ${a.url}`).join('\n')}`);
        }
        accountUrl = accounts[0].url;
    }
    return fromStored(mustGet(env, accountUrl), env);
}

/** Let the user edit `text` in $EDITOR. @param {string} text */
function editText(text) {
    const tmp = join(tmpdir(), `bugspray-${process.pid}-${Date.now()}.json`);
    writeFileSync(tmp, text);
    try {
        const res = spawnSync(process.env.EDITOR || 'vi', [tmp], {stdio: 'inherit'});
        if (res.status !== 0) die('Editor exited non-zero; aborting.');
        return readFileSync(tmp, 'utf8');
    } finally {
        rmSync(tmp, {force: true});
    }
}

/**
 * @param {Env} env
 * @param {string} url
 * @param {string} method
 * @param {Record<string, any>} flags
 */
async function cmdCall(env, url, method, flags) {
    const obj = resolveTarget(env, url, method, flags.account);
    let request;
    try {
        request = obj.request(method);
    } catch (e) {
        die(e.message);
    }

    let payload = request.payload;
    if (request.authenticated) {
        const template = TEMPLATES[method] ?? request.payload;
        let payloadText = flags['payload-file'] !== undefined
            ? readFileSync(flags['payload-file'], 'utf8')
            : flags.payload ?? (template === '' ? '' : JSON.stringify(template, null, 2));
        if (flags.edit) payloadText = editText(payloadText);
        try {
            payload = payloadText.trim() === '' ? '' : JSON.parse(payloadText);
        } catch (e) {
            die(`payload is not valid JSON: ${e.message}`);
        }

        if (obj instanceof AcmeOrder && method === 'finalize') {
            if (!payload || typeof payload !== 'object') payload = {};
            if (flags['gen-csr']) {
                // Build a key + CSR for the order's identifiers and save the private key.
                const identifiers = obj.resource.identifiers || [];
                if (identifiers.length === 0) die('order has no identifiers to put in a CSR');
                const {base64url, privateKeyPem} = await generateKeyAndCsr(env.subtle, identifiers);
                writeFileSync(flags['key-out'], privateKeyPem);
                console.log(`Generated EC P-256 key + CSR for: ${identifiers.map(formatIdentifier).join(', ')}`);
                console.log(`Wrote private key to ${flags['key-out']}\n`);
                payload.csr = base64url;
            } else if (typeof payload.csr === 'string') {
                payload.csr = AcmeOrder.normalizeCsr(payload.csr);
            }
        }

        request.key = flags.key || request.key || 'key1';
        // An account starts with a key; this is the one place a key gets made.
        if (method === 'newAccount' && !(await env.keyStore.get(request.key))) {
            await env.keyStore.put(request.key, await generateKeyPair(env.subtle));
            console.log(`Generated account key ${request.key}\n`);
        }

        if (new NoncePool(env, request.directoryUrl).entries.length === 0) {
            die(`No nonce available.\nNext: ${CLI} nonce ${request.directoryUrl}`);
        }
    }

    let result;
    try {
        result = await sendRequest(env, request, payload);
    } catch (e) {
        die(`${e.message || e}`);
    }
    printExchange(result);

    if (!result.ok) process.exit(1);
    const stored = env.objectStore.get(result.targetUrl);
    if (request.type && stored) {
        console.log(`Stored ${request.type}.`);
        printNextSteps(env, fromStored(stored, env));
    }
}

// ---------------------------------------------------------------------------
// next-step hints
// ---------------------------------------------------------------------------

/** @param {Env} env @param {AcmeObject} obj */
function printNextSteps(env, obj) {
    const {type, url, resource: r} = obj;
    /** @type {string[]} */
    const next = [];
    if (!r) {
        next.push(`call ${url} reload`);
    } else if (type === 'directory') {
        if (new NoncePool(env, url).entries.length === 0) next.push(`nonce ${url}`);
        const accounts = childrenOfType(env, url, 'account');
        for (const a of accounts) next.push(`call ${a.url} newOrder --edit`);
        if (accounts.length === 0) next.push(`call ${url} newAccount --edit`);
    } else if (type === 'account') {
        next.push(`call ${url} newOrder --edit`);
    } else if (type === 'order') {
        if (r.status === 'pending') {
            for (const u of r.authorizations || []) next.push(`view ${u}`);
        } else if (r.status === 'ready') {
            next.push(`call ${url} finalize --gen-csr`);
        } else if (r.status === 'processing') {
            next.push(`call ${url} reload`);
        } else if (r.status === 'valid' && r.certificate) {
            next.push(`view ${r.certificate}`);
        }
    } else if (type === 'authorization') {
        for (const c of r.challenges || []) {
            if (c.status === 'pending') next.push(`view ${c.url}`);
        }
    } else if (type === 'challenge') {
        if (r.status === 'pending') next.push(`call ${url} respond`);
        else if (r.status === 'processing') next.push(`call ${url} reload`);
    } else if (type === 'certificate' && obj.parent) {
        next.push(`view ${obj.parent}`);
    }

    if (next.length === 1) console.log(`Next: ${CLI} ${next[0]}`);
    else if (next.length > 1) console.log(`Next:\n${next.map((n) => `  ${CLI} ${n}`).join('\n')}`);
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

const {positionals: [cmd, ...args], values: flags} = parseArgs({
    allowPositionals: true,
    options: {
        state: {type: 'string', default: './bugspray-state.json'},
        name: {type: 'string', default: ''},
        type: {type: 'string'},
        yes: {type: 'boolean', default: false},
        payload: {type: 'string'},
        'payload-file': {type: 'string'},
        edit: {type: 'boolean', default: false},
        key: {type: 'string'},
        account: {type: 'string'},
        'gen-csr': {type: 'boolean', default: false},
        'key-out': {type: 'string', default: './bugspray-csr-key.pem'},
    },
});

/** @type {Record<string, {usage: string, args?: number, run: (env: Env) => void | Promise<void>}>} */
const COMMANDS = {
    directory: {
        usage: 'directory <url> [--name <str>]   fetch and store a directory (plain GET)',
        args: 1, run: (env) => cmdDirectory(env, args[0], flags.name),
    },
    list: {
        usage: 'list [--type <t>]                list stored objects',
        run: (env) => cmdList(env, flags.type),
    },
    tree: {
        usage: 'tree                             print object tree',
        run: cmdTree,
    },
    view: {
        usage: 'view <url>                       show an object, methods, and next steps',
        args: 1, run: (env) => cmdView(env, args[0]),
    },
    raw: {
        usage: 'raw <url>                        dump resource + last HTTP exchange as JSON',
        args: 1, run: (env) => cmdRaw(env, args[0]),
    },
    nonce: {
        usage: 'nonce <url>                      fetch a nonce for the URL\'s directory',
        args: 1, run: (env) => cmdNonce(env, args[0]),
    },
    call: {
        usage: 'call <url> <method> [--payload <json>] [--payload-file <p>] [--edit] [--key <n>] [--account <a>]\n' +
               '                                   finalize also takes [--gen-csr] [--key-out <p>] to generate a key+CSR',
        args: 2, run: (env) => cmdCall(env, args[0], args[1], flags),
    },
    reload: {
        usage: 'reload <url>                     alias for `call <url> reload`',
        args: 1, run: (env) => cmdCall(env, args[0], 'reload', flags),
    },
    clear: {
        usage: 'clear [--yes]                    delete every stored object (keys are kept)',
        run: (env) => cmdClear(env, flags.yes),
    },
    help: {
        usage: 'help                             this help',
        run: () => printHelp(),
    },
};

function printHelp() {
    console.log(`${CLI} <command> [args]`);
    console.log('commands:');
    for (const {usage} of Object.values(COMMANDS)) console.log(`  ${usage}`);
    console.log('\nglobal flags:\n  --state <path>   state file (default ./bugspray-state.json)');
    console.log(`\n\`${CLI} <https-url>\` is shorthand for \`directory <url>\`.`);
}

if (cmd === undefined) {
    printHelp();
    process.exit(1);
}

const env = buildNodeEnv({statePath: flags.state});
if (/^https?:\/\//.test(cmd)) {
    await cmdDirectory(env, cmd, flags.name);
} else {
    const command = COMMANDS[cmd];
    if (!command) {
        console.error(`unknown command: ${cmd}`);
        printHelp();
        process.exit(1);
    }
    if (args.length < (command.args || 0)) die(`usage: ${CLI} ${command.usage}`);
    await command.run(env);
}
