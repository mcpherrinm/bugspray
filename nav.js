/**
 * One row of the treeview. The tree knows nothing about what the rows are:
 * ui.js builds them from the object store and the key store.
 * @typedef {Object} TreeNode
 * @property {string} id
 * @property {string} parent - id of the parent node; '' for a root
 * @property {string} label
 * @property {string} cls - CSS class that gives the row its icon
 * @property {string} [title] - tooltip
 * @property {() => void} open - called when the label is clicked
 */

/**
 * Where each node goes in the tree: the id of its parent, or '' for the root.
 * The nodes come from stored data, which isn't trusted to be a tree: a parent
 * that doesn't exist, or a chain of parents that loops back on itself, puts
 * the node at the root instead.
 * @param {Array<{id: string, parent: string}>} nodes
 * @returns {Map<string, string>}
 */
export function treeParents(nodes) {
    const ids = new Set(nodes.map((n) => n.id));
    /** @type {Map<string, string>} */
    const parents = new Map();
    for (const node of nodes) {
        // '' always means the root, even if some node has '' for an id.
        parents.set(node.id, node.parent !== '' && node.parent !== node.id && ids.has(node.parent) ? node.parent : '');
    }
    for (const node of nodes) {
        const seen = new Set([node.id]);
        for (let cur = parents.get(node.id); cur !== '' && cur !== undefined; cur = parents.get(cur)) {
            if (seen.has(cur)) {
                parents.set(node.id, '');
                break;
            }
            seen.add(cur);
        }
    }
    return parents;
}

/**
 * The URL fragment for a page, so it can be linked to and found again by
 * Back and Forward: the page's tree id, escaped only as far as a fragment
 * needs, so an object's URL stays readable. No id (the page with nothing
 * selected) is no fragment.
 * @param {string | null} id
 * @returns {string} '' or '#…'
 */
export function pageHash(id) {
    return id === null || id === '' ? '' : '#' + encodeURI(id).replaceAll('#', '%23');
}

/**
 * The tree id a fragment names: the inverse of `pageHash`. A fragment that
 * can't be decoded names nothing.
 * @param {string} hash - `location.hash`
 * @returns {string | null}
 */
export function hashPage(hash) {
    try {
        return decodeURIComponent(hash.replace(/^#/, '')) || null;
    } catch {
        return null;
    }
}

/** Ids of collapsed nodes, kept here so collapsing survives a redraw. */
const collapsed = new Set();

/**
 * Redraw the treeview.
 * @param {TreeNode[]} nodes
 * @param {string | null} selectedId
 */
export function renderTreeview(nodes, selectedId) {
    const root = document.createElement('ul');

    /** @type {Map<string, HTMLLIElement>} */
    const items = new Map();
    for (const node of nodes) {
        const li = document.createElement('li');
        li.className = `${node.cls} treeItem`;
        li.classList.toggle('selected', node.id === selectedId);
        li.classList.toggle('collapsed', collapsed.has(node.id));

        const toggle = document.createElement('span');
        toggle.className = 'toggle';
        toggle.innerText = collapsed.has(node.id) ? '▶' : '▼';
        toggle.onclick = () => {
            const nowCollapsed = li.classList.toggle('collapsed');
            if (nowCollapsed) collapsed.add(node.id);
            else collapsed.delete(node.id);
            toggle.innerText = nowCollapsed ? '▶' : '▼';
        };

        const label = document.createElement('span');
        label.className = 'label';
        label.innerText = node.label;
        label.title = node.title || '';
        label.onclick = node.open;

        li.append(toggle, label, document.createElement('ul'));
        items.set(node.id, li);
    }

    const parents = treeParents(nodes);
    for (const node of nodes) {
        const parent = items.get(parents.get(node.id) || null);
        if (node.parent !== '' && !parent) {
            console.warn(`No usable parent '${node.parent}' for '${node.id}'; showing it at the root`);
        }
        if (parent) parent.classList.add('hasChildren');
        (parent ? parent.lastElementChild : root).appendChild(items.get(node.id));
    }

    document.getElementById('treeview').replaceChildren(root);
}
