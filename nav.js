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

    for (const node of nodes) {
        const parent = items.get(node.parent);
        if (node.parent !== '' && !parent) {
            console.warn(`No parent '${node.parent}' for '${node.id}'; showing it at the root`);
        }
        if (parent) parent.classList.add('hasChildren');
        (parent ? parent.lastElementChild : root).appendChild(items.get(node.id));
    }

    document.getElementById('treeview').replaceChildren(root);
}
