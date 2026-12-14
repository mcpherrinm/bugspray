import {test, expect, describe} from "bun:test";
import {treeParents} from "./nav.js";

const node = (id, parent) => ({id, parent});
const parentsOf = (nodes) => Object.fromEntries(treeParents(nodes));

describe("treeParents", () => {
    test("a tree is left as it is", () => {
        expect(parentsOf([node("dir", ""), node("acct", "dir"), node("order", "acct"), node("keys:", "")]))
            .toEqual({dir: "", acct: "dir", order: "acct", "keys:": ""});
    });

    test("a node whose parent isn't there goes to the root", () => {
        expect(parentsOf([node("order", "gone")])).toEqual({order: ""});
    });

    test("a node that is its own parent, or part of a loop, goes to the root", () => {
        expect(parentsOf([node("a", "a")])).toEqual({a: ""});
        const loop = parentsOf([node("a", "c"), node("b", "a"), node("c", "b"), node("leaf", "c")]);
        // The loop is broken somewhere, and nothing is left hanging off itself.
        expect(Object.values(loop)).toContain("");
        for (const id of Object.keys(loop)) {
            const seen = new Set();
            for (let cur = id; cur !== ""; cur = loop[cur]) {
                expect(seen.has(cur)).toBe(false);
                seen.add(cur);
            }
        }
    });

    test("'' always means the root, even when stored data has a node with that id", () => {
        // What a stub stored at the URL "" used to do: every root became its child.
        expect(parentsOf([node("dir", ""), node("order", "dir"), node("", "order")]))
            .toEqual({dir: "", order: "dir", "": "order"});
    });
});
