// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
import { test } from "node:test";
import assert from "node:assert/strict";
import { getPath, isFalse, isTrue, mapEntry, mapGet, parseYaml, scalarText, seqItems, stripComment } from "../../src/config/yaml.js";
import type { YamlNode, YamlScalar } from "../../src/config/yaml.js";

function toJs(n: YamlNode | undefined): unknown {
  if (!n) return undefined;
  if (n.kind === "scalar") return n.value;
  if (n.kind === "seq") return n.items.map(toJs);
  return Object.fromEntries(n.entries.map((e) => [e.key, toJs(e.value)]));
}

test("block mappings, sequences and compact items", () => {
  const [doc] = parseYaml(["a: 1", "b:", "  c: two", "  d:", "    - x", "    - y: 1", "      z: 2", "e:", "- p", "- q", ""].join("\n"));
  assert.deepEqual(toJs(doc), { a: "1", b: { c: "two", d: ["x", { y: "1", z: "2" }] }, e: ["p", "q"] });
});

test("comments, quotes and flow collections", () => {
  const [doc] = parseYaml([
    "# top comment",
    "name: 'it''s' # trailing",
    'path: "a # not a comment"',
    "tags: [one, 'two', \"three\"]",
    "map: {k: v, n: 1}",
    "url: http://example.com:8080/x",
    "empty:",
    "nul: ~",
  ].join("\n"));
  assert.deepEqual(toJs(doc), { name: "it's", path: "a # not a comment", tags: ["one", "two", "three"], map: { k: "v", n: "1" }, url: "http://example.com:8080/x", empty: null, nul: null });
});

test("literal and folded block scalars keep source lines", () => {
  const text = ["run: |", "  echo one", "  # not a comment", "  echo two", "folded: >-", "  a", "  b", "next: 1"].join("\n");
  const [doc] = parseYaml(text);
  const run = mapGet(doc, "run") as YamlScalar;
  assert.equal(run.value, "echo one\n# not a comment\necho two\n");
  assert.equal(run.line, 2);
  assert.equal(run.source, "echo one\n# not a comment\necho two");
  assert.equal(scalarText(mapGet(doc, "folded")), "a b");
  assert.equal(scalarText(mapGet(doc, "next")), "1");
});

test("line numbers on keys and nested items", () => {
  const [doc] = parseYaml(["jobs:", "  build:", "    steps:", "      - uses: a/b@v1", "      - run: echo hi"].join("\n"));
  const steps = seqItems(getPath(doc, ["jobs", "build", "steps"]));
  assert.equal(steps.length, 2);
  assert.equal(steps[0]!.line, 4);
  assert.equal(mapGet(steps[0], "uses")!.line, 4);
  assert.equal(mapEntry(steps[1], "run")!.keyLine, 5);
});

test("multiple documents, anchors and tags", () => {
  const docs = parseYaml(["a: &anchor 1", "b: *anchor", "---", "c: !!str 3", "...", "---", "# only comment", "---", "d: 4"].join("\n"));
  assert.equal(docs.length, 3);
  assert.deepEqual(toJs(docs[0]), { a: "1", b: "*anchor" });
  assert.deepEqual(toJs(docs[1]), { c: "3" });
  assert.deepEqual(toJs(docs[2]), { d: "4" });
});

test("booleans and multi-line flow", () => {
  const [doc] = parseYaml(["x: true", "y: 'true'", "z: off", "list: [", "  a,", "  b", "]"].join("\n"));
  assert.equal(isTrue(mapGet(doc, "x")), true);
  assert.equal(isTrue(mapGet(doc, "y")), false);
  assert.equal(isFalse(mapGet(doc, "z")), true);
  assert.deepEqual(toJs(mapGet(doc, "list")), ["a", "b"]);
});

test("malformed input does not throw", () => {
  assert.doesNotThrow(() => parseYaml("a: [unclosed\n  b: {x\n- - -\n: :\n\t\tc: 'open"));
  assert.deepEqual(parseYaml(""), []);
});

test("stripComment respects quotes", () => {
  assert.equal(stripComment("a: b # c"), "a: b ");
  assert.equal(stripComment("a: 'b # c'"), "a: 'b # c'");
  assert.equal(stripComment("a: b#c"), "a: b#c");
});
