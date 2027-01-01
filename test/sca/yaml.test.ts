// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
import { test } from "node:test";
import assert from "node:assert/strict";
import { parseYaml, YamlError } from "../../src/sca/yaml.js";
import { parseToml, TomlError } from "../../src/sca/toml.js";

test("yaml subset: mappings, sequences, quoting, flow collections, comments", () => {
  const src = [
    "# comment",
    "lockfileVersion: '9.0'",
    "a:",
    "  b: plain value # trailing comment",
    "  'quoted: key': \"x\\ty\"",
    "  c: {integrity: sha512-abc==, tarball: 'https://h/x#y'}",
    "  d: [x64, arm64]",
    "list:",
    "- one",
    "- k: v",
    "  k2: v2",
    "empty:",
    "nul: ~",
    "block: |",
    "  line1",
    "  line2",
    "after: 1",
  ].join("\n");
  assert.deepEqual(JSON.parse(JSON.stringify(parseYaml(src))), {
    lockfileVersion: "9.0",
    a: { b: "plain value", "quoted: key": "x\ty", c: { integrity: "sha512-abc==", tarball: "https://h/x#y" }, d: ["x64", "arm64"] },
    list: ["one", { k: "v", k2: "v2" }],
    empty: null,
    nul: null,
    block: "line1\nline2",
    after: "1",
  });
});

test("yaml subset refuses anchors and aliases", () => {
  assert.throws(() => parseYaml("a: &x 1\nb: *x\n"), YamlError);
});

test("toml subset: tables, arrays of tables, inline tables, multi-line arrays", () => {
  const t = parseToml(
    [
      "version = 3",
      "[[package]]",
      'name = "a"',
      "deps = [",
      '  { name = "b", marker = "x" }, # c',
      "]",
      "[package.source]",
      "registry = 'https://pypi.org/simple'",
      "[[package]]",
      'name = "c"',
      'text = """',
      'multi"""',
      "flag = true",
      "when = 1979-05-27T07:32:00Z",
    ].join("\n"),
  );
  assert.deepEqual(JSON.parse(JSON.stringify(t)), {
    version: 3,
    package: [
      { name: "a", deps: [{ name: "b", marker: "x" }], source: { registry: "https://pypi.org/simple" } },
      { name: "c", text: "multi", flag: true, when: "1979-05-27T07:32:00Z" },
    ],
  });
  assert.throws(() => parseToml('a = "x"\na = "y"'), TomlError);
});
