#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Provenance check. Fails (exit 1) when:
//   1. a tracked file names the projects this codebase must not derive from,
//      outside the files that document that history (PROVENANCE.md and this script);
//   2. a TypeScript file under src/ lacks the SPDX MIT header lines (after an optional shebang);
//   3. package.json declares a runtime dependency (dependencies,
//      optionalDependencies, peerDependencies or bundled dependencies);
//   4. any text file contains an em dash or an en dash.
// Files are the ones git tracks plus untracked files that are not ignored, so
// the check also works before the first commit. Usage: node scripts/provenance-check.mjs [root]

import { execFileSync } from "node:child_process";
import { readFileSync, statSync } from "node:fs";
import { join, resolve } from "node:path";

const root = resolve(process.argv[2] ?? ".");

// Built from parts so this file does not trip its own check on other tools that grep for the names.
const FORBIDDEN = new RegExp(["tryc" + "ompai", "Comp" + " AI", "@tryc" + "ompai", "integration" + "-platform", "pro" + "bo"].join("|"), "i");
const HISTORY_FILES = new Set(["PROVENANCE.md", "scripts/provenance-check.mjs"]);
const DASHES = /[\u2013\u2014]/;
const HEADER_1 = "// SPDX-License-Identifier: MIT";
const HEADER_2 = /^\/\/ Copyright \(c\) \d{4} \S/;
const MAX_TEXT_BYTES = 8 * 1024 * 1024;

function listFiles() {
  const out = execFileSync("git", ["ls-files", "-z", "--cached", "--others", "--exclude-standard"], { cwd: root, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
  return [...new Set(out.split("\0").filter(Boolean))].sort();
}

function readText(rel) {
  let st;
  try {
    st = statSync(join(root, rel));
  } catch {
    return null; // deleted in the working tree
  }
  if (!st.isFile() || st.size > MAX_TEXT_BYTES) return null;
  const buf = readFileSync(join(root, rel));
  if (buf.subarray(0, 8192).includes(0)) return null; // binary
  return buf.toString("utf8");
}

function lineOf(text, index) {
  return text.slice(0, index).split("\n").length;
}

const problems = [];
let files;
try {
  files = listFiles();
} catch (e) {
  console.error(`provenance-check: git ls-files failed in ${root}: ${e.message}`);
  process.exit(2);
}

for (const rel of files) {
  const text = readText(rel);
  if (text === null) continue;
  if (!HISTORY_FILES.has(rel)) {
    const m = FORBIDDEN.exec(text);
    if (m) problems.push(`${rel}:${lineOf(text, m.index)}: names a project this codebase must not derive from (see PROVENANCE.md)`);
  }
  const d = DASHES.exec(text);
  if (d) problems.push(`${rel}:${lineOf(text, d.index)}: contains an em or en dash; use a plain hyphen or a comma`);
  if (rel.startsWith("src/") && rel.endsWith(".ts")) {
    let lines = text.split(/\r?\n/);
    if (lines[0]?.startsWith("#!")) lines = lines.slice(1); // a shebang may come first
    if (lines[0] !== HEADER_1 || !HEADER_2.test(lines[1] ?? "")) problems.push(`${rel}:1: missing the SPDX MIT header lines`);
  }
}

try {
  const pkg = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
  for (const key of ["dependencies", "optionalDependencies", "peerDependencies"]) {
    const deps = pkg[key];
    if (deps && typeof deps === "object" && Object.keys(deps).length > 0) problems.push(`package.json: ${key} must stay empty (runtime dependencies are not allowed): ${Object.keys(deps).join(", ")}`);
  }
  for (const key of ["bundleDependencies", "bundledDependencies"]) {
    const deps = pkg[key];
    if (deps === true || (Array.isArray(deps) && deps.length > 0)) problems.push(`package.json: ${key} is not allowed`);
  }
} catch (e) {
  problems.push(`package.json: cannot read: ${e.message}`);
}

if (problems.length > 0) {
  for (const p of problems) console.error(p);
  console.error(`provenance-check: ${problems.length} problem(s) in ${files.length} files`);
  process.exit(1);
}
console.log(`provenance-check: ok (${files.length} files)`);
