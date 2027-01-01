// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Path classification shared by the content scanners. Findings in tests,
// fixtures, examples and documentation are more often deliberate samples, so
// scanners lower their confidence there rather than dropping them.

const TEST_SEGMENTS = new Set(["test", "tests", "__tests__", "spec", "specs", "testdata", "test-data", "fixtures", "fixture", "__fixtures__", "__mocks__", "mocks", "e2e"]);
const EXAMPLE_SEGMENTS = new Set(["example", "examples", "sample", "samples", "docs", "doc", "demo", "demos"]);
const LOCKFILES = new Set([
  "package-lock.json",
  "npm-shrinkwrap.json",
  "yarn.lock",
  "pnpm-lock.yaml",
  "bun.lock",
  "bun.lockb",
  "pipfile.lock",
  "poetry.lock",
  "uv.lock",
  "cargo.lock",
  "gemfile.lock",
  "gems.locked",
  "composer.lock",
  "go.sum",
  "packages.lock.json",
]);

function segments(path: string): string[] {
  return path.toLowerCase().split("/");
}

function baseName(path: string): string {
  const parts = path.split("/");
  return parts[parts.length - 1] ?? path;
}

/** True for paths that look like test code or test fixtures. */
export function isTestPath(path: string): boolean {
  const segs = segments(path);
  if (segs.slice(0, -1).some((s) => TEST_SEGMENTS.has(s))) return true;
  const base = baseName(path);
  return (
    /\.(?:test|spec)\.[A-Za-z0-9]+$/.test(base) ||
    /_test\.go$/.test(base) ||
    /^test_.*\.py$/.test(base) ||
    /_test\.py$/.test(base) ||
    /_spec\.rb$/.test(base) ||
    /(?:Test|Tests|IT)\.java$/.test(base)
  );
}

/** True for documentation, examples and template files such as `.env.example`. */
export function isExamplePath(path: string): boolean {
  const segs = segments(path);
  if (segs.slice(0, -1).some((s) => EXAMPLE_SEGMENTS.has(s))) return true;
  const base = baseName(path).toLowerCase();
  return /\.(?:example|sample|template|tmpl|dist)$/.test(base) || /\.(?:example|sample|template)\./.test(base) || /\.(?:md|mdx|rst|adoc)$/.test(base);
}

/** True for dependency lockfiles, whose hashes and URLs are not secrets. */
export function isLockfile(path: string): boolean {
  return LOCKFILES.has(baseName(path).toLowerCase());
}

/** True for minified bundles by name. */
export function isMinifiedName(path: string): boolean {
  return /\.min\.(?:js|mjs|cjs|css)$/i.test(path) || /[.-]bundle\.js$/i.test(path);
}

/** Factor applied to a rule's base confidence for where the file lives. */
export function pathConfidenceFactor(path: string): number {
  if (isTestPath(path)) return 0.5;
  if (isExamplePath(path)) return 0.5;
  return 1;
}

/** Rounds a confidence to two decimals and clamps it to 0-1. */
export function roundConfidence(c: number): number {
  return Math.max(0, Math.min(1, Math.round(c * 100) / 100));
}
