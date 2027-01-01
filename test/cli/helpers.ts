// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Shared helpers for the CLI and MCP tests: fixture copies, an OSV stub and a
// child-process runner for the compiled `bf` entry point.

import { spawn } from "node:child_process";
import { cpSync, mkdtempSync, readdirSync, readFileSync, renameSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { startStub, type Stub } from "../sca/osv-stub.js";

const here = dirname(fileURLToPath(import.meta.url));
/** Repository root (tests run from dist-test/test/cli). */
export const REPO_ROOT = resolve(here, "..", "..", "..");
export const FIXTURES = join(REPO_ROOT, "test", "fixtures", "cli");
/** The CLI compiled alongside the tests by tsconfig.test.json, so it always matches the sources. */
export const CLI_PATH = resolve(here, "..", "..", "src", "cli.js");

const tempDirs: string[] = [];

export function tempDir(prefix = "bf-cli-"): string {
  const d = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(d);
  return d;
}

export function cleanupTemp(): void {
  for (const d of tempDirs.splice(0)) rmSync(d, { recursive: true, force: true });
}

function stripSuffix(dir: string): void {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) stripSuffix(p);
    if (name.endsWith(".fixture")) renameSync(p, join(dir, name.slice(0, -".fixture".length)));
  }
}

/** Copies test/fixtures/cli/<name> into a fresh temp dir, removing ".fixture" suffixes. */
export function copyFixture(name: string): string {
  const dest = join(tempDir(), name);
  cpSync(join(FIXTURES, name), dest, { recursive: true });
  stripSuffix(dest);
  return dest;
}

export function advisory(): Record<string, unknown> {
  return JSON.parse(readFileSync(join(FIXTURES, "osv-advisory.json"), "utf8")) as Record<string, unknown>;
}

export const ADVISORY_ID = "GHSA-fake-0000-test";

/** An OSV stub that reports the test advisory for lodash below 4.17.21 and nothing else. */
export function startOsv(): Promise<Stub> {
  return startStub({
    query: (q) => (q.package.name === "lodash" && q.version.startsWith("4.17.") && q.version !== "4.17.21" ? { vulns: [{ id: ADVISORY_ID }] } : { vulns: [] }),
    vulns: { [ADVISORY_ID]: advisory() },
  });
}

export interface RunResult {
  code: number | null;
  stdout: string;
  stderr: string;
}

/** Runs `node dist-test/src/cli.js ...args` asynchronously (the OSV stub lives in this process). */
export function runCli(args: string[], opts: { cwd?: string; env?: Record<string, string | undefined>; input?: string } = {}): Promise<RunResult> {
  return new Promise((res, rej) => {
    const env: NodeJS.ProcessEnv = { ...process.env, BF_DEBUG: undefined, BF_OSV_URL: "http://127.0.0.1:9", ...opts.env };
    for (const k of Object.keys(env)) if (env[k] === undefined) delete env[k];
    const child = spawn(process.execPath, [CLI_PATH, ...args], { cwd: opts.cwd ?? REPO_ROOT, env, stdio: ["pipe", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    child.stdout.setEncoding("utf8").on("data", (c: string) => (stdout += c));
    child.stderr.setEncoding("utf8").on("data", (c: string) => (stderr += c));
    child.on("error", rej);
    child.on("close", (code) => res({ code, stdout, stderr }));
    child.stdin.end(opts.input ?? "");
  });
}
