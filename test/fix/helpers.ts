// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// A small npm registry, an OSV stand-in and a GitHub API stand-in on
// loopback, and synthetic git projects, so that `bf fix` runs with the real
// npm, pnpm and git but never leaves the machine.

import { execFileSync, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { gzipSync } from "node:zlib";
import type { FixReport } from "../../src/fix/types.js";
import { satisfies } from "../../src/fix/range.js";
import { runCli, type RunResult } from "../cli/helpers.js";
import { startStub, type Stub } from "../sca/osv-stub.js";

const temps: string[] = [];

export function temp(): string {
  const d = realpathSync(mkdtempSync(join(tmpdir(), "bf-fixtest-")));
  temps.push(d);
  return d;
}

export function cleanup(): void {
  for (const d of temps.splice(0)) rmSync(d, { recursive: true, force: true });
}

/** A one-package tar archive (ustar), gzipped. */
function tarball(files: Record<string, string>): Buffer {
  const blocks: Buffer[] = [];
  for (const [name, text] of Object.entries(files)) {
    const data = Buffer.from(text);
    const h = Buffer.alloc(512);
    h.write(`package/${name}`, 0);
    h.write("0000644\0", 100);
    h.write("0000000\0", 108);
    h.write("0000000\0", 116);
    h.write(data.length.toString(8).padStart(11, "0") + "\0", 124);
    h.write("00000000000\0", 136);
    h.write("        ", 148);
    h.write("0", 156);
    h.write("ustar\0" + "00", 257);
    h.write(h.reduce((a, b) => a + b, 0).toString(8).padStart(6, "0") + "\0 ", 148);
    blocks.push(h, data, Buffer.alloc((512 - (data.length % 512)) % 512));
  }
  blocks.push(Buffer.alloc(1024));
  return gzipSync(Buffer.concat(blocks));
}

interface Published {
  version: string;
  deps: Record<string, string>;
  peers?: Record<string, string>;
  /** Serve the tarball from this origin instead of the registry's own. */
  origin?: (port: number) => string;
}

/** Everything the registry has. "late" versions appear only once a project was locked. */
const PACKAGES: Record<string, (Published & { late?: boolean; newest?: boolean })[]> = {
  "vuln-a": [
    { version: "1.0.0", deps: {} },
    { version: "1.0.1", deps: {}, late: true },
    { version: "1.2.0", deps: {}, late: true },
    { version: "2.0.0", deps: {} },
    { version: "2.0.1", deps: {}, late: true },
  ],
  "vuln-major": [
    { version: "1.0.0", deps: {} },
    { version: "2.0.0", deps: {}, late: true },
  ],
  "vuln-nofix": [{ version: "1.0.0", deps: {} }],
  "vuln-host": [
    { version: "1.0.0", deps: {} },
    // Same machine, but another origin than the lockfile used before.
    { version: "1.0.1", deps: {}, late: true, origin: (port) => `http://localhost:${port}` },
  ],
  // The fixed version brings a package with an advisory of its own.
  "vuln-swap": [
    { version: "1.0.0", deps: {} },
    { version: "1.0.1", deps: { "vuln-nofix": "1.0.0" }, late: true },
  ],
  // The smallest fixed version is worse than what it fixes; a later one on the line is clean.
  "vuln-climb": [
    { version: "1.0.0", deps: {} },
    { version: "1.0.1", deps: { "vuln-nofix": "1.0.0" }, late: true },
    { version: "1.1.0", deps: {}, late: true },
  ],
  // Asks for the vulnerable package only as a peer, which pnpm installs by itself.
  "peer-only": [{ version: "1.0.0", deps: {}, peers: { "vuln-a": "^1.0.0 || ^2.0.0" } }],
  // Gets another release between two runs, and then an advisory for the one in between.
  "vuln-daily": [
    { version: "1.0.0", deps: {} },
    { version: "1.0.1", deps: {}, late: true },
    { version: "1.0.2", deps: {}, newest: true },
  ],
  bystander: [
    { version: "1.0.0", deps: {} },
    { version: "1.1.0", deps: {}, late: true },
  ],
  "parent-loose": [{ version: "1.0.0", deps: { "vuln-a": "^1.0.0" } }],
  // Two fixed versions are out from the start.
  "vuln-dup": [
    { version: "1.0.0", deps: {} },
    { version: "1.0.1", deps: {} },
    { version: "1.0.2", deps: {} },
  ],
  "parent-dup": [{ version: "1.0.0", deps: { "vuln-dup": "^1.0.1" } }],
  "parent-pin": [{ version: "1.0.0", deps: { "vuln-a": "1.0.0" } }],
  // Fine from 1.0.1 on; the project can already hold newer copies of every line.
  "vuln-wide": [
    { version: "1.0.0", deps: {} },
    { version: "1.0.1", deps: {}, late: true },
    { version: "3.0.0", deps: {} },
  ],
  "parent-wide": [{ version: "1.0.0", deps: { "vuln-wide": "^1.0.0" } }],
  "grand-wide": [{ version: "1.0.0", deps: { "parent-wide": "1.0.0" } }],
  "parent-wide-pin": [{ version: "1.0.0", deps: { "vuln-wide": "1.0.0" } }],
  // The next release line comes out together with the fix.
  "vuln-open": [
    { version: "1.0.0", deps: {} },
    { version: "1.0.1", deps: {}, late: true },
    { version: "2.0.0", deps: {}, late: true },
  ],
  "parent-open": [{ version: "1.0.0", deps: { "vuln-open": ">=1.0.0" } }],
  "vuln-steps": [
    { version: "1.0.0", deps: {} },
    { version: "1.0.1", deps: {} },
    { version: "1.2.0", deps: {} },
    { version: "2.5.0", deps: {} },
  ],
  "parent-steps-one": [{ version: "1.0.0", deps: { "vuln-steps": "^1.0.1" } }],
  "parent-steps-two": [{ version: "1.0.0", deps: { "vuln-steps": "^2.0.0" } }],
  "vuln-pre": [
    { version: "1.0.0-beta.1", deps: {} },
    { version: "1.0.0", deps: {}, late: true },
  ],
  "parent-pre": [{ version: "1.0.0", deps: { "vuln-pre": "1.0.0-beta.1" } }],
  // The advisory names 1.0.1 as fixed, which was never published.
  "vuln-gap": [
    { version: "1.0.0", deps: {} },
    { version: "1.0.2", deps: {}, late: true },
  ],
  "vuln-brings": [
    { version: "1.0.0", deps: {} },
    { version: "1.0.1", deps: { "medium-one": "1.0.0" }, late: true },
  ],
  "medium-one": [{ version: "1.0.0", deps: {} }],
  // The fixed version no longer needs the package that has only a breaking fix.
  "vuln-parent": [
    { version: "1.0.0", deps: { "vuln-major": "1.0.0" } },
    { version: "1.0.1", deps: {}, late: true },
  ],
  // The same, but only the newest release on the line got rid of it.
  "vuln-line": [
    { version: "1.0.0", deps: { "vuln-major": "1.0.0" } },
    { version: "1.0.1", deps: { "vuln-major": "1.0.0" }, late: true },
    { version: "1.1.0", deps: {}, late: true },
  ],
  // One advisory over two lines, fixed on the second one only.
  "vuln-twice": [
    { version: "1.0.0", deps: {} },
    { version: "2.0.0", deps: {} },
    { version: "2.0.1", deps: {}, late: true },
  ],
  "vuln-holder": [
    { version: "1.0.0", deps: { "vuln-twice": "1.0.0" } },
    { version: "1.0.1", deps: {}, late: true },
  ],
  // Harmless and empty; only the advisory stand-in calls it malware.
  "mal-synthetic": [
    { version: "1.0.0", deps: {} },
    { version: "1.0.1", deps: {}, late: true },
  ],
  "vuln-carrier": [
    { version: "1.0.0", deps: { "mal-synthetic": "1.0.0" } },
    { version: "1.0.1", deps: {}, late: true },
  ],
  // The fixed release no longer needs the vulnerable copy of vuln-wide.
  "drop-wide": [
    { version: "1.0.0", deps: { "vuln-wide": "1.0.0" } },
    { version: "1.0.1", deps: {}, late: true },
  ],
  "parent-two": [{ version: "1.0.0", deps: { "vuln-a": "2.0.0" } }],
};

const integrity = (b: Buffer): string => "sha512-" + createHash("sha512").update(b).digest("base64");

function manifestOf(name: string, p: Published): Record<string, unknown> {
  // The install script would leave a marker; nothing in these tests may run it.
  return { name, version: p.version, main: "index.js", dependencies: p.deps, ...(p.peers ? { peerDependencies: p.peers } : {}), scripts: { postinstall: "touch \"$BF_TEST_MARKER\"" } };
}

export interface Registry {
  url: string;
  late: boolean;
  newest: boolean;
  close(): Promise<void>;
}

async function listen(server: Server): Promise<number> {
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  return (server.address() as AddressInfo).port;
}

const stop = (server: Server) => (): Promise<void> =>
  new Promise((r) => {
    server.closeAllConnections();
    server.close(() => r());
  });

async function startRegistry(): Promise<Registry> {
  let port = 0;
  const tar = (name: string, p: Published): Buffer => tarball({ "package.json": JSON.stringify(manifestOf(name, p)), "index.js": `module.exports = ${JSON.stringify(p.version)};\n` });
  const server = createServer((req, res) => {
    const path = decodeURIComponent((req.url ?? "/").split("?")[0]!).slice(1);
    const t = /^([a-z-]+)\/-\/\1-(.+)\.tgz$/.exec(path);
    const name = t ? t[1]! : path;
    const all = PACKAGES[name]?.filter((p) => (reg.late || !p.late) && (reg.newest || !p.newest));
    if (!all) {
      res.writeHead(404, { "content-type": "application/json" }).end("{}");
      return;
    }
    if (t) {
      const p = all.find((x) => x.version === t[2]);
      if (p) res.writeHead(200, { "content-type": "application/octet-stream" }).end(tar(name, p));
      else res.writeHead(404).end();
      return;
    }
    const versions = Object.fromEntries(
      all.map((p) => {
        const origin = p.origin?.(port) ?? `http://127.0.0.1:${port}`;
        return [p.version, { ...manifestOf(name, p), hasInstallScript: true, dist: { tarball: `${origin}/${name}/-/${name}-${p.version}.tgz`, integrity: integrity(tar(name, p)) } }];
      }),
    );
    res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ name, "dist-tags": { latest: all[all.length - 1]!.version }, versions, modified: "2026-01-01T00:00:00.000Z" }));
  });
  const reg: Registry = { url: "", late: false, newest: false, close: stop(server) };
  port = await listen(server);
  reg.url = `http://127.0.0.1:${port}/`;
  return reg;
}

function advisory(id: string, name: string, events: Record<string, string>[][], summary = `Problem in ${name}`): Record<string, unknown> {
  return {
    id,
    summary,
    modified: "2026-01-01T00:00:00Z",
    severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" }],
    affected: events.map((e) => ({ package: { ecosystem: "npm", name }, ranges: [{ type: "SEMVER", events: e }] })),
    database_specific: { severity: "CRITICAL" },
  };
}

/** Advisory text that tries to break out of the pull request body. */
const HOSTILE = "Bad `thing` in vuln-a @everyone </details><img src=x> [click](https://evil.example)";

/** Known to the advisory stand-in only once `recalled` is set. */
const RECALL = "GHSA-aaaa-0000-0061";
const ADVISORIES: { id: string; name: string; range: string; doc: Record<string, unknown> }[] = [
  { id: "GHSA-aaaa-0000-0001", name: "vuln-a", range: "<1.0.1 || >=2.0.0 <2.0.1", doc: advisory("GHSA-aaaa-0000-0001", "vuln-a", [[{ introduced: "0" }, { fixed: "1.0.1" }], [{ introduced: "2.0.0" }, { fixed: "2.0.1" }]], HOSTILE) },
  { id: "GHSA-aaaa-0000-0002", name: "vuln-major", range: "<2.0.0", doc: advisory("GHSA-aaaa-0000-0002", "vuln-major", [[{ introduced: "0" }, { fixed: "2.0.0" }]]) },
  { id: "GHSA-aaaa-0000-0003", name: "vuln-nofix", range: ">=0.0.0", doc: { ...advisory("GHSA-aaaa-0000-0003", "vuln-nofix", [[{ introduced: "0" }]]), aliases: ["CVE-2026-10003"] } },
  { id: "GHSA-aaaa-0000-0004", name: "vuln-host", range: "<1.0.1", doc: advisory("GHSA-aaaa-0000-0004", "vuln-host", [[{ introduced: "0" }, { fixed: "1.0.1" }]]) },
  { id: "GHSA-aaaa-0000-0005", name: "vuln-swap", range: "<1.0.1", doc: advisory("GHSA-aaaa-0000-0005", "vuln-swap", [[{ introduced: "0" }, { fixed: "1.0.1" }]]) },
  { id: "GHSA-aaaa-0000-0006", name: "vuln-climb", range: "<1.0.1", doc: advisory("GHSA-aaaa-0000-0006", "vuln-climb", [[{ introduced: "0" }, { fixed: "1.0.1" }]]) },
  { id: "GHSA-aaaa-0000-0007", name: "vuln-dup", range: "<1.0.1", doc: advisory("GHSA-aaaa-0000-0007", "vuln-dup", [[{ introduced: "0" }, { fixed: "1.0.1" }]]) },
  ...["vuln-wide", "vuln-open", "vuln-steps", "vuln-gap", "vuln-brings"].map((name, i) => {
    const id = `GHSA-aaaa-0000-002${i}`;
    return { id, name, range: "<1.0.1", doc: advisory(id, name, [[{ introduced: "0" }, { fixed: "1.0.1" }]]) };
  }),
  ...["vuln-parent", "vuln-line", "vuln-holder", "vuln-carrier", "drop-wide"].map((name, i) => {
    const id = `GHSA-aaaa-0000-004${i}`;
    return { id, name, range: "<1.0.1", doc: advisory(id, name, [[{ introduced: "0" }, { fixed: "1.0.1" }]]) };
  }),
  { id: "GHSA-aaaa-0000-0050", name: "vuln-twice", range: "<2.0.1", doc: advisory("GHSA-aaaa-0000-0050", "vuln-twice", [[{ introduced: "0" }, { fixed: "2.0.1" }]]) },
  { id: "MAL-2026-0001", name: "mal-synthetic", range: "1.0.0", doc: advisory("MAL-2026-0001", "mal-synthetic", [[{ introduced: "0" }, { fixed: "1.0.1" }]]) },
  { id: "GHSA-aaaa-0000-0060", name: "vuln-daily", range: "<1.0.1", doc: advisory("GHSA-aaaa-0000-0060", "vuln-daily", [[{ introduced: "0" }, { fixed: "1.0.1" }]]) },
  { id: RECALL, name: "vuln-daily", range: ">=1.0.1 <1.0.2", doc: advisory(RECALL, "vuln-daily", [[{ introduced: "1.0.1" }, { fixed: "1.0.2" }]]) },
  { id: "GHSA-aaaa-0000-0030", name: "vuln-pre", range: "1.0.0-beta.1", doc: advisory("GHSA-aaaa-0000-0030", "vuln-pre", [[{ introduced: "0" }, { fixed: "1.0.0" }]]) },
  { id: "GHSA-aaaa-0000-0031", name: "medium-one", range: ">=0.0.0", doc: { ...advisory("GHSA-aaaa-0000-0031", "medium-one", [[{ introduced: "0" }]]), severity: [], database_specific: { severity: "MODERATE" } } },
];

export interface GithubStub {
  url: string;
  requests: { method: string; path: string; auth: string | undefined; body: Record<string, unknown> | null }[];
  pulls: Record<string, unknown>[];
  aheadBy: number;
  /** Who the token belongs to. */
  login: string;
  /** The bare repository behind it; heads and compares come from there. */
  repo: string | null;
  /** The name the repository has now; it answers to acme/widgets as well. */
  fullName: string;
  /** Called with every request before it is answered. A number is sent back as the status instead. */
  intercept: ((method: string, path: string) => number | void) | null;
  close(): Promise<void>;
}

export async function startGithub(): Promise<GithubStub> {
  const server = createServer((req, res) => {
    let text = "";
    req.on("data", (c: Buffer) => (text += c.toString()));
    req.on("end", () => {
      const path = (req.url ?? "").replace(`/repos/${gh.fullName}`, "/repos/acme/widgets");
      const body = text ? (JSON.parse(text) as Record<string, unknown>) : null;
      gh.requests.push({ method: req.method ?? "", path, auth: req.headers.authorization, body });
      const send = (code: number, v: unknown): void => void res.writeHead(code, { "content-type": "application/json" }).end(JSON.stringify(v));
      const status = gh.intercept?.(req.method ?? "", path);
      if (typeof status === "number") return send(status, { message: "no" });
      const url = new URL(path, "http://stub");
      const one = /^\/repos\/acme\/widgets\/pulls\/(\d+)$/.exec(url.pathname);
      const pull = one ? gh.pulls.find((p) => p["number"] === Number(one[1])) : undefined;
      for (const p of gh.pulls) {
        const head = p["head"] as Record<string, unknown>;
        if (gh.repo !== null && p["state"] === "open") head["sha"] = git(gh.repo, "rev-parse", String(head["ref"]));
      }
      const compare = /\/compare\/([0-9a-f]{40})\.\.\.([0-9a-f]{40})$/.exec(url.pathname);
      if (req.method === "GET" && path === "/user") send(200, { login: gh.login });
      else if (req.method === "GET" && compare && gh.repo !== null) send(200, { behind_by: Number(git(gh.repo, "rev-list", "--count", `${compare[2]}..${compare[1]}`)) });
      else if (req.method === "GET" && pull) send(200, pull);
      else if (req.method === "PATCH" && pull) {
        Object.assign(pull, body, body?.["state"] === "closed" ? { closed_at: tick() } : {});
        send(200, pull);
      } else if (req.method === "POST" && /^\/repos\/acme\/widgets\/issues\/\d+\/comments$/.test(path)) send(201, {});
      else if (req.method === "GET" && path === "/repos/acme/widgets") send(200, { default_branch: "main", full_name: gh.fullName });
      else if (req.method === "GET" && path.startsWith("/repos/acme/widgets/compare/")) send(200, { ahead_by: gh.aheadBy });
      else if (req.method === "GET" && path.startsWith("/repos/acme/widgets/pulls?")) {
        const head = url.searchParams.get("head");
        const size = Number(url.searchParams.get("per_page"));
        const page = Number(url.searchParams.get("page"));
        const list = gh.pulls.filter((p) => head === null || head === `acme:${(p["head"] as Record<string, unknown>)["ref"]}`).reverse();
        send(200, list.slice((page - 1) * size, page * size));
      }
      else if (req.method === "POST" && path === "/repos/acme/widgets/pulls") {
        const pr = { number: gh.pulls.length + 1, state: "open", draft: body?.["draft"], html_url: `https://github.example/acme/widgets/pull/${gh.pulls.length + 1}`, user: { login: gh.login }, body: body?.["body"], base: { ref: body?.["base"] }, head: { ref: body?.["head"], sha: gh.repo === null ? "0".repeat(40) : git(gh.repo, "rev-parse", String(body?.["head"])), repo: { full_name: gh.fullName } }, created_at: tick(), closed_at: null, merged_at: null };
        gh.pulls.push(pr);
        send(201, pr);
      } else send(404, { message: "Not Found" });
    });
  });
  let clock = Date.parse("2026-01-01T00:00:00Z");
  /** Every event a minute after the one before. */
  const tick = (): string => new Date((clock += 60_000)).toISOString().replace(".000Z", "Z");
  const gh: GithubStub = { url: "", requests: [], pulls: [], aheadBy: 0, login: "fixer", repo: null, fullName: "acme/widgets", intercept: null, close: stop(server) };
  gh.url = `http://127.0.0.1:${await listen(server)}`;
  return gh;
}

export const HAS_PNPM = spawnSync("pnpm", ["--version"], { cwd: tmpdir(), encoding: "utf8" });
export const pnpmMajor = HAS_PNPM.status === 0 ? Number(HAS_PNPM.stdout.split(".")[0]) : 0;

export interface World {
  registry: Registry;
  osv: Stub;
  recalled: boolean;
  env: Record<string, string | undefined>;
  close(): Promise<void>;
}

export async function startWorld(): Promise<World> {
  const registry = await startRegistry();
  const osv = await startStub({
    query: (q) => ({ vulns: ADVISORIES.filter((a) => (world.recalled || a.id !== RECALL) && a.name === q.package.name && satisfies(q.version, a.range) === true).map((a) => ({ id: a.id })) }),
    vulns: Object.fromEntries(ADVISORIES.map((a) => [a.id, a.doc])),
  });
  const home = temp();
  const none = Object.fromEntries(["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy", "GITHUB_TOKEN", "GH_TOKEN", "BF_FIX_ENV_PASS", "BF_GITHUB_API_URL", "XDG_CACHE_HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME"].map((k) => [k, undefined]));
  const world: World = {
    registry,
    osv,
    recalled: false,
    env: { ...none, HOME: home, BF_OSV_URL: osv.url, BF_CACHE_DIR: join(home, "bf-cache"), GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: "/dev/null" },
    close: async () => {
      await Promise.all([registry.close(), osv.close()]);
    },
  };
  return world;
}

export function git(dir: string, ...args: string[]): string {
  return execFileSync("git", args, { cwd: dir, encoding: "utf8", env: { ...process.env, GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: "/dev/null" } }).trim();
}

export interface ProjectSpec {
  manager: "npm" | "pnpm";
  files: Record<string, string>;
  lockfileVersion?: 2 | 3;
}

async function exec(w: World, file: string, args: string[], cwd: string): Promise<void> {
  const { run } = await import("../../src/fix/exec.js");
  const env = { ...process.env, ...w.env, npm_config_cache: join(w.env["HOME"]!, "lock-cache"), npm_config_ignore_scripts: "true" };
  const r = await run(file, args, { cwd, env, timeoutMs: 60_000 });
  if (r.code !== 0) throw new Error(`${file} ${args.join(" ")}: ${r.stderr}\n${r.stdout}`);
}

/** Writes the files, locks them while only the early versions exist, and commits. Call before `registry.late` is set. */
export async function project(w: World, spec: ProjectSpec): Promise<string> {
  const dir = join(temp(), "repo");
  for (const [name, text] of Object.entries({ ".npmrc": `registry=${w.registry.url}\n`, ".gitignore": "node_modules\n", "README.md": "synthetic\n", ...spec.files })) {
    mkdirSync(dirname(join(dir, name)), { recursive: true });
    writeFileSync(join(dir, name), text);
  }
  if (spec.manager === "npm") await exec(w, "npm", ["install", "--package-lock-only", "--no-audit", "--no-fund", `--lockfile-version=${spec.lockfileVersion ?? 3}`], dir);
  else {
    const home = w.env["HOME"]!;
    const extra = "pnpm-workspace.yaml" in spec.files ? [] : ["--ignore-workspace"];
    await exec(w, "pnpm", ["install", "--lockfile-only", "--ignore-scripts", "--config.manage-package-manager-versions=false", "--config.package-manager-strict=false", ...extra, `--store-dir=${join(home, "lock-store")}`, `--config.cache-dir=${join(home, "lock-pnpm")}`, `--config.state-dir=${join(home, "lock-state")}`], dir);
  }
  git(dir, "init", "-q", "-b", "main");
  git(dir, "config", "user.name", "Test Person");
  git(dir, "config", "user.email", "person@example.invalid");
  git(dir, "add", "-A");
  git(dir, "commit", "-q", "-m", "base");
  return dir;
}

export const json = (v: unknown): string => JSON.stringify(v, null, 2) + "\n";
export const pkg = (dependencies: Record<string, string>, more: Record<string, unknown> = {}): string => json({ name: "synthetic", version: "1.0.0", private: true, dependencies, ...more });

export interface FixRun extends RunResult {
  report: FixReport;
}

export async function bfFix(w: World, dir: string, args: string[] = [], env: Record<string, string | undefined> = {}): Promise<FixRun> {
  const tmp = temp();
  const r = await runCli(["fix", dir, ...args], { env: { ...w.env, TMPDIR: tmp, ...env } });
  const left = readdirSync(tmp).filter((n) => n.startsWith("bf-fix-"));
  if (left.length > 0) throw new Error(`temporary directories left behind: ${left.join(", ")}`);
  let report: unknown = null;
  try {
    report = JSON.parse(r.stdout);
  } catch {
    // Errors print no report; the test looks at stderr.
  }
  return { ...r, report: report as FixReport };
}

export const branches = (dir: string): string[] => git(dir, "for-each-ref", "--format=%(refname:short)", "refs/heads").split("\n");
export const show = (dir: string, branch: string, file: string): string => execFileSync("git", ["show", `${branch}:${file}`], { cwd: dir, encoding: "utf8" });
export { existsSync, readFileSync, writeFileSync, join };
