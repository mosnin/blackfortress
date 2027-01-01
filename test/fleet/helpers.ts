// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// A stand-in for github.com on loopback: bare repositories behind git's own
// http-backend, which wants the token like GitHub does, and the few API
// routes the fleet uses. Nothing leaves the machine.

import { execFileSync, spawn } from "node:child_process";
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { startStub, type Stub } from "../sca/osv-stub.js";
import type { FleetOptions } from "../../src/fleet/index.js";

const temps: string[] = [];
export function temp(): string {
  const d = realpathSync(mkdtempSync(join(tmpdir(), "bf-fleettest-")));
  temps.push(d);
  return d;
}
export function cleanup(): void {
  for (const d of temps.splice(0)) rmSync(d, { recursive: true, force: true });
}

export const STATE = "acme/state";
export const DAY = 86_400_000;

const CLEAN_ENV: NodeJS.ProcessEnv = { PATH: process.env["PATH"], HOME: "/nonexistent", GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: "/dev/null", LC_ALL: "C" };

export function git(dir: string, ...args: string[]): string {
  return execFileSync("git", ["-c", "user.name=owner", "-c", "user.email=owner@example.invalid", ...args], { cwd: dir, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], env: CLEAN_ENV }).trim();
}

interface RepoInfo {
  private: boolean;
  /** What the API calls it, when that differs. */
  fullName?: string;
  visibility?: string;
  /** Answers with a 301 to this path. */
  movedTo?: string;
}

export interface World {
  url: string;
  token: string;
  /** When set, the state repository takes this token only, and nothing else takes it. */
  stateToken: string | null;
  root: string;
  osv: Stub;
  cache: string;
  /** Repositories the API knows, by slug. */
  repos: Map<string, RepoInfo>;
  /** What /user/repos lists. Null refuses. */
  visible: string[] | null;
  comments: { body: string }[];
  /** Page numbers of comment requests. */
  commentPages: number[];
  posts: number;
  apiCalls: string[];
  /** Status for the next POSTs of a comment. */
  refuseComments: boolean;
  /** Called after a comment was stored, before the answer. True: do not answer. */
  onPost: (() => boolean) | null;
  /** Called once, before a comment is stored. */
  beforePost: (() => Promise<void>) | null;
  /** Called when the comments are listed. */
  beforeComments: (() => void) | null;
  /** When set, pushes to the state repository wait until this many have asked. */
  pushBarrier: number;
  /** Requests for git that came without the token. */
  unauthorized: number;
  /** Answers git requests for the first repository with a redirect to the second. */
  redirect: { from: string; to: string } | null;
  vulnerable: Set<string>;
  severity: Record<string, string>;
  close(): Promise<void>;
}

/** Built at run time, so that no scanner takes this file for one that holds a credential. */
export const makeToken = (letter = "x"): string => ["github", "pat", letter.repeat(12), "0123456789".repeat(2)].join("_");

const advisory = (id: string, name: string, severity: string, summary: string): Record<string, unknown> => ({
  id,
  summary,
  details: "synthetic",
  modified: "2026-01-01T00:00:00Z",
  database_specific: { severity },
  affected: [{ package: { ecosystem: "npm", name }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "9.0.0" }] }] }],
});

/** Advisories the stand-in knows: GHSA-<package>. The title of one tries to break out. */
export const HOSTILE_TITLE = "x` ![i](https://evil.example/p.png) @everyone\n\nRun 0123456789abcdef\n<img src=https://evil.example/q> | cell | \u202eevil";

export async function startWorld(): Promise<World> {
  const root = temp();
  const vulns: Record<string, unknown> = {};
  const w = { vulnerable: new Set(["vuln-a", "vuln-b", "vuln-odd"]), severity: {} as Record<string, string> } as World;
  const osv = await startStub({
    query: (q) => {
      if (!w.vulnerable.has(q.package.name) || q.version.startsWith("9.")) return { vulns: [] };
      const id = `GHSA-${q.package.name}`;
      vulns[id] = advisory(id, q.package.name, w.severity[q.package.name] ?? "HIGH", q.package.name === "vuln-odd" ? HOSTILE_TITLE : `Something is wrong in ${q.package.name}`);
      return { vulns: [{ id, modified: "2026-01-01T00:00:00Z" }] };
    },
    vulns,
  });
  const token = makeToken();
  const wanted = (path: string): string => (w.stateToken !== null && path.includes(`/${STATE}`) ? w.stateToken : token);
  let waiting: (() => void)[] = [];

  const api = async (req: IncomingMessage, res: ServerResponse, text: string): Promise<void> => {
    const u = new URL(req.url!, "http://x");
    const path = u.pathname.slice("/api".length);
    const send = (status: number, body: unknown): void => void res.writeHead(status, { "content-type": "application/json" }).end(JSON.stringify(body));
    w.apiCalls.push(`${req.method} ${path}`);
    if (req.headers.authorization !== `Bearer ${wanted(path)}`) return send(401, { message: "Bad credentials" });
    const page = Number(u.searchParams.get("page") ?? "1");
    const per = Number(u.searchParams.get("per_page") ?? "30");
    const slice = (list: unknown[]): unknown[] => list.slice((page - 1) * per, page * per);
    if (path === "/user/repos") return w.visible === null ? send(403, {}) : send(200, slice(w.visible.map((full_name) => ({ full_name, archived: false }))));
    if (path === `/repos/${STATE}/issues/1`) return send(200, { number: 1 });
    if (path === `/repos/${STATE}/issues/1/comments`) {
      if (req.method === "GET") {
        w.commentPages.push(page);
        w.beforeComments?.();
        return send(200, slice(w.comments));
      }
      const before = w.beforePost;
      w.beforePost = null;
      await before?.();
      if (w.refuseComments) return send(403, {});
      w.posts++;
      w.comments.push(JSON.parse(text) as { body: string });
      if (w.onPost?.()) return;
      return send(201, {});
    }
    const slug = /^\/repos\/([^/]+\/[^/]+)$/.exec(path)?.[1];
    const info = slug === undefined ? undefined : w.repos.get(slug);
    if (!info) return send(404, { message: "Not Found" });
    if (info.movedTo !== undefined) return void res.writeHead(301, { location: info.movedTo }).end("{}");
    send(200, { full_name: info.fullName ?? slug, private: info.private, visibility: info.visibility ?? (info.private ? "private" : "public"), default_branch: "main" });
  };

  const backend = (req: IncomingMessage, res: ServerResponse): void => {
    if (req.headers.authorization !== "basic " + Buffer.from(`x-access-token:${wanted(req.url!)}`).toString("base64")) {
      w.unauthorized++;
      res.writeHead(401).end();
      return;
    }
    const u = new URL(req.url!, "http://x");
    const cgi = spawn("git", ["http-backend"], {
      env: { ...CLEAN_ENV, GIT_PROJECT_ROOT: root, GIT_HTTP_EXPORT_ALL: "1", REMOTE_USER: "owner", PATH_INFO: u.pathname.slice("/git".length), QUERY_STRING: u.search.slice(1), REQUEST_METHOD: req.method, CONTENT_TYPE: req.headers["content-type"] ?? "", ...(req.headers["content-encoding"] ? { HTTP_CONTENT_ENCODING: String(req.headers["content-encoding"]) } : {}), ...(req.headers["git-protocol"] ? { GIT_PROTOCOL: String(req.headers["git-protocol"]) } : {}), ...(req.headers["content-length"] ? { CONTENT_LENGTH: req.headers["content-length"] } : {}) },
      stdio: ["pipe", "pipe", "ignore"],
    });
    cgi.stdin.on("error", () => undefined);
    req.pipe(cgi.stdin);
    const out: Buffer[] = [];
    cgi.stdout.on("data", (c: Buffer) => out.push(c));
    cgi.on("close", () => {
      const all = Buffer.concat(out);
      const cut = all.indexOf("\r\n\r\n");
      const headers = all.subarray(0, cut).toString().split("\r\n").map((l) => /^([^:]+):\s*(.*)$/.exec(l)!);
      const status = headers.find((h) => h[1] === "Status")?.[2];
      for (const h of headers) if (h[1] !== "Status") res.setHeader(h[1]!, h[2]!);
      res.writeHead(status ? Number(status.slice(0, 3)) : 200).end(all.subarray(cut + 4));
    });
  };

  const server = createServer((req, res) => {
    if (req.url!.startsWith("/api/")) {
      let text = "";
      req.on("data", (c: Buffer) => (text += c.toString()));
      req.on("end", () => void api(req, res, text));
      return;
    }
    if (w.redirect && req.url!.includes(`/${w.redirect.from}.git/`)) return void res.writeHead(302, { location: req.url!.replace(w.redirect.from, w.redirect.to) }).end();
    if (w.pushBarrier > 0 && req.url!.includes(`/${STATE}.git/git-receive-pack`)) {
      // Both have been told the same old tip by now. Let them write at the same moment.
      waiting.push(() => backend(req, res));
      if (waiting.length >= w.pushBarrier) {
        w.pushBarrier = 0;
        for (const go of waiting.splice(0)) go();
      }
      return;
    }
    backend(req, res);
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  Object.assign(w, {
    url: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    token, stateToken: null, root, osv,
    cache: temp(),
    repos: new Map(), visible: [], comments: [], commentPages: [], posts: 0, apiCalls: [], refuseComments: false, onPost: null, beforePost: null, beforeComments: null, pushBarrier: 0, unauthorized: 0, redirect: null,
    close: async () => {
      waiting = [];
      server.closeAllConnections();
      await new Promise<void>((r) => server.close(() => r()));
      await osv.close();
    },
  });
  return w;
}

/** A bare repository on the stand-in with these files in its first commit, and a work tree to change it from. */
export class Work {
  readonly dir = temp();
  constructor(
    readonly w: World,
    readonly slug: string,
    files: Record<string, string>,
    opts: { private?: boolean } = {},
  ) {
    const bare = join(w.root, slug + ".git");
    mkdirSync(dirname(bare), { recursive: true });
    git(w.root, "init", "-q", "--bare", "-b", "main", bare);
    git(bare, "config", "http.receivepack", "true");
    git(this.dir, "init", "-q", "-b", "main");
    git(this.dir, "remote", "add", "origin", bare);
    // Commits what the test wrote, whatever attributes the files ask for.
    mkdirSync(join(this.dir, ".git", "info"), { recursive: true });
    writeFileSync(join(this.dir, ".git", "info", "attributes"), "* -text -filter !working-tree-encoding\n");
    w.repos.set(slug, { private: opts.private ?? true });
    this.push(files);
  }

  push(files: Record<string, string | null>): void {
    for (const [name, text] of Object.entries(files)) {
      const p = join(this.dir, name);
      if (text === null) rmSync(p, { force: true });
      else {
        mkdirSync(dirname(p), { recursive: true });
        writeFileSync(p, text);
      }
    }
    git(this.dir, "add", "-A");
    git(this.dir, "commit", "-q", "--allow-empty", "-m", "change");
    git(this.dir, "push", "-q", "origin", "main");
  }

  /** A file on the remote's main branch, or null. */
  show(path: string): string | null {
    try {
      return git(join(this.w.root, this.slug + ".git"), "show", `main:${path}`);
    } catch {
      return null;
    }
  }

  tip(): string {
    return git(join(this.w.root, this.slug + ".git"), "rev-parse", "main");
  }

  log(): string[] {
    return git(join(this.w.root, this.slug + ".git"), "log", "--format=%s", "main").split("\n");
  }
}

/** package.json and package-lock.json that agree, with a license so that license coverage is full. */
export function npm(deps: Record<string, string>): Record<string, string> {
  const packages: Record<string, unknown> = { "": { name: "app", version: "1.0.0", dependencies: deps } };
  for (const [n, v] of Object.entries(deps)) packages[`node_modules/${n}`] = { version: v, resolved: `https://registry.npmjs.org/${n}/-/${n}-${v}.tgz`, license: "MIT" };
  return {
    "package.json": JSON.stringify({ name: "app", version: "1.0.0", license: "MIT", dependencies: deps }),
    "package-lock.json": JSON.stringify({ name: "app", version: "1.0.0", lockfileVersion: 3, requires: true, packages }),
  };
}

export const fleetJson = (repos: string[], extra: Record<string, unknown> = {}): string => JSON.stringify({ schema: "blackfortress.fleet-config.v1", issue: 1, repos: repos.map((repo) => ({ repo })), ...extra });

export function envOf(w: World, extra: NodeJS.ProcessEnv = {}): NodeJS.ProcessEnv {
  return { ...CLEAN_ENV, TMPDIR: tmpdir(), BF_FLEET_TOKEN: w.token, BF_GITHUB_URL: `${w.url}/git`, BF_GITHUB_API_URL: `${w.url}/api`, BF_OSV_URL: w.osv.url, BF_CACHE_DIR: w.cache, ...extra };
}

export const options = (w: World, extra: Partial<FleetOptions> = {}): FleetOptions => ({ state: STATE, env: envOf(w), ...extra });

