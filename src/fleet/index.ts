// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// `bf fleet run`: scans every repository in fleet.json, stores what it found
// in a private git repository, and posts what changed as one issue comment.
// It reports and nothing else: it runs no code of the scanned repositories
// and writes only to the state repository and its digest issue.
//
// Order matters for crashes. State and digest are pushed together first, the
// comment follows, then the digest is taken off the list. The push also claims
// the digest for this run: only one run can win it, and others leave the digest
// alone for a while. A run that dies in between leaves a pending digest, and a
// later run posts it unless its id is already in the issue.

import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { failureText, FixAbortedError, pickEnv, run, scrub } from "../fix/exec.js";
import { fetchApi, type GithubApi } from "../fix/github.js";
import type { ScanOptions } from "../model.js";
import { FleetError, isSlug, slugKey } from "./config.js";
import { afterFailure, afterScan, BLIND_AFTER, counts, type Alert, type RepoLedger, type Step } from "./ledger.js";
import { digestIds, makeDigests, risksMarkdown, where, type RepoStatus } from "./report.js";
import type { FleetScan, ScanAnswer, ScanRequest } from "./scan-child.js";
import { Cloner, LostRaceError, StateRepo, type PendingDigest } from "./state.js";

export { FleetError } from "./config.js";

const DEFAULT_BASE = "https://github.com";
const DEFAULT_API = "https://api.github.com";
const SCAN_TIMEOUT_MS = 20 * 60_000;
const MAX_PAGES = 1000;
/** A run that claimed a digest starts no comment after POST_WITHIN. The rest of CLAIM is for its last request and for clocks that differ. */
const CLAIM_MS = 15 * 60_000;
const POST_WITHIN_MS = 10 * 60_000;
const CHILD = fileURLToPath(new URL("./scan-child.js", import.meta.url));

export interface FleetOptions {
  /** The private state repository, "owner/name". */
  state: string;
  env: NodeJS.ProcessEnv;
  /** Scan and report, but store and post nothing. */
  dryRun?: boolean;
  /** Do not contact advisory services. GitHub is still needed. */
  offline?: boolean;
  /** Ends the scan of one repository. Default 20 minutes. */
  scanTimeoutMs?: number;
  signal?: AbortSignal;
  now?: () => Date;
  log?: (message: string) => void;
}

export interface FleetRepoReport {
  repo: string;
  scanned: boolean;
  /** Why it was not scanned. */
  problem?: string;
  /** The last scan that finished, in this run or an earlier one. */
  lastScan: string | null;
  verdict?: string;
  open?: Record<string, number>;
  suppressed?: number;
  /** Findings this run showed to be fixed: the lockfile has the package in a version that is not reported. */
  fixed: number;
  /** Findings this run does not report any more, which is no proof of a repair. */
  noLongerReported?: number;
}

export interface FleetReport {
  state: string;
  startedAt: string;
  dryRun: boolean;
  repos: FleetRepoReport[];
  alerts: { repo: string; why: Alert["why"]; severity?: string; rule?: string; where?: string; detail?: string }[];
  /** Repositories the token can see that fleet.json does not name. Null when GitHub did not say. */
  notWatched: string[] | null;
  /**
   * none: nothing to tell. posted: in the issue. pending: stored, and the next
   * run posts it. lost: another run stored its result first, so this one said
   * nothing. dry-run: neither stored nor posted.
   */
  digest: { status: "none" | "posted" | "pending" | "lost" | "dry-run"; ids?: string[]; body?: string };
  notes: string[];
  /** 0 every repository was scanned and every digest is out, else 1. Findings do not change it. */
  exitCode: 0 | 1;
}

/** A token from a file or the environment, or null. A file is what systemd credentials and cron can keep out of a unit or a crontab. */
function tokenFrom(env: NodeJS.ProcessEnv, name: string): string | null {
  const file = env[`${name}_FILE`];
  let tok = env[name] ?? "";
  if (file) {
    try {
      if (process.platform !== "win32" && (statSync(file).mode & 0o007) !== 0) throw new FleetError(`the file in ${name}_FILE can be read by every user; run chmod 600 on it`);
      tok = readFileSync(file, "utf8");
    } catch (e) {
      if (e instanceof FleetError) throw e;
      throw new FleetError(`cannot read the file in ${name}_FILE (${(e as NodeJS.ErrnoException).code ?? "error"})`);
    }
    if (tok.trim() === "") throw new FleetError(`the file in ${name}_FILE is empty`);
  }
  tok = tok.trim();
  if (tok === "") return null;
  if (!/^[\x21-\x7e]{8,1024}$/.test(tok)) throw new FleetError(`the token in ${name} does not look like one: it has spaces or line breaks, or is too short`);
  return tok;
}

/**
 * The token that reads the watched repositories, and the one that writes to
 * the state repository. GitHub gives a fine-grained token the same permissions
 * on all of its repositories, so only two tokens keep write access away from
 * the watched ones.
 */
export function readTokens(env: NodeJS.ProcessEnv): { read: string; write: string } {
  const read = tokenFrom(env, "BF_FLEET_TOKEN") ?? tokenFrom(env, "GITHUB_TOKEN") ?? tokenFrom(env, "GH_TOKEN");
  if (read === null) throw new FleetError("bf fleet needs a GitHub token in BF_FLEET_TOKEN_FILE, BF_FLEET_TOKEN or GITHUB_TOKEN");
  return { read, write: tokenFrom(env, "BF_FLEET_STATE_TOKEN") ?? read };
}

/** An https address without credentials, query or trailing slash. Plain http only on this machine. */
function address(value: string | undefined, fallback: string, name: string): string {
  if (!value) return fallback;
  let u: URL;
  try {
    u = new URL(value);
  } catch {
    throw new FleetError(`${name} is not a URL`);
  }
  const loopback = u.hostname === "127.0.0.1" || u.hostname === "localhost" || u.hostname === "[::1]";
  if (u.protocol !== "https:" && !(u.protocol === "http:" && loopback)) throw new FleetError(`${name} must use https`);
  if (u.username || u.password || u.search || u.hash) throw new FleetError(`${name} must not hold credentials, a query or a fragment`);
  return (u.origin + u.pathname).replace(/\/+$/, "");
}

type Obj = Record<string, unknown>;
const obj = (v: unknown): Obj => (v !== null && typeof v === "object" && !Array.isArray(v) ? (v as Obj) : {});

/** The few GitHub calls the fleet makes. */
class Hub {
  constructor(
    private readonly api: GithubApi,
    private readonly env: NodeJS.ProcessEnv,
  ) {}

  private async call(method: "GET" | "POST", path: string, body?: unknown): Promise<{ status: number; body: unknown }> {
    try {
      return await this.api(method, path, body);
    } catch (e) {
      const cause = (e as Error).cause;
      const text = `${(e as Error).message}${cause instanceof Error && cause.message ? ` (${cause.message})` : ""}`;
      throw new Error(`GitHub API request failed: ${scrub(text, this.env)}`);
    }
  }

  /** What GitHub says about a repository. Throws when it is not there under exactly this name. */
  async repo(slug: string): Promise<Obj> {
    const r = await this.call("GET", `/repos/${slug}`);
    if (r.status === 301) throw new Error(`${slug} was renamed or transferred`);
    if (r.status !== 200) throw new Error(`GitHub answers HTTP ${r.status} for ${slug}: it does not exist, or the token may not read it`);
    const info = obj(r.body);
    if (typeof info["full_name"] !== "string" || slugKey(info["full_name"]) !== slugKey(slug)) throw new Error(`${slug} was renamed or transferred`);
    return info;
  }

  /** The state names every weakness of every repository. Nothing is written unless GitHub says, right now, that it is private. */
  async assertPrivate(slug: string): Promise<void> {
    let info: Obj;
    try {
      info = await this.repo(slug);
    } catch (e) {
      throw new FleetError(`cannot confirm that the state repository is private: ${(e as Error).message}`);
    }
    if (info["private"] !== true || (info["visibility"] !== undefined && info["visibility"] !== "private")) throw new FleetError(`the state repository ${slug} must be private; it lists open vulnerabilities`);
    if (info["archived"] === true) throw new FleetError(`the state repository ${slug} is archived`);
  }

  async assertIssue(slug: string, issue: number): Promise<void> {
    const r = await this.call("GET", `/repos/${slug}/issues/${issue}`);
    if (r.status !== 200) throw new FleetError(`cannot read issue ${issue} of ${slug} (HTTP ${r.status}); create it, and give the token access to issues`);
  }

  /** Every item of a list, or an error: a missing page must not look like a missing comment. */
  private async all(path: string): Promise<unknown[]> {
    const out: unknown[] = [];
    for (let page = 1; page <= MAX_PAGES; page++) {
      const r = await this.call("GET", `${path}${path.includes("?") ? "&" : "?"}per_page=100&page=${page}`);
      if (r.status !== 200 || !Array.isArray(r.body)) throw new Error(`GitHub answers HTTP ${r.status} for ${path.split("?")[0]}`);
      out.push(...(r.body as unknown[]));
      if (r.body.length < 100) return out;
    }
    throw new Error(`${path.split("?")[0]} has too many pages`);
  }

  async postedIds(slug: string, issue: number): Promise<Set<string>> {
    const ids = new Set<string>();
    for (const c of await this.all(`/repos/${slug}/issues/${issue}/comments`)) {
      const body = obj(c)["body"];
      if (typeof body === "string") for (const id of digestIds(body)) ids.add(id);
    }
    return ids;
  }

  async comment(slug: string, issue: number, body: string): Promise<void> {
    const r = await this.call("POST", `/repos/${slug}/issues/${issue}/comments`, { body });
    if (r.status !== 201 && r.status !== 200) throw new Error(`GitHub refused the comment (HTTP ${r.status})`);
  }

  async visible(): Promise<string[]> {
    const out: string[] = [];
    for (const r of await this.all("/user/repos")) {
      const o = obj(r);
      if (isSlug(o["full_name"]) && o["archived"] !== true && o["disabled"] !== true) out.push(o["full_name"]);
    }
    return out.sort();
  }
}

/** The environment of the scan process: proxies, caches and BF_ settings, no credentials. */
function scanEnv(env: NodeJS.ProcessEnv, untrusted: readonly string[]): NodeJS.ProcessEnv {
  const own = Object.keys(env).filter((k) => k.startsWith("BF_") && !/TOKEN|SECRET|PASSWORD|KEY|AUTH/i.test(k));
  return pickEnv(env, [...own, "NODE_USE_ENV_PROXY", "NODE_OPTIONS"], untrusted);
}

export async function runFleet(opts: FleetOptions): Promise<FleetReport> {
  const now = opts.now ?? (() => new Date());
  const startedAt = now().toISOString();
  const log = opts.log ?? (() => {});
  if (!isSlug(opts.state)) throw new FleetError("--state must be OWNER/NAME");
  const { read, write } = readTokens(opts.env);
  const base = address(opts.env["BF_GITHUB_URL"], DEFAULT_BASE, "BF_GITHUB_URL");
  const apiBase = address(opts.env["BF_GITHUB_API_URL"], DEFAULT_API, "BF_GITHUB_API_URL");
  const basic = (t: string): string => Buffer.from(`x-access-token:${t}`).toString("base64");
  // The names make scrub() take every form out of every message.
  const env: NodeJS.ProcessEnv = { GIT_AUTHOR_NAME: "bf fleet", GIT_AUTHOR_EMAIL: "bf-fleet@localhost", GIT_COMMITTER_NAME: "bf fleet", GIT_COMMITTER_EMAIL: "bf-fleet@localhost", ...opts.env, BF_FLEET_TOKEN: read, BF_FLEET_STATE_TOKEN: write, BF_FLEET_TOKEN_BASIC: basic(read), BF_FLEET_STATE_TOKEN_BASIC: basic(write) };
  const hub = new Hub(fetchApi(apiBase, read), env);
  const stateHub = new Hub(fetchApi(apiBase, write), env);
  await stateHub.assertPrivate(opts.state);

  const scratch = realpathSync(mkdtempSync(join(tmpdir(), "bf-fleet-")));
  try {
    const emptyDir = join(scratch, "empty");
    mkdirSync(emptyDir);
    const ctx = { env, emptyDir, untrusted: [scratch], ...(opts.signal ? { signal: opts.signal } : {}) };
    const cloner = new Cloner(ctx, { base, token: read });
    const state = await StateRepo.open(new Cloner(ctx, { base, token: write }), opts.state, scratch);
    const { config } = state;
    await stateHub.assertIssue(opts.state, config.issue);

    const notes: string[] = [];
    const statuses: RepoStatus[] = [];
    const alerts: Alert[] = [];
    const ledgers: RepoLedger[] = [];
    const reports: FleetRepoReport[] = [];
    const damaged: Record<string, number> = {};
    for (const { repo } of config.repos) {
      log(`scanning ${repo}`);
      let old: RepoLedger | null;
      try {
        old = state.ledger(repo);
      } catch (e) {
        // Nothing is written for it, so that the damaged file can still be looked at.
        const problem = (e as Error).message;
        const runs = (state.digests.damaged[slugKey(repo)] ?? 0) + 1;
        damaged[slugKey(repo)] = runs;
        if (runs === BLIND_AFTER) alerts.push({ repo, why: "not scanned", detail: problem });
        log(`${repo} was not scanned: ${problem}`);
        statuses.push({ repo, ledger: null, problem });
        reports.push({ repo, scanned: false, problem, lastScan: null, fixed: 0 });
        continue;
      }
      let step: Step;
      const dir = join(scratch, "repo");
      try {
        await hub.repo(repo);
        const { commit } = await cloner.clone(repo, scratch, dir);
        const scan = await scanInChild(dir, old, { failOn: config.alertAt, useExternal: false, offline: opts.offline === true }, env, opts, scratch);
        step = afterScan(old, scan, { repo, now: now().toISOString(), commit, alertAt: config.alertAt });
      } catch (e) {
        if (e instanceof FixAbortedError || opts.signal?.aborted) throw new FixAbortedError();
        step = afterFailure(old, repo, scrub((e as Error).message, env), now().toISOString());
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
      const problem = step.ledger.failing?.reason ?? null;
      ledgers.push(step.ledger);
      alerts.push(...step.alerts);
      statuses.push({ repo, ledger: step.ledger, problem, fixed: step.fixed, noLongerReported: step.noLongerReported });
      reports.push(repoReport(repo, step, problem));
      if (problem !== null) log(`${repo} was not scanned: ${problem}`);
    }

    let unlisted: string[] | null = null;
    try {
      const named = new Set([opts.state, ...config.repos.map((r) => r.repo), ...config.notWatched].map(slugKey));
      unlisted = (await hub.visible()).filter((s) => !named.has(slugKey(s)));
    } catch (e) {
      notes.push(`cannot tell which repositories fleet.json leaves out: ${(e as Error).message}`);
    }
    const told = new Set(state.digests.unlisted.map(slugKey));
    const at = now().toISOString();
    const digests = makeDigests(alerts, (unlisted ?? []).filter((s) => !told.has(slugKey(s))), statuses, at, state.base);

    const report: FleetReport = {
      state: opts.state,
      startedAt,
      dryRun: opts.dryRun === true,
      repos: reports,
      alerts: alerts.map((a) => ({ repo: a.repo, why: a.why, ...(a.finding ? { severity: a.finding.severity, rule: a.finding.ruleId, where: where(a.finding) } : {}), ...(a.detail !== undefined ? { detail: a.detail } : {}) })),
      notWatched: unlisted,
      digest: { status: "none" },
      notes,
      exitCode: statuses.some((s) => s.problem !== null) ? 1 : 0,
    };
    if (opts.dryRun) {
      if (digests.length > 0) report.digest = { status: "dry-run", body: digests.map((d) => d.body).join("\n") };
      return report;
    }

    for (const l of ledgers) state.writeLedger(l);
    state.writeRisks(risksMarkdown(statuses, unlisted, at));
    if (unlisted) state.digests.unlisted = unlisted;
    state.digests.damaged = damaged;
    // Scans take a while, and a repository can be made public in the meantime.
    await stateHub.assertPrivate(opts.state);
    const claimedAt = now().toISOString();
    const free = (d: PendingDigest): boolean => !(Math.abs(Date.parse(claimedAt) - Date.parse(d.claimedAt)) < CLAIM_MS);
    const mine = [...state.digests.pending.filter(free), ...digests].map((d) => ({ ...d, claimedAt }));
    state.digests.pending = [...state.digests.pending.filter((d) => !free(d)), ...mine];
    try {
      await state.store(`Fleet run ${at}\n\n${statuses.filter((s) => s.problem === null).length} of ${statuses.length} repositories scanned.`);
    } catch (e) {
      if (!(e instanceof LostRaceError)) throw e;
      report.digest = { status: "lost" };
      report.alerts = [];
      report.exitCode = 1;
      notes.push(`${e.message}; nothing of this run was stored or posted`);
      return report;
    }
    await deliver(stateHub, state, opts.state, report, mine, () => now().getTime() - Date.parse(claimedAt) <= POST_WITHIN_MS);
    if (digests.length > 0) report.digest.ids = digests.map((d) => d.id);
    return report;
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
}

/** Posts the digests this run has claimed, unless they are in the issue already, and takes them off the list. */
async function deliver(hub: Hub, state: StateRepo, slug: string, report: FleetReport, mine: readonly PendingDigest[], inTime: () => boolean): Promise<void> {
  if (mine.length > 0) {
    try {
      const posted = await hub.postedIds(slug, state.config.issue);
      for (const d of mine) {
        if (!posted.has(d.id)) {
          if (!inTime()) throw new Error("this run took too long, and another one may have taken over");
          await hub.comment(slug, state.config.issue, d.body);
        }
        state.digests.pending = state.digests.pending.filter((p) => p.id !== d.id);
      }
      report.digest = { status: "posted" };
    } catch (e) {
      report.digest = { status: "pending" };
      report.exitCode = 1;
      report.notes.push(`the digest is stored but not posted: ${(e as Error).message}; a run that starts ${CLAIM_MS / 60_000} minutes from now or later tries again`);
    }
    try {
      await state.store("Digest posted");
    } catch (e) {
      // Whoever reads the list next finds the ids in the issue and posts nothing twice.
      report.notes.push(`the posted digest is still on the list: ${(e as Error).message}`);
    }
  }
  const others = state.digests.pending.filter((d) => !mine.some((m) => m.id === d.id));
  if (others.length > 0) {
    report.digest = { status: "pending" };
    report.exitCode = 1;
    report.notes.push(`another run stored a digest at ${others[0]!.claimedAt} and may still be posting it; a run ${CLAIM_MS / 60_000} minutes after that makes sure`);
  }
}

function repoReport(repo: string, step: Step, problem: string | null): FleetRepoReport {
  const s = step.ledger.lastScan;
  const out: FleetRepoReport = { repo, scanned: problem === null, lastScan: s?.at ?? null, fixed: step.fixed.length, noLongerReported: step.noLongerReported.length };
  if (problem !== null) out.problem = problem;
  if (s) {
    out.verdict = s.verdict;
    out.open = counts(step.ledger);
    out.suppressed = s.suppressed;
  }
  return out;
}

async function scanInChild(root: string, old: RepoLedger | null, options: Partial<ScanOptions>, env: NodeJS.ProcessEnv, opts: FleetOptions, scratch: string): Promise<FleetScan> {
  const open = Object.values(old?.findings ?? {}).filter((r) => r.state !== "fixed");
  const known = open.flatMap((r) => [r.path, r.package?.manifest]).filter((p): p is string => p !== undefined);
  const request: ScanRequest = { root, options, known: [...new Set(known)], packages: [...new Set(open.flatMap((r) => r.package?.name ?? []))] };
  const timeoutMs = opts.scanTimeoutMs ?? SCAN_TIMEOUT_MS;
  const r = await run(process.execPath, [CHILD], { cwd: join(scratch, "empty"), env: scanEnv(env, [scratch]), timeoutMs, input: JSON.stringify(request), ...(opts.signal ? { signal: opts.signal } : {}) });
  if (r.timedOut) throw new Error(`the scan did not finish within ${Math.round(timeoutMs / 1000)} seconds`);
  let answer: ScanAnswer | null = null;
  try {
    answer = JSON.parse(r.stdout) as ScanAnswer;
  } catch {
    // reported below
  }
  if (r.code !== 0 || answer === null) throw new Error(`the scan process died (${failureText(r, env, 160)})`);
  if (!answer.ok) throw new Error(`the scan failed: ${answer.error}`);
  return answer.scan;
}
