// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Opt-in publishing: pushes the fix branch and opens a draft pull request
// over the GitHub REST API, through `gh api` or fetch. Never pushes to the
// default branch, never forces, never merges or approves anything. The only
// thing it closes is its own pull request for an older base commit, once the
// replacement is open and only while nobody else added to it.
// Tokens travel in the environment or a request header, never in arguments.

import { which } from "../external/which.js";
import { failureText, FixAbortedError, pickEnv, run, scrub } from "./exec.js";
import { remoteCommit, unsafePushConfig, type Git } from "./git.js";
import { parseLockBranch, sameButBase, type LockBranch } from "./select.js";
import { BRANCH_PREFIX, type FixPullRequest, type FixReasonCode, type PullRequestOptions } from "./types.js";

const API_TIMEOUT_MS = 60_000;
/** Pull requests are listed newest first, so what lies beyond this many pages is ancient. */
const MAX_PULL_PAGES = 50;
const PUSH_TIMEOUT_MS = 5 * 60_000;
const PUSH_ENV = ["SSH_AUTH_SOCK", "SSH_AGENT_PID", "GIT_SSH", "GIT_SSH_COMMAND", "GIT_ASKPASS", "GH_TOKEN", "GITHUB_TOKEN", "GH_CONFIG_DIR"];
const DEFAULT_API = "https://api.github.com";

export class PublishError extends Error {
  readonly code = "BF_INVALID_INPUT";
}

/** GitHub or the remote did not answer. It says nothing about the fix, and the next group may fare better. */
export class GithubError extends Error {}

export interface ApiResponse {
  status: number;
  body: unknown;
}

export type GithubApi = (method: "GET" | "POST" | "PATCH", path: string, body?: unknown) => Promise<ApiResponse>;

type Obj = Record<string, unknown>;
const obj = (v: unknown): Obj => (v !== null && typeof v === "object" && !Array.isArray(v) ? (v as Obj) : {});

function token(env: NodeJS.ProcessEnv): string | undefined {
  return env["GITHUB_TOKEN"] || env["GH_TOKEN"] || undefined;
}

export function fetchApi(base: string, tok: string): GithubApi {
  return async (method, path, body) => {
    const r = await fetch(base + path, {
      method,
      // Not followed: the caller sees the 301 of a renamed repository, and the token goes nowhere else.
      redirect: "manual",
      signal: AbortSignal.timeout(API_TIMEOUT_MS),
      headers: { accept: "application/vnd.github+json", "x-github-api-version": "2022-11-28", "user-agent": "blackfortress", authorization: `Bearer ${tok}`, ...(body === undefined ? {} : { "content-type": "application/json" }) },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    const text = await r.text();
    let parsed: unknown = null;
    try {
      parsed = JSON.parse(text);
    } catch {
      // A non-JSON answer is reported by its status alone.
    }
    return { status: r.status, body: parsed };
  };
}

export function ghApi(gh: string, env: NodeJS.ProcessEnv, cwd: string, untrusted: readonly string[], signal?: AbortSignal): GithubApi {
  return async (method, path, body) => {
    const args = ["api", "--method", method, "-H", "Accept: application/vnd.github+json", "-H", "X-GitHub-Api-Version: 2022-11-28"];
    if (body !== undefined) args.push("--input", "-");
    args.push(path.replace(/^\//, ""));
    const r = await run(gh, args, {
      cwd,
      env: { ...pickEnv(env, ["GH_TOKEN", "GITHUB_TOKEN", "GH_CONFIG_DIR"], untrusted), GH_PROMPT_DISABLED: "1", GH_NO_UPDATE_NOTIFIER: "1", NO_COLOR: "1" },
      timeoutMs: API_TIMEOUT_MS,
      ...(body === undefined ? {} : { input: JSON.stringify(body) }),
      ...(signal ? { signal } : {}),
    });
    let parsed: unknown = null;
    try {
      parsed = JSON.parse(r.stdout);
    } catch {
      // see fetchApi
    }
    if (r.code === 0) return { status: 200, body: parsed };
    const m = /HTTP (\d{3})/.exec(r.stderr);
    if (!m) throw new Error(`gh api failed: ${failureText(r, env)}`);
    return { status: Number(m[1]), body: parsed };
  };
}

function chooseApi(git: Git, cwd: string): GithubApi {
  const env = git.ctx.env;
  const custom = env["BF_GITHUB_API_URL"];
  const tok = token(env);
  if (custom) {
    const u = new URL(custom);
    const loopback = u.hostname === "127.0.0.1" || u.hostname === "localhost" || u.hostname === "[::1]";
    if (u.protocol !== "https:" && !(u.protocol === "http:" && loopback)) throw new PublishError("BF_GITHUB_API_URL must use https");
    if (!tok) throw new PublishError("BF_GITHUB_API_URL needs GITHUB_TOKEN");
    return fetchApi(custom.replace(/\/+$/, ""), tok);
  }
  const gh = which("gh", pickEnv(env, [], git.ctx.untrusted));
  if (gh) return ghApi(gh, env, cwd, git.ctx.untrusted, git.ctx.signal);
  if (tok) return fetchApi(DEFAULT_API, tok);
  throw new PublishError("--open-pr needs the gh command (signed in) or GITHUB_TOKEN");
}

/** "owner/name" from a github.com remote URL. */
export function slugFromUrl(url: string): string | undefined {
  const m = /^(?:https:\/\/(?:[^@/]+@)?github\.com\/|ssh:\/\/git@github\.com(?::\d+)?\/|git@github\.com:)([A-Za-z0-9][A-Za-z0-9-]*\/[A-Za-z0-9._-]+?)(?:\.git)?\/?$/.exec(url);
  return m?.[1];
}

/** What a pull request says about itself, reduced to what is used here. */
export interface Pull {
  number: number;
  state: "open" | "closed";
  merged: boolean;
  branch: string;
  /** The commit at the head of the pull request. */
  sha: string;
  base: string;
  author: string | null;
  createdAt: string;
  closedAt: string;
  mergedAt: string;
  /** The commit on the base branch that brought it in. */
  mergeCommit: string | null;
  /** What the tool wrote into the body when it opened the pull request. */
  pushed: Pushed | null;
  shown: FixPullRequest;
}

export interface Pushed {
  commit: string;
  base: string;
  /** Stands for the options that decide what goes into a grouped pull request. */
  asked?: string;
}

/** A pull request that settles the matter before anything is built. */
export interface Stop {
  reason: string;
  code: FixReasonCode;
  pull: FixPullRequest;
}

const PUSHED = /^- Pushed by bf fix: commit `([0-9a-f]{40,64})` on base `([0-9a-f]{40,64})`(?:, options `([0-9a-f]{8})`)?$/gm;

/** The line that records what was pushed. Everything others wrote in a body sits behind other text on its line, so it cannot look like this one. */
export function pushedLine(p: Pushed): string {
  return `- Pushed by bf fix: commit \`${p.commit}\` on base \`${p.base}\`${p.asked === undefined ? "" : `, options \`${p.asked}\``}`;
}

function readPushed(body: unknown): Pushed | null {
  const all = typeof body === "string" ? [...body.replace(/\r\n/g, "\n").matchAll(PUSHED)] : [];
  if (all.length !== 1) return null;
  const [, commit, base, asked] = all[0]!;
  return { commit: commit!, base: base!, ...(asked === undefined ? {} : { asked }) };
}

const SLUG = /^[A-Za-z0-9][A-Za-z0-9-]{0,99}\/[A-Za-z0-9._-]{1,100}$/;

export class Publisher {
  private constructor(
    private readonly git: Git,
    private readonly api: GithubApi,
    private readonly remote: string,
    private readonly slug: string,
    readonly baseBranch: string,
    private readonly defaultBranch: string,
    private readonly env: NodeJS.ProcessEnv,
    /** Who the token belongs to. Null when GitHub does not say (tokens of a GitHub App or of Actions). */
    private readonly login: string | null,
  ) {}

  /** Checks everything that can be checked before any fix is built. Throws PublishError. */
  static async prepare(git: Git, opts: PullRequestOptions, baseCommit: string, cwd: string): Promise<Publisher> {
    const remote = opts.remote ?? "origin";
    if (!/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(remote)) throw new PublishError("--remote must be the name of a configured remote");
    const unsafe = await unsafePushConfig(git);
    if (unsafe.length > 0) throw new PublishError(`the repository's git configuration sets ${unsafe.join(", ")}, which could run a program or redirect the push; remove it or push the branch yourself`);
    const r = await git.try(["remote", "get-url", "--push", "--all", remote]);
    const urls = r.stdout.split("\n").filter(Boolean);
    if (r.code !== 0 || urls.length !== 1) throw new PublishError(`remote ${remote} must have exactly one push URL`);
    const found = slugFromUrl(urls[0]!);
    if (opts.repo !== undefined && !SLUG.test(opts.repo)) throw new PublishError("--repo must be owner/name");
    if (found && opts.repo && found.toLowerCase() !== opts.repo.toLowerCase()) throw new PublishError(`--repo ${opts.repo} does not match remote ${remote} (${found})`);
    const slug = opts.repo ?? found;
    if (!slug || !SLUG.test(slug)) throw new PublishError(`remote ${remote} is not a github.com repository; pass --repo owner/name`);
    const api = chooseApi(git, cwd);
    const info = await call(git, () => api("GET", `/repos/${slug}`));
    const def = obj(info.body)["default_branch"];
    if (info.status !== 200 || typeof def !== "string") throw new PublishError(`cannot read ${slug} from the GitHub API (HTTP ${info.status})`);
    // GitHub answers for the old name of a repository too, but its pull requests carry the current one.
    const now = obj(info.body)["full_name"];
    const name = typeof now === "string" && SLUG.test(now) ? now : slug;
    const baseBranch = opts.baseBranch ?? def;
    const cmp = await call(git, () => api("GET", `/repos/${name}/compare/${encodeURIComponent(baseBranch)}...${baseCommit}`));
    if (cmp.status === 404) throw new PublishError(`${baseCommit.slice(0, 12)} or branch ${baseBranch} is not on ${name}; push the base commit first`);
    if (cmp.status !== 200) throw new PublishError(`cannot compare the base commit with ${baseBranch} (HTTP ${cmp.status})`);
    if (obj(cmp.body)["ahead_by"] !== 0) throw new PublishError(`the base commit ${baseCommit.slice(0, 12)} has commits that are not on ${baseBranch}; they would end up in the pull request. Use --base or --base-branch.`);
    const who = await call(git, () => api("GET", "/user"));
    const login = who.status === 200 ? obj(who.body)["login"] : undefined;
    return new Publisher(git, api, remote, name, baseBranch, def, await pushEnv(git, urls[0]!), typeof login === "string" ? login : null);
  }

  /** The commit the remote has for `branch`, or null. */
  async remoteTip(branch: string): Promise<string | null> {
    const ref = `refs/heads/${branch}`;
    const r = await this.git.try(["ls-remote", "--refs", this.remote, ref], { env: this.env });
    if (r.code !== 0) throw new GithubError(`git ls-remote failed: ${failureText(r, this.git.ctx.env)}`);
    return remoteCommit(r.stdout, ref);
  }

  /** Brings the remote's commit into the object database without moving any ref. */
  async fetchBranch(branch: string): Promise<void> {
    const r = await this.git.try(["fetch", "--no-tags", "--no-write-fetch-head", "--no-recurse-submodules", "--refmap=", this.remote, `refs/heads/${branch}`], { env: this.env, timeoutMs: PUSH_TIMEOUT_MS });
    if (r.code !== 0) throw new GithubError(`git fetch failed: ${failureText(r, this.git.ctx.env)}`);
  }

  /** Pull requests from a branch of this very repository (not a fork) into the base branch, newest first. */
  private async pulls(branch: string | null): Promise<Pull[]> {
    const head = branch === null ? "" : `&head=${encodeURIComponent(`${this.slug.split("/")[0]!}:${branch}`)}`;
    const out: Pull[] = [];
    for (let page = 1; page <= MAX_PULL_PAGES; page++) {
      const list = await call(this.git, () => this.api("GET", `/repos/${this.slug}/pulls?state=all&sort=created&direction=desc&per_page=100&page=${page}${head}`));
      if (list.status !== 200 || !Array.isArray(list.body)) throw new GithubError(`cannot list pull requests (HTTP ${list.status})`);
      for (const p of list.body) {
        const pull = readPull(obj(p), this.slug);
        // The head filter is repeated here: an API that ignores it must not make us adopt someone else's pull request.
        if (pull !== null && pull.base === this.baseBranch && (branch === null || pull.branch === branch)) out.push(pull);
      }
      if (list.body.length < 100) break;
    }
    return out.sort((a, b) => b.number - a.number);
  }

  /** False only for a pull request that is known to be someone else's. */
  private mayBeOurs(p: Pull): boolean {
    return this.login === null || p.author === null || p.author.toLowerCase() === this.login.toLowerCase();
  }

  /**
   * Whether the matter is settled for this branch: a person turned its pull
   * request down, or merged it and this run starts from an older commit.
   * Asked before anything is built, and again before it is pushed.
   */
  async turnedDown(branch: string, base: string): Promise<Stop | null> {
    const last = (await this.pulls(branch)).find((p) => this.mayBeOurs(p));
    if (last === undefined || last.state === "open") return null;
    return last.merged ? this.mergedLater(last, base) : declined(last, "for this branch");
  }

  /** A merge that the base commit does not have yet. At the tip of the base branch nothing can be missing. */
  private async mergedLater(p: Pull, base: string): Promise<Stop | null> {
    if ((await this.remoteTip(this.baseBranch)) === base || (p.mergeCommit !== null && (await this.contains(base, p.mergeCommit)))) return null;
    const error = `pull request #${p.number} was merged into ${this.baseBranch}, and this run's base commit does not contain it; update the checkout and run again`;
    return { code: "stale-base", reason: error, pull: { ...p.shown, reused: false, error } };
  }

  /**
   * What the pull requests for a lockfile mean for this run: either a reason
   * to build nothing, or the ones a new pull request replaces. There is never
   * more than one open: they would conflict in the lockfile.
   */
  async survey(branch: LockBranch, base: string, asked: string): Promise<Stop | Pull[]> {
    const all = (await this.pulls(null)).flatMap((p) => {
      const parts = parseLockBranch(p.branch);
      return parts !== null && parts.scope === branch.scope && this.mayBeOurs(p) ? [{ ...p, set: parts.set }] : [];
    });
    // The newest one for the same advisories decides. When a newer pull request
    // for the lockfile was open already, closing the old one was only tidying up.
    const last = all.find((p) => p.set === branch.set);
    if (last && last.state === "closed" && !last.merged && !all.some((p) => p.number > last.number && p.createdAt <= last.closedAt)) return declined(last, "for the same advisories");
    const merged = all.filter((p) => p.merged).sort((a, b) => (a.mergedAt < b.mergedAt ? 1 : -1))[0];
    const later = merged === undefined ? null : await this.mergedLater(merged, base);
    if (later !== null) return later;
    const open = all.filter((p) => p.state === "open");
    const current = open.some((p) => p.branch === branch.name);
    const replaces: Pull[] = [];
    for (const p of open) {
      const same = p.branch === branch.name;
      if (same && p.pushed === null) continue; // publish() compares the commits
      const stop = await this.standsInTheWay(p, branch, base, asked);
      if (stop !== null && (same || !current)) return { ...stop, pull: { ...p.shown, reused: true, error: stop.reason } };
      if (stop === null && !same) replaces.push(p);
    }
    return replaces;
  }

  /** Why a new pull request may not replace this open one, or null. */
  private async standsInTheWay(p: Pull, branch: LockBranch, base: string, asked: string): Promise<Pick<Stop, "code" | "reason"> | null> {
    const which = `the open pull request #${p.number} for this lockfile`;
    if (!(await this.untouched(p))) return { code: "pr-modified", reason: `${which} holds commits that bf fix did not push; it was left alone. Merge or close it, then run again.` };
    if (!sameButBase(p.branch, branch.name) && p.pushed!.asked !== asked) return { code: "pr-open", reason: `${which} was made with other options and covers other packages; it was left alone. Merge or close it, or run with the same options.` };
    if (!(await this.contains(base, p.pushed!.base))) return { code: "stale-base", reason: `${which} starts from ${p.pushed!.base.slice(0, 12)}, which this run's base commit does not contain; update the checkout and run again` };
    return null;
  }

  /** True while the branch and the pull request hold exactly the commit this tool pushed. */
  private async untouched(p: Pull): Promise<boolean> {
    return p.pushed !== null && p.sha === p.pushed.commit && (await this.remoteTip(p.branch)) === p.pushed.commit;
  }

  /** True when this account opened a pull request for the branch and recorded this very commit in it. */
  async opened(branch: string, commit: string): Promise<boolean> {
    if (this.login === null) return false;
    const p = (await this.pulls(branch)).find((x) => x.state === "open" && x.author?.toLowerCase() === this.login!.toLowerCase());
    return p !== undefined && p.pushed?.commit === commit && (await this.untouched(p));
  }

  private async contains(base: string, older: string): Promise<boolean> {
    if (base === older) return true;
    const cmp = await call(this.git, () => this.api("GET", `/repos/${this.slug}/compare/${older}...${base}`));
    return cmp.status === 200 && obj(cmp.body)["behind_by"] === 0;
  }

  async publish(branch: string, commit: string, title: string, body: string): Promise<{ pull: FixPullRequest; author: string | null }> {
    const no = (error: string): { pull: FixPullRequest; author: null } => ({ pull: { error }, author: null });
    if (!branch.startsWith(BRANCH_PREFIX) || branch === this.defaultBranch || branch === this.baseBranch) return no("refusing to push to this branch");
    const open = (await this.pulls(branch)).find((p) => p.state === "open");
    const tip = await this.remoteTip(branch);
    if (open) {
      const pull: FixPullRequest = { ...open.shown, reused: true };
      if (!this.mayBeOurs(open)) pull.error = `the open pull request was made by ${open.author}, not by this account; it was left alone`;
      else if (tip !== commit) pull.error = "the open pull request holds a different commit than this run; it was left alone";
      return { pull, author: open.author };
    }
    if (tip !== null && tip !== commit) return no(`${branch} already exists on ${this.remote} with a different commit; it was left alone`);
    if (tip === null) {
      const r = await this.git.try(["push", "--no-verify", "--no-follow-tags", "--no-recurse-submodules", "--porcelain", this.remote, `${commit}:refs/heads/${branch}`], { env: this.env, timeoutMs: PUSH_TIMEOUT_MS });
      if (r.code !== 0) return no(`git push failed: ${failureText(r, this.git.ctx.env)}`);
    }
    const made = await call(this.git, () => this.api("POST", `/repos/${this.slug}/pulls`, { title, body, head: branch, base: this.baseBranch, draft: true, maintainer_can_modify: true }));
    if (made.status !== 200 && made.status !== 201) {
      const why = obj(made.body)["message"];
      return no(`the branch was pushed, but GitHub refused the draft pull request (HTTP ${made.status}${typeof why === "string" ? ": " + why.slice(0, 200) : ""})`);
    }
    return { pull: describe(obj(made.body), false), author: loginOf(obj(made.body)) };
  }

  /**
   * Closes a pull request of this tool that a newer one replaces, with a
   * comment that says so. Everything is looked at again right before, because
   * building the replacement took a while. Returns a note for the report.
   */
  async retire(old: Pull, next: number, author: string | null, base: string): Promise<string> {
    const left = (why: string): string => `Pull request #${old.number} is for an older state of ${this.baseBranch} and was left open: ${why}.`;
    try {
      if (author === null || old.author === null || author.toLowerCase() !== old.author.toLowerCase()) return left("it was not made by the same account");
      const now = await call(this.git, () => this.api("GET", `/repos/${this.slug}/pulls/${old.number}`));
      const p = now.status === 200 ? readPull(obj(now.body), this.slug) : null;
      if (p === null) return left(`it could not be read again (HTTP ${now.status})`);
      if (p.state !== "open") return `Pull request #${old.number}, which this one replaces, was closed in the meantime.`;
      if (p.branch !== old.branch || !(await this.untouched(p))) return left("it holds commits that bf fix did not push");
      const comment = await call(this.git, () => this.api("POST", `/repos/${this.slug}/issues/${old.number}/comments`, { body: `Replaced by #${next}, which starts from ${base.slice(0, 12)}. This pull request held only what bf fix pushed. Its branch was not deleted.` }));
      if (comment.status !== 200 && comment.status !== 201) return left(`GitHub refused the comment (HTTP ${comment.status})`);
      const closed = await call(this.git, () => this.api("PATCH", `/repos/${this.slug}/pulls/${old.number}`, { state: "closed" }));
      return closed.status === 200 ? `Closed pull request #${old.number}, which this one replaces.` : left(`GitHub refused to close it (HTTP ${closed.status})`);
    } catch (e) {
      if (e instanceof FixAbortedError) throw e;
      return left((e as Error).message);
    }
  }
}

function declined(p: Pull, what: string): Stop {
  const error = `a pull request ${what} (#${p.number}) was closed before without being merged; not opening another one`;
  return { reason: error, code: "declined", pull: { ...p.shown, reused: false, error } };
}

function loginOf(p: Obj): string | null {
  const l = obj(p["user"])["login"];
  return typeof l === "string" ? l : null;
}

/** Null for anything incomplete, and for a branch that lives in another repository. */
function readPull(p: Obj, slug: string): Pull | null {
  const head = obj(p["head"]);
  const base = obj(p["base"])["ref"];
  const home = obj(head["repo"])["full_name"];
  if (typeof home !== "string" || home.toLowerCase() !== slug.toLowerCase()) return null;
  if (typeof p["number"] !== "number" || typeof head["ref"] !== "string" || typeof head["sha"] !== "string" || typeof base !== "string") return null;
  const time = (k: string): string => (typeof p[k] === "string" ? (p[k] as string) : "");
  return {
    number: p["number"],
    state: p["state"] === "open" ? "open" : "closed",
    merged: time("merged_at") !== "",
    branch: head["ref"],
    sha: head["sha"],
    base,
    author: loginOf(p),
    createdAt: time("created_at"),
    closedAt: time("closed_at"),
    mergedAt: time("merged_at"),
    mergeCommit: /^[0-9a-f]{40,64}$/.test(time("merge_commit_sha")) ? time("merge_commit_sha") : null,
    pushed: readPushed(p["body"]),
    shown: describe(p, true),
  };
}

function describe(p: Obj, reused: boolean): FixPullRequest {
  const out: FixPullRequest = { reused };
  if (typeof p["html_url"] === "string" && /^https?:\/\/[^\s]+$/.test(p["html_url"])) out.url = p["html_url"];
  if (typeof p["number"] === "number") out.number = p["number"];
  if (typeof p["draft"] === "boolean") out.draft = p["draft"];
  return out;
}

async function call(git: Git, fn: () => Promise<ApiResponse>): Promise<ApiResponse> {
  try {
    return await fn();
  } catch (e) {
    if (e instanceof FixAbortedError) throw e;
    throw new GithubError(scrub(`GitHub API request failed: ${(e as Error).message}`, git.ctx.env));
  }
}

/** The environment for commands that talk to the remote. A token is used only for github.com over https and only when git has no credentials of its own. */
async function pushEnv(git: Git, url: string): Promise<NodeJS.ProcessEnv> {
  const tok = token(git.ctx.env);
  if (tok && /^https:\/\/github\.com\//.test(url)) {
    const helper = await git.try(["config", "--get-urlmatch", "credential.helper", "https://github.com/"]);
    const header = await git.try(["config", "--get-urlmatch", "http.extraheader", "https://github.com/"]);
    if (helper.stdout.trim() === "" && header.stdout.trim() === "") {
      return git.env(PUSH_ENV, [["http.https://github.com/.extraheader", `AUTHORIZATION: basic ${Buffer.from(`x-access-token:${tok}`).toString("base64")}`]]);
    }
  }
  return git.env(PUSH_ENV);
}
