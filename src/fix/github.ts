// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Opt-in publishing: pushes the fix branch and opens a draft pull request
// over the GitHub REST API, through `gh api` or fetch. Never pushes to the
// default branch, never forces, never merges, approves or closes anything.
// Tokens travel in the environment or a request header, never in arguments.

import { which } from "../external/which.js";
import { failureText, pickEnv, run, scrub } from "./exec.js";
import { unsafePushConfig, type Git } from "./git.js";
import { BRANCH_PREFIX, type FixPullRequest, type PullRequestOptions } from "./types.js";

const API_TIMEOUT_MS = 60_000;
const PUSH_TIMEOUT_MS = 5 * 60_000;
const PUSH_ENV = ["SSH_AUTH_SOCK", "SSH_AGENT_PID", "GIT_SSH", "GIT_SSH_COMMAND", "GIT_ASKPASS", "GH_TOKEN", "GITHUB_TOKEN", "GH_CONFIG_DIR"];
const DEFAULT_API = "https://api.github.com";

export class PublishError extends Error {
  readonly code = "BF_INVALID_INPUT";
}

export interface ApiResponse {
  status: number;
  body: unknown;
}

export type GithubApi = (method: "GET" | "POST", path: string, body?: unknown) => Promise<ApiResponse>;

type Obj = Record<string, unknown>;
const obj = (v: unknown): Obj => (v !== null && typeof v === "object" && !Array.isArray(v) ? (v as Obj) : {});

function token(env: NodeJS.ProcessEnv): string | undefined {
  return env["GITHUB_TOKEN"] || env["GH_TOKEN"] || undefined;
}

export function fetchApi(base: string, tok: string): GithubApi {
  return async (method, path, body) => {
    const r = await fetch(base + path, {
      method,
      redirect: "error",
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
    const baseBranch = opts.baseBranch ?? def;
    const cmp = await call(git, () => api("GET", `/repos/${slug}/compare/${encodeURIComponent(baseBranch)}...${baseCommit}`));
    if (cmp.status === 404) throw new PublishError(`${baseCommit.slice(0, 12)} or branch ${baseBranch} is not on ${slug}; push the base commit first`);
    if (cmp.status !== 200) throw new PublishError(`cannot compare the base commit with ${baseBranch} (HTTP ${cmp.status})`);
    if (obj(cmp.body)["ahead_by"] !== 0) throw new PublishError(`the base commit ${baseCommit.slice(0, 12)} has commits that are not on ${baseBranch}; they would end up in the pull request. Use --base or --base-branch.`);
    return new Publisher(git, api, remote, slug, baseBranch, def, await pushEnv(git, urls[0]!));
  }

  /** The commit the remote has for `branch`, or null. */
  async remoteTip(branch: string): Promise<string | null> {
    const r = await this.git.try(["ls-remote", "--refs", this.remote, `refs/heads/${branch}`], { env: this.env });
    if (r.code !== 0) throw new Error(`git ls-remote failed: ${failureText(r, this.git.ctx.env)}`);
    return /^([0-9a-f]{40,64})\t/.exec(r.stdout)?.[1] ?? null;
  }

  /** Brings the remote's commit into the object database without moving any ref. */
  async fetchBranch(branch: string): Promise<void> {
    const r = await this.git.try(["fetch", "--no-tags", "--no-write-fetch-head", "--no-recurse-submodules", "--refmap=", this.remote, `refs/heads/${branch}`], { env: this.env, timeoutMs: PUSH_TIMEOUT_MS });
    if (r.code !== 0) throw new Error(`git fetch failed: ${failureText(r, this.git.ctx.env)}`);
  }

  async publish(branch: string, commit: string, title: string, body: string): Promise<FixPullRequest> {
    if (!branch.startsWith(BRANCH_PREFIX) || branch === this.defaultBranch || branch === this.baseBranch) return { error: "refusing to push to this branch" };
    const owner = this.slug.split("/")[0]!;
    const list = await call(this.git, () => this.api("GET", `/repos/${this.slug}/pulls?state=all&per_page=100&head=${encodeURIComponent(`${owner}:${branch}`)}`));
    if (list.status !== 200 || !Array.isArray(list.body)) return { error: `cannot list pull requests (HTTP ${list.status})` };
    // The head filter is repeated here: an API that ignores it must not make us adopt someone else's pull request.
    const mine = list.body.map(obj).filter((p) => obj(p["head"])["ref"] === branch);
    const open = mine.find((p) => p["state"] === "open");
    const tip = await this.remoteTip(branch);
    if (open) {
      const pr = describe(open, true);
      if (tip !== commit) pr.error = "the open pull request holds a different commit than this run; it was left alone";
      return pr;
    }
    if (mine.length > 0) return { ...describe(mine[0]!, false), error: "a pull request for this branch was closed before; not opening another one" };
    if (tip !== null && tip !== commit) return { error: `${branch} already exists on ${this.remote} with a different commit; it was left alone` };
    if (tip === null) {
      const r = await this.git.try(["push", "--no-verify", "--no-follow-tags", "--no-recurse-submodules", "--porcelain", this.remote, `${commit}:refs/heads/${branch}`], { env: this.env, timeoutMs: PUSH_TIMEOUT_MS });
      if (r.code !== 0) return { error: `git push failed: ${failureText(r, this.git.ctx.env)}` };
    }
    const made = await call(this.git, () => this.api("POST", `/repos/${this.slug}/pulls`, { title, body, head: branch, base: this.baseBranch, draft: true, maintainer_can_modify: true }));
    if (made.status !== 200 && made.status !== 201) {
      const why = obj(made.body)["message"];
      return { error: `the branch was pushed, but GitHub refused the draft pull request (HTTP ${made.status}${typeof why === "string" ? ": " + why.slice(0, 200) : ""})` };
    }
    return describe(obj(made.body), false);
  }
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
    throw new Error(scrub(`GitHub API request failed: ${(e as Error).message}`, git.ctx.env));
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
