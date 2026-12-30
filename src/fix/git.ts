// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// git for `bf fix`. The repository's own git configuration is untrusted: it
// can name programs to run (fsmonitor, hooks, clean and smudge filters,
// textconv, editors, gpg, ssh commands). Every call overrides those through
// GIT_CONFIG_* environment entries, which take precedence over all files and
// also survive names that a "-c" argument could not carry.

import { driverOverrides, plainHistory, withGitConfig } from "../harness/util.js";
import { extraEnvNames, failureText, pickEnv, run, type RunResult } from "./exec.js";

const GIT_TIMEOUT_MS = 120_000;
const IDENTITY = ["GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL", "GIT_COMMITTER_NAME", "GIT_COMMITTER_EMAIL"];

export class GitError extends Error {}

export interface GitContext {
  /** Absolute path of the git executable. */
  git: string;
  /** The caller's environment. */
  env: NodeJS.ProcessEnv;
  /** An empty directory that core.hooksPath points at. */
  emptyDir: string;
  /** Directories whose content is untrusted (kept off PATH). */
  untrusted: readonly string[];
  signal?: AbortSignal;
}

type ConfigEntry = readonly [string, string];

const FIXED = (emptyDir: string): ConfigEntry[] => [
  ["core.fsmonitor", "false"],
  ["core.hooksPath", emptyDir],
  ["core.pager", "cat"],
  ["core.editor", "true"],
  ["commit.gpgSign", "false"],
  ["log.showSignature", "false"],
  ["gc.auto", "0"],
  ["maintenance.auto", "false"],
  ["submodule.recurse", "false"],
  ["core.sparseCheckout", "false"],
  ["push.recurseSubmodules", "no"],
  ["push.followTags", "false"],
  ["push.gpgSign", "false"],
  ["protocol.ext.allow", "never"],
  // A directory that only looks like a bare repository is repository content.
  ["safe.bareRepository", "explicit"],
];

export function gitEnv(ctx: GitContext, entries: readonly ConfigEntry[], extraNames: readonly string[] = []): NodeJS.ProcessEnv {
  const env = pickEnv(ctx.env, [...IDENTITY, "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM", "GIT_CONFIG_NOSYSTEM", ...extraNames], ctx.untrusted);
  const inherited = Number(ctx.env["GIT_CONFIG_COUNT"] ?? "0");
  const own: ConfigEntry[] = [];
  for (let i = 0; Number.isInteger(inherited) && i < Math.min(inherited, 256); i++) {
    const k = ctx.env[`GIT_CONFIG_KEY_${i}`];
    if (k !== undefined) own.push([k, ctx.env[`GIT_CONFIG_VALUE_${i}`] ?? ""]);
  }
  return { ...withGitConfig(env, [...own, ...entries]), GIT_TERMINAL_PROMPT: "0", GIT_OPTIONAL_LOCKS: "0", GIT_NO_LAZY_FETCH: "1", ...plainHistory(ctx.emptyDir), GIT_LFS_SKIP_SMUDGE: "1", GIT_EDITOR: "true", GIT_PAGER: "cat", GIT_ADVICE: "0" };
}

export class Git {
  private constructor(
    readonly ctx: GitContext,
    readonly dir: string,
    private readonly entries: readonly ConfigEntry[],
  ) {}

  /**
   * Reads the names of configured drivers in `dir` and prepares the overrides
   * that switch them off. Conditional includes make the configuration differ
   * between work trees, so every work tree needs its own Git.
   */
  static async open(ctx: GitContext, dir: string): Promise<Git> {
    const fixed = FIXED(ctx.emptyDir);
    const r = await run(ctx.git, ["config", "--list", "--name-only", "-z"], { cwd: dir, env: gitEnv(ctx, fixed), timeoutMs: GIT_TIMEOUT_MS, ...(ctx.signal ? { signal: ctx.signal } : {}) });
    if (r.code !== 0) throw new GitError(`cannot read the git configuration: ${failureText(r, ctx.env)}`);
    return new Git(ctx, dir, [...fixed, ...driverOverrides(r.stdout.split("\0"))]);
  }

  /** For cleanup, which must still run after an interrupt. */
  withoutSignal(): Git {
    const { signal: _signal, ...ctx } = this.ctx;
    return new Git(ctx, this.dir, this.entries);
  }

  env(extraNames: readonly string[] = [], extraEntries: readonly ConfigEntry[] = []): NodeJS.ProcessEnv {
    return gitEnv(this.ctx, [...this.entries, ...extraEntries], extraNames);
  }

  try(args: readonly string[], opts: { input?: string; timeoutMs?: number; env?: NodeJS.ProcessEnv } = {}): Promise<RunResult> {
    return run(this.ctx.git, args, {
      cwd: this.dir,
      env: opts.env ?? this.env(extraEnvNames(this.ctx.env)),
      timeoutMs: opts.timeoutMs ?? GIT_TIMEOUT_MS,
      ...(opts.input !== undefined ? { input: opts.input } : {}),
      ...(this.ctx.signal ? { signal: this.ctx.signal } : {}),
    });
  }

  /** stdout of a git command; throws GitError when it fails. */
  async out(args: readonly string[], opts: { input?: string; timeoutMs?: number; env?: NodeJS.ProcessEnv } = {}): Promise<string> {
    const r = await this.try(args, opts);
    if (r.code !== 0) throw new GitError(`git ${args[0]} failed: ${failureText(r, this.ctx.env)}`);
    return r.stdout;
  }
}

/**
 * The commit of `ref` in what `git ls-remote` printed, or null. Git answers a
 * question about refs/heads/x with every ref whose name ends in that, so a
 * branch named "a/refs/heads/x" is in the answer too, and comes first.
 */
export function remoteCommit(listed: string, ref: string): string | null {
  for (const line of listed.split("\n")) {
    const tab = line.indexOf("\t");
    if (tab !== -1 && line.slice(tab + 1) === ref && /^[0-9a-f]{40,64}$/.test(line.slice(0, tab))) return line.slice(0, tab);
  }
  return null;
}

/** Repository-level settings that would run a program, move credentials or redirect a push. */
const PUSH_UNSAFE = /^(?:url\..*|credential\..*|core\.(?:sshcommand|askpass|gitproxy|alternaterefscommand)|http\..*(?:proxy|sslverify|sslcainfo|sslcapath|sslkey|sslcert|cookiefile)|http\.(?:proxy|sslverify)|remote\..*\.(?:vcs|receivepack|uploadpack|proxy|mirror)|ssh\..*|protocol\..*)$/is;

/** Names of repository-level settings that make a push unsafe. Empty when none is set. */
export async function unsafePushConfig(git: Git): Promise<string[]> {
  const out = new Set<string>();
  for (const scope of ["--local", "--worktree"]) {
    const r = await git.try(["config", scope, "--includes", "--list", "--name-only", "-z"]);
    if (r.code !== 0) {
      if (scope === "--local") throw new GitError(`cannot read the git configuration: ${failureText(r, git.ctx.env)}`);
      continue;
    }
    for (const n of r.stdout.split("\0")) if (n && PUSH_UNSAFE.test(n)) out.add(n);
  }
  return [...out].sort();
}

/** Repository-relative paths that differ from HEAD or are untracked. */
export async function changedPaths(git: Git): Promise<string[]> {
  const text = await git.out(["status", "--porcelain=v1", "-z", "--no-renames", "--untracked-files=all", "--ignore-submodules=all"]);
  return text.split("\0").filter((l) => l.length > 3).map((l) => l.slice(3)).sort();
}
