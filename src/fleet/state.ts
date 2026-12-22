// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// git for the fleet: hardened clones, and the private state repository that
// holds the ledgers, RISKS.md and digests waiting to be posted. The state
// moves only by fast-forward, so of two runs that start from the same state
// one push wins and the other run knows that it lost.

import { existsSync, lstatSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { which } from "../external/which.js";
import { failureText, pickEnv, run } from "../fix/exec.js";
import { Git, type GitContext } from "../fix/git.js";
import { canonicalJsonLine } from "../harness/util.js";
import { assertNoSymlinkBelow, writeFileNoFollow } from "../safefs.js";
import { CONFIG_FILE, FleetError, isSlug, parseFleetConfig, slugKey, type FleetConfig } from "./config.js";
import { readLedger, type RepoLedger } from "./ledger.js";
import type { Digest } from "./report.js";

export const RISKS_FILE = "RISKS.md";
export const DIGEST_FILE = "digest.json";
const DIGEST_SCHEMA = "blackfortress.fleet-digest.v1" as const;
const CLONE_TIMEOUT_MS = 10 * 60_000;
const PUSH_TIMEOUT_MS = 5 * 60_000;
/** For a server with a certificate of a private authority. */
const TLS_ENV = ["GIT_SSL_CAINFO", "GIT_SSL_CAPATH", "GIT_PROXY_SSL_CAINFO"];

/** Files are checked out byte for byte: attributes in a repository must not turn code into something scanners skip as binary. */
const RAW_CHECKOUT = "* -text -eol -ident -filter !working-tree-encoding\n";

export interface Remote {
  /** "https://github.com", without a slash at the end. */
  base: string;
  token: string;
}

/**
 * Clones without letting the repository, or the server, choose what runs: an
 * empty template and hooks directory, no submodules, no redirects, no other
 * protocol than the one asked for, and the token only in the environment of
 * git and only for this host.
 */
export class Cloner {
  readonly git: string;

  constructor(
    private readonly ctx: Omit<GitContext, "git">,
    private readonly remote: Remote,
  ) {
    const found = which("git", pickEnv(ctx.env, [], ctx.untrusted));
    if (!found) throw new FleetError("git was not found on PATH");
    this.git = found;
  }

  private entries(): [string, string][] {
    const { base, token } = this.remote;
    const header = `http.${base}/.extraheader`;
    return [
      ["protocol.allow", "never"],
      [`protocol.${new URL(base).protocol.slice(0, -1)}.allow`, "always"],
      ["http.followRedirects", "false"],
      ["credential.helper", ""],
      ["core.autocrlf", "false"],
      ["push.negotiate", "false"],
      [header, ""],
      [header, `AUTHORIZATION: basic ${Buffer.from(`x-access-token:${token}`).toString("base64")}`],
    ];
  }

  env(git: Git): NodeJS.ProcessEnv {
    return git.env(TLS_ENV, this.entries());
  }

  /** A fresh shallow clone of the default branch in `dir`, which must not exist. */
  async clone(slug: string, parent: string, dir: string): Promise<{ git: Git; commit: string; branch: string }> {
    if (!isSlug(slug)) throw new FleetError("not an OWNER/NAME");
    const ctx: GitContext = { ...this.ctx, git: this.git };
    const outer = await Git.open(ctx, parent);
    const args = ["clone", "--quiet", "--depth=1", "--single-branch", "--no-tags", "--no-checkout", "--no-recurse-submodules", `--template=${ctx.emptyDir}`, "--", `${this.remote.base}/${slug}.git`, dir];
    const r = await outer.try(args, { env: this.env(outer), timeoutMs: CLONE_TIMEOUT_MS });
    if (r.code !== 0) throw new Error(`git clone failed: ${failureText(r, ctx.env)}`);
    const git = await Git.open(ctx, dir);
    const head = await git.try(["rev-parse", "--verify", "--quiet", "HEAD^{commit}"]);
    if (head.code !== 0) throw new Error("the default branch has no commits");
    mkdirSync(join(dir, ".git", "info"), { recursive: true });
    writeFileSync(join(dir, ".git", "info", "attributes"), RAW_CHECKOUT);
    await git.out(["reset", "--quiet", "--hard", "HEAD"], { env: git.env([], [["core.autocrlf", "false"]]), timeoutMs: CLONE_TIMEOUT_MS });
    return { git, commit: head.stdout.trim(), branch: (await git.out(["symbolic-ref", "--short", "HEAD"])).trim() };
  }
}

export interface PendingDigest extends Digest {
  /** When a run took on posting it. Until some time after that, other runs leave it alone. */
  claimedAt: string;
}

interface DigestFile {
  schema: typeof DIGEST_SCHEMA;
  /** Stored, and not known to be posted. */
  pending: PendingDigest[];
  /** Unlisted repositories a digest has named. */
  unlisted: string[];
  /** Runs in a row that could not read the ledger of a repository, by slugKey. The count cannot be in the ledger itself. */
  damaged: Record<string, number>;
}

/** Another run stored its result first. */
export class LostRaceError extends Error {}

export class StateRepo {
  private constructor(
    private readonly cloner: Cloner,
    private readonly git: Git,
    private readonly dir: string,
    private readonly branch: string,
    /** The commit on the remote this run knows of. */
    private tip: string,
    readonly config: FleetConfig,
    readonly digests: DigestFile,
  ) {}

  static async open(cloner: Cloner, slug: string, parent: string): Promise<StateRepo> {
    const dir = join(parent, "state");
    const c = await cloner.clone(slug, parent, dir);
    const text = readPlain(dir, CONFIG_FILE);
    if (text === null) throw new FleetError(`${slug} has no ${CONFIG_FILE} on ${JSON.stringify(c.branch)}`);
    return new StateRepo(cloner, c.git, dir, c.branch, c.commit, parseFleetConfig(text), readDigests(dir));
  }

  get base(): string {
    return this.tip;
  }

  private file(slug: string): string {
    return `repos/${slugKey(slug)}.json`;
  }

  /** The stored ledger, or null for a repository without one. Throws when it cannot be read: starting over would announce everything again. */
  ledger(slug: string): RepoLedger | null {
    const text = readPlain(this.dir, this.file(slug));
    if (text === null) return null;
    let l: RepoLedger | null = null;
    try {
      l = readLedger(JSON.parse(text));
    } catch {
      // reported below
    }
    if (l === null || slugKey(l.repo) !== slugKey(slug)) throw new Error(`${this.file(slug)} in the state repository is damaged; restore it from history or delete it to start over`);
    return l;
  }

  writeLedger(l: RepoLedger): void {
    this.write(this.file(l.repo), canonicalJsonLine(l));
  }

  writeRisks(text: string): void {
    this.write(RISKS_FILE, text);
  }

  private write(rel: string, text: string): void {
    writeFileNoFollow(join(this.dir, rel), text, { root: this.dir });
  }

  /** Commits everything and pushes it as a fast-forward. Throws LostRaceError when somebody else pushed first. */
  async store(message: string): Promise<void> {
    this.write(DIGEST_FILE, canonicalJsonLine(this.digests));
    // --force: a .gitignore, here or of the user, must not keep part of the state out.
    await this.git.out(["add", "--all", "--force"]);
    if ((await this.git.out(["status", "--porcelain"])) === "") return;
    await this.git.out(["commit", "--quiet", "--no-verify", "--file=-"], { input: message + "\n" });
    const commit = (await this.git.out(["rev-parse", "HEAD"])).trim();
    const env = this.cloner.env(this.git);
    const ref = `refs/heads/${this.branch}`;
    const r = await this.git.try(["push", "--no-verify", "--porcelain", "origin", `${commit}:${ref}`], { env, timeoutMs: PUSH_TIMEOUT_MS });
    if (r.code !== 0) {
      const now = await this.git.try(["ls-remote", "--refs", "origin", ref], { env });
      const tip = /^([0-9a-f]{40,64})\t/.exec(now.stdout)?.[1];
      // The answer to a push can get lost after the push went through.
      if (tip !== commit) {
        if (now.code === 0 && tip !== undefined && tip !== this.tip) throw new LostRaceError("another run, or a person, changed the state repository in the meantime");
        throw new Error(`cannot push to the state repository: ${failureText(r, this.git.ctx.env)}`);
      }
    }
    this.tip = commit;
  }
}

/** A regular file of the state repository, or null when there is none. */
function readPlain(dir: string, rel: string): string | null {
  const p = join(dir, rel);
  assertNoSymlinkBelow(dir, p);
  if (!existsSync(p)) return null;
  if (!lstatSync(p).isFile()) throw new FleetError(`${rel} in the state repository is not a file`);
  return readFileSync(p, "utf8");
}

function readDigests(dir: string): DigestFile {
  const text = readPlain(dir, DIGEST_FILE);
  if (text === null) return { schema: DIGEST_SCHEMA, pending: [], unlisted: [], damaged: {} };
  try {
    const v = JSON.parse(text) as Partial<DigestFile>;
    const pending = v.pending ?? [];
    const unlisted = v.unlisted ?? [];
    const damaged = v.damaged ?? {};
    if (v.schema === DIGEST_SCHEMA && Array.isArray(pending) && pending.every((d) => /^[0-9a-f]{16}$/.test(d?.id) && typeof d.body === "string" && typeof d.claimedAt === "string") && Array.isArray(unlisted) && unlisted.every(isSlug) && typeof damaged === "object" && !Array.isArray(damaged) && Object.values(damaged).every((n) => Number.isSafeInteger(n))) return { schema: DIGEST_SCHEMA, pending, unlisted, damaged };
  } catch {
    // reported below
  }
  throw new FleetError(`${DIGEST_FILE} in the state repository is damaged; restore it from history or delete it`);
}
