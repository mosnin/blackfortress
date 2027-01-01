// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Runs npm and pnpm to update a lockfile. They run without lifecycle scripts,
// without the repository's pnpmfile, only to resolve (nothing is installed),
// and always as the binary the operator has: a version pinned by the
// repository is reported, never downloaded.

import { existsSync, lstatSync, mkdirSync, realpathSync, renameSync } from "node:fs";
import { isAbsolute, join, relative, sep } from "node:path";
import { which } from "../external/which.js";
import { posixJoin, withGitConfig } from "../harness/util.js";
import { defaultCacheDir, isInside, prepareCacheDir } from "../safefs.js";
import { extraEnvNames, failureText, pickEnv, run, type RunResult } from "./exec.js";
import type { LockModel } from "./lock.js";
import { ProjectFiles, WORKSPACE_YAML } from "./manifests.js";
import { npmrcProblems, outsidePatterns, pnpmFieldProblems, workspaceProblems, type VisibleEnv } from "./settings.js";
import type { NodeManager } from "./types.js";

const RESOLVE_TIMEOUT_MS = 5 * 60_000;
const INSTALL_TIMEOUT_MS = 15 * 60_000;

/** Environment variables an operator can point at a specific npm or pnpm executable. */
export const TOOL_ENV: Record<NodeManager, string> = { npm: "BF_NPM_PATH", pnpm: "BF_PNPM_PATH" };

/** pnpm majors that write each lockfile format without converting it. */
const PNPM_FOR_LOCK: Record<string, number[]> = { "6": [8], "9": [9, 10, 11] };

export interface Tool {
  manager: NodeManager;
  path: string;
  version: string;
  major: number;
  minor: number;
}

export interface PmContext {
  env: NodeJS.ProcessEnv;
  untrusted: readonly string[];
  offline: boolean;
  /** Absolute path of the git executable, for git dependencies. */
  git: string;
  /** This run's temporary directory. Its parent directories are never searched for a git repository. */
  scratch: string;
  signal?: AbortSignal;
  log: (m: string) => void;
}

function toolEnv(ctx: PmContext): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {
    ...pickEnv(ctx.env, ["NPM_CONFIG_USERCONFIG", "npm_config_userconfig", ...extraEnvNames(ctx.env)], ctx.untrusted),
    // A corepack shim must not fetch the version the repository asks for.
    COREPACK_ENABLE_PROJECT_SPEC: "0",
    COREPACK_ENABLE_STRICT: "0",
    COREPACK_ENABLE_NETWORK: "0",
    COREPACK_ENABLE_AUTO_PIN: "0",
    COREPACK_ENABLE_DOWNLOAD_PROMPT: "0",
    npm_config_ignore_scripts: "true",
    npm_config_manage_package_manager_versions: "false",
    npm_config_update_notifier: "false",
    NO_UPDATE_NOTIFIER: "1",
    NO_COLOR: "1",
    // git dependencies: no prompts, no transports that run a command.
    GIT_TERMINAL_PROMPT: "0",
    GIT_ALLOW_PROTOCOL: "https:ssh",
    // git started by the package manager must not find a repository around or
    // in the project: its configuration could name a program (core.sshCommand).
    // PackageManager moves .git away; a directory made to look like a bare
    // repository is refused by safe.bareRepository.
    GIT_CEILING_DIRECTORIES: ctx.scratch,
  };
  return withGitConfig(env, [["safe.bareRepository", "explicit"], ["core.hooksPath", join(ctx.scratch, "no-hooks")], ["core.fsmonitor", "false"], ["protocol.ext.allow", "never"]]);
}

/** What a "${NAME}" in the project's settings could be expanded to. */
export function visibleEnv(ctx: PmContext): VisibleEnv {
  return { names: Object.keys(toolEnv(ctx)), passed: extraEnvNames(ctx.env) };
}

/** The exact version of `manager` that packageManager in dir/package.json names, if any. */
export function pinnedVersion(dir: string, tree: string, manager: NodeManager): string | undefined {
  try {
    const rel = relative(tree, join(dir, "package.json")).split(sep).join("/");
    const v = new ProjectFiles(tree, ".").json(rel)?.["packageManager"];
    return typeof v === "string" ? new RegExp(`^${manager}@(\\d+\\.\\d+\\.\\d+)(?:\\+|$)`).exec(v)?.[1] : undefined;
  } catch {
    return undefined;
  }
}

/** Where pnpm keeps the versions it downloaded for projects that pin one. Only looked at, never filled. */
function pnpmOwnCopy(version: string, env: NodeJS.ProcessEnv): string | undefined {
  const home = env["HOME"] ?? env["USERPROFILE"];
  const dirs = [env["PNPM_HOME"], env["XDG_DATA_HOME"] && join(env["XDG_DATA_HOME"], "pnpm"), home && join(home, ".local", "share", "pnpm"), home && join(home, "Library", "pnpm"), env["LOCALAPPDATA"] && join(env["LOCALAPPDATA"], "pnpm")];
  for (const d of dirs) {
    if (!d || !isAbsolute(d)) continue;
    const bin = join(d, ".tools", "pnpm", version, "bin", process.platform === "win32" ? "pnpm.cmd" : "pnpm");
    if (existsSync(bin)) return bin;
  }
  return undefined;
}

/**
 * Finds npm or pnpm outside the repository and reads its version. When the
 * project pins a pnpm version that the operator's pnpm downloaded earlier,
 * that copy is used, so the lockfile keeps the form the project's pnpm gives it.
 */
export async function findTool(manager: NodeManager, ctx: PmContext, neutralCwd: string, pinned?: string): Promise<Tool | string> {
  const env = toolEnv(ctx);
  const given = ctx.env[TOOL_ENV[manager]];
  if (given !== undefined && given !== "" && !isAbsolute(given)) return `${TOOL_ENV[manager]} must be an absolute path`;
  if (!given && manager === "pnpm" && pinned !== undefined) {
    const own = pnpmOwnCopy(pinned, ctx.env);
    const tool = own !== undefined && !ctx.untrusted.some((d) => isInside(d, realpathSync(own))) ? await probe(manager, own, ctx, env, neutralCwd) : undefined;
    if (typeof tool === "object" && tool.version === pinned) return tool;
  }
  const path = given ? given : which(manager, env);
  if (path === undefined) return `${manager} is not installed (or only found inside the repository)`;
  return probe(manager, path, ctx, env, neutralCwd);
}

async function probe(manager: NodeManager, path: string, ctx: PmContext, env: NodeJS.ProcessEnv, neutralCwd: string): Promise<Tool | string> {
  const r = await run(path, ["--version"], { cwd: neutralCwd, env, timeoutMs: 60_000, ...(ctx.signal ? { signal: ctx.signal } : {}) });
  const m = /^(\d+)\.(\d+)\.\d+\S*$/m.exec(r.stdout.trim());
  if (r.code !== 0 || !m) return `${manager} at ${path} did not report a version (${failureText(r, ctx.env, 120)})`;
  return { manager, path, version: m[0], major: Number(m[1]), minor: Number(m[2]) };
}

/** Why this project cannot be handled, or undefined; and remarks that belong in the report. */
export function projectObstacle(files: ProjectFiles, lock: LockModel, tool: Tool, env: VisibleEnv): { reason?: string; notes: string[] } {
  const notes: string[] = [];
  const manager = tool.manager;
  const pj = files.json(files.path("package.json"));
  if (pj === null) return { reason: `there is no ${files.path("package.json")} next to the lockfile`, notes };
  const pinned = pj["packageManager"];
  if (typeof pinned === "string") {
    const m = /^([a-z]+)@(\d+(?:\.[0-9A-Za-z.-]+)?)/.exec(pinned);
    if (m && m[1] !== manager) return { reason: `package.json names ${m[1]} as its package manager, not ${manager}`, notes };
    if (m && m[2] !== tool.version) notes.push(`package.json pins ${manager} ${m[2]}; the installed ${manager} ${tool.version} was used and nothing was downloaded. Set ${TOOL_ENV[manager]} to use another one.`);
  }
  // npm reads the .npmrc next to the lockfile, pnpm also those of workspace packages.
  const rcDirs = manager === "npm" ? ["."] : [".", ...lock.importers.keys()];
  const settings: string[] = [];
  for (const dir of new Set(rcDirs)) {
    const rel = files.path(posixJoin(dir, ".npmrc"));
    const text = files.read(rel);
    if (text !== null) settings.push(...npmrcProblems(rel, text, env));
  }
  if (outsidePatterns(pj["workspaces"]).length > 0) settings.push(`${files.path("package.json")} has workspaces outside its own directory`);
  if (manager === "npm") {
    if (settings.length > 0) return { reason: settings.join("; "), notes };
    if (lock.lockfileVersion !== "2" && lock.lockfileVersion !== "3") return { reason: `npm lockfile version ${lock.lockfileVersion} is not supported (2 and 3 are)`, notes };
    return { notes };
  }
  const yamlText = files.read(files.path(WORKSPACE_YAML));
  if (yamlText !== null) {
    settings.push(...workspaceProblems(files.path(WORKSPACE_YAML), yamlText, env));
    if (settings.length === 0 && outsidePatterns(files.workspaceYaml()?.["packages"]).length > 0) settings.push(`${files.path(WORKSPACE_YAML)} has packages outside its own directory`);
  }
  settings.push(...pnpmFieldProblems(files.path("package.json"), pj["pnpm"], env));
  if (settings.length > 0) return { reason: settings.join("; "), notes };
  if (lock.pnpmfileChecksum) return { reason: "the lockfile was made with a pnpmfile, which is repository code; without running it the lockfile would come out wrong", notes };
  const major = lock.lockfileVersion.split(".")[0]!;
  const wanted = PNPM_FOR_LOCK[major];
  if (!wanted) return { reason: `pnpm lockfile version ${lock.lockfileVersion} is not supported (6 and 9 are)`, notes };
  if (!wanted.includes(tool.major)) return { reason: `the lockfile is version ${lock.lockfileVersion}, which pnpm ${tool.version} would rewrite completely; set ${TOOL_ENV.pnpm} to a pnpm ${wanted.join(", ")} executable`, notes };
  return { notes };
}

/**
 * Files a package manager reads or writes next to a manifest, whether or not
 * it is the project's own. npm prefers npm-shrinkwrap.json, updates yarn.lock,
 * and writes through a symlink at any of these names.
 */
const PM_FILE = /[.-]lock|shrinkwrap|npm|yarn|^bun|^node_modules$|^\.?package|^\.modules|\.log$/i;

/** Why the package manager must not be started in these directories (relative to the work tree), or null. */
export function unsafePaths(files: ProjectFiles, dirs: Iterable<string>): string | null {
  for (const dir of new Set(dirs)) {
    for (const e of files.list(dir)) {
      if (!PM_FILE.test(e.name)) continue;
      const rel = posixJoin(dir, e.name);
      if (e.name.toLowerCase() === "node_modules") return `${rel} is committed; the package manager would write into it`;
      if (e.isDirectory()) continue;
      if (!e.isFile() || lstatSync(join(files.root, rel)).nlink > 1) return `${rel} is a link or not a plain file, and the package manager could write through it`;
    }
  }
  return null;
}

export class PackageManager {
  private readonly cache: string;

  constructor(
    readonly tool: Tool,
    private readonly ctx: PmContext,
    /** Absolute directory of the lockfile. */
    private readonly cwd: string,
    /** Root of the work tree. Its .git is out of the way while the package manager runs. */
    private readonly tree: string,
    private readonly workspaceYaml: boolean,
    private readonly workspace: boolean,
  ) {
    // The operator's cache, never one the repository's configuration picks.
    const shared = defaultCacheDir(ctx.env);
    this.cache = prepareCacheDir(shared) ? join(realpathSync(shared), "pm") : join(ctx.scratch, "pm");
    mkdirSync(this.cache, { recursive: true, mode: 0o700 });
  }

  private async exec(args: readonly string[], timeoutMs: number): Promise<RunResult> {
    this.ctx.log(`fix: ${this.tool.manager} ${args[0]}`);
    const dotGit = join(this.tree, ".git");
    const aside = `${this.tree}.git-aside`;
    renameSync(dotGit, aside);
    try {
      return await run(this.tool.path, args, { cwd: this.cwd, env: toolEnv(this.ctx), timeoutMs, ...(this.ctx.signal ? { signal: this.ctx.signal } : {}) });
    } finally {
      renameSync(aside, dotGit);
    }
  }

  private npm(...args: string[]): string[] {
    return [...args, "--ignore-scripts", "--no-audit", "--no-fund", "--strict-ssl=true", `--prefix=${this.cwd}`, `--cache=${join(this.cache, "npm")}`, `--git=${this.ctx.git}`, `--logs-dir=${join(this.ctx.scratch, "npm-logs")}`, "--logs-max=0", ...(this.ctx.offline ? ["--offline"] : [])];
  }

  private pnpm(...args: string[]): string[] {
    return [
      ...args,
      "--ignore-scripts",
      "--ignore-pnpmfile",
      ...(this.workspaceYaml ? [] : ["--ignore-workspace"]),
      `--lockfile-dir=${this.cwd}`,
      `--store-dir=${join(this.cache, "pnpm-store")}`,
      `--config.cache-dir=${join(this.cache, "pnpm-cache")}`,
      `--config.state-dir=${join(this.cache, "pnpm-state")}`,
      "--config.strict-ssl=true",
      "--config.manage-package-manager-versions=false",
      "--config.package-manager-strict=false",
      "--config.package-manager-strict-version=false",
      ...(this.ctx.offline ? ["--offline"] : []),
    ];
  }

  private result(r: RunResult, what: string): string | null {
    return r.code === 0 ? null : `${what} failed, ${failureText(r, this.ctx.env)}`;
  }

  /** Brings the lockfile in line with the manifests. Returns an error text or null. */
  async lock(): Promise<string | null> {
    const args = this.tool.manager === "npm" ? this.npm("install", "--package-lock-only") : this.pnpm("install", "--lockfile-only", "--no-frozen-lockfile");
    return this.result(await this.exec(args, RESOLVE_TIMEOUT_MS), `${this.tool.manager} install (lockfile only)`);
  }

  /** pnpm: moves every copy of a package to the newest version its ranges allow, without editing a manifest. */
  async refresh(name: string): Promise<string | null> {
    const args = this.pnpm("update", ...(this.workspace ? ["-r"] : []), "--depth", "Infinity", "--no-save", "--lockfile-only");
    return this.result(await this.exec([...args, name], RESOLVE_TIMEOUT_MS), "pnpm update (lockfile only)");
  }

  /** Proves that a clean, frozen install would accept the lockfile. Installs nothing. */
  async checkFrozen(): Promise<string | null> {
    const args = this.tool.manager === "npm" ? this.npm("ci", "--dry-run") : this.pnpm("install", "--frozen-lockfile", "--lockfile-only");
    return this.result(await this.exec(args, RESOLVE_TIMEOUT_MS), "the frozen lockfile check");
  }

  /** A real install from the frozen lockfile, still without lifecycle scripts. Only before verify commands. */
  async install(): Promise<string | null> {
    const args = this.tool.manager === "npm" ? this.npm("ci") : this.pnpm("install", "--frozen-lockfile");
    return this.result(await this.exec(args, INSTALL_TIMEOUT_MS), `${this.tool.manager} install`);
  }
}
