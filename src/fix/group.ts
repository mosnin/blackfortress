// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// `bf fix --group lockfile`: one branch per lockfile with every update that
// holds up. All updates stack in one work tree. They are first tried
// together, because the package manager takes about as long for ten packages
// as for one. When that fails, the packages the failure names are taken out,
// or the list is cut in half, down to single packages. A package that fails
// alone leaves no trace in the tree. Each step is checked against the last
// accepted tree and against the base; the finished tree is then verified in
// full against the original pinned baseline.

import { join, relative, sep } from "node:path";
import { compareScans } from "../baseline.js";
import { judgeGone } from "../harness/gone.js";
import { BELOW_THRESHOLD, describeFinding, verifyFix } from "../harness/verify.js";
import { sha256 } from "../hash.js";
import { severityAtLeast, SEVERITY_ORDER, type ScanResult } from "../model.js";
import { applyTarget, type Aim } from "./apply.js";
import { commitMessage, pullRequestBody, pullRequestTitle } from "./body.js";
import { FixAbortedError, scrub } from "./exec.js";
import { changedPaths, GitError, type Git } from "./git.js";
import { GithubError, type Pull, type Stop } from "./github.js";
import { EditError } from "./jsonedit.js";
import { movedTo, type LockModel } from "./lock.js";
import { ManifestError } from "./manifests.js";
import { checkTree, commitTree, dependencyScan, findEarlier, inPrefix, installAll, installedMalware, installedVersions, managerOf, MOVED_DOWN, NO_COMMANDS, openProject, refused, remainingVersions, staleLocks, stopped, takeBranch, unreachable, takeEarlier, versionProblems, type AddTree, type Checked, type Project, type Run } from "./project.js";
import { advisoryRefs, askedFor, compareGroups, lockBranch, maxSeverity, movesOf, selectGroups, type Group, type LockBranch, type Target } from "./select.js";
import { cleared, type FixGroupResult, type FixMember, type FixStatus, type ManifestEdit } from "./types.js";

/** After this many failed attempts at several packages together, each one goes alone. */
const MAX_JOINT_FAILURES = 4;
/** Commits between base and result never leave this machine and are on no branch. */
const STEP_IDENTITY = ["AUTHOR", "COMMITTER"].flatMap((who) => [[`GIT_${who}_NAME`, "blackfortress"], [`GIT_${who}_EMAIL`, "blackfortress@localhost"]] as const);

export const NEW_FINDING = /^new (?:finding|vulnerable version): /;

interface Unit {
  pkg: string;
  target: Target;
}

/** The last accepted tree and what a scan of it says. */
interface State {
  commit: string;
  scan: ScanResult;
}

interface Attempt {
  ok: boolean;
  status: "skipped" | "rejected";
  reasons: string[];
  /** Packages the failure is about; empty when that is not known. */
  culprits: string[];
  notes: string[];
  edits: ManifestEdit[];
}

/** Whether the smallest step failed in a way another aim can avoid, and which. */
export function nextAim(pkg: string, a: { reasons: readonly string[]; edits: readonly ManifestEdit[] }): Aim | null {
  if (a.reasons.length === 0) return null;
  // An exact pin at the smallest fixed version can make the package manager
  // move a higher copy, unaffected already, down to it. Pinning that copy avoids it.
  if (a.reasons.every((r) => r.includes(MOVED_DOWN(pkg)))) return "installed";
  // Old releases often pin old dependencies; the newest on the line may not.
  if (a.reasons.every((r) => NEW_FINDING.test(r)) && a.edits.some((e) => !e.at.includes("overrides > "))) return "newest";
  return null;
}

interface Copies {
  pkg: string;
  versions: Iterable<string>;
}

/** For each package, which of the others its installed copies bring in, directly or not. */
export function bringsIn(from: readonly Copies[], others: readonly Copies[], lock: LockModel): Map<string, string[]> {
  const next = new Map<string, Set<string>>();
  for (const e of lock.edges) next.set(e.from, (next.get(e.from) ?? new Set()).add(`${e.name}@${e.version}`));
  const nodes = (c: Copies): string[] => [...c.versions].map((v) => `${c.pkg}@${v}`);
  return new Map(
    from.map((c) => {
      const seen = new Set(nodes(c));
      for (const n of seen) for (const m of next.get(n) ?? []) seen.add(m);
      return [c.pkg, others.filter((o) => o.pkg !== c.pkg && nodes(o).some((n) => seen.has(n))).map((o) => o.pkg)];
    }),
  );
}

const copies = (u: Unit): Copies => ({ pkg: u.pkg, versions: u.target.versions.keys() });

/**
 * Packages whose affected copies bring in affected copies of others come
 * first: updating them can make the others disappear.
 */
export function parentsFirst(units: readonly Unit[], lock: LockModel): string[] {
  const all = units.map((u) => ({ pkg: u.pkg, versions: [...u.target.versions.keys()] }));
  const reach = bringsIn(all, all, lock);
  return all.map((c) => c.pkg).sort((a, b) => reach.get(b)!.length - reach.get(a)!.length);
}

/** One value edited several times is one edit, from the base to the final text. */
export function mergeEdits(steps: readonly (readonly ManifestEdit[])[]): ManifestEdit[] {
  const out = new Map<string, ManifestEdit>();
  for (const e of steps.flat()) {
    const key = `${e.file}\0${e.at}`;
    const prev = out.get(key);
    if (prev) prev.to = e.to;
    else out.set(key, { ...e });
  }
  return [...out.values()].filter((e) => e.from !== e.to);
}

export interface LockfileGroup {
  /** Relative to the scan root. */
  manifest: string;
  /** What was selected in this lockfile, including what cannot be updated. */
  groups: Group[];
  /** What --max left out. */
  leftOut: Group[];
}

/** Members of the result for what --max left out, so that nothing presents the lockfile as clean. */
export function leftOutMembers(g: LockfileGroup): { notAttempted?: FixMember[] } {
  return g.leftOut.length === 0 ? {} : { notAttempted: sortMembers(g.leftOut.map((x) => memberOf(x, "skipped", ["left out by --max"])), g.leftOut) };
}

export const nothingToUpdate = (g: LockfileGroup): string => (g.leftOut.length === 0 ? "no selected package in this lockfile can be updated" : `no package in this lockfile that --max leaves in can be updated; ${g.leftOut.length} more ${g.leftOut.length === 1 ? "was" : "were"} left out`);

export function memberOf(g: Pick<Group, "package" | "findings">, status: FixStatus, reasons: string[], more: Partial<FixMember> = {}): FixMember {
  return { package: g.package, status, reasons, notes: [], severity: maxSeverity(g.findings), advisories: advisoryRefs(g.findings), moves: movesOf(g.findings), ...more };
}

/** Records what became of each affected copy, as far as the lockfiles tell. */
export function withMoves<T extends Pick<FixMember, "package" | "moves">>(r: T, before: LockModel, after: (manifest: string) => LockModel | undefined): T {
  const moves = r.moves.map((m) => {
    const now = after(m.manifest);
    const to = now === undefined ? undefined : movedTo(before, now, r.package, m.from);
    return to === undefined ? m : { ...m, to };
  });
  return { ...r, moves };
}

/** Members in the order of their groups, which is the order to work in. */
export function sortMembers(ms: FixMember[], groups: readonly Group[]): FixMember[] {
  const at = new Map<string, number>();
  for (const [i, g] of [...groups].sort(compareGroups).entries()) if (!at.has(g.package)) at.set(g.package, i);
  const rank = (m: FixMember): number => at.get(m.package) ?? groups.length;
  return ms.sort((a, b) => rank(a) - rank(b) || SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity] || a.status.localeCompare(b.status));
}

/** `result` is the empty result for the group; it lists everything selected. */
export async function fixLockfile(run: Run, g: LockfileGroup, result: FixGroupResult, addTree: AddTree, cleaner: Git): Promise<FixGroupResult> {
  const lockPath = inPrefix(run.prefix, g.manifest);
  const branch = lockBranch(lockPath, g.groups, run.opts, run.base);
  const clean = (texts: readonly string[]): string[] => texts.map((t) => scrub(t, run.env));
  const untouched = (reason?: string, status: FixStatus = "skipped"): FixMember[] => sortMembers(g.groups.map((x) => memberOf(x, x.skip === undefined ? status : "skipped", clean([x.skip ?? reason ?? "not attempted"]), x.code ? { reasonCode: x.code } : {})), g.groups);
  const nothing = (r: FixGroupResult): FixGroupResult => ({ ...r, members: untouched(r.reasons.join("; ")) });

  const first = g.groups.find((x) => x.skip === undefined);
  if (first === undefined) return { ...result, status: "skipped", reasons: [nothingToUpdate(g)], ...(g.groups.every((x) => x.code === "malicious") ? { reasonCode: "malicious" as const } : {}), members: untouched() };

  const asked = askedFor(run.opts);
  let tree: string | undefined;
  try {
    if (run.publisher) {
      const survey = await run.publisher.survey(branch, run.base, asked);
      if (!Array.isArray(survey)) return nothing(stopped(result, survey));
    }
    const earlier = await findEarlier(run, branch.name);
    if (earlier !== null && "code" in earlier) return nothing(refused(result, earlier));

    const added = await addTree(run.base);
    tree = added.dir;
    const notes: string[] = [];
    const project = openProject(run, tree, first.targets[0]!, notes);
    if (typeof project === "string") return nothing({ ...result, status: "skipped", reasons: [project], notes });
    const stack = new Stack(run, g, added.git, tree, project);
    await stack.solve();

    const { state } = stack;
    if (state.commit === run.base) {
      const members = stack.members(state.scan);
      const reasons = ["no update of this lockfile held up; the reasons are listed per package"];
      return { ...result, status: members.some((m) => m.status === "rejected") ? "rejected" : "skipped", reasons, notes, members };
    }

    // From here on it is one change from the base to the finished tree.
    const git = added.git;
    let treeId = (await git.out(["rev-parse", "--verify", `${state.commit}^{tree}`])).trim();
    const edits = mergeEdits(stack.edits);
    const old = await takeEarlier(run, git, project, join(tree, run.prefix), treeId, earlier, edits);
    const scan = old?.scan ?? state.scan;
    if (old) treeId = old.treeId;
    const report = await checkTree(git, run.base, treeId, stack.accepted(), run.opts.allowMajor === true);
    result.filesChanged = report.filesChanged;
    result.lockfileAdded = report.added;
    result.lockfileRemoved = report.removed;
    result.edits = edits;
    result.notes.push(...new Set([...notes, ...stack.notes, ...report.notes]));

    const digest = (): string => sha256(report.filesChanged.map((f) => sha256(project.files.read(f) ?? "")).join("\n"));
    const sealed = digest();
    let members = stack.members(scan);
    const gone = members.filter(cleared).flatMap((m) => m.advisories.map((a) => a.fingerprint));
    const malware = installedMalware(scan);
    const v = await verifyFix({
      root: join(tree, run.prefix),
      evidenceRoot: run.root,
      baseline: run.baselinePath,
      baselineSha256: run.baseline.resultSha256,
      targets: gone,
      baseRef: run.base,
      failOn: run.baseline.failOn,
      runCommands: run.opts.runCommands === true && malware === null,
      beforeCommands: () => installAll([project], new Map([[project, managerOf(run, project, added.dir)]])),
      now: run.now,
      log: run.log,
      ...(run.opts.scanOptions ? { scanOptions: run.opts.scanOptions } : {}),
      ...(run.opts.scanHooks ? { scanHooks: run.opts.scanHooks } : {}),
    });
    result.testsRun = v.commands.length > 0 && v.commands.every((c) => c.exitCode === 0 && !c.timedOut) && v.verdict === "verified";
    result.verification = { verdict: v.verdict, reasons: v.reasons, notes: v.notes, evidencePath: relative(run.root, v.evidencePath).split(sep).join("/"), evidenceSha256: v.evidenceSha256 };
    result.notes.push(...v.notes.filter((n) => n.startsWith(BELOW_THRESHOLD)));
    if (run.opts.runCommands && malware !== null) result.notes.push(NO_COMMANDS(malware));
    if (!result.testsRun) result.notes.push(run.opts.runCommands ? "No verify command passed in this run, so behaviour was not checked." : "Tests were not run, so behaviour was not checked (pass --run-commands to run the policy's verify.commands).");
    result.notes = clean(result.notes);

    const failed = [...report.problems.map((p) => p.text), ...(v.verdict === "rejected" ? v.reasons : []), ...(digest() === sealed ? [] : ["the verify commands changed the files being verified"])];
    const drop = (status: "rejected" | "skipped", why: string): FixMember[] => members.map((m) => (cleared(m) ? { ...m, status, reasons: [why] } : m));
    if (failed.length > 0) {
      return { ...result, status: "rejected", reasons: clean([...failed, "nothing of this group was kept; without --group each package is tried on its own"]), members: drop("rejected", "the packages passed one by one, but the finished tree did not; see the reasons of the group") };
    }

    members = stack.members(v.after);
    if (v.verdict === "hold") members = members.map((m) => (cleared(m) ? { ...m, status: "proposed-unverified", reasons: ["the final verification was incomplete; see the reasons of the group"] } : m));
    result.members = members;
    const done = members.filter((m) => cleared(m) || m.status === "proposed-unverified");
    result.severity = done.reduce((a, m) => (SEVERITY_ORDER[m.severity] > SEVERITY_ORDER[a] ? m.severity : a), done[0]!.severity);
    result.advisories = done.flatMap((m) => m.advisories);
    result.moves = done.flatMap((m) => m.moves);

    const made = await commitTree(run, git, { branch: branch.name, treeId, message: commitMessage(result), earlier }, result);
    const taken = await takeBranch(run, { branch: branch.name, commit: made.commit, same: made.same, earlier, replaced: old !== null }, result);
    if (taken !== null) return { ...result, status: taken.status, reasons: [taken.reason], reasonCode: taken.code, members: drop(taken.status, taken.reason) };
    if (v.verdict !== "verified") return { ...result, status: "proposed-unverified", reasons: clean(v.reasons) };

    const ok: FixGroupResult = { ...result, status: members.some((m) => m.status === "fixed") ? "fixed" : "no-longer-reported", reasons: [] };
    if (run.publisher) await openPullRequest(run, ok, branch, asked);
    return ok;
  } catch (e) {
    if (e instanceof FixAbortedError) throw e;
    if (e instanceof GithubError) return nothing(unreachable(result, scrub(e.message, run.env)));
    if (e instanceof GitError || e instanceof ManifestError || e instanceof EditError) return nothing({ ...result, status: "rejected", reasons: clean([e.message]) });
    throw e;
  } finally {
    if (tree !== undefined) await cleaner.try(["worktree", "remove", "--force", tree]).catch(() => undefined);
  }
}

/** Opens the pull request first and only then closes the ones it replaces, so there is always one open. */
async function openPullRequest(run: Run, ok: FixGroupResult, branch: LockBranch, asked: string): Promise<void> {
  const publisher = run.publisher!;
  try {
    // Building took a while. Someone may have closed or merged a pull request since.
    const replaces: Stop | Pull[] = await publisher.survey(branch, run.base, asked);
    if (!Array.isArray(replaces)) {
      ok.pullRequest = replaces.pull;
      ok.reasonCode = replaces.code;
      return;
    }
    const { pull, author } = await publisher.publish(ok.branch!, ok.commit!, pullRequestTitle(ok), pullRequestBody(ok, run.base, asked));
    ok.pullRequest = pull;
    if (pull.error !== undefined || pull.number === undefined) return;
    for (const old of replaces) ok.notes.push(scrub(await publisher.retire(old, pull.number, author, run.base), run.env));
  } catch (e) {
    if (e instanceof FixAbortedError) throw e;
    ok.pullRequest = { ...(ok.pullRequest ?? {}), error: scrub((e as Error).message, run.env) };
  }
}

/** The updates of one lockfile, stacked in one work tree. */
class Stack {
  state: State;
  readonly edits: ManifestEdit[][] = [];
  readonly notes: string[] = [];
  /** Every accepted update; a package updated twice is there twice. */
  private readonly steps: Unit[] = [];
  /** Why a package is not updated, and the state in which it was tried. */
  private readonly why = new Map<string, { status: "skipped" | "rejected"; reasons: string[]; notes: string[]; at: string }>();
  private readonly wanted: Set<string>;
  private readonly baseLock: LockModel;
  private jointFailures = 0;

  constructor(
    private readonly run: Run,
    private readonly g: LockfileGroup,
    private readonly git: Git,
    private readonly tree: string,
    project: Project,
  ) {
    this.state = { commit: run.base, scan: run.baseline };
    this.wanted = new Set(g.groups.filter((x) => x.code !== "malicious").flatMap((x) => x.findings.map((f) => f.fingerprint)));
    this.baseLock = project.before;
  }

  async solve(): Promise<void> {
    const pkgs = [...new Set(this.g.groups.filter((x) => x.code !== "malicious").map((x) => x.package))];
    const units = pkgs.flatMap((p) => this.unit(p) ?? []);
    const order = parentsFirst(units, this.baseLock);
    await this.climb(order.flatMap((p) => units.find((u) => u.pkg === p)!));
    await this.together(order);
    // Once more for what is left: an update since then can have removed what stood in the way.
    for (const pkg of pkgs) {
      if (this.why.get(pkg)?.at !== this.state.commit) await this.together([pkg]);
    }
  }

  /**
   * A package that cannot be updated itself may still go away with a newer
   * release of the declared package that brings it in. The newest release on
   * the line gets one try for that, and is kept only when it helps.
   */
  private async climb(units: readonly Unit[]): Promise<void> {
    const stuck = this.g.groups.filter((x) => x.skip !== undefined && x.code === undefined);
    if (stuck.length === 0) return;
    const reach = bringsIn(units.map(copies), stuck.map((x) => ({ pkg: x.package, versions: x.moves.map((m) => m.from) })), this.baseLock);
    const declared = new Set(this.baseLock.edges.filter((e) => this.baseLock.importers.has(e.from)).map((e) => e.name));
    for (const u of units) {
      const names = reach.get(u.pkg)!;
      if (names.length === 0 || !declared.has(u.pkg)) continue;
      const left = new Set(this.state.scan.findings.filter((f) => !f.suppressed).map((f) => f.fingerprint));
      const clears = stuck.flatMap((x) => (names.includes(x.package) ? x.findings.map((f) => f.fingerprint) : [])).filter((fp) => left.has(fp));
      const now = clears.length > 0 ? this.unit(u.pkg) : null;
      if (now === null) continue;
      this.run.log(`fix: ${u.pkg}: trying the newest release on its line, because it brings in ${names.join(", ")}`);
      const r = await this.attempt([now], "newest", clears);
      if (r.ok) this.notes.push(`${u.pkg}: the newest release on its line was used instead of the smallest fixed one, because that clears findings of packages it brings in and that cannot be updated on their own (${names.join(", ")}).`);
      else this.run.log(`fix: ${u.pkg}: not used: ${r.reasons.slice(0, 3).join("; ")}`);
    }
  }

  accepted(): Checked[] {
    const project = this.project([], this.baseLock);
    return typeof project === "string" ? [] : this.baseChecks(project, this.steps);
  }

  /** What became of everything selected, judged by a scan. */
  members(scan: ScanResult): FixMember[] {
    const left = new Set(scan.findings.filter((f) => !f.suppressed).map((f) => f.fingerprint));
    const updated = new Set(this.steps.map((s) => s.pkg));
    const now = this.project([]);
    const moved = (m: FixMember): FixMember => (typeof now === "string" ? m : withMoves(m, this.baseLock, () => now.before));
    const out: FixMember[] = [];
    for (const g of this.g.groups) {
      const versionsAfter = { [this.g.manifest]: installedVersions(scan, g.package, this.g.manifest) };
      const gone = g.findings.filter((f) => !left.has(f.fingerprint));
      const open = g.findings.filter((f) => left.has(f.fingerprint));
      if (g.code === "malicious") {
        const notes = open.length === 0 ? ["Other updates took it out of the lockfile. That does not undo what its install did: the rest of the instruction still applies."] : [];
        out.push(memberOf(g, "skipped", [g.skip!], { reasonCode: "malicious", notes, versionsAfter }));
        continue;
      }
      if (gone.length > 0) out.push(moved(memberOf({ ...g, findings: gone }, gone.every((f) => judgeGone(f, scan).outcome === "fixed") ? "fixed" : "no-longer-reported", [], { versionsAfter, notes: updated.has(g.package) ? [] : ["Not updated itself: the updates of other packages removed or replaced the affected versions."] })));
      if (open.length > 0) {
        const why = this.why.get(g.package);
        const tried = why !== undefined && (g.skip === undefined || why.status === "rejected");
        out.push(memberOf({ ...g, findings: open }, tried ? why.status : "skipped", tried ? why.reasons : [g.skip ?? "not attempted"], { versionsAfter, notes: tried ? why.notes : [] }));
      }
    }
    return sortMembers(out, this.g.groups);
  }

  /** The package as the last accepted tree has it, when something selected is left that can be updated. */
  private unit(pkg: string): Unit | null {
    const now = selectGroups(this.state.scan, { packages: [pkg], severity: "info", ...(this.run.opts.allowMajor ? { allowMajor: true } : {}) }, this.g.manifest).filter((x) => x.findings.some((f) => this.wanted.has(f.fingerprint)));
    const able = now.find((x) => x.skip === undefined);
    if (able !== undefined) return { pkg, target: able.targets[0]! };
    if (now.length > 0) this.why.set(pkg, { status: "skipped", reasons: now.map((x) => x.skip!), notes: [], at: this.state.commit });
    return null;
  }

  private async together(pkgs: readonly string[]): Promise<void> {
    const units = pkgs.flatMap((p) => this.unit(p) ?? []);
    if (units.length === 0) return;
    if (units.length === 1) return this.alone(units[0]!);
    if (this.jointFailures >= MAX_JOINT_FAILURES) {
      for (const u of units) await this.together([u.pkg]);
      return;
    }
    this.run.log(`fix: ${units.map((u) => u.pkg).join(", ")} together`);
    const r = await this.attempt(units, "smallest");
    if (r.ok) return;
    this.jointFailures++;
    this.run.log(`fix: together they do not pass: ${r.reasons.slice(0, 3).join("; ")}`);
    const names = units.map((u) => u.pkg);
    const bad = names.filter((p) => r.culprits.includes(p));
    if (bad.length > 0 && bad.length < names.length) {
      await this.together(names.filter((p) => !bad.includes(p)));
      for (const p of bad) await this.together([p]);
      return;
    }
    const half = Math.ceil(names.length / 2);
    await this.together(names.slice(0, half));
    await this.together(names.slice(half));
  }

  private async alone(u: Unit): Promise<void> {
    this.run.log(`fix: ${u.pkg}`);
    const first = await this.attempt([u], "smallest");
    if (first.ok) return;
    const aim = first.status === "rejected" ? nextAim(u.pkg, first) : null;
    if (aim !== null) {
      const second = await this.attempt([u], aim);
      if (second.ok) {
        this.notes.push(aim === "installed" ? `${u.pkg}: the smallest fixed version would have moved an unaffected copy down, so the higher version already in the lockfile was used.` : `${u.pkg}: the smallest fixed version brings other vulnerable packages, so the newest release on the same line was used.`);
        return;
      }
      if (aim === "newest") first.notes.push(`The newest release on the same line was tried as well and did not pass: ${second.reasons.join("; ")}`);
    }
    const clean = (l: readonly string[]): string[] => l.map((t) => scrub(t, this.run.env));
    this.why.set(u.pkg, { status: first.status, reasons: clean(first.reasons), notes: clean(first.notes), at: this.state.commit });
  }

  private project(notes: string[], before?: LockModel): Project | string {
    const p = openProject(this.run, this.tree, { manifest: this.g.manifest, manager: this.g.groups.find((x) => x.skip === undefined)!.targets[0]!.manager, versions: new Map(), fingerprints: [] }, notes);
    return typeof p === "string" || before === undefined ? p : { ...p, before };
  }

  /** Updates as seen from the base: which of a package's versions there were affected. */
  private baseChecks(project: Project, units: readonly Unit[]): Checked[] {
    const targets = new Map(this.g.groups.flatMap((x) => (x.skip === undefined ? [[x.package, x.targets[0]!] as const] : [])));
    return [...new Set(units.map((u) => u.pkg))].map((pkg) => ({ project, pkg, target: targets.get(pkg) ?? units.find((u) => u.pkg === pkg)!.target }));
  }

  /** Tries an update on top of the last accepted tree. With `clears`, one of these findings has to go away too. The work tree ends up at an accepted state either way. */
  private async attempt(units: readonly Unit[], aim: Aim, clears?: readonly string[]): Promise<Attempt> {
    const before = this.state;
    let r: Attempt;
    try {
      r = await this.build(units, aim, clears);
    } catch (e) {
      if (!(e instanceof GitError || e instanceof ManifestError || e instanceof EditError)) throw e;
      r = { ok: false, status: "rejected", reasons: [e.message], culprits: [], notes: [], edits: [] };
    }
    if (this.state === before) await this.git.out(["reset", "--hard", "--quiet", before.commit]);
    // Ignored files too: the next update starts from a tree as clean as a fresh one.
    await this.git.out(["clean", "-ffdxq"]);
    return r;
  }

  private async build(units: readonly Unit[], aim: Aim, clears?: readonly string[]): Promise<Attempt> {
    const { run, git, state } = this;
    const no = (status: "skipped" | "rejected", reasons: string[], culprits: string[] = [], edits: ManifestEdit[] = []): Attempt => ({ ok: false, status, reasons, culprits, notes: [], edits });
    const project = this.project([]);
    if (typeof project === "string") return no("rejected", [project]);
    const treeRoot = join(this.tree, run.prefix);
    const known = new Set(state.scan.findings.map((f) => f.fingerprint));
    const applied = await applyTarget({
      units,
      manager: project.target.manager,
      lockPath: project.lockPath,
      files: project.files,
      tool: project.tool,
      pm: managerOf(run, project, this.tree),
      allowMajor: run.opts.allowMajor === true,
      aim,
      remaining: () => remainingVersions(run, treeRoot, units, known),
    });
    const edits = applied.edits;
    if (!applied.ok) return no(applied.outcome, [applied.reason], applied.culprits, edits);
    const stale = staleLocks(project.files, edits, new Set([project.lockPath]));
    if (stale.length > 0) return no("skipped", stale, [], edits);

    // Exactly the expected files, and in them exactly the expected changes.
    const expected = new Set([project.lockPath, ...edits.map((e) => e.file)]);
    const stray = (await changedPaths(git)).filter((p) => !expected.has(p));
    if (stray.length > 0) return no("rejected", [`the update changed files it should not touch: ${stray.slice(0, 10).join(", ")}`], [], edits);
    await git.out(["add", "--", ...[...expected].map((p) => `:(top,literal)${p}`)]);
    const treeId = (await git.out(["write-tree"])).trim();
    const allowMajor = run.opts.allowMajor === true;
    const step = await checkTree(git, state.commit, treeId, units.map((u) => ({ project, ...u })), allowMajor);
    const problems = [...step.problems];
    // Two steps that are fine on their own can add up to one that is not, for
    // example a release that leaves and comes back with another hash.
    if (state.commit !== run.base) problems.push(...(await checkTree(git, run.base, treeId, this.baseChecks({ ...project, before: this.baseLock }, [...this.steps, ...units]), allowMajor)).problems);
    if (problems.length > 0) return no("rejected", [...new Set(problems.map((p) => p.text))], problems.every((p) => p.pkg !== undefined) ? problems.map((p) => p.pkg!) : [], edits);
    if (step.filesChanged.length === 0) return no("rejected", ["the update changed nothing"], [], edits);

    const after = await dependencyScan(run, treeRoot, ["sca", "license"]);
    const bad = units.map((u) => ({ pkg: u.pkg, texts: versionProblems(u.pkg, u.target, after, state.scan) })).filter((x) => x.texts.length > 0);
    if (bad.length > 0) return no("rejected", bad.flatMap((x) => x.texts), bad.map((x) => x.pkg), edits);
    const worse = newProblems(state.scan, after, run.baseline);
    if (worse.length > 0) return no("rejected", worse, [], edits);
    if (clears && clears.every((fp) => after.findings.some((f) => f.fingerprint === fp))) return no("rejected", ["it clears no further finding"], [], edits);

    const env = { ...git.env(), ...Object.fromEntries(STEP_IDENTITY) };
    const commit = (await git.out(["commit-tree", treeId, "-p", state.commit, "-m", `Update ${units.map((u) => u.pkg).join(", ")}`], { env })).trim();
    await git.out(["reset", "--soft", "--quiet", commit]);
    this.state = { commit, scan: after };
    this.steps.push(...units);
    this.edits.push(edits.map((e) => ({ ...e })));
    this.notes.push(...applied.notes);
    return { ok: true, status: "rejected", reasons: [], culprits: [], notes: applied.notes, edits };
  }
}

/** What an update made worse at or above the threshold, in the words verifyFix uses. */
function newProblems(before: ScanResult, after: ScanResult, baseline: ScanResult): string[] {
  const known = new Set(before.findings.map((f) => f.fingerprint));
  const out: string[] = [];
  const bad = new Map(after.findings.filter((f) => !f.suppressed && severityAtLeast(f.severity, baseline.failOn)).map((f) => [f.fingerprint, f]));
  for (const [fp, f] of bad) if (!known.has(fp)) out.push(`new finding: ${describeFinding(f)}`);
  for (const c of compareScans(before, after).versionChanges) {
    const f = bad.get(c.fingerprint);
    if (f && c.introduced.length > c.resolved.length) out.push(`new vulnerable version: ${describeFinding(f)} now also covers ${f.package!.name} ${c.introduced.join(", ")}`);
  }
  return out;
}
