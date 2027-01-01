// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// The scan of one clone, in a process of its own. A repository that makes a
// scanner hang or run out of memory then costs that repository its scan, not
// the whole run, and the process never holds the GitHub token.
// Reads a ScanRequest on stdin and writes a ScanAnswer to stdout.

import { lstatSync, readFileSync, realpathSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { discoverFiles, gitTrackedFiles } from "../discover.js";
import type { ExploitedCatalog, Finding, PackageRef, ScanOptions, ScanResult } from "../model.js";
import { loadPolicy, POLICY_FILE, PolicyError } from "../policy.js";
import { runScan } from "../scan.js";
import { packageName, plain } from "./ledger.js";

export interface ScanRequest {
  root: string;
  options: Partial<ScanOptions>;
  /** Paths of earlier findings, to tell "fixed" from "no longer looked at". */
  known: string[];
  /** Names of the packages of earlier findings, to tell what they are installed at now. */
  packages: string[];
}

/** What the fleet needs of a scan. Snippets, descriptions and most of the package list stay behind. */
export interface FleetScan {
  verdict: ScanResult["verdict"];
  tool: string;
  resultSha256: string;
  coverage: ScanResult["coverage"];
  findings: Finding[];
  /** Exclude patterns in the repository's policy. */
  excludes: number;
  /** Files those patterns and the size limit kept from the scanners. */
  excludedFiles: number;
  tooLarge: number;
  /** Of `known`, the paths that are still in the repository and were not handed to a scanner. */
  unexamined: string[];
  /** Of `known`, the paths that are no longer in the repository. */
  gone: string[];
  /** The packages asked for, in every lockfile that has them. */
  packages?: PackageRef[];
  /** Whether findings could be checked against the list of exploited vulnerabilities. */
  exploitedCatalog?: ExploitedCatalog["status"];
}

export type ScanAnswer = { ok: true; scan: FleetScan } | { ok: false; error: string };

function slim(f: Finding): Finding {
  const { description: _d, fix: _f, otherLocations: _o, location, suppressed, ...rest } = f;
  const out: Finding = { ...rest, description: "" };
  if (location) out.location = { path: location.path };
  if (suppressed) out.suppressed = { reason: "", by: suppressed.by };
  return out;
}

/** True when something other than a regular file is at `p`. */
function odd(p: string): boolean {
  try {
    return !lstatSync(p).isFile();
  } catch {
    return false;
  }
}

export async function scanClone(req: ScanRequest): Promise<ScanAnswer> {
  try {
    // Following a link would read, and quote in an error, a file outside the clone.
    if (odd(join(req.root, POLICY_FILE))) return { ok: false, error: `${POLICY_FILE} is not a regular file` };
    const { policy } = loadPolicy(req.root);
    const r = await runScan(req.root, req.options);
    let unexamined: string[] = [];
    let gone: string[] = [];
    if (req.known.length > 0) {
      // In a fresh clone every file is tracked. Paths are compared the way the ledger stores them.
      const known = new Set(req.known);
      const read = new Set(discoverFiles(req.root, policy).map((f) => f.path));
      const tracked = gitTrackedFiles(req.root);
      if (tracked === null) return { ok: false, error: "git could not list the files of the clone" };
      const there = [...tracked].map((p) => [p, plain(p)] as const).filter(([, stored]) => known.has(stored));
      unexamined = there.filter(([p]) => !read.has(p)).map(([, stored]) => stored);
      const kept = new Set(there.map(([, stored]) => stored));
      gone = req.known.filter((p) => !kept.has(p));
    }
    const asked = new Set(req.packages);
    const scan: FleetScan = {
      verdict: r.verdict,
      tool: r.tool.version,
      resultSha256: r.resultSha256,
      coverage: r.coverage.map((c) => ({
        ...c,
        ...(c.incompleteFiles ? { incompleteFiles: c.incompleteFiles.map((f) => ({ ...f, path: plain(f.path) })) } : {}),
        ...(c.notCompared ? { notCompared: c.notCompared.map((p) => ({ ...p, path: plain(p.path), name: packageName(p.name) })).filter((p) => asked.has(p.name)) } : {}),
      })),
      findings: r.findings.map(slim),
      excludes: policy.exclude.length,
      excludedFiles: r.inputs.notScanned?.excluded ?? 0,
      tooLarge: r.inputs.notScanned?.tooLarge ?? 0,
      unexamined,
      gone,
      packages: r.packages.flatMap((p) => (asked.has(packageName(p.name)) ? [{ ecosystem: p.ecosystem, name: packageName(p.name), version: plain(p.version, 80), manifest: plain(p.manifest), ...(p.conditional ? { conditional: true as const } : {}) }] : [])),
    };
    const catalog = r.inputs.prioritization?.exploited.status;
    if (catalog !== undefined) scan.exploitedCatalog = catalog;
    return { ok: true, scan };
  } catch (e) {
    // The JSON parser quotes the text it trips over, which is repository content.
    const text = (e instanceof Error ? e.message : String(e)).replace(/(is not valid JSON)[\s\S]*/, "$1");
    return { ok: false, error: e instanceof PolicyError ? `invalid policy: ${text}` : text };
  }
}

function isMain(): boolean {
  try {
    return process.argv[1] !== undefined && realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (isMain()) {
  const answer = await scanClone(JSON.parse(readFileSync(0, "utf8")) as ScanRequest);
  process.stdout.write(JSON.stringify(answer));
}
