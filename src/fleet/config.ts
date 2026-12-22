// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// fleet.json: which repositories `bf fleet run` watches. It lives in the
// private state repository. A slug becomes part of a path and of a URL, so
// nothing but a plain GitHub owner and name gets past this file.

import type { Severity } from "../model.js";

export const FLEET_CONFIG_SCHEMA = "blackfortress.fleet-config.v1" as const;
export const CONFIG_FILE = "fleet.json";
const MAX_REPOS = 500;

/** Bad input: a missing token, an invalid fleet.json, a public state repository. Exit code 2. */
export class FleetError extends Error {
  readonly code = "BF_INVALID_INPUT";
  constructor(message: string) {
    super(message);
    this.name = "FleetError";
  }
}

export interface FleetRepo {
  /** "owner/name" as GitHub spells it. */
  repo: string;
}

export interface FleetConfig {
  schema: typeof FLEET_CONFIG_SCHEMA;
  /** The issue in the state repository that digests are posted to. */
  issue: number;
  /** Findings at or above this are reported in digests. Default "high". */
  alertAt: Severity;
  repos: FleetRepo[];
  /** Repositories the token can see that are left out on purpose. */
  notWatched: string[];
}

/**
 * True for "owner/name" as GitHub allows it. No "." or ".." as a name, no
 * slashes, spaces, control characters or leading dash in the owner, so the
 * two parts can be used as path segments and in a URL without escaping.
 */
export function isSlug(s: unknown): s is string {
  if (typeof s !== "string") return false;
  const m = /^([A-Za-z0-9][A-Za-z0-9_-]{0,99})\/([A-Za-z0-9._-]{1,100})$/.exec(s);
  // "$" also matches before a final line break.
  return m !== null && !s.endsWith("\n") && m[2] !== "." && m[2] !== ".." && !/\.git$/i.test(m[2]!);
}

/** GitHub ignores case in slugs. */
export const slugKey = (slug: string): string => slug.toLowerCase();

const ALERT_LEVELS: readonly string[] = ["critical", "high", "medium", "low"];
const KEYS = ["schema", "issue", "alertAt", "repos", "notWatched"];

/** Shows a rejected value without letting it drive a terminal or flood a log. */
const show = (v: unknown): string => (JSON.stringify(v) ?? "nothing").replace(/[^\x20-\x7e]/g, "?").slice(0, 80);

export function parseFleetConfig(text: string): FleetConfig {
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch {
    throw new FleetError(`${CONFIG_FILE} is not valid JSON`);
  }
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) throw new FleetError(`${CONFIG_FILE} must be a JSON object`);
  const o = raw as Record<string, unknown>;
  // An unknown key is most likely a typo, and a setting that silently does nothing is worse than an error.
  for (const k of Object.keys(o)) if (!KEYS.includes(k)) throw new FleetError(`${CONFIG_FILE}: unknown key ${show(k)}`);
  if (o["schema"] !== FLEET_CONFIG_SCHEMA) throw new FleetError(`${CONFIG_FILE}: schema must be "${FLEET_CONFIG_SCHEMA}"`);
  const issue = o["issue"];
  if (typeof issue !== "number" || !Number.isSafeInteger(issue) || issue < 1) throw new FleetError(`${CONFIG_FILE}: issue must be the number of an issue in the state repository`);
  const alertAt = o["alertAt"] ?? "high";
  if (typeof alertAt !== "string" || !ALERT_LEVELS.includes(alertAt)) throw new FleetError(`${CONFIG_FILE}: alertAt must be one of ${ALERT_LEVELS.join(", ")}`);
  const list = o["repos"];
  if (!Array.isArray(list) || list.length === 0 || list.length > MAX_REPOS) throw new FleetError(`${CONFIG_FILE}: repos must list 1 to ${MAX_REPOS} repositories`);
  const seen = new Set<string>();
  const once = (slug: string, where: string): string => {
    if (seen.has(slugKey(slug))) throw new FleetError(`${CONFIG_FILE}: ${where} lists ${slug} a second time`);
    seen.add(slugKey(slug));
    return slug;
  };
  const repos = list.map((r: unknown, i): FleetRepo => {
    const entry = r !== null && typeof r === "object" && !Array.isArray(r) ? (r as Record<string, unknown>) : {};
    for (const k of Object.keys(entry)) if (k !== "repo") throw new FleetError(`${CONFIG_FILE}: repos[${i}] has an unknown key ${show(k)}`);
    if (!isSlug(entry["repo"])) throw new FleetError(`${CONFIG_FILE}: repos[${i}].repo must be OWNER/NAME, not ${show(entry["repo"])}`);
    return { repo: once(entry["repo"], `repos[${i}]`) };
  });
  const skip = o["notWatched"] ?? [];
  if (!Array.isArray(skip)) throw new FleetError(`${CONFIG_FILE}: notWatched must be a list of OWNER/NAME`);
  const notWatched = skip.map((s: unknown, i) => {
    if (!isSlug(s)) throw new FleetError(`${CONFIG_FILE}: notWatched[${i}] must be OWNER/NAME, not ${show(s)}`);
    return once(s, `notWatched[${i}]`);
  });
  return { schema: FLEET_CONFIG_SCHEMA, issue, alertAt: alertAt as Severity, repos, notWatched };
}
