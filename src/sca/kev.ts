// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// The CISA catalog of Known Exploited Vulnerabilities (CC0 1.0): one GET of
// the whole file, cached on disk for a day. The request says nothing about
// what is being scanned. The catalog is used to order findings only. When it
// cannot be read, or is old, the result says so: "not listed" and "not
// checked" are different answers.

import { readFileSync } from "node:fs";
import { join } from "node:path";
import { sha256 } from "../hash.js";
import type { ExploitedCatalog, Finding } from "../model.js";
import { assertNoSymlinkBelow, prepareCacheDir, writeFileNoFollow } from "../safefs.js";
import { isAdvisory } from "./download.js";
import { MAX_CLOCK_SKEW_MS } from "./osv.js";

export const DEFAULT_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
export const KEV_TTL_MS = 24 * 3600 * 1000;
/** The catalog gains entries every week or two. One released longer ago than this comes from a stuck feed or mirror. */
export const KEV_MAX_RELEASE_AGE_MS = 30 * 24 * 3600 * 1000;
/** The catalog is about 2 MB. */
const MAX_BYTES = 32 * 1024 * 1024;
const CVE = /^CVE-\d{4}-\d{4,19}$/;
const DAY = /^\d{4}-\d{2}-\d{2}$/;

export interface KevEntry {
  /** YYYY-MM-DD. */
  dateAdded: string;
  /** CISA knows of ransomware campaigns that use it. */
  ransomware: boolean;
}

export interface KevCatalog {
  version: string;
  /** ISO 8601. */
  released: string;
  entries: Map<string, KevEntry>;
}

/** What a scan knows about exploitation. `catalog` is null when nothing could be read. */
export interface KevAnswer {
  catalog: KevCatalog | null;
  status: "current" | "stale" | "unavailable";
  fetchedAt?: string;
  detail?: string;
}

type KevFetch = (url: string, init: { headers: Record<string, string>; redirect: "error"; signal: AbortSignal }) => Promise<{ status: number; text(): Promise<string> }>;

export interface KevOptions {
  cacheDir?: string;
  offline?: boolean;
  /** Where to fetch from. null: nowhere, for the given reason. Default: kevSource(). */
  source?: { url: string } | { url: null; reason: string };
  timeoutMs?: number;
  /** Tries after the first one on 429, 5xx and network errors. */
  retries?: number;
  backoffMs?: number;
  fetch?: KevFetch;
  now?: () => number;
  log?: (message: string) => void;
}

/**
 * BF_KEV_URL when set ("off" turns the request off), else CISA. A user who
 * points BF_OSV_URL at a mirror keeps advisory traffic in-house, so CISA is
 * not contacted behind their back.
 */
export function kevSource(env: NodeJS.ProcessEnv = process.env): NonNullable<KevOptions["source"]> {
  const url = env["BF_KEV_URL"];
  if (url === "off") return { url: null, reason: "turned off by BF_KEV_URL" };
  if (url) return { url };
  if (env["BF_OSV_URL"]) return { url: null, reason: "BF_OSV_URL names an advisory mirror and BF_KEV_URL is not set" };
  return { url: DEFAULT_KEV_URL };
}

/** Reads the feed. Throws on anything that is not a complete catalog: half a list would pass for "not exploited". */
export function parseKev(text: string): KevCatalog {
  let j: unknown;
  try {
    j = JSON.parse(text);
  } catch {
    throw new Error("the catalog is not valid JSON");
  }
  const o = (j ?? {}) as Record<string, unknown>;
  const list = o["vulnerabilities"];
  const version = o["catalogVersion"];
  const released = Date.parse(String(o["dateReleased"]));
  if (!Array.isArray(list) || typeof version !== "string" || !/^[\w.-]{1,40}$/.test(version) || Number.isNaN(released)) throw new Error("the catalog does not have the expected fields");
  if (list.length === 0) throw new Error("the catalog is empty");
  if (o["count"] !== list.length) throw new Error("the catalog is incomplete: its entries do not match its count");
  const entries = new Map<string, KevEntry>();
  for (const v of list as unknown[]) {
    const e = (v ?? {}) as Record<string, unknown>;
    const id = e["cveID"];
    const added = e["dateAdded"];
    if (typeof id !== "string" || !CVE.test(id) || typeof added !== "string" || !DAY.test(added)) throw new Error("the catalog has an entry that cannot be read");
    entries.set(id, { dateAdded: added, ransomware: e["knownRansomwareCampaignUse"] === "Known" });
  }
  if (entries.size !== list.length) throw new Error("the catalog lists an entry twice, so others may be missing");
  return { version, released: new Date(released).toISOString(), entries };
}

/** Failed downloads, so that the scans of one run do not each wait for the same dead host. */
const failures = new Map<string, { at: number; why: string }>();
const FAILURE_TTL_MS = 5 * 60 * 1000;

function recentFailure(url: string, now: number): string | undefined {
  const f = failures.get(url);
  return f && now >= f.at && now - f.at < FAILURE_TTL_MS ? f.why : undefined;
}

interface Cached {
  storedAt: number;
  catalog: KevCatalog;
}

export async function loadKev(o: KevOptions = {}): Promise<KevAnswer> {
  const now = (o.now ?? Date.now)();
  const source = o.source ?? kevSource();
  const cached = readCache(o, source.url ?? DEFAULT_KEV_URL, now);
  if (cached && now - cached.storedAt <= KEV_TTL_MS) return answer(cached.catalog, cached.storedAt, now);
  let why: string;
  if (o.offline) why = "offline";
  else if (source.url === null) why = source.reason;
  else if (recentFailure(source.url, now) !== undefined) why = recentFailure(source.url, now)!;
  else {
    try {
      const text = await download(source.url, o);
      const catalog = parseKev(text);
      writeCache(o, source.url, now, text);
      return answer(catalog, now, now);
    } catch (e) {
      why = (e as Error).message;
      failures.set(source.url, { at: now, why });
      o.log?.(`kev: ${why}`);
    }
  }
  if (cached) return answer(cached.catalog, cached.storedAt, now, why);
  return { catalog: null, status: "unavailable", detail: `${why}, and no copy is cached` };
}

function answer(catalog: KevCatalog, storedAt: number, now: number, why?: string): KevAnswer {
  const days = (ms: number): string => {
    const n = Math.floor(ms / 86_400_000);
    return `${n} ${n === 1 ? "day" : "days"}`;
  };
  const notes: string[] = [];
  if (why !== undefined) notes.push(`using a copy fetched ${days(now - storedAt)} ago (${why})`);
  const age = now - Date.parse(catalog.released);
  if (age > KEV_MAX_RELEASE_AGE_MS) notes.push(`the catalog was released ${days(age)} ago`);
  // Its age means nothing then, so it could be any age.
  if (-age > MAX_CLOCK_SKEW_MS) notes.push(`the catalog says it was released in the future, on ${catalog.released.slice(0, 10)}`);
  const out: KevAnswer = { catalog, status: notes.length > 0 ? "stale" : "current", fetchedAt: new Date(storedAt).toISOString() };
  if (notes.length > 0) out.detail = `${notes.join("; ")}, so later additions can be missing`;
  return out;
}

async function download(url: string, o: KevOptions): Promise<string> {
  const get = o.fetch ?? (globalThis.fetch as unknown as KevFetch);
  let why = "";
  for (let attempt = 0; attempt <= (o.retries ?? 1); attempt++) {
    if (attempt > 0) await new Promise((r) => setTimeout(r, o.backoffMs ?? 500));
    let status: number;
    let text: string;
    try {
      const res = await get(url, { headers: { accept: "application/json", "user-agent": "blackfortress" }, redirect: "error", signal: AbortSignal.timeout(o.timeoutMs ?? 10_000) });
      status = res.status;
      text = await res.text();
    } catch (e) {
      const timedOut = (e as Error).name === "TimeoutError";
      why = timedOut ? "the download timed out" : "the download failed";
      o.log?.(`kev: ${why}: ${(e as Error).message}`);
      continue;
    }
    if (status === 200) {
      if (text.length > MAX_BYTES) throw new Error("the catalog is too large");
      return text;
    }
    why = `the download failed with HTTP ${status}`;
    if (status !== 429 && status < 500) break;
  }
  throw new Error(why);
}

function cacheFile(o: KevOptions, url: string): string | undefined {
  if (!o.cacheDir || !prepareCacheDir(o.cacheDir)) return undefined;
  return join(o.cacheDir, "kev", sha256(url) + ".json");
}

function readCache(o: KevOptions, url: string, now: number): Cached | undefined {
  try {
    const p = cacheFile(o, url);
    if (!p) return undefined;
    assertNoSymlinkBelow(o.cacheDir!, p);
    const e = JSON.parse(readFileSync(p, "utf8")) as { storedAt?: unknown; data?: unknown };
    if (typeof e.storedAt !== "number" || !Number.isFinite(e.storedAt) || typeof e.data !== "string" || e.storedAt - now > MAX_CLOCK_SKEW_MS) return undefined;
    return { storedAt: e.storedAt, catalog: parseKev(e.data) };
  } catch {
    return undefined;
  }
}

function writeCache(o: KevOptions, url: string, now: number, data: string): void {
  try {
    const p = cacheFile(o, url);
    if (p) writeFileNoFollow(p, JSON.stringify({ storedAt: now, data }), { root: o.cacheDir!, mode: 0o600, dirMode: 0o700 });
  } catch (e) {
    o.log?.(`kev: cache write failed: ${(e as Error).message}`);
  }
}

/** The CVE ids a finding stands for: its own id and its aliases. URLs are not read, they can point at related problems. */
function cvesOf(f: Finding): string[] {
  return [...new Set([f.ruleId, ...(f.references ?? [])].map((r) => r.toUpperCase()).filter((r) => CVE.test(r)))].sort();
}

/**
 * Marks the dependency findings whose CVE the catalog lists, and says what
 * was checked. The catalog is not loaded when no finding has a CVE id.
 */
export async function markExploited(findings: readonly Finding[], load: () => Promise<KevAnswer>): Promise<{ findings: Finding[]; catalog: ExploitedCatalog }> {
  const deps = findings.filter(isAdvisory);
  const withoutCve = deps.filter((f) => cvesOf(f).length === 0).length;
  const base = { source: "cisa-kev" as const, ...(withoutCve > 0 ? { findingsWithoutCve: withoutCve } : {}) };
  if (deps.length === withoutCve) return { findings: [...findings], catalog: { ...base, status: "not-needed" } };
  const { catalog, status, fetchedAt, detail } = await load();
  const about: ExploitedCatalog = { ...base, status };
  if (catalog) Object.assign(about, { catalogVersion: catalog.version, released: catalog.released, entries: catalog.entries.size });
  if (fetchedAt !== undefined) about.fetchedAt = fetchedAt;
  if (detail !== undefined) about.detail = detail;
  if (!catalog) return { findings: [...findings], catalog: about };
  const marked = findings.map((f): Finding => {
    if (f.kind !== "dependency") return f;
    const cves = cvesOf(f).filter((id) => catalog.entries.has(id));
    if (cves.length === 0) return f;
    const hits = cves.map((id) => catalog.entries.get(id)!);
    return { ...f, exploited: { source: "cisa-kev", cves, dateAdded: hits.map((h) => h.dateAdded).sort()[0]!, ransomware: hits.some((h) => h.ransomware) } };
  });
  return { findings: marked, catalog: about };
}
