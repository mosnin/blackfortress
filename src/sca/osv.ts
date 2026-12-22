// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// OSV.dev client: POST /v1/querybatch (paged with next_page_token) to learn
// which advisories affect each package version, then GET /v1/vulns/{id} for
// the full records. Responses are cached on disk as JSON files named by a
// sha256 of the request. Offline mode reads the cache only. Records from
// sources whose data license forbids commercial use (Chainguard, Wolfi) are
// dropped.

import { readFileSync } from "node:fs";
import { join } from "node:path";
import { sha256 } from "../hash.js";
import { assertNoSymlinkBelow, prepareCacheDir, writeFileNoFollow } from "../safefs.js";
import type { OsvAffected } from "./fix.js";

export const DEFAULT_OSV_URL = "https://api.osv.dev";
export const QUERY_TTL_MS = 24 * 3600 * 1000;
export const VULN_TTL_MS = 7 * 24 * 3600 * 1000;
/** Cache entries stamped further than this into the future are forged or from a broken clock, and ignored. */
export const MAX_CLOCK_SKEW_MS = 5 * 60 * 1000;
const BATCH_SIZE = 1000;
const MAX_PAGES = 50;

export interface OsvVuln {
  id: string;
  summary?: string;
  details?: string;
  aliases?: string[];
  related?: string[];
  modified?: string;
  published?: string;
  withdrawn?: string;
  severity?: { type?: string; score?: string }[];
  affected?: OsvAffected[];
  references?: { type?: string; url?: string }[];
  database_specific?: Record<string, unknown>;
}

export interface OsvPackageQuery {
  ecosystem: string;
  name: string;
  version: string;
}

export type FetchLike = (url: string, init: { method: string; headers: Record<string, string>; body?: string; signal: AbortSignal }) => Promise<{
  status: number;
  headers: { get(name: string): string | null };
  text(): Promise<string>;
}>;

export interface OsvClientOptions {
  /** Defaults to BF_OSV_URL, then https://api.osv.dev. */
  baseUrl?: string;
  /** Directory for the disk cache. No caching when omitted. */
  cacheDir?: string;
  /** Never touch the network; answer from cache only. */
  offline?: boolean;
  timeoutMs?: number;
  /** Retries after the first attempt on 429, 5xx and network errors. */
  retries?: number;
  /** Base backoff in ms, doubled per retry. */
  backoffMs?: number;
  queryTtlMs?: number;
  vulnTtlMs?: number;
  /** When offline, serve cache entries past their TTL rather than nothing. Default true. */
  staleWhenOffline?: boolean;
  fetch?: FetchLike;
  log?: (message: string) => void;
  now?: () => number;
  sleep?: (ms: number) => Promise<void>;
}

export interface OsvStats {
  network: number;
  cache: number;
  missing: number;
  requests: number;
  dropped: number;
}

export class OsvError extends Error {}

export interface VulnLookup {
  rec: OsvVuln | null;
  /** Why rec is null: not in cache offline or fetch failed, restricted source, or withdrawn. */
  reason?: "missing" | "restricted" | "withdrawn";
}

const DROPPED_ID = /^(CGA|WOLFI)-/i;

/** True for records whose data license forbids commercial use. */
export function isRestrictedRecord(v: { id?: string; database_specific?: Record<string, unknown> }): boolean {
  if (typeof v.id === "string" && DROPPED_ID.test(v.id)) return true;
  const src = v.database_specific?.["source"];
  return typeof src === "string" && /chainguard|wolfi/i.test(src);
}

/** True once the record's withdrawal date has passed. A date that cannot be read does not hide an advisory. */
export function isWithdrawn(v: { withdrawn?: unknown }, now: number = Date.now()): boolean {
  return typeof v.withdrawn === "string" && Date.parse(v.withdrawn) <= now;
}

interface CacheEntry<T> {
  storedAt: number;
  data: T;
}

export class OsvClient {
  readonly baseUrl: string;
  readonly stats: OsvStats = { network: 0, cache: 0, missing: 0, requests: 0, dropped: 0 };
  private readonly o: Required<Omit<OsvClientOptions, "cacheDir" | "baseUrl" | "fetch" | "log">> & Pick<OsvClientOptions, "cacheDir">;
  private readonly fetchImpl: FetchLike;
  private readonly log: (m: string) => void;
  private readonly memo = new Map<string, VulnLookup>();
  private cacheReady: boolean | undefined;

  constructor(opts: OsvClientOptions = {}) {
    this.baseUrl = (opts.baseUrl ?? process.env["BF_OSV_URL"] ?? DEFAULT_OSV_URL).replace(/\/+$/, "");
    this.o = {
      cacheDir: opts.cacheDir,
      offline: opts.offline ?? false,
      timeoutMs: opts.timeoutMs ?? 15000,
      retries: opts.retries ?? 3,
      backoffMs: opts.backoffMs ?? 500,
      queryTtlMs: opts.queryTtlMs ?? QUERY_TTL_MS,
      vulnTtlMs: opts.vulnTtlMs ?? VULN_TTL_MS,
      staleWhenOffline: opts.staleWhenOffline ?? true,
      now: opts.now ?? Date.now,
      sleep: opts.sleep ?? ((ms) => new Promise((r) => setTimeout(r, ms))),
    };
    this.fetchImpl = opts.fetch ?? (globalThis.fetch as unknown as FetchLike);
    this.log = opts.log ?? (() => undefined);
  }

  /**
   * Advisory ids affecting each package, in input order. An entry is null when
   * the answer is unknown (offline without a cache entry, or a network error).
   */
  async queryPackages(pkgs: OsvPackageQuery[]): Promise<(string[] | null)[]> {
    const out: (string[] | null)[] = new Array<string[] | null>(pkgs.length).fill(null);
    const pending: number[] = [];
    pkgs.forEach((p, i) => {
      const cached = this.readCache<string[]>(queryKey(p), this.o.queryTtlMs);
      if (Array.isArray(cached) && cached.every((id) => typeof id === "string")) {
        out[i] = cached.filter((id) => !DROPPED_ID.test(id));
        this.stats.cache++;
      } else pending.push(i);
    });
    if (pending.length === 0) return out;
    if (this.o.offline) {
      this.stats.missing += pending.length;
      return out;
    }
    for (let start = 0; start < pending.length; start += BATCH_SIZE) {
      const chunk = pending.slice(start, start + BATCH_SIZE);
      try {
        const ids = await this.queryChunk(chunk.map((i) => pkgs[i]!));
        chunk.forEach((pi, k) => {
          const list = ids[k]!;
          out[pi] = list;
          this.writeCache(queryKey(pkgs[pi]!), list);
          this.stats.network++;
        });
      } catch (e) {
        this.log(`osv: querybatch failed: ${(e as Error).message}`);
        this.stats.missing += chunk.length;
      }
    }
    return out;
  }

  private async queryChunk(pkgs: OsvPackageQuery[]): Promise<string[][]> {
    const ids: Set<string>[] = pkgs.map(() => new Set<string>());
    let active = pkgs.map((_, i) => ({ i, token: undefined as string | undefined }));
    for (let page = 0; active.length > 0; page++) {
      if (page >= MAX_PAGES) throw new OsvError("too many result pages");
      const body = {
        queries: active.map(({ i, token }) => {
          const p = pkgs[i]!;
          const q: Record<string, unknown> = { package: { ecosystem: p.ecosystem, name: p.name }, version: p.version };
          if (token) q["page_token"] = token;
          return q;
        }),
      };
      const res = await this.request("POST", "/v1/querybatch", JSON.stringify(body));
      const results = isObj(res) && Array.isArray(res["results"]) ? res["results"] : null;
      if (!results || results.length !== active.length) throw new OsvError("malformed querybatch response");
      const next: typeof active = [];
      results.forEach((r: unknown, k) => {
        const slot = active[k]!;
        // A package nothing affects is answered with an empty object. Anything
        // unreadable is no answer, and must not be taken for that one.
        const vulns = isObj(r) ? (r["vulns"] ?? []) : null;
        if (!isObj(r) || !Array.isArray(vulns)) throw new OsvError("malformed querybatch result");
        for (const v of vulns) {
          if (!isObj(v) || typeof v["id"] !== "string") throw new OsvError("malformed querybatch result");
          if (DROPPED_ID.test(v["id"])) {
            this.stats.dropped++;
            continue;
          }
          ids[slot.i]!.add(v["id"]);
        }
        const token = r["next_page_token"];
        if (typeof token === "string" && token) next.push({ i: slot.i, token });
      });
      active = next;
    }
    return ids.map((s) => [...s].sort());
  }

  /** The full record, or null when unknown, withdrawn or from a restricted source. */
  async getVuln(id: string): Promise<OsvVuln | null> {
    return (await this.lookupVuln(id)).rec;
  }

  /** Like getVuln, but says why a record is absent. */
  async lookupVuln(id: string): Promise<VulnLookup> {
    const hit = this.memo.get(id);
    if (hit) return hit;
    const v = await this.fetchVuln(id);
    this.memo.set(id, v);
    return v;
  }

  private async fetchVuln(id: string): Promise<VulnLookup> {
    if (DROPPED_ID.test(id)) {
      this.stats.dropped++;
      return { rec: null, reason: "restricted" };
    }
    let rec = this.readCache<OsvVuln>(vulnKey(id), this.o.vulnTtlMs);
    if (rec) this.stats.cache++;
    else if (this.o.offline) {
      this.stats.missing++;
      return { rec: null, reason: "missing" };
    } else {
      try {
        const res = await this.request("GET", "/v1/vulns/" + encodeURIComponent(id));
        if (!isObj(res) || typeof res["id"] !== "string") throw new OsvError("malformed vulnerability record");
        rec = res as unknown as OsvVuln;
        this.writeCache(vulnKey(id), rec);
        this.stats.network++;
      } catch (e) {
        this.log(`osv: fetching ${id} failed: ${(e as Error).message}`);
        this.stats.missing++;
        return { rec: null, reason: "missing" };
      }
    }
    if (isRestrictedRecord(rec)) {
      this.stats.dropped++;
      return { rec: null, reason: "restricted" };
    }
    if (isWithdrawn(rec, this.o.now())) return { rec: null, reason: "withdrawn" };
    return { rec };
  }

  private async request(method: string, path: string, body?: string): Promise<unknown> {
    const url = this.baseUrl + path;
    let lastErr: Error = new OsvError("no attempt made");
    let wait = 0;
    for (let attempt = 0; attempt <= this.o.retries; attempt++) {
      if (attempt > 0) await this.o.sleep(Math.max(wait, this.o.backoffMs * 2 ** (attempt - 1)));
      wait = 0;
      this.stats.requests++;
      let status: number;
      let text: string;
      let retryAfter: string | null;
      try {
        const res = await this.fetchImpl(url, {
          method,
          headers: { "content-type": "application/json", accept: "application/json", "user-agent": "blackfortress" },
          body,
          signal: AbortSignal.timeout(this.o.timeoutMs),
        });
        status = res.status;
        retryAfter = res.headers.get("retry-after");
        text = await res.text();
      } catch (e) {
        lastErr = new OsvError(`${method} ${path}: ${(e as Error).message}`);
        continue;
      }
      if (status === 200) {
        try {
          return JSON.parse(text) as unknown;
        } catch {
          throw new OsvError(`${method} ${path}: invalid JSON`);
        }
      }
      lastErr = new OsvError(`${method} ${path}: HTTP ${status}`);
      if (status !== 429 && status < 500) throw lastErr;
      const ra = Number(retryAfter);
      if (Number.isFinite(ra) && ra > 0) wait = Math.min(ra * 1000, 30000);
    }
    throw lastErr;
  }

  private cachePath(key: string): string | undefined {
    if (!this.o.cacheDir) return undefined;
    if (this.cacheReady === undefined) {
      this.cacheReady = prepareCacheDir(this.o.cacheDir);
      if (!this.cacheReady) this.log(`osv: cache directory ${this.o.cacheDir} is not a private directory owned by this user; cache disabled`);
    }
    if (!this.cacheReady) return undefined;
    return join(this.o.cacheDir, "osv", key + ".json");
  }

  private readCache<T>(key: string, ttl: number): T | undefined {
    const p = this.cachePath(key);
    if (!p) return undefined;
    try {
      assertNoSymlinkBelow(this.o.cacheDir!, p);
      const e = JSON.parse(readFileSync(p, "utf8")) as CacheEntry<T>;
      if (typeof e?.storedAt !== "number" || !Number.isFinite(e.storedAt) || e.data === undefined) return undefined;
      const age = this.o.now() - e.storedAt;
      if (age < -MAX_CLOCK_SKEW_MS) {
        this.log(`osv: ignoring cache entry ${key} stamped in the future`);
        return undefined;
      }
      const fresh = age <= ttl;
      if (fresh || (this.o.offline && this.o.staleWhenOffline)) return e.data;
      return undefined;
    } catch {
      return undefined;
    }
  }

  private writeCache(key: string, data: unknown): void {
    const p = this.cachePath(key);
    if (!p) return;
    try {
      writeFileNoFollow(p, JSON.stringify({ storedAt: this.o.now(), data } satisfies CacheEntry<unknown>), {
        root: this.o.cacheDir!,
        mode: 0o600,
        dirMode: 0o700,
      });
    } catch (e) {
      this.log(`osv: cache write failed: ${(e as Error).message}`);
    }
  }
}

function isObj(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

export function queryKey(p: OsvPackageQuery): string {
  return sha256(["query", p.ecosystem, p.name, p.version].join("\u0000"));
}

export function vulnKey(id: string): string {
  return sha256("vuln\u0000" + id);
}
