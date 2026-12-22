// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { Finding } from "../../src/model.js";
import { DEFAULT_KEV_URL, KEV_TTL_MS, kevSource, loadKev, markExploited, parseKev, type KevOptions } from "../../src/sca/kev.js";
import { FIXTURES } from "./helpers.js";

const SAMPLE = readFileSync(join(FIXTURES, "kev-sample.json"), "utf8");
const NOW = Date.parse("2026-12-22T00:00:00Z");
const DAY = 24 * 3600 * 1000;
let hosts = 0;

/** Options with a fetch that answers with the given responses in turn and repeats the last. */
function feed(...answers: (string | number | Error)[]): KevOptions & { calls: string[] } {
  const calls: string[] = [];
  return {
    calls,
    // Its own URL each time: a failed download is remembered per URL.
    source: { url: `https://kev${hosts++}.test/feed.json` },
    now: () => NOW,
    backoffMs: 1,
    fetch: async (url) => {
      const a = answers[Math.min(calls.length, answers.length - 1)]!;
      calls.push(url);
      if (a instanceof Error) throw a;
      return typeof a === "number" ? { status: a, text: async () => "" } : { status: 200, text: async () => a };
    },
  };
}

function dep(ruleId: string, references: string[] = []): Finding {
  return { fingerprint: `bf1:${ruleId}`, kind: "dependency", ruleId, title: "t", description: "d", severity: "medium", confidence: 1, references, source: "bf-sca" };
}

async function withDir(fn: (dir: string) => Promise<void>): Promise<void> {
  const dir = mkdtempSync(join(tmpdir(), "bf-kev-"));
  try {
    await fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test("kev: marks findings by alias and own id, and states what it was checked against", async () => {
  const o = feed(SAMPLE);
  const findings = [dep("GHSA-aaaa-aaaa-aaaa", ["GHSA-aaaa-aaaa-aaaa", "CVE-2025-55182"]), dep("CVE-2026-140097"), dep("GHSA-bbbb-bbbb-bbbb", ["CVE-2020-8203"]), dep("GHSA-cccc-cccc-cccc", ["https://nvd.nist.gov/vuln/detail/CVE-2025-55182"]), { ...dep("CVE-2025-29927"), kind: "code" as const }];
  const r = await markExploited(findings, () => loadKev(o));
  assert.deepEqual(r.findings.map((f) => f.exploited), [
    { source: "cisa-kev", cves: ["CVE-2025-55182"], dateAdded: "2025-12-05", ransomware: true },
    { source: "cisa-kev", cves: ["CVE-2026-140097"], dateAdded: "2026-12-11", ransomware: false },
    undefined,
    undefined,
    undefined,
  ]);
  assert.deepEqual(r.catalog, { source: "cisa-kev", status: "current", catalogVersion: "2026.12.18", released: "2026-12-18T19:46:51.561Z", entries: 5, findingsWithoutCve: 1, fetchedAt: "2026-12-22T00:00:00.000Z" });
  assert.equal(findings[0]!.exploited, undefined, "the input is not changed");
});

test("kev: no request when no finding has a CVE id", async () => {
  const o = feed(SAMPLE);
  const r = await markExploited([dep("GHSA-aaaa-aaaa-aaaa")], () => loadKev(o));
  assert.deepEqual(r.catalog, { source: "cisa-kev", status: "not-needed", findingsWithoutCve: 1 });
  assert.equal(o.calls.length, 0);
});

test("kev: a feed that cannot be used is unavailable, never an empty list", async () => {
  const j = JSON.parse(SAMPLE) as { count: number; vulnerabilities: Record<string, unknown>[] };
  const cases: [string, string | number | Error, RegExp][] = [
    ["not JSON", "<html>Access Denied</html>", /not valid JSON/],
    ["cut off", SAMPLE.slice(0, SAMPLE.length / 2), /not valid JSON/],
    ["null", "null", /expected fields/],
    ["no list", JSON.stringify({ ...j, vulnerabilities: undefined }), /expected fields/],
    ["no release date", JSON.stringify({ ...j, dateReleased: "soon" }), /expected fields/],
    ["empty list", JSON.stringify({ ...j, count: 0, vulnerabilities: [] }), /empty/],
    ["fewer than counted", JSON.stringify({ ...j, vulnerabilities: j.vulnerabilities.slice(1) }), /incomplete/],
    ["one entry many times", JSON.stringify({ ...j, vulnerabilities: j.vulnerabilities.map(() => j.vulnerabilities[0]) }), /entry twice/],
    ["bad id", JSON.stringify({ ...j, vulnerabilities: [{ ...j.vulnerabilities[0], cveID: "CVE-1" }, ...j.vulnerabilities.slice(1)] }), /cannot be read/],
    ["null entry", JSON.stringify({ ...j, vulnerabilities: [null, ...j.vulnerabilities.slice(1)] }), /cannot be read/],
    ["forbidden", 403, /HTTP 403/],
    ["server error", 503, /HTTP 503/],
    ["no connection", new Error("ECONNREFUSED"), /download failed/],
  ];
  for (const [name, reply, why] of cases) {
    await withDir(async (cacheDir) => {
      const { findings, catalog } = await markExploited([dep("CVE-2025-55182")], () => loadKev({ ...feed(reply), cacheDir }));
      assert.equal(catalog.status, "unavailable", name);
      assert.match(catalog.detail!, why, name);
      assert.equal(catalog.entries, undefined, name);
      assert.equal(findings[0]!.exploited, undefined, name);
      assert.ok(!readdirSync(cacheDir).includes("kev"), `${name}: nothing bad is cached`);
    });
  }
});

test("kev: a release date in the future says nothing about age, so the copy is not called current", async () => {
  const j = JSON.parse(SAMPLE) as object;
  const at = (dateReleased: string): Promise<{ status: string; detail?: string }> => loadKev(feed(JSON.stringify({ ...j, dateReleased })));
  const far = await at("2099-01-01T00:00:00Z");
  assert.equal(far.status, "stale");
  assert.match(far.detail!, /released in the future, on 2099-01-01/);
  assert.equal((await at(new Date(NOW + 60_000).toISOString())).status, "current", "clocks differ a little");
});

test("kev: retries once, then stops asking for a while", async () => {
  const flaky = feed(503, SAMPLE);
  assert.equal((await loadKev(flaky)).status, "current");
  assert.equal(flaky.calls.length, 2);
  const dead = feed(new Error("down"));
  await loadKev(dead);
  await loadKev(dead);
  assert.equal(dead.calls.length, 2, "one try and one retry, none for the second scan");
  await loadKev({ ...dead, now: () => NOW + 10 * 60 * 1000 });
  assert.equal(dead.calls.length, 4);
  const denied = feed(403);
  await loadKev(denied);
  assert.equal(denied.calls.length, 1);
});

test("kev: cached for a day; an old copy is used but called stale", async () => {
  await withDir(async (cacheDir) => {
    const o = { ...feed(SAMPLE, 503), cacheDir };
    assert.equal((await loadKev(o)).status, "current");
    assert.equal((await loadKev({ ...o, now: () => NOW + KEV_TTL_MS })).status, "current");
    assert.equal(o.calls.length, 1);
    assert.equal((await loadKev({ ...o, offline: true, now: () => NOW + DAY / 2 })).status, "current", "offline with a fresh copy");
    const offline = await loadKev({ ...o, offline: true, now: () => NOW + 3 * DAY });
    assert.equal(offline.status, "stale");
    assert.match(offline.detail!, /fetched 3 days ago \(offline\)/);
    assert.equal(o.calls.length, 1, "offline makes no request");
    const failed = await loadKev({ ...o, now: () => NOW + 2 * DAY });
    assert.equal(failed.status, "stale");
    assert.match(failed.detail!, /HTTP 503/);
    assert.ok(failed.catalog!.entries.has("CVE-2025-55182"));
    assert.equal(failed.fetchedAt, new Date(NOW).toISOString());
  });
});

test("kev: a feed that stopped being updated is stale even when freshly downloaded", async () => {
  const r = await loadKev({ ...feed(SAMPLE), now: () => NOW + 60 * DAY });
  assert.equal(r.status, "stale");
  assert.match(r.detail!, /released 63 days ago/);
});

test("kev: a damaged or future cache entry is not used", async () => {
  await withDir(async (cacheDir) => {
    const o = { ...feed(SAMPLE), cacheDir };
    await loadKev(o);
    const file = join(cacheDir, "kev", readdirSync(join(cacheDir, "kev"))[0]!);
    const good = JSON.parse(readFileSync(file, "utf8")) as { data: string };
    for (const bad of ["{", JSON.stringify({ storedAt: NOW, data: "{}" }), JSON.stringify({ storedAt: NOW + DAY, data: good.data }), JSON.stringify({ data: good.data })]) {
      writeFileSync(file, bad);
      const r = await loadKev({ ...o, offline: true });
      assert.equal(r.status, "unavailable");
      assert.match(r.detail!, /offline, and no copy is cached/);
    }
  });
});

test("kev: which source is asked", () => {
  assert.deepEqual(kevSource({}), { url: DEFAULT_KEV_URL });
  assert.deepEqual(kevSource({ BF_KEV_URL: "http://mirror/kev.json", BF_OSV_URL: "http://mirror" }), { url: "http://mirror/kev.json" });
  assert.equal(kevSource({ BF_KEV_URL: "off" }).url, null);
  assert.equal(kevSource({ BF_OSV_URL: "http://mirror" }).url, null);
});

test("live KEV feed (BF_LIVE=1)", { skip: process.env["BF_LIVE"] !== "1" }, async () => {
  const r = await loadKev({ source: { url: DEFAULT_KEV_URL } });
  assert.equal(r.status, "current", r.detail);
  assert.ok(r.catalog!.entries.size > 1500);
  assert.ok(r.catalog!.entries.has("CVE-2021-44228"));
  assert.ok(parseKev(SAMPLE).entries.size === 5);
});
