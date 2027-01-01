// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { isRestrictedRecord, OsvClient } from "../../src/sca/osv.js";
import { startStub } from "./osv-stub.js";

const noSleep = async (): Promise<void> => undefined;

function tempDir(): string {
  return mkdtempSync(join(tmpdir(), "bf-osv-"));
}

const LODASH = { ecosystem: "npm", name: "lodash", version: "4.17.15" };
const SAFE = { ecosystem: "npm", name: "left-pad", version: "1.3.0" };

test("querybatch follows next_page_token only for the paged query", async () => {
  const stub = await startStub({
    query: (q) => {
      if (q.package.name !== "lodash") return { vulns: [] };
      if (!q.page_token) return { vulns: [{ id: "GHSA-aaaa-aaaa-aaaa" }, { id: "CGA-1234-5678" }], next_page_token: "p2" };
      return { vulns: [{ id: "GHSA-bbbb-bbbb-bbbb" }, { id: "WOLFI-0001" }] };
    },
    vulns: {},
  });
  try {
    const c = new OsvClient({ baseUrl: stub.url, sleep: noSleep });
    const r = await c.queryPackages([LODASH, SAFE]);
    assert.deepEqual(r, [["GHSA-aaaa-aaaa-aaaa", "GHSA-bbbb-bbbb-bbbb"], []]);
    assert.equal(stub.batches.length, 2);
    assert.equal(stub.batches[1]!.length, 1);
    assert.equal(stub.batches[1]![0]!.page_token, "p2");
    assert.equal(c.stats.dropped, 2);
  } finally {
    await stub.close();
  }
});

test("queries are sent in chunks of 1000", async () => {
  const stub = await startStub({ query: () => ({ vulns: [] }), vulns: {} });
  try {
    const pkgs = Array.from({ length: 1500 }, (_, i) => ({ ecosystem: "npm", name: "p" + i, version: "1.0.0" }));
    const r = await new OsvClient({ baseUrl: stub.url, sleep: noSleep }).queryPackages(pkgs);
    assert.equal(r.length, 1500);
    assert.ok(r.every((x) => Array.isArray(x) && x.length === 0));
    assert.deepEqual(stub.batches.map((b) => b.length), [1000, 500]);
  } finally {
    await stub.close();
  }
});

test("retries 429 and 5xx with backoff, then succeeds", async () => {
  const stub = await startStub({ query: () => ({ vulns: [{ id: "GHSA-cccc-cccc-cccc" }] }), vulns: {}, failures: [503, 429, 500] });
  const sleeps: number[] = [];
  try {
    const c = new OsvClient({ baseUrl: stub.url, backoffMs: 10, sleep: async (ms) => void sleeps.push(ms) });
    const r = await c.queryPackages([LODASH]);
    assert.deepEqual(r, [["GHSA-cccc-cccc-cccc"]]);
    assert.equal(stub.requests, 4);
    assert.deepEqual(sleeps, [10, 20, 40]);
  } finally {
    await stub.close();
  }
});

test("gives up after 3 retries and reports the package as unknown", async () => {
  const stub = await startStub({ query: () => ({ vulns: [] }), vulns: {}, failures: [502, 502, 502, 502, 502] });
  const logs: string[] = [];
  try {
    const c = new OsvClient({ baseUrl: stub.url, sleep: noSleep, log: (m) => logs.push(m) });
    const r = await c.queryPackages([LODASH]);
    assert.deepEqual(r, [null]);
    assert.equal(stub.requests, 4);
    assert.equal(c.stats.missing, 1);
    assert.match(logs.join("\n"), /HTTP 502/);
  } finally {
    await stub.close();
  }
});

test("client errors are not retried", async () => {
  const stub = await startStub({ query: () => ({ vulns: [] }), vulns: {}, failures: [400] });
  try {
    const r = await new OsvClient({ baseUrl: stub.url, sleep: noSleep }).queryPackages([LODASH]);
    assert.deepEqual(r, [null]);
    assert.equal(stub.requests, 1);
  } finally {
    await stub.close();
  }
});

test("disk cache serves later runs and offline mode never touches the network", async () => {
  const dir = tempDir();
  const rec = { id: "GHSA-dddd-dddd-dddd", summary: "Prototype pollution", aliases: ["CVE-2020-0001"] };
  const stub = await startStub({ query: (q) => ({ vulns: q.package.name === "lodash" ? [{ id: rec.id }] : [] }), vulns: { [rec.id]: rec } });
  try {
    const online = new OsvClient({ baseUrl: stub.url, cacheDir: dir, sleep: noSleep });
    assert.deepEqual(await online.queryPackages([LODASH]), [[rec.id]]);
    assert.deepEqual(await online.getVuln(rec.id), rec);
    assert.equal(online.stats.network, 2);
    const before = stub.requests;

    const again = new OsvClient({ baseUrl: stub.url, cacheDir: dir, sleep: noSleep });
    assert.deepEqual(await again.queryPackages([LODASH]), [[rec.id]]);
    assert.deepEqual(await again.getVuln(rec.id), rec);
    assert.equal(again.stats.cache, 2);
    assert.equal(stub.requests, before);

    const offline = new OsvClient({ baseUrl: "http://127.0.0.1:1", cacheDir: dir, offline: true });
    assert.deepEqual(await offline.queryPackages([LODASH, SAFE]), [[rec.id], null]);
    assert.deepEqual(await offline.getVuln(rec.id), rec);
    assert.equal(await offline.getVuln("GHSA-not-cached"), null);
    assert.equal(stub.requests, before);
  } finally {
    await stub.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("expired cache entries are refetched online and kept for offline use", async () => {
  const dir = tempDir();
  const stub = await startStub({ query: () => ({ vulns: [{ id: "GHSA-eeee-eeee-eeee" }] }), vulns: {} });
  try {
    let now = 1_000_000;
    const c1 = new OsvClient({ baseUrl: stub.url, cacheDir: dir, now: () => now, sleep: noSleep });
    await c1.queryPackages([LODASH]);
    assert.equal(stub.batches.length, 1);
    now += 25 * 3600 * 1000;
    const c2 = new OsvClient({ baseUrl: stub.url, cacheDir: dir, now: () => now, sleep: noSleep });
    await c2.queryPackages([LODASH]);
    assert.equal(stub.batches.length, 2);
    now += 25 * 3600 * 1000;
    const strict = new OsvClient({ cacheDir: dir, offline: true, staleWhenOffline: false, now: () => now });
    assert.deepEqual(await strict.queryPackages([LODASH]), [null]);
    const lenient = new OsvClient({ cacheDir: dir, offline: true, now: () => now });
    assert.deepEqual(await lenient.queryPackages([LODASH]), [["GHSA-eeee-eeee-eeee"]]);
  } finally {
    await stub.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("restricted and withdrawn records are dropped; BF_OSV_URL sets the base URL", async () => {
  const stub = await startStub({
    query: () => ({ vulns: [] }),
    vulns: {
      "GHSA-ffff-ffff-ffff": { id: "GHSA-ffff-ffff-ffff", database_specific: { source: "https://packages.cgr.dev/chainguard/osv/x.json" } },
      "GHSA-gggg-gggg-gggg": { id: "GHSA-gggg-gggg-gggg", withdrawn: "2024-01-01T00:00:00Z" },
      "GHSA-hhhh-hhhh-hhhh": { id: "GHSA-hhhh-hhhh-hhhh", summary: "ok" },
    },
  });
  const prev = process.env["BF_OSV_URL"];
  process.env["BF_OSV_URL"] = stub.url;
  try {
    const c = new OsvClient({ sleep: noSleep });
    assert.equal(c.baseUrl, stub.url);
    assert.deepEqual(await c.lookupVuln("GHSA-ffff-ffff-ffff"), { rec: null, reason: "restricted" });
    assert.deepEqual(await c.lookupVuln("GHSA-gggg-gggg-gggg"), { rec: null, reason: "withdrawn" });
    assert.deepEqual(await c.lookupVuln("CGA-xxxx"), { rec: null, reason: "restricted" });
    assert.deepEqual(await c.lookupVuln("GHSA-zzzz-zzzz-zzzz"), { rec: null, reason: "missing" });
    assert.equal((await c.getVuln("GHSA-hhhh-hhhh-hhhh"))?.summary, "ok");
    assert.ok(!stub.vulnGets.includes("CGA-xxxx"));
    assert.equal(isRestrictedRecord({ id: "WOLFI-2024-1" }), true);
    assert.equal(isRestrictedRecord({ id: "GHSA-1", database_specific: { source: "Wolfi" } }), true);
    assert.equal(isRestrictedRecord({ id: "GHSA-1" }), false);
  } finally {
    if (prev === undefined) delete process.env["BF_OSV_URL"];
    else process.env["BF_OSV_URL"] = prev;
    await stub.close();
  }
});

test("cache entries stamped in the future are ignored and the network is asked", async () => {
  const dir = tempDir();
  const stub = await startStub({ query: () => ({ vulns: [{ id: "GHSA-ffff-ffff-ffff" }] }), vulns: {} });
  try {
    const now = 1_000_000;
    const { mkdirSync, writeFileSync } = await import("node:fs");
    const { queryKey } = await import("../../src/sca/osv.js");
    mkdirSync(join(dir, "osv"), { recursive: true, mode: 0o700 });
    writeFileSync(join(dir, "osv", queryKey(LODASH) + ".json"), JSON.stringify({ storedAt: 9e15, data: [] }));
    const c = new OsvClient({ baseUrl: stub.url, cacheDir: dir, now: () => now, sleep: noSleep });
    assert.deepEqual(await c.queryPackages([LODASH]), [["GHSA-ffff-ffff-ffff"]]);
    assert.equal(stub.batches.length, 1);
    assert.equal(c.stats.cache, 0);
  } finally {
    await stub.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a symlinked osv cache subdirectory is neither read nor written", async () => {
  const dir = tempDir();
  const outside = tempDir();
  const stub = await startStub({ query: () => ({ vulns: [] }), vulns: {} });
  try {
    const { existsSync, readdirSync, symlinkSync } = await import("node:fs");
    symlinkSync(outside, join(dir, "osv"));
    const logs: string[] = [];
    const c = new OsvClient({ baseUrl: stub.url, cacheDir: dir, sleep: noSleep, log: (m) => logs.push(m) });
    assert.deepEqual(await c.queryPackages([LODASH]), [[]]);
    assert.equal(readdirSync(outside).length, 0);
    assert.ok(existsSync(join(dir, "osv")));
    assert.ok(logs.some((l) => /cache write failed/.test(l)));
  } finally {
    await stub.close();
    rmSync(dir, { recursive: true, force: true });
    rmSync(outside, { recursive: true, force: true });
  }
});

test("an unreadable answer for a package is no answer, not a clean one", async () => {
  for (const result of [null, "x", { vulns: "x" }, { vulns: [{}] }, { vulns: [null] }]) {
    const c = new OsvClient({ baseUrl: "http://osv.invalid", retries: 0, fetch: async () => ({ status: 200, headers: { get: () => null }, text: async () => JSON.stringify({ results: [result] }) }) });
    assert.deepEqual(await c.queryPackages([{ ecosystem: "npm", name: "a", version: "1.0.0" }]), [null], JSON.stringify(result));
  }
});

test("a withdrawal hides an advisory only once its date has passed", async () => {
  const lookup = async (withdrawn: unknown): Promise<string | undefined> => {
    const c = new OsvClient({ baseUrl: "http://osv.invalid", now: () => Date.parse("2026-06-01T00:00:00Z"), fetch: async () => ({ status: 200, headers: { get: () => null }, text: async () => JSON.stringify({ id: "GHSA-x", withdrawn }) }) });
    return (await c.lookupVuln("GHSA-x")).reason;
  };
  assert.equal(await lookup("2026-05-31T00:00:00Z"), "withdrawn");
  for (const no of ["2027-01-01T00:00:00Z", "someday", true]) assert.equal(await lookup(no), undefined, String(no));
});
