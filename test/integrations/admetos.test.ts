// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Checks the Admetos integration artifacts in integrations/admetos against the
// rules the Admetos app manifest spec states (id pattern, reserved ids, the
// closed scope vocabulary, the event namespace, tool declarations, object
// declarations). The checks are re-implemented here from the published rules;
// nothing is imported from Admetos.

import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

type Json = null | boolean | number | string | Json[] | { [k: string]: Json };
type Obj = { [k: string]: Json };

function findRepoRoot(start: string): string {
  let dir = start;
  for (;;) {
    const pkg = join(dir, "package.json");
    if (existsSync(pkg) && existsSync(join(dir, "integrations", "admetos"))) return dir;
    const up = dirname(dir);
    if (up === dir) throw new Error("repository root not found");
    dir = up;
  }
}

const ROOT = findRepoRoot(dirname(fileURLToPath(import.meta.url)));
const DIR = join(ROOT, "integrations", "admetos");
const FIXTURES = join(ROOT, "test", "fixtures", "integrations", "admetos");

function readJson(path: string): Json {
  return JSON.parse(readFileSync(path, "utf8")) as Json;
}
function obj(v: Json | undefined, at: string): Obj {
  assert.ok(v !== null && typeof v === "object" && !Array.isArray(v), `${at} is an object`);
  return v as Obj;
}
function arr(v: Json | undefined, at: string): Json[] {
  assert.ok(Array.isArray(v), `${at} is an array`);
  return v;
}
function str(v: Json | undefined, at: string): string {
  assert.equal(typeof v, "string", `${at} is a string`);
  return v as string;
}

// ---- the rules, restated from the Admetos manifest spec ----------------------

const APP_ID = /^[a-z][a-z0-9-]*[a-z0-9]$/;
const RESERVED_IDS = ["accounts", "admetos", "agents", "billing", "console", "edge", "events", "mcp", "research", "connections", "cards", "messaging", "drive", "collab"];
const SCOPE_VOCABULARY = [
  "openid", "profile", "email", "offline_access", "org:read", "org:admin",
  "events:publish", "events:subscribe", "events:read", "context:read", "context:write",
  "agents:read", "agents:act", "wallet:read", "wallet:charge", "wallet:govern", "cards:pay",
  "drive:read", "drive:write", "drive:app", "realtime:subscribe", "connections:read", "connections:use",
  "research:read", "research:run", "catalog:call", "messaging:read", "messaging:send",
];
const PERSON_SCOPES = ["openid", "profile", "email", "offline_access", "org:admin"];
const EVENT_TYPE = /^com\.admetos\.[a-z][a-z0-9-]*\.[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*$/;
const TYPE_FILTER = /^com\.admetos\.(([a-z0-9_.-]+|\*)(\.\*)?|\*\.[a-z][a-z0-9_]*\.([a-z][a-z0-9_]*|\*))$/;
const TOOL_NAME = /^[A-Za-z0-9_.-]{1,128}$/;
const FEDERATED_TOOL_NAME = /^[A-Za-z0-9_-]{1,64}$/;
const EFFECTS = ["read", "write", "destructive", "external"];
const ENVIRONMENTS = ["production", "staging", "development"];
const CALL_POINTER = /^\/(arguments|result)(\/([^~/]|~[01])*)*$/;
const OBJECT_KIND = /^[a-z][a-z0-9_]{0,39}$/;
const UNIVERSAL_KINDS = ["person", "organization", "agent", "work", "document", "thread", "message", "meeting", "run", "file", "claim"];
const RUNTIME_WORDS = /deploy|rollback|migration|infrastructure|cluster|production|staging/i;
const PLACEHOLDER_HOST = "blackfortress.invalid";

function isHttpsUrl(v: string): boolean {
  try {
    return new URL(v).protocol === "https:";
  } catch {
    return false;
  }
}
function host(u: string): string {
  return new URL(u.replace("{id}", "x")).host;
}

/** Same matching the bus applies: exact, `prefix.*`, or an app wildcard `com.admetos.*.<entity>.<verb|*>`. */
function filterMatches(filter: string, type: string): boolean {
  if (filter === "com.admetos.*") return true;
  const wild = /^com\.admetos\.\*\.([a-z][a-z0-9_]*)\.([a-z][a-z0-9_]*|\*)$/.exec(filter);
  if (wild) {
    const t = /^com\.admetos\.([a-z][a-z0-9-]*)\.([a-z][a-z0-9_]*)\.([a-z][a-z0-9_]*)$/.exec(type);
    return !!t && t[2] === wild[1] && (wild[2] === "*" || t[3] === wild[2]);
  }
  if (filter.endsWith(".*")) return type.startsWith(filter.slice(0, -1));
  return filter === type;
}

/** Every problem the manifest has against the rules above. Empty means it conforms. */
export function manifestProblems(m: Obj): string[] {
  const p: string[] = [];
  const id = typeof m["id"] === "string" ? m["id"] : "";
  if (m["manifestVersion"] !== 1) p.push("manifestVersion must be 1");
  if (!(id.length >= 2 && id.length <= 40 && APP_ID.test(id))) p.push(`id ${id} does not fit the slug pattern`);
  if (RESERVED_IDS.includes(id)) p.push(`id ${id} is reserved`);
  const name = m["name"];
  if (typeof name !== "string" || name.length < 1 || name.length > 60) p.push("name must be 1 to 60 characters");
  const description = m["description"];
  if (typeof description !== "string" || description.length < 1 || description.length > 280) p.push("description must be 1 to 280 characters");
  if (typeof m["homepage"] !== "string" || !isHttpsUrl(m["homepage"])) p.push("homepage must be https");
  const publisher = (m["publisher"] ?? {}) as Obj;
  if (typeof publisher["url"] !== "string" || !isHttpsUrl(publisher["url"])) p.push("publisher.url must be https");

  const auth = (m["auth"] ?? {}) as Obj;
  const redirects = (Array.isArray(auth["redirectUris"]) ? auth["redirectUris"] : []) as string[];
  if (redirects.length < 1 || redirects.length > 10) p.push("auth.redirectUris needs 1 to 10 entries");
  for (const r of redirects) if (!isHttpsUrl(r)) p.push(`redirect ${r} is not https`);
  const scopes = (Array.isArray(auth["scopes"]) ? auth["scopes"] : []) as string[];
  if (!scopes.includes("openid")) p.push("openid is required");
  for (const s of scopes) if (!SCOPE_VOCABULARY.includes(s)) p.push(`scope ${s} is not in the closed vocabulary`);
  if (new Set(scopes).size !== scopes.length) p.push("a scope is listed twice");
  const agents = auth["agents"] as Obj | undefined;
  for (const s of (agents?.["scopes"] ?? []) as string[]) {
    if (PERSON_SCOPES.includes(s)) p.push(`agents.scopes: ${s} belongs to a person`);
    else if (!scopes.includes(s)) p.push(`agents.scopes: ${s} is not in auth.scopes`);
  }
  const logout = auth["backchannelLogoutUri"];
  if (typeof logout === "string") {
    if (!isHttpsUrl(logout)) p.push("backchannelLogoutUri must be https");
    else if (!redirects.some((r) => isHttpsUrl(r) && host(r) === host(logout))) p.push("backchannelLogoutUri host matches no redirect host");
  }

  const events = (m["events"] ?? {}) as Obj;
  const publishes = (events["publishes"] ?? []) as Obj[];
  const subscribes = (events["subscribes"] ?? []) as Obj[];
  for (const e of publishes) {
    const type = String(e["type"]);
    if (!EVENT_TYPE.test(type)) p.push(`event type ${type} does not fit com.admetos.<app>.<entity>.<verb>`);
    if (!type.startsWith(`com.admetos.${id}.`)) p.push(`publishes ${type} outside com.admetos.${id}.*`);
    if (typeof e["description"] === "string" && e["description"].length > 200) p.push(`${type}: description over 200 characters`);
    if (e["schema"] !== undefined && !(typeof e["schema"] === "string" && isHttpsUrl(e["schema"]))) p.push(`${type}: schema must be https`);
  }
  if (publishes.length && !scopes.includes("events:publish")) p.push("publishes events without events:publish");
  for (const s of subscribes) {
    if (!TYPE_FILTER.test(String(s["filter"]))) p.push(`filter ${String(s["filter"])} is not a valid type filter`);
    if (typeof s["endpoint"] !== "string" || !isHttpsUrl(s["endpoint"])) p.push("subscription endpoint must be https");
  }
  if (subscribes.length && !scopes.includes("events:subscribe")) p.push("subscribes without events:subscribe");

  const mcp = m["mcp"] as Obj | undefined;
  if (mcp) {
    if (typeof mcp["url"] !== "string" || !isHttpsUrl(mcp["url"])) p.push("mcp.url must be https");
    if (!scopes.some((s) => !PERSON_SCOPES.includes(s))) p.push("mcp needs a scope an installation can grant");
    const tools = (mcp["tools"] ?? []) as Obj[];
    const byName = new Map(tools.map((t) => [String(t["name"]), t]));
    if (byName.size !== tools.length) p.push("each tool once");
    for (const t of tools) {
      const tn = String(t["name"]);
      const at = `mcp.tools.${tn}`;
      if (!TOOL_NAME.test(tn)) p.push(`${at}: bad name`);
      if (!FEDERATED_TOOL_NAME.test(`${id}_${tn}`)) p.push(`${at}: federated name ${id}_${tn} does not fit the gateway`);
      const effect = String(t["effect"]);
      if (!EFFECTS.includes(effect)) p.push(`${at}: effect ${effect} unknown`);
      if (effect === "read" && (t["compensation"] !== undefined || t["cardinality"] !== undefined)) p.push(`${at}: a read changes nothing`);
      const env = t["environment"];
      if (env !== undefined && !(typeof env === "string" ? ENVIRONMENTS.includes(env) : typeof (env as Obj)["argument"] === "string")) p.push(`${at}: bad environment`);
      if (RUNTIME_WORDS.test(tn) && env === undefined) p.push(`${at}: acts on a runtime and must declare environment`);
      const target = t["target"] as Obj | undefined;
      if (target !== undefined && !(typeof target["argument"] === "string" && target["argument"].length >= 1 && target["argument"].length <= 64)) p.push(`${at}: bad target`);
      if (t["output"] !== undefined && !["trusted", "untrusted"].includes(String(t["output"]))) p.push(`${at}: bad output`);
      const comp = t["compensation"];
      if (comp !== undefined && typeof comp !== "string") {
        const c = comp as Obj;
        const inverse = byName.get(String(c["tool"]));
        if (!inverse) p.push(`${at}.compensation: ${String(c["tool"])} is not in mcp.tools`);
        else if (inverse["effect"] === "read") p.push(`${at}.compensation: inverse is a read`);
        else if (inverse["effect"] === "external") p.push(`${at}.compensation: inverse is external`);
        for (const ptr of Object.values((c["arguments"] ?? {}) as Obj)) if (!CALL_POINTER.test(String(ptr))) p.push(`${at}.compensation: bad pointer ${String(ptr)}`);
      } else if (comp !== undefined && !["none", "manual"].includes(comp)) p.push(`${at}: bad compensation`);
      const observe = t["observe"] as Obj | undefined;
      if (observe) {
        const reader = byName.get(String(observe["tool"]));
        if (!reader) p.push(`${at}.observe: ${String(observe["tool"])} is not in mcp.tools`);
        else if (reader["effect"] !== "read") p.push(`${at}.observe: observer is not a read`);
        for (const ptr of Object.values((observe["arguments"] ?? {}) as Obj)) if (!CALL_POINTER.test(String(ptr))) p.push(`${at}.observe: bad pointer ${String(ptr)}`);
      }
    }
  }

  const hosts = new Set([m["homepage"], ...redirects].filter((u): u is string => typeof u === "string" && isHttpsUrl(u)).map(host));
  const objects = (m["objects"] ?? []) as Obj[];
  if (new Set(objects.map((o) => o["kind"])).size !== objects.length) p.push("objects: each kind once");
  for (const o of objects) {
    const kind = String(o["kind"]);
    const url = String(o["url"]);
    if (!OBJECT_KIND.test(kind)) p.push(`objects.${kind}: bad kind`);
    if (!UNIVERSAL_KINDS.includes(String(o["is"]))) p.push(`objects.${kind}: is must be a universal kind`);
    if (!url.startsWith("https://") || url.split("{id}").length !== 2) p.push(`objects.${kind}: url must be https with one {id}`);
    else if (!hosts.has(host(url))) p.push(`objects.${kind}: url host is not the homepage or a redirect host`);
    if ((o["is"] === "claim") !== (kind === "claim")) p.push(`objects.${kind}: claim mismatch`);
  }
  return p;
}

// ---- a small JSON Schema checker for the keywords the event schemas use -------

function schemaErrors(schema: Obj, value: Json, root: Obj, at = "$"): string[] {
  const ref = schema["$ref"];
  if (typeof ref === "string") {
    const m = /^#\/\$defs\/(.+)$/.exec(ref);
    assert.ok(m, `unsupported $ref ${ref}`);
    return schemaErrors(obj((root["$defs"] as Obj)[m[1]!], ref), value, root, at);
  }
  const errs: string[] = [];
  if ("const" in schema && JSON.stringify(schema["const"]) !== JSON.stringify(value)) errs.push(`${at}: not the constant`);
  if (Array.isArray(schema["enum"]) && !schema["enum"].some((e) => JSON.stringify(e) === JSON.stringify(value))) errs.push(`${at}: not in enum`);
  const type = schema["type"];
  const isPlainObject = value !== null && typeof value === "object" && !Array.isArray(value);
  if (type === "object" || (type === undefined && isPlainObject)) {
    if (value === null || typeof value !== "object" || Array.isArray(value)) return [...errs, `${at}: not an object`];
    const props = (schema["properties"] ?? {}) as Obj;
    for (const r of (schema["required"] ?? []) as string[]) if (!(r in value)) errs.push(`${at}.${r}: required`);
    for (const [k, v] of Object.entries(value)) {
      if (k in props) errs.push(...schemaErrors(obj(props[k], k), v, root, `${at}.${k}`));
      else if (schema["additionalProperties"] === false) errs.push(`${at}.${k}: not allowed`);
    }
  } else if (type === "array") {
    if (!Array.isArray(value)) return [...errs, `${at}: not an array`];
    if (typeof schema["minItems"] === "number" && value.length < schema["minItems"]) errs.push(`${at}: too few items`);
    if (typeof schema["maxItems"] === "number" && value.length > schema["maxItems"]) errs.push(`${at}: too many items`);
    if (schema["items"]) value.forEach((v, i) => errs.push(...schemaErrors(obj(schema["items"], "items"), v, root, `${at}[${i}]`)));
  } else if (type === "string") {
    if (typeof value !== "string") return [...errs, `${at}: not a string`];
    if (typeof schema["pattern"] === "string" && !new RegExp(schema["pattern"], "u").test(value)) errs.push(`${at}: does not match pattern`);
    if (typeof schema["maxLength"] === "number" && value.length > schema["maxLength"]) errs.push(`${at}: too long`);
  } else if (type === "integer") {
    if (typeof value !== "number" || !Number.isInteger(value)) return [...errs, `${at}: not an integer`];
    if (typeof schema["minimum"] === "number" && value < schema["minimum"]) errs.push(`${at}: below minimum`);
  } else if (type === "boolean") {
    if (typeof value !== "boolean") errs.push(`${at}: not a boolean`);
  }
  for (const part of (schema["allOf"] ?? []) as Obj[]) {
    const cond = part["if"] as Obj | undefined;
    if (cond && schemaErrors(cond, value, root, at).length === 0 && part["then"]) errs.push(...schemaErrors(obj(part["then"], "then"), value, root, at));
  }
  return errs;
}

// ---- tests ---------------------------------------------------------------------

const manifest = obj(readJson(join(DIR, "admetos-app.json")), "manifest");
const tools = arr(obj(manifest["mcp"], "mcp")["tools"], "mcp.tools").map((t) => obj(t, "tool"));
const tool = (name: string): Obj => {
  const t = tools.find((x) => x["name"] === name);
  assert.ok(t, `tool ${name} is declared`);
  return t;
};

test("the manifest conforms to the Admetos manifest rules", () => {
  assert.deepEqual(manifestProblems(manifest), []);
});

test("the checker catches what the rules forbid", () => {
  const bad = structuredClone(manifest) as Obj;
  bad["id"] = "events";
  const auth = bad["auth"] as Obj;
  auth["scopes"] = [...(auth["scopes"] as string[]), "repos:write"];
  ((bad["events"] as Obj)["publishes"] as Obj[]).push({ type: "com.admetos.operate.task.created" });
  ((bad["mcp"] as Obj)["tools"] as Obj[]).push({ name: "deploy_preview", effect: "destructive" });
  ((bad["mcp"] as Obj)["tools"] as Obj[]).push({ name: "peek", effect: "read", compensation: "manual" });
  const problems = manifestProblems(bad);
  for (const needle of ["reserved", "repos:write", "outside com.admetos.events.*", "must declare environment", "a read changes nothing"]) {
    assert.ok(problems.some((x) => x.includes(needle)), `expected a problem mentioning ${needle}: ${problems.join("; ")}`);
  }
});

test("the manifest is the blackfortress app with a minimal scope set", () => {
  assert.equal(manifest["id"], "blackfortress");
  const auth = obj(manifest["auth"], "auth");
  assert.deepEqual(arr(auth["scopes"], "scopes"), ["openid", "profile", "email", "org:read", "events:publish", "events:subscribe", "connections:use"]);
  assert.deepEqual(arr(obj(auth["agents"], "agents")["scopes"], "agents.scopes"), ["org:read", "connections:use"]);
});

test("it publishes the four BlackFortress events, each with a schema on file", () => {
  const events = obj(manifest["events"], "events");
  const publishes = arr(events["publishes"], "publishes").map((e) => obj(e, "publish"));
  const names = ["scan.completed", "finding.opened", "finding.resolved", "fix.proposed"];
  assert.deepEqual(publishes.map((e) => e["type"]), names.map((n) => `com.admetos.blackfortress.${n}`));
  for (const n of names) {
    const entry = publishes.find((e) => e["type"] === `com.admetos.blackfortress.${n}`)!;
    const schemaUrl = str(entry["schema"], `${n}.schema`);
    const local = obj(readJson(join(DIR, "schemas", "events", `${n}.json`)), `${n} schema`);
    assert.equal(local["$id"], schemaUrl, `${n}: schema $id matches the manifest URL`);
  }
});

test("event schemas accept the example payloads and refuse free text and bad values", () => {
  for (const n of ["scan.completed", "finding.opened", "finding.resolved", "fix.proposed"]) {
    const schema = obj(readJson(join(DIR, "schemas", "events", `${n}.json`)), n);
    const valid = readJson(join(FIXTURES, "events", `${n}.valid.json`));
    const invalid = readJson(join(FIXTURES, "events", `${n}.invalid.json`));
    assert.deepEqual(schemaErrors(schema, valid, schema), [], `${n} valid example`);
    assert.ok(schemaErrors(schema, invalid, schema).length > 0, `${n} invalid example is refused`);
    const size = Buffer.byteLength(JSON.stringify(valid));
    assert.ok(size < 64 * 1024, `${n} example fits inline event data`);
  }
});

test("it subscribes to GitHub push, pull request and workflow run events", () => {
  const subs = arr(obj(manifest["events"], "events")["subscribes"], "subscribes").map((s) => String(obj(s, "sub")["filter"]));
  for (const type of [
    "com.admetos.connections.github.push",
    "com.admetos.connections.github_pull_request.changed",
    "com.admetos.connections.github_workflow_run.completed",
  ]) {
    assert.ok(subs.some((f) => filterMatches(f, type)), `a subscription receives ${type}`);
  }
});

test("tool declarations match what each BlackFortress MCP tool does", () => {
  const names = tools.map((t) => t["name"]);
  for (const n of ["scan_repository", "list_findings", "get_finding", "plan_fix", "verify_fix", "accept_risk", "open_fix_pull_request"]) {
    assert.ok(names.includes(n), `${n} is declared`);
  }
  assert.equal(tool("get_finding")["effect"], "read");
  assert.equal(tool("get_finding")["output"], "untrusted");
  assert.equal(tool("list_findings")["output"], "untrusted");
  assert.equal(tool("accept_risk")["effect"], "write");
  assert.deepEqual(tool("accept_risk")["compensation"], { tool: "remove_risk_acceptance", arguments: { finding: "/arguments/finding" } });
  assert.equal(tool("remove_risk_acceptance")["effect"], "write");
  assert.equal(tool("open_fix_pull_request")["effect"], "external");
  assert.equal(tool("open_fix_pull_request")["compensation"], "manual");
  for (const t of tools) {
    if (t["name"] !== "scan_repository" && t["name"] !== "list_findings") assert.deepEqual(t["target"], { argument: "finding" }, `${String(t["name"])} targets a finding`);
    if (t["effect"] !== "read") assert.ok(t["compensation"] !== undefined, `${String(t["name"])} says how it is taken back`);
  }
});

test("every URL is https on admetos.org or the one placeholder host", () => {
  const urls: string[] = [];
  const walk = (v: Json): void => {
    if (typeof v === "string" && /^[a-z]+:\/\//.test(v)) urls.push(v);
    else if (Array.isArray(v)) v.forEach(walk);
    else if (v && typeof v === "object") Object.values(v).forEach(walk);
  };
  walk(manifest);
  assert.ok(urls.length > 10);
  for (const u of urls) {
    assert.ok(u.startsWith("https://"), `${u} is https`);
    assert.ok([PLACEHOLDER_HOST, "admetos.org"].includes(host(u)), `${u} uses no invented domain`);
  }
});

test("the products entry follows the site's content conventions", () => {
  const p = obj(readJson(join(DIR, "products-entry.json")), "entry");
  assert.equal(p["slug"], "blackfortress");
  assert.equal(p["name"], "BlackFortress");
  assert.ok(["Workspaces", "Infrastructure", "Applications"].includes(str(p["category"], "category")));
  assert.equal(p["url"], null, "no domain is confirmed, so url is null");
  assert.equal(p["source"], null);
  assert.deepEqual(p["related"], ["symbolic"]);
  const tagline = str(p["tagline"], "tagline");
  assert.match(tagline, /^[A-Z][^.]*\.$/, "one sentence, sentence case, ends with a period");
  const description = str(p["description"], "description");
  assert.equal(description.split(/(?<=\.)\s+/).length, 2, "two sentences");
  const words = description.split(/\s+/).length;
  assert.ok(words >= 25 && words <= 45, `about 30 to 40 words, got ${words}`);
  assert.match(description, /BlackFortress /, "second sentence names the product");
  const caps = arr(p["capabilities"], "capabilities").map((c) => str(c, "capability"));
  assert.equal(caps.length, 3);
  for (const c of caps) assert.match(c, /^[A-Z][^.]*[^.]$/, "short phrase, sentence case, no period");
  const copy = [tagline, description, ...caps].join(" ");
  assert.doesNotMatch(copy, /\b(event|scope|MCP|ledger|webhook|\d+%|\d+x)\b/i, "no internal words or invented metrics");
  assert.match(str(p["visual"], "visual"), /^scene-[1-6]$/);
});

test("site.patch adds the entry, the cross-links, the brand and the product map row", () => {
  const patch = readFileSync(join(DIR, "site.patch"), "utf8");
  const p = obj(readJson(join(DIR, "products-entry.json")), "entry");
  for (const file of ["content/products.json", "scripts/build-pages.py", "platform/packages/site-kit/ecosystem.json", "platform/docs/product-map.md", "products/blackfortress/index.html", "products/symbolic/index.html"]) {
    assert.ok(patch.includes(`diff --git a/${file} b/${file}`), `patch touches ${file}`);
  }
  assert.ok(patch.includes(`+    "description": ${JSON.stringify(p["description"])},`), "patch carries the same description");
  assert.ok(patch.includes(`+    "tagline": ${JSON.stringify(p["tagline"])},`), "patch carries the same tagline");
  assert.ok(patch.includes('+    "related": ["blackfortress"],'), "Symbolic links back");
  assert.ok(patch.includes('+      "id": "blackfortress",') && patch.includes('+      "domain": null,'), "brand entry with no invented domain");
  assert.ok(patch.includes("+| | BlackFortress |"), "product map row");
  assert.ok(patch.includes('if p.get("url") else'), "generator tolerates a null url");
});

test("no integration file carries an em dash, an en dash or a tool attribution", () => {
  const files: string[] = [];
  const walk = (d: string): void => {
    for (const ent of readdirSync(d, { withFileTypes: true })) {
      const full = join(d, ent.name);
      if (ent.isDirectory()) walk(full);
      else files.push(full);
    }
  };
  walk(DIR);
  assert.ok(files.some((f) => f.endsWith("README.md")));
  for (const f of files) {
    const text = readFileSync(f, "utf8");
    assert.ok(!/[\u2013\u2014]/u.test(text), `${f} has no em or en dash`);
    assert.ok(!/Generated with|Co-Authored-By/i.test(text), `${f} has no tool attribution`);
  }
});
