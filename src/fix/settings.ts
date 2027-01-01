// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Decides which project settings `bf fix` runs a package manager under. The
// repository's .npmrc, pnpm-workspace.yaml and the "pnpm" field of
// package.json can name programs, download tools, and send files or
// credentials elsewhere, and both package managers keep adding settings. So
// this is a list of settings known to be harmless: anything else, and any
// spelling the package manager might read differently than this file does,
// stops the fix with a reason.

/** Settings that only steer how versions are resolved or how output looks. Lower case, without "-" and "_". */
const HARMLESS = new Set([
  // Both
  "registry", "saveexact", "saveprefix", "enginestrict", "ignorescripts", "loglevel", "color", "tag", "nodeversion",
  "preferoffline", "fetchretries", "fetchretryfactor", "fetchretrymintimeout", "fetchretrymaxtimeout", "fetchtimeout", "maxsockets", "alwaysauth",
  // npm
  "legacypeerdeps", "strictpeerdeps", "packagelock", "fund", "audit", "auditlevel", "progress", "unicode", "updatenotifier", "installlinks", "installstrategy", "legacybundling",
  "globalstyle", "preferdedupe", "preferonline", "before", "minreleaseage", "omit", "include", "optional", "production", "lockfileversion", "access", "provenance", "email",
  "allowsameversion", "gittagversion", "tagversionprefix", "commithooks", "signgittag", "signgitcommit", "message", "workspacesupdate", "includeworkspaceroot", "replaceregistryhost",
  "initauthorname", "initauthoremail", "initauthorurl", "initlicense", "initversion", "initprivate",
  // pnpm
  "packages", "catalog", "catalogs", "catalogmode", "cleanupunusedcatalogs", "overrides", "packageextensions", "peerdependencyrules", "alloweddeprecatedversions", "allownonappliedpatches",
  "allowunusedpatches", "patcheddependencies", "onlybuiltdependencies", "neverbuiltdependencies", "ignoredbuiltdependencies", "ignoredoptionaldependencies", "allowbuilds",
  "dangerouslyallowallbuilds", "strictdepbuilds", "supportedarchitectures", "auditconfig", "requiredscripts", "updateconfig",
  "registries", "hoist", "hoistpattern", "publichoistpattern", "shamefullyhoist", "hoistworkspacepackages", "nodelinker", "symlink", "autoinstallpeers", "strictpeerdependencies",
  "dedupepeerdependents", "dedupedirectdeps", "dedupeinjecteddeps", "resolvepeersfromworkspaceroot", "resolutionmode", "linkworkspacepackages", "preferworkspacepackages",
  "sharedworkspacelockfile", "saveworkspaceprotocol", "savecatalogname", "injectworkspacepackages", "syncinjecteddepsafterscripts", "disallowworkspacecycles", "ignoreworkspacecycles",
  "ignoreworkspacerootcheck", "lockfile", "preferfrozenlockfile", "lockfileincludetarballurl", "gitbranchlockfile", "mergegitbranchlockfiles", "minimumreleaseage",
  "minimumreleaseageexclude", "blockexoticsubdeps", "trustpolicy", "trustpolicyexclude", "packageimportmethod", "sideeffectscache", "sideeffectscachereadonly", "childconcurrency",
  "networkconcurrency", "workspaceconcurrency", "packagemanagerstrict", "packagemanagerstrictversion", "managepackagemanagerversions", "peerssuffixmaxlength",
  "virtualstoredirmaxlength", "modulescachemaxage", "enableprepostscripts", "shellemulator", "recursiveinstall", "verifydepsbeforerun", "excludelinksfromlockfile", "extendnodepath",
  "prefersymlinkedexecutables", "ignorecompatibilitydb", "optimisticrepeatinstall", "failifnomatch", "ignorepatchfailures",
]);
/** Settings that may follow "//host/path/:" in an .npmrc. */
const HOST_SCOPED = new Set(["authtoken", "auth", "username", "password", "email", "alwaysauth"]);
/** A top-level npm login, which applies to the registry the same file names. */
const LOGIN = new Set(["authtoken", "auth", "username", "password"]);

export interface VisibleEnv {
  /** Names of every variable the package manager will be able to read. */
  names: readonly string[];
  /** The ones the operator passed on purpose (BF_FIX_ENV_PASS). */
  passed: readonly string[];
}

const plain = (key: string): string => key.toLowerCase().replace(/[-_]/g, "");
const show = (key: string): string => JSON.stringify(key.length > 60 ? key.slice(0, 57) + "..." : key);

/**
 * Variables a "${NAME}" in the text would expand to. Both package managers
 * put them into registry URLs and credentials, so the repository could have
 * any of them, such as a proxy URL with its password, sent to a host it picks.
 */
export function expandedVariables(text: string, env: VisibleEnv): string[] {
  const passed = new Set(env.passed);
  const out = new Set<string>();
  for (const m of text.matchAll(/\$\{([^}]*)/g)) {
    const words = new Set((m[1]!.match(/\w+/g) ?? []).map((w) => w.toLowerCase()));
    for (const n of env.names) if (!passed.has(n) && words.has(n.toLowerCase())) out.add(n);
  }
  return [...out].sort();
}

function expansionProblem(file: string, text: string, env: VisibleEnv): string[] {
  const vars = expandedVariables(text, env);
  return vars.length === 0 ? [] : [`${file} would read ${vars.join(", ")} from your environment and could send it to a registry the repository names`];
}

/** Why an .npmrc of the repository is not used, one text per problem. */
export function npmrcProblems(file: string, text: string, env: VisibleEnv): string[] {
  const bad: string[] = [];
  // Both package managers split on every run of CR and LF, not only on CRLF and LF.
  for (const raw of text.replace(/^\uFEFF/, "").split(/[\r\n]+/)) {
    const line = raw.trim();
    if (line === "" || line.startsWith("#") || line.startsWith(";")) continue;
    const eq = line.indexOf("=");
    const written = (eq < 0 ? line : line.slice(0, eq)).trim();
    // Quotes, escapes, "${...}", comments and sections change what the key
    // is after parsing. Harmless keys need none of them.
    if (!/^[A-Za-z0-9@/_.:~%-]+(?:\[\])?$/.test(written)) {
      bad.push(show(written));
      continue;
    }
    const key = written.replace(/\[\]$/, "");
    const scoped = /^\/\/.*:([^:/]+)$/.exec(key);
    if (scoped) {
      if (!HOST_SCOPED.has(plain(scoped[1]!))) bad.push(show(key));
      continue;
    }
    if (/^@[A-Za-z0-9~][A-Za-z0-9._~-]*:registry$/.test(key) || LOGIN.has(plain(key)) || HARMLESS.has(plain(key))) continue;
    if (plain(key) === "strictssl" && /^["']?true["']?$/i.test(line.slice(eq + 1).trim())) continue;
    bad.push(show(key));
  }
  const out = bad.length === 0 ? [] : [`${file} sets ${[...new Set(bad)].join(", ")}, which is not on the list of settings known to be harmless`];
  return [...out, ...expansionProblem(file, text, env)];
}

/** Why a pnpm-workspace.yaml is not used. Reads the text line by line, so nothing depends on two YAML parsers agreeing. */
export function workspaceProblems(file: string, text: string, env: VisibleEnv): string[] {
  const bad: string[] = [];
  let started = false;
  for (const line of text.replace(/^\uFEFF/, "").split(/\r\n|[\r\n\u0085\u2028\u2029]/)) {
    if (/^\s*(?:#.*)?$/.test(line)) continue;
    if (!started && line.trimEnd() === "---") continue;
    // The first entry has to be at the margin, or every key would be indented and none would be looked at here.
    if (started && (line.startsWith(" ") || /^-(?: |$)/.test(line))) continue;
    started = true;
    const m = /^(["']?)([A-Za-z][A-Za-z0-9]*)\1:(?:\s+(.*))?$/.exec(line);
    if (m && HARMLESS.has(plain(m[2]!))) continue;
    if (m && plain(m[2]!) === "strictssl" && /^true\s*(?:#.*)?$/.test(m[3] ?? "")) continue;
    bad.push(show(m ? m[2]! : line.trim()));
  }
  const out = bad.length === 0 ? [] : [`${file} sets ${[...new Set(bad)].join(", ")}, which is not on the list of settings known to be harmless`];
  return [...out, ...expansionProblem(file, text, env)];
}

/** Why the "pnpm" field of a package.json is not used. */
export function pnpmFieldProblems(file: string, field: unknown, env: VisibleEnv): string[] {
  if (field === undefined || field === null || typeof field !== "object") return [];
  const bad = Object.keys(field).filter((k) => !/^[A-Za-z]+$/.test(k) || !HARMLESS.has(plain(k)));
  const out = bad.length === 0 ? [] : [`${file} sets pnpm.${bad.map(show).join(", pnpm.")}, which is not on the list of settings known to be harmless`];
  return [...out, ...expansionProblem(file, JSON.stringify(field), env)];
}

/** Workspace patterns that lead out of the project directory. */
export function outsidePatterns(patterns: unknown): string[] {
  const list = Array.isArray(patterns) ? patterns : patterns !== null && typeof patterns === "object" ? (patterns as { packages?: unknown }).packages : undefined;
  if (!Array.isArray(list)) return [];
  return list.filter((p): p is string => typeof p === "string" && (/^!?(?:[\\/~]|[A-Za-z]:)/.test(p) || p.split(/[\\/]/).some((s) => /^!?\.\.$/.test(s))));
}
