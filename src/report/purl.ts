// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Package URL (purl) generation following the public purl specification:
// pkg:type/namespace/name@version, each component percent-encoded, with the
// per-type normalization rules (npm and pypi lowercased, pypi underscores to
// dashes, composer lowercased, maven group as namespace, and so on).

import type { Ecosystem, PackageRef } from "../model.js";

export const PURL_TYPE: Record<Ecosystem, string> = {
  npm: "npm",
  PyPI: "pypi",
  Go: "golang",
  "crates.io": "cargo",
  RubyGems: "gem",
  Packagist: "composer",
  Maven: "maven",
  NuGet: "nuget",
  Pub: "pub",
  Hex: "hex",
};

/** Percent-encodes a purl component. Unreserved characters and ":" stay literal. */
export function encodePurlComponent(s: string): string {
  let out = "";
  for (const byte of new TextEncoder().encode(s)) {
    const c = String.fromCharCode(byte);
    if (/[A-Za-z0-9.\-_~:]/.test(c)) out += c;
    else out += "%" + byte.toString(16).toUpperCase().padStart(2, "0");
  }
  return out;
}

interface PurlParts {
  type: string;
  namespace?: string;
  name: string;
  version?: string;
}

/** Splits an ecosystem package name into purl namespace and name, applying normalization. */
export function purlParts(ecosystem: Ecosystem, rawName: string, version?: string): PurlParts {
  const type = PURL_TYPE[ecosystem];
  const name = rawName.trim();
  switch (ecosystem) {
    case "npm": {
      const lower = name.toLowerCase();
      if (lower.startsWith("@") && lower.includes("/")) {
        const i = lower.indexOf("/");
        return { type, namespace: lower.slice(0, i), name: lower.slice(i + 1), version };
      }
      return { type, name: lower, version };
    }
    case "PyPI":
      return { type, name: name.toLowerCase().replace(/_/g, "-"), version };
    case "Go": {
      const i = name.lastIndexOf("/");
      if (i > 0) return { type, namespace: name.slice(0, i), name: name.slice(i + 1), version };
      return { type, name, version };
    }
    case "Packagist": {
      const lower = name.toLowerCase();
      const i = lower.indexOf("/");
      if (i > 0) return { type, namespace: lower.slice(0, i), name: lower.slice(i + 1), version };
      return { type, name: lower, version };
    }
    case "Maven": {
      const i = name.indexOf(":");
      if (i > 0) return { type, namespace: name.slice(0, i), name: name.slice(i + 1), version };
      return { type, name, version };
    }
    case "Pub":
    case "Hex":
      return { type, name: name.toLowerCase(), version };
    default:
      return { type, name, version };
  }
}

export function formatPurl(p: PurlParts): string {
  let s = "pkg:" + p.type + "/";
  if (p.namespace) s += p.namespace.split("/").filter(Boolean).map(encodePurlComponent).join("/") + "/";
  s += encodePurlComponent(p.name);
  if (p.version) s += "@" + encodePurlComponent(p.version);
  return s;
}

/** The purl for a package reference, including its version. */
export function purlFor(pkg: Pick<PackageRef, "ecosystem" | "name" | "version">): string {
  return formatPurl(purlParts(pkg.ecosystem, pkg.name, pkg.version || undefined));
}
