// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Language detection by file extension, with a shebang fallback for
// extensionless scripts.

import type { LexLang } from "../rules/lexer.js";

export type SastLanguage = LexLang;

const BY_EXT: Record<string, SastLanguage> = {
  js: "js",
  mjs: "js",
  cjs: "js",
  jsx: "js",
  ts: "js",
  tsx: "js",
  mts: "js",
  cts: "js",
  py: "python",
  pyw: "python",
  go: "go",
  rb: "ruby",
  rake: "ruby",
  php: "php",
  phtml: "php",
  java: "java",
  sh: "shell",
  bash: "shell",
  zsh: "shell",
  ksh: "shell",
};

/**
 * Returns the language of a file, or null when no rules apply. `firstLine` is
 * consulted only for files without an extension.
 */
export function detectLanguage(path: string, firstLine?: string): SastLanguage | null {
  const base = path.split("/").pop() ?? path;
  if (/\.d\.[cm]?ts$/i.test(base) || /\.min\.[cm]?js$/i.test(base)) return null;
  const dot = base.lastIndexOf(".");
  if (dot > 0) return BY_EXT[base.slice(dot + 1).toLowerCase()] ?? null;
  if (firstLine === undefined || !firstLine.startsWith("#!")) return null;
  if (/\b(?:ba|z|k|da)?sh\b/.test(firstLine)) return "shell";
  if (/\bpython[0-9.]*\b/.test(firstLine)) return "python";
  if (/\bnode\b|\bdeno\b|\bbun\b/.test(firstLine)) return "js";
  if (/\bruby\b/.test(firstLine)) return "ruby";
  if (/\bphp\b/.test(firstLine)) return "php";
  return null;
}
