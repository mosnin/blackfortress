// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import type { Hit } from "../../src/config/rule.js";

/** Compiled tests live in dist-test/test/config; fixtures stay in the source tree. */
export const FIXTURES = fileURLToPath(new URL("../../../test/fixtures/config/", import.meta.url));

export function fixture(name: string): string {
  return readFileSync(FIXTURES + name, "utf8");
}

export function ids(hits: Hit[]): string[] {
  return hits.map((h) => h.rule.id).sort();
}

export function count(hits: Hit[], id: string): number {
  return hits.filter((h) => h.rule.id === id).length;
}
