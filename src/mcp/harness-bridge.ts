// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Lazy access to the meta-harness (src/harness). The CLI and the MCP server
// load it only when a harness command runs, so scanning never pays for it and
// a problem in the harness cannot break `bf scan` or the MCP handshake.

import type * as FixModule from "../fix/index.js";
import type * as HarnessModule from "../harness/index.js";

export type HarnessApi = Pick<typeof HarnessModule, "planFixes" | "verifyFix" | "runRoutine" | "installAgent" | "addIgnore" | "hookCheck">;
export type AgentTarget = HarnessModule.AgentKind;
export type HookDecision = HarnessModule.HookDecision;
export const AGENT_TARGETS: readonly AgentTarget[] = ["claude", "cursor", "codex", "generic"];

export class HarnessUnavailableError extends Error {}

let cached: HarnessApi | undefined;

/** Loads ../harness/index.js once. */
export async function loadHarness(): Promise<HarnessApi> {
  if (cached) return cached;
  let mod: Record<string, unknown>;
  try {
    mod = (await import("../harness/index.js")) as unknown as Record<string, unknown>;
  } catch (e) {
    throw new HarnessUnavailableError(`the harness module could not be loaded: ${(e as Error).message}`);
  }
  for (const name of ["planFixes", "verifyFix", "runRoutine", "installAgent", "addIgnore", "hookCheck"]) {
    if (typeof mod[name] !== "function") throw new HarnessUnavailableError(`the harness module does not export ${name}`);
  }
  cached = mod as unknown as HarnessApi;
  return cached;
}

export type FixApi = Pick<typeof FixModule, "runFix">;

let cachedFix: FixApi | undefined;

/** Loads ../fix/index.js once. */
export async function loadFix(): Promise<FixApi> {
  if (cachedFix) return cachedFix;
  try {
    cachedFix = await import("../fix/index.js");
  } catch (e) {
    throw new HarnessUnavailableError(`the fix module could not be loaded: ${(e as Error).message}`);
  }
  return cachedFix;
}

/** Test hook: replace (or clear) the fix implementation. */
export function setFixForTests(api: FixApi | undefined): void {
  cachedFix = api;
}

/** Test hook: replace (or clear) the harness implementation. */
export function setHarnessForTests(api: Partial<HarnessApi> | undefined): void {
  cached = api as HarnessApi | undefined;
}

/** True for errors that mean "the caller gave bad input" (exit code 2, isError tool result). */
export function isInputError(e: unknown): boolean {
  return e instanceof Error && (e as { code?: unknown }).code === "BF_INVALID_INPUT";
}
