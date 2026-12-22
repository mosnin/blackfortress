// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin

/** Thrown when a harness command cannot start (bad baseline, bad arguments, unreadable config). Maps to exit code 2. */
export class HarnessInputError extends Error {
  readonly code = "BF_INVALID_INPUT";
  constructor(message: string) {
    super(message);
    this.name = "HarnessInputError";
  }
}
