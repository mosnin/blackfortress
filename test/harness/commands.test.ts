// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin

import { test } from "node:test";
import assert from "node:assert/strict";
import { commandEnv, runPolicyCommand, safeTail } from "../../src/harness/commands.js";

test("safeTail withholds or masks plain KEY=value passwords", () => {
  const out = safeTail("build ok\nDB_PASSWORD=Sup3rS3cretPassw0rd!\npassword: hunter2hunter2\ndone");
  assert.ok(!out.includes("Sup3rS3cretPassw0rd"), out);
  assert.ok(!out.includes("hunter2hunter2"), out);
  assert.ok(out.includes("build ok") && out.includes("done"));
});

test("verify commands get a minimal environment", async () => {
  const env = commandEnv({ PATH: "/bin", HOME: "/h", GITHUB_TOKEN: "t", AWS_SECRET_ACCESS_KEY: "s", LC_ALL: "C", MY_VAR: "1", BF_VERIFY_ENV_PASS: "MY_VAR" });
  assert.deepEqual(Object.keys(env).sort(), ["HOME", "LC_ALL", "MY_VAR", "PATH"]);
  const prev = process.env["BF_TEST_SECRET_ENV"];
  process.env["BF_TEST_SECRET_ENV"] = "should-not-pass";
  try {
    const r = await runPolicyCommand("echo \"v=${BF_TEST_SECRET_ENV:-unset}\"", process.cwd(), 10000);
    assert.equal(r.exitCode, 0);
    assert.ok(r.outputTail.includes("v=unset"), r.outputTail);
  } finally {
    if (prev === undefined) delete process.env["BF_TEST_SECRET_ENV"];
    else process.env["BF_TEST_SECRET_ENV"] = prev;
  }
});
