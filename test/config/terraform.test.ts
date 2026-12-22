// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
import { test } from "node:test";
import assert from "node:assert/strict";
import { checkTerraform, hasWildcardStatement, parseHcl } from "../../src/config/terraform.js";
import { count, fixture, ids } from "./helpers.js";

test("bad Terraform triggers the Terraform rules", () => {
  const hits = checkTerraform(fixture("bad.tf.fixture"));
  assert.deepEqual(ids(hits), [
    "BF-CONFIG-TF-AZURE-BLOB-PUBLIC",
    "BF-CONFIG-TF-AZURE-HTTP-ALLOWED",
    "BF-CONFIG-TF-DB-PUBLIC",
    "BF-CONFIG-TF-GCS-PUBLIC",
    "BF-CONFIG-TF-IAM-WILDCARD",
    "BF-CONFIG-TF-OPEN-INGRESS",
    "BF-CONFIG-TF-OPEN-INGRESS",
    "BF-CONFIG-TF-S3-PUBLIC-ACL",
    "BF-CONFIG-TF-UNENCRYPTED-STORAGE",
    "BF-CONFIG-TF-UNENCRYPTED-STORAGE",
  ]);
  assert.equal(hits.find((h) => h.rule.id === "BF-CONFIG-TF-S3-PUBLIC-ACL")!.line, 3);
  assert.equal(hits.find((h) => h.rule.id === "BF-CONFIG-TF-OPEN-INGRESS")!.line, 12);
});

test("hardened Terraform is clean", () => {
  assert.deepEqual(checkTerraform(fixture("good.tf.fixture")), []);
});

test("HCL reader handles nesting, comments and one-line blocks", () => {
  const blocks = parseHcl('# c\nresource "a" "b" {\n  x = "1" # trailing\n  /* block\n comment */\n  nested {\n    y = 2\n  }\n  tags = {\n    k = "v"\n  }\n}\nlocals { z = 3 }\n');
  assert.equal(blocks.length, 2);
  assert.deepEqual(blocks[0]!.labels, ["a", "b"]);
  assert.deepEqual(blocks[0]!.attrs.map((a) => a.name), ["x", "tags"]);
  assert.equal(blocks[0]!.blocks[0]!.attrs[0]!.line, 7);
  assert.equal(blocks[1]!.attrs[0]!.name, "z");
});

test("ingress port coverage", () => {
  const sg = (from: number, to: number, proto: string, cidr: string): number =>
    count(checkTerraform(`resource "aws_security_group" "s" {\n  ingress {\n    from_port = ${from}\n    to_port = ${to}\n    protocol = "${proto}"\n    cidr_blocks = ["${cidr}"]\n  }\n}\n`), "BF-CONFIG-TF-OPEN-INGRESS");
  assert.equal(sg(3389, 3389, "tcp", "0.0.0.0/0"), 1);
  assert.equal(sg(20, 30, "tcp", "0.0.0.0/0"), 1);
  assert.equal(sg(0, 65535, "tcp", "0.0.0.0/0"), 1);
  assert.equal(sg(80, 80, "tcp", "0.0.0.0/0"), 0);
  assert.equal(sg(22, 22, "tcp", "192.168.0.0/16"), 0);
});

test("IAM wildcard detection", () => {
  assert.equal(hasWildcardStatement('{"Statement":[{"Effect":"Allow","Action":["*"],"Resource":["*"]}]}'), true);
  assert.equal(hasWildcardStatement('{"Statement":[{"Effect":"Allow","NotAction":"*","Resource":"*"}]}'), false);
  assert.equal(hasWildcardStatement('{"Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"*"}]}'), false);
  const doc = 'data "aws_iam_policy_document" "d" {\n  statement {\n    actions = ["*"]\n    resources = ["*"]\n  }\n}\n';
  assert.equal(count(checkTerraform(doc), "BF-CONFIG-TF-IAM-WILDCARD"), 1);
});
