// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Recall corpus. Random, correctly shaped provider tokens in many source
// forms, in production and test paths, must all be found at the rule's full
// severity: precision work on fakes may not cost a real token. All values are
// generated here.

import { generateKeyPairSync } from "node:crypto";
import { test } from "node:test";
import assert from "node:assert/strict";
import { SECRET_RULES, isSyntheticBody, scanSecrets } from "../../src/secrets/index.js";
import type { Severity } from "../../src/model.js";
import { ALNUM, B64, Fake, HEX, URLSAFE, UPPER_NUM, fakeValues } from "./fake.js";

/** Header, body and footer of a real key made on the spot. The body is one line of 64 characters. */
function shortKey(type: "ed25519" | "x25519"): [string, string, string] {
  const pair = type === "ed25519" ? generateKeyPairSync("ed25519") : generateKeyPairSync("x25519");
  return pair.privateKey.export({ type: "pkcs8", format: "pem" }).toString().trim().split("\n") as [string, string, string];
}

const PER_VENDOR = 60;
const DIGITS = "0123456789";

interface Vendor {
  name: string;
  rule: string;
  severity: Severity;
  /** Assignment name for rules that need one. */
  variable?: string;
  make(f: Fake): string;
}

const VENDORS: Vendor[] = [
  { name: "aws id", rule: "BF-SECRET-AWS-ACCESS-KEY", severity: "critical", make: (f) => "AK" + "IA" + f.chars(UPPER_NUM, 16) },
  { name: "aws sts id", rule: "BF-SECRET-AWS-ACCESS-KEY", severity: "critical", make: (f) => "AS" + "IA" + f.chars(UPPER_NUM, 16) },
  { name: "aws secret", rule: "BF-SECRET-AWS-SECRET-KEY", severity: "critical", variable: "aws_secret_access_key", make: (f) => f.chars(B64, 40) },
  { name: "github classic", rule: "BF-SECRET-GITHUB-TOKEN", severity: "high", make: (f) => "gh" + "p_" + f.chars(ALNUM, 36) },
  { name: "github app", rule: "BF-SECRET-GITHUB-TOKEN", severity: "high", make: (f) => "gh" + "s_" + f.chars(ALNUM, 36) },
  // Since 2026 Apps and workflows get ghs_APPID_JWT, about 520 characters.
  { name: "github app, 2026 form", rule: "BF-SECRET-GITHUB-TOKEN", severity: "high", make: (f) => "gh" + "s_1234567_ey" + "J" + f.chars(ALNUM, 33) + ".ey" + "J" + f.chars(ALNUM, 117) + "." + f.chars(ALNUM + "-_", 342) },
  { name: "github fine-grained", rule: "BF-SECRET-GITHUB-TOKEN", severity: "high", make: (f) => "github" + "_pat_" + f.chars(ALNUM, 22) + "_" + f.chars(ALNUM, 59) },
  { name: "gitlab", rule: "BF-SECRET-GITLAB-TOKEN", severity: "high", make: (f) => "glp" + "at-" + f.chars(URLSAFE, 20) },
  { name: "stripe live", rule: "BF-SECRET-STRIPE-LIVE-KEY", severity: "critical", make: (f) => "sk" + "_live_" + f.chars(ALNUM, 24) },
  { name: "stripe live long", rule: "BF-SECRET-STRIPE-LIVE-KEY", severity: "critical", make: (f) => "rk" + "_live_" + f.chars(ALNUM, 99) },
  { name: "openai project", rule: "BF-SECRET-OPENAI-KEY", severity: "high", make: (f) => "sk-" + "proj-" + f.chars(URLSAFE, 74) + "T3Blbk" + "FJ" + f.chars(URLSAFE, 74) },
  { name: "openai legacy", rule: "BF-SECRET-OPENAI-KEY", severity: "high", make: (f) => "sk-" + f.chars(ALNUM, 48) },
  { name: "anthropic", rule: "BF-SECRET-ANTHROPIC-KEY", severity: "high", make: (f) => "sk-" + "ant-api03-" + f.chars(URLSAFE, 93) + "AA" },
  { name: "slack bot", rule: "BF-SECRET-SLACK-TOKEN", severity: "high", make: (f) => "xo" + "xb-" + f.chars(DIGITS, 12) + "-" + f.chars(DIGITS, 13) + "-" + f.chars(ALNUM, 24) },
  // Counting workspace ids do not make the random part fake.
  { name: "slack bot, counting ids", rule: "BF-SECRET-SLACK-TOKEN", severity: "high", make: (f) => "xo" + "xb-123456789012-1234567890123-" + f.chars(ALNUM, 24) },
  { name: "slack webhook", rule: "BF-SECRET-SLACK-WEBHOOK", severity: "high", make: (f) => "https://hooks.slack" + ".com/services/T" + f.chars(UPPER_NUM, 8) + "/B" + f.chars(UPPER_NUM, 8) + "/" + f.chars(ALNUM, 24) },
  { name: "google", rule: "BF-SECRET-GOOGLE-API-KEY", severity: "high", make: (f) => "AI" + "za" + f.chars(URLSAFE, 35) },
  { name: "npm", rule: "BF-SECRET-NPM-TOKEN", severity: "high", make: (f) => "np" + "m_" + f.chars(ALNUM, 36) },
  { name: "pypi", rule: "BF-SECRET-PYPI-TOKEN", severity: "high", make: (f) => "pypi-" + "AgEIcHlwaS5vcmc" + f.chars(URLSAFE, 120) },
  { name: "sendgrid", rule: "BF-SECRET-SENDGRID-KEY", severity: "high", make: (f) => "SG" + "." + f.chars(URLSAFE, 22) + "." + f.chars(URLSAFE, 43) },
  { name: "azure", rule: "BF-SECRET-AZURE-STORAGE-KEY", severity: "critical", make: (f) => "AccountName=a;Account" + "Key=" + f.chars(B64, 86) + "==" },
  { name: "twilio", rule: "BF-SECRET-TWILIO-API-KEY", severity: "high", make: (f) => "S" + "K" + f.chars(HEX, 32) },
  { name: "mailgun", rule: "BF-SECRET-MAILGUN-KEY", severity: "high", make: (f) => "ke" + "y-" + f.chars(HEX, 32) },
  { name: "discord", rule: "BF-SECRET-DISCORD-BOT-TOKEN", severity: "high", make: (f) => "M" + f.chars(ALNUM, 25) + "." + f.chars(ALNUM, 6) + "." + f.chars(URLSAFE, 38) },
  { name: "telegram", rule: "BF-SECRET-TELEGRAM-BOT-TOKEN", severity: "high", make: (f) => f.chars("123456789", 10) + ":AA" + f.chars(URLSAFE, 33) },
];

const STYLES: ((name: string, v: string) => string)[] = [
  (n, v) => `const ${n} = "${v}";`,
  (n, v) => `${n}='${v}'`,
  (n, v) => `export ${n}=${v}`,
  (n, v) => `${n}: ${v}`,
  (n, v) => `  "${n}": "${v}",`,
  (n, v) => `${n} := \`${v}\``,
  (n, v) => `expect(redact({ ${n}: "${v}" })).toBe("[redacted]");`,
  (n, v) => `// fake test token: ${n} = "${v}"`,
];

const PATHS = ["src/config.ts", "deploy/prod.yml", ".env", "tests/auth.test.ts", "test/fixtures/data.json", "docs/setup.md", "pkg/client_test.go"];

/** The URL-safe alphabet may end a value in "-", which a word-boundary format cannot delimit. */
function clean(v: string): string {
  return v.replace(/[-_]$/, "A");
}

test("recall: every random provider token is found at full severity in every path and style", (t) => {
  const f = new Fake(0x5eed);
  let total = 0;
  const missed: string[] = [];
  for (const v of VENDORS) {
    for (let k = 0; k < PER_VENDOR; k++) {
      const value = clean(v.make(f));
      const path = PATHS[k % PATHS.length]!;
      const style = STYLES[k % STYLES.length]!;
      total++;
      const hit = scanSecrets(path, style(v.variable ?? "credential_value", value)).find((x) => x.ruleId === v.rule);
      if (hit?.severity !== v.severity) missed.push(`${v.name} in ${path}, style ${k % STYLES.length}: ${hit?.severity ?? "not found"}`);
    }
  }
  t.diagnostic(`recall corpus: ${total - missed.length}/${total} across ${VENDORS.length} token kinds`);
  assert.deepEqual(missed, []);
});

test("recall: chance runs and marker-like letters inside a random token do not hide it", () => {
  const f = new Fake(0xc0de);
  const tokens = [
    "AK" + "IA" + f.chars(UPPER_NUM, 6) + "XXXX" + f.chars(UPPER_NUM, 6),
    "AK" + "IA5555" + f.chars(UPPER_NUM, 12),
    "S" + "K6666" + f.chars(HEX, 28),
    "xo" + "xb-111112345678-" + f.chars(DIGITS, 13) + "-Fake" + f.chars(ALNUM, 20),
    "AI" + "za" + f.chars(ALNUM, 27) + "YOUR-" + f.chars(ALNUM, 3),
    "gh" + "p_test" + f.chars(ALNUM, 32),
  ];
  for (const [i, v] of tokens.entries()) assert.equal(scanSecrets("tests/a.test.ts", `const t = "${v}";`).filter((x) => x.ruleId !== "BF-SECRET-GENERIC").length, 1, `token ${i}`);
});

test("recall: private keys with a real body in many layouts, in source and test paths", () => {
  const f = new Fake(0xbeef);
  const kinds = ["", "RSA ", "EC ", "DSA ", "OPENSSH ", "ENCRYPTED "];
  let n = 0;
  for (const kind of kinds) {
    for (const count of [1, 3, 25]) {
      const lines = Array.from({ length: count }, () => f.chars(B64, 64));
      const head = `-----BEGIN ${kind}PRIVATE KEY-----`;
      const foot = `-----END ${kind}PRIVATE KEY-----`;
      const layouts = [
        [head, ...lines, foot].join("\n"),
        "key: |\n" + [head, ...lines, foot].map((l) => "    " + l).join("\n"),
        `KEY="${[head, ...lines, foot].join("\\n")}"`,
        `const key = ${[head, ...lines, foot].map((l) => `"${l}\\n"`).join(" +\n  ")};`,
        `const key = \`${[head, ...lines, foot].join("\n")}\`;`,
        `KEY='${head} ${lines.join(" ")} ${foot}'`,
        [head, "Proc-Type: 4,ENCRYPTED", "DEK-Info: AES-128-CBC,0011223344556677", "", ...lines, foot].join("\n"),
      ];
      for (const [i, text] of layouts.entries()) {
        for (const path of ["src/key.ts", "tests/key.test.ts"]) {
          const got = scanSecrets(path, text).filter((x) => x.ruleId === "BF-SECRET-PRIVATE-KEY");
          assert.equal(got.length, 1, `${kind || "PKCS8 "}layout ${i}, ${count} line(s), ${path}`);
          assert.equal(got[0]!.severity, "high");
          n++;
        }
      }
    }
  }
  assert.equal(n, 252);
});

test("recall: short keys (Ed25519, X25519) at any line width, and with escaped slashes", () => {
  for (const type of ["ed25519", "x25519"] as const) {
    for (let i = 0; i < 40; i++) {
      const [head, body, foot] = shortKey(type);
      const texts = [64, 60, 48, 44, 32].flatMap((width) => {
        const lines = [head, ...body.match(new RegExp(`.{1,${width}}`, "g"))!, foot];
        return [lines.join("\n"), `KEY="${lines.join("\\n")}"`, `const key = ${lines.map((l) => `"${l}\\n"`).join(" +\n  ")};`, `KEY='${lines.join(" ")}'`];
      });
      texts.push(JSON.stringify({ key: [head, body, foot].join("\n") }).replace(/\//g, "\\/"));
      for (const [n, text] of texts.entries()) assert.deepEqual(scanSecrets("deploy/key.txt", text).map((x) => x.severity), ["high"], `${type}, layout ${n}`);
    }
  }
});

test("recall: a service account file with a private key", () => {
  const key = generateKeyPairSync("rsa", { modulusLength: 1024, privateKeyEncoding: { type: "pkcs8", format: "pem" }, publicKeyEncoding: { type: "spki", format: "pem" } }).privateKey;
  for (const path of ["config/account.json", "tests/fixtures/account.json"]) {
    const hits = scanSecrets(path, JSON.stringify({ type: "service_account", private_key: key }));
    assert.deepEqual(hits.map((x) => [x.ruleId, x.severity]), [["BF-SECRET-GCP-SERVICE-ACCOUNT", "critical"]], path);
  }
});

test("a random body is not mistaken for a made-up one", () => {
  const f = new Fake(99);
  const alphabets: [string, number][] = [[UPPER_NUM, 16], [ALNUM, 24], [ALNUM, 36], [HEX, 32], [URLSAFE, 20], [B64, 40]];
  for (const [alphabet, n] of alphabets) for (let i = 0; i < 5000; i++) assert.ok(!isSyntheticBody(f.chars(alphabet, n)), `alphabet of ${alphabet.length}, length ${n}, sample ${i}`);
});

test("random generic secrets are still found: medium in source, low in tests and docs", () => {
  const f = new Fake(3);
  for (let i = 0; i < 100; i++) {
    const line = `client_secret = "${f.chars(ALNUM, 32)}"`;
    assert.deepEqual(scanSecrets("src/a.py", line).map((x) => x.severity), ["medium"]);
    assert.deepEqual(scanSecrets("tests/test_a.py", line).map((x) => x.severity), ["low"]);
  }
});

test("recall: random generic secrets in common names, forms and alphabets", () => {
  const f = new Fake(41);
  const v = f.chars(URLSAFE, 32).replace(/^-/, "A");
  const forms: [string, string][] = [
    ["config/settings.yml", `  secret_key_base: ${f.chars(HEX, 128)}`],
    [".env", `SECRET_KEY_BASE=${f.chars(HEX, 64)}`],
    [".env", `API_KEY_PROD=${v}`],
    ["run.sh", `export API_TOKEN=${v}`],
    ["Dockerfile", `ENV API_TOKEN=${v}`],
    ["a.ts", `const apiToken: string = "${v}"`],
    ["a.ts", `const tokenV2 = "${v}"`],
    ["a.ts", `const s = { apiKeys: ["${v}"] };`],
    ["a.py", `password: str = "${v}"`],
    ["a.py", `password: Optional[str] = "${v}"`],
    ["a.go", `const apiKey string = "${v}"`],
  ];
  for (const [path, line] of forms) assert.deepEqual(scanSecrets(path, line).map((x) => x.severity), ["medium"], line.replace(v, "..."));
  const alphabets: [string, string, number][] = [["hex 16", HEX, 16], ["hex 32", HEX, 32], ["base32", "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 32], ["upper case and digits", UPPER_NUM, 20], ["letters and digits", ALNUM, 16]];
  for (const [name, alphabet, n] of alphabets) {
    let found = 0;
    for (let i = 0; i < 1000; i++) found += scanSecrets("src/a.ts", `const apiToken = "${f.chars(alphabet, n)}";`).length;
    assert.ok(found >= 950, `${name}: ${found} of 1000`);
  }
  // Code, names and prose in the same places.
  for (const [path, line] of [["run.sh", "TOKEN=$(aws-token-helper --profile prod1)"], ["run.sh", "API_TOKEN=${OTHER_TOKEN_NAME1}"], ["run.sh", "echo password:not-set-in-this-shell1"], ["a.ts", "const token: string = readTokenFromStore1();"], ["a.ts", 'const tokenType: string = "urn:acme:token:type1";'], ["package.json", '"sharedPasswords": "packages/plugin-shared-passwords",'], ["a.ts", 'const API_KEYS = ["PRIMARY_KEY_NAME_1"];']] as const) assert.deepEqual(scanSecrets(path, line), [], line);
});

test("a password or signing key a person made up is still reported in source", () => {
  for (const line of ['password = "AdminPortal2024!!"', 'JWT_SECRET = "my-super-secret-jwt-key-2024"', 'encryption_key = "0123456789abcdef0123456789abcdef"']) {
    assert.deepEqual(scanSecrets("src/a.py", line).map((x) => x.severity), ["medium"], line);
  }
  assert.deepEqual(scanSecrets("tests/test_a.py", 'password = "AdminPortal2024!!"').map((x) => x.severity), ["low"]);
  assert.deepEqual(scanSecrets("tests/test_a.py", 'JWT_SECRET = "my-super-secret-jwt-key-2024"'), []);
});

test("provider tokens with a made-up body are not reported", () => {
  const seq = "0123456789abcdefghijklmnopqrstuvwxyz";
  const bodies = {
    ["gh" + "p_"]: [seq, seq.toUpperCase(), "PretendValueForReaders" + "3".repeat(14), "visitorNeverSeesThisValue" + "4".repeat(11), "abc123".repeat(6)],
    ["sk" + "_live_"]: ["8p7o6n5m4l3k2j1i0h9g", seq.slice(0, 20), "visitorNeverSeesThis0000", "qwertyuiopasdfghjkl12345"],
    ["AK" + "IA"]: ["ABCDEFGHIJKLMNOP", "1234567890123456", "FAKEFAKETESTTEST"],
    ["np" + "m_"]: [seq, "pretendTokenForReaders" + "2".repeat(14)],
  };
  for (const [prefix, list] of Object.entries(bodies)) {
    for (const b of list) for (const path of ["src/a.ts", "tests/a.test.ts"]) assert.deepEqual(scanSecrets(path, `const token = "${prefix + b}";`).map((x) => x.ruleId), [], `${prefix}: ${b}`);
  }
});

test("private key headers without key material are not reported", () => {
  const head = "-----BEGIN " + "PRIVATE KEY-----";
  const foot = "-----END " + "PRIVATE KEY-----";
  const texts = [
    `const block = ["${head}", wrapLines(encodeRandom(48)), "${foot}"].join(newline);`,
    `log("${head}\\n" + wrapLines(encodeRandom(48)) + "\\n${foot}");`,
    `${head}\n${"A".repeat(64)}\n${"A".repeat(64)}\n${foot}`,
    `${head}\nplease paste the contents of the private key file that you downloaded here\n${foot}`,
  ];
  for (const x of texts) assert.deepEqual(scanSecrets("src/a.ts", x), [], x.slice(0, 60));
});

test("database URLs: rating follows the host and the password", () => {
  const f = new Fake(11);
  const pw = f.chars(ALNUM, 20);
  const s = (path: string, url: string): string[] => scanSecrets(path, `DATABASE_URL="${url}"`).map((x) => x.severity);
  assert.deepEqual(s("src/a.py", `postgres://app:${pw}@db.prod.internal:5432/app`), ["high"]);
  assert.deepEqual(s("tests/a.test.ts", `postgres://app:${pw}@db.prod.internal:5432/app`), ["high"]);
  assert.deepEqual(s("src/a.py", `postgres://app:${pw}@db:5432/app`), ["high"]);
  assert.deepEqual(s("src/a.py", "postgres://app:letmein@db.prod.internal/app"), ["high"], "a weak password on a reachable host is worse, not better");
  assert.deepEqual(s("src/a.py", `redis://:${pw}@cache.prod.internal:6379`), ["high"]);
  assert.deepEqual(s("src/a.py", `postgres://app:${pw}@localhost:5432/app`), ["medium"]);
  // Every host of a list counts, and the password goes up to the last "@".
  assert.deepEqual(s("src/a.py", `mongodb://app:${pw}@localhost:27017,mongo1.prod.internal:27017/x`), ["high"]);
  assert.deepEqual(s("src/a.py", `mongodb://app:${pw}@localhost:27017,127.0.0.1:27018/x`), ["medium"]);
  assert.deepEqual(s("tests/a.test.ts", `postgres://app:Kq7@${pw}@db.prod.internal/x`), ["high"]);
  assert.deepEqual(s("src/a.py", `postgres://app:${pw}@[::1]:5432/app`), ["medium"]);
  assert.deepEqual(s("ci.yml", "postgresql://acme:acme@localhost:5432/acme"), ["low"]);
  assert.deepEqual(s("ci.yml", "postgresql://svc:acme@127.0.0.1:5432/acme"), ["low"]);
  assert.deepEqual(s("src/a.py", "postgres://x:y@z1/orders"), ["low"]);
  assert.deepEqual(s("src/a.py", "postgres://reader:letmein@store/orders"), ["low"]);
  assert.deepEqual(s("tests/a.test.ts", "postgres://reader:letmein@store.prod.internal/orders"), ["low"]);
});

test("references and names are not secrets", () => {
  for (const v of ["env:NPM_PUBLISH_TOKEN", "env:DEPLOY_KEY_PRODUCTION_2", "urn:acme:orders:task:private1", "arn:aws:secretsmanager:eu-west-1:000000000000:secret:app", "__Host-shopVisitorRenewalValue", "vault:kv/payments/api-token-2", "s3://bucket-name/Path/to/item1"]) {
    assert.deepEqual(scanSecrets("src/a.ts", `const token = "${v}";`), [], v);
  }
  // The same prefixes in front of a random value hide nothing.
  const random = new Fake(21).chars(ALNUM, 32);
  for (const v of [`env:${random}`, `vault:${random}`, `__Host-${random}`, `otpauth://totp/acme?secret=${random}`]) assert.equal(scanSecrets("src/a.ts", `const token = "${v}";`).length, 1);
});

test("Authorization headers", () => {
  const random = new Fake(31).chars(ALNUM, 40);
  const basic = Buffer.from(`svc-user:${random.slice(0, 16)}`).toString("base64");
  const one = (path: string, line: string): [string, string][] => scanSecrets(path, line).map((x) => [x.ruleId, x.severity]);
  assert.deepEqual(one("src/a.ts", `headers: { Authorization: "Bearer ${random}" }`), [["BF-SECRET-AUTH-HEADER", "medium"]]);
  assert.deepEqual(one("src/a.ts", `headers.set("Authorization", "Bearer ${random}")`), [["BF-SECRET-AUTH-HEADER", "medium"]]);
  assert.deepEqual(one("run.sh", `curl -H 'Authorization: Basic ${basic}' https://api.internal`), [["BF-SECRET-AUTH-HEADER", "medium"]]);
  assert.deepEqual(one("tests/a.test.ts", `headers: { Authorization: "Bearer ${random}" }`), [["BF-SECRET-AUTH-HEADER", "low"]]);
  // A provider token in the header is reported once, by its own rule.
  assert.deepEqual(one("src/a.ts", `Authorization: "token ${fakeValues().GITHUB_TOKEN}"`), [["BF-SECRET-GITHUB-TOKEN", "high"]]);
  // Tokens with a known prefix that no provider rule covers, and keys sent as the user name.
  const key = new Fake(32).chars(HEX, 32);
  for (const v of ["Bearer sk-" + "ant-oat01-" + random + random, "Bearer sk" + "_test_" + random, "Basic " + Buffer.from(`${key}:`).toString("base64"), "Basic " + Buffer.from(`${key}:X`).toString("base64")]) {
    assert.deepEqual(one("src/a.ts", `Authorization: "${v}"`), [["BF-SECRET-AUTH-HEADER", "medium"]], v.slice(0, 14));
  }
  assert.deepEqual(one("src/a.ts", `Authorization: "Bearer sk${"_test_"}pretendTokenForReaders2222"`), []);
  for (const v of ["Bearer mnopqrst23456789", "Bearer ${process.env.TOKEN}", "Basic " + Buffer.from("user:password").toString("base64"), "Bearer <paste-your-token-here>"]) assert.deepEqual(one("src/a.ts", `Authorization: "${v}"`), [], v);
});

test("a JWT whose signature is too short for any algorithm is not reported", () => {
  const jwt = fakeValues().JWT!;
  const cut = jwt.slice(0, jwt.lastIndexOf(".") + 1);
  assert.equal(scanSecrets("tests/a.test.ts", `const jwt = "${jwt}";`).length, 1);
  assert.deepEqual(scanSecrets("src/a.ts", `const jwt = "${cut}c2lnbmF0dXJl";`), []);
});

test("lowered findings say why, and the severity table is unchanged", () => {
  const [f] = scanSecrets("ci.yml", "URL: postgresql://acme:acme@localhost:5432/acme");
  assert.match(f!.description, /Rated low because/);
  for (const v of VENDORS) assert.equal(SECRET_RULES.find((r) => r.id === v.rule)!.severity, v.severity, v.rule);
});

test("a GitHub App token of the 2026 form is found whole, and its shape in a document is not", () => {
  const f = new Fake(33);
  // The signature ends in a dash, where a word has no end.
  const token = "gh" + "s_1234567_ey" + "J" + f.chars(ALNUM, 33) + ".ey" + "J" + f.chars(ALNUM, 117) + "." + f.chars(ALNUM, 85) + "-";
  const [hit, ...more] = scanSecrets("src/a.ts", `const t = "${token}";`);
  assert.deepEqual([hit?.ruleId, hit?.severity, more.length], ["BF-SECRET-GITHUB-TOKEN", "high", 0]);
  for (const text of ["Tokens look like ghs_APPID_JWT.", "ghs_123_eyJhbGciOi.eyJ.sig", `ghs_1234567_eyJ${"x".repeat(33)}.eyJ${"x".repeat(40)}.${"x".repeat(80)}`]) assert.deepEqual(scanSecrets("README.md", text), [], text.slice(0, 40));
});

test("long lines of token beginnings are passed over in a moment", () => {
  for (const unit of ["eyJaaaaaaaaaaa-", "sk-qj-", "sk-proj-", "ghs_a_eyJaaaaaaaaaaa-", "ghs_a_eyJaaaaaaaaaaa.aaaaaaaaaaa-", "glpat-a-", "xoxb-a-", "pypi-AgE-", "sk-ant-api03-"]) {
    const text = unit.repeat(Math.ceil(400_000 / unit.length));
    const from = process.cpuUsage();
    scanSecrets("src/a.ts", text);
    const { user, system } = process.cpuUsage(from);
    assert.ok((user + system) / 1e6 < 2, `${unit}: ${(user + system) / 1e6} s`);
  }
});
