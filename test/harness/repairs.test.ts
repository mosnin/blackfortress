// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// The repair that a rule advises has to pass bf verify. One case for each
// rule, and more where the reported line stays as it was.

import assert from "node:assert/strict";
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { CRED_RULES } from "../../src/config/credfiles.js";
import { ACTIONS_RULES } from "../../src/config/actions.js";
import { COMPOSE_RULES } from "../../src/config/compose.js";
import { DOCKER_RULES } from "../../src/config/dockerfile.js";
import { configScanner } from "../../src/config/index.js";
import { K8S_RULES } from "../../src/config/kubernetes.js";
import { TF_RULES } from "../../src/config/terraform.js";
import type { VerifyResult } from "../../src/harness/types.js";
import { git } from "../../src/harness/util.js";
import { verifyFix } from "../../src/harness/verify.js";
import { CODE_RULES, sastScanner } from "../../src/sast/index.js";
import { runScan } from "../../src/scan.js";
import { cleanup, gitAvailable, gitInit, hooksWith, tempRepo, writeFiles } from "./helpers.js";

/** Rule, file name, the reported lines, and the lines after the repair. */
type Case = [rule: string, file: string, before: string, after: string];

const JS: Case[] = [
  ["EVAL", "a.js", "const v = eval(req.body.expr);", "const v = JSON.parse(req.body.expr);"],
  ["CMD-INJECTION", "a.js", "exec(`ls ${req.query.dir}`, cb);", 'execFile("ls", [req.query.dir], cb);'],
  ["SQL-INJECTION", "a.js", "db.query(`SELECT * FROM t WHERE id = ${req.params.id}`);", 'db.query("SELECT * FROM t WHERE id = $1", [req.params.id]);'],
  ["SQL-INJECTION", "b.js", "db.query(\n  `SELECT * FROM t WHERE id = ${req.params.id}`,\n);", 'db.query(\n  "SELECT * FROM t WHERE id = $1",\n  [req.params.id],\n);'],
  ["XSS", "a.js", "el.innerHTML = req.query.message;", "el.textContent = req.query.message;"],
  ["XSS", "b.js", "el.innerHTML = req.query.message;", "el.innerHTML = DOMPurify.sanitize(req.query.message);"],
  ["TLS-DISABLED", "a.js", "const agent = new https.Agent({ rejectUnauthorized: false });", "const agent = new https.Agent({ ca });"],
  ["WEAK-RANDOM", "a.js", "const resetToken = Math.random().toString(36);", 'const resetToken = crypto.randomBytes(16).toString("hex");'],
  ["WEAK-HASH", "a.js", 'const passwordHash = crypto.createHash("md5").update(password).digest("hex");', "const passwordHash = crypto.scryptSync(password, salt, 64);"],
  ["REDOS", "a.js", "const re = new RegExp(req.query.pattern);", "const re = new RegExp(escapeRegExp(req.query.pattern));"],
  ["OPEN-REDIRECT", "a.js", "res.redirect(req.query.next);", 'res.redirect(ALLOWED.get(req.query.next) ?? "/");'],
  ["PATH-TRAVERSAL", "a.js", "fs.readFile(path.join(uploads, req.params.name), cb);", "fs.readFile(insideOf(uploads, name), cb);"],
  ["JWT-NONE", "a.js", 'jwt.verify(token, key, { algorithms: ["HS256", "none"] });', 'jwt.verify(token, key, { algorithms: ["HS256"] });'],
  ["JWT-DECODE", "a.js", "const claims = jwt.decode(token);", 'const claims = jwt.verify(token, key, { algorithms: ["RS256"] });'],
  ["CORS-CREDENTIALS", "a.js", 'app.use(cors({\n  origin: "*",\n  credentials: true,\n}));', "app.use(cors({\n  origin: TRUSTED,\n  credentials: true,\n}));"],
  ["CORS-CREDENTIALS", "c.js", 'app.use(cors({ origin: "*", credentials: true }));', 'app.use(cors({ origin: "*", credentials: false }));'],
  // The reported call is still named in a comment, or used for something else.
  ["EVAL", "b.js", "const v = eval(req.body.expr);", "const v = JSON.parse(req.body.expr); // was eval(req.body.expr)"],
  ["WEAK-RANDOM", "b.js", "const resetToken = Math.random().toString(36);", 'const resetToken = crypto.randomBytes(16).toString("hex");\nconst jitter = Math.random().toString(36);'],
  ["CORS-CREDENTIALS", "b.js", 'app.use(cors({\n  origin: "*",\n  credentials: true,\n}));', 'app.use(cors({\n  origin: "*",\n}));'],
];
const PY: Case[] = [
  ["SUBPROCESS-SHELL", "a.py", 'subprocess.run(f"ping {host}", shell=True)', 'subprocess.run(["ping", host])'],
  ["SUBPROCESS-SHELL", "b.py", 'subprocess.run(\n    "tar xf " + name,\n    shell=True,\n)', 'subprocess.run(\n    ["tar", "xf", name],\n)'],
  ["OS-SYSTEM", "a.py", 'os.system("rm -rf " + name)', 'subprocess.run(["rm", "-rf", name])'],
  ["EVAL", "a.py", 'v = eval(request.args["x"])', 'v = ast.literal_eval(request.args["x"])'],
  ["UNSAFE-DESERIALIZATION", "a.py", "obj = pickle.loads(request.data)", "obj = json.loads(request.data)"],
  ["YAML-LOAD", "a.py", "cfg = yaml.load(handle)", "cfg = yaml.safe_load(handle)"],
  ["YAML-LOAD", "b.py", "cfg = yaml.load(handle)", "cfg = yaml.load(\n    handle,\n    Loader=yaml.SafeLoader,\n)"],
  ["YAML-LOAD", "c.py", "cfg = yaml.load(\n    handle\n)", "cfg = yaml.load(\n    handle,  # the settings\n    Loader=yaml.SafeLoader,\n)"],
  ["TLS-VERIFY", "a.py", 'requests.get("https://internal.invalid", verify=False)', 'requests.get("https://internal.invalid", verify=CA_BUNDLE)'],
  ["WEAK-HASH", "a.py", "digest = hashlib.md5(password.encode()).hexdigest()", "digest = hashlib.scrypt(password.encode(), salt=salt, n=16384, r=8, p=1)"],
  ["SQL-INJECTION", "a.py", `cursor.execute("DELETE FROM t WHERE id = %s" % name)`, 'cursor.execute("DELETE FROM t WHERE id = %s", (name,))'],
  ["FLASK-DEBUG", "a.py", 'from flask import Flask\napp = Flask(__name__)\napp.run(host="127.0.0.1", debug=True)', 'from flask import Flask\napp = Flask(__name__)\napp.run(host="127.0.0.1")'],
  ["MKTEMP", "a.py", 'path = tempfile.mktemp(suffix=".txt")', 'fd, path = tempfile.mkstemp(suffix=".txt")'],
  ["WEAK-RANDOM", "a.py", 'reset_token = "".join(random.choices(ALPHABET, k=32))', "reset_token = secrets.token_urlsafe(32)"],
];
const go = (imported: string, line: string): string => `package main\n\nimport (\n\t"fmt"\n\t"${imported}"\n)\n\nfunc f(name string, password string) {\n\t${line}\n}`;
const GO: Case[] = [
  ["CMD-INJECTION", "a.go", go("os/exec", 'exec.Command("sh", "-c", "ls "+name).Run()'), go("os/exec", 'exec.Command("ls", name).Run()')],
  ["TLS-SKIP-VERIFY", "a.go", go("crypto/tls", "cfg := &tls.Config{InsecureSkipVerify: true}"), go("crypto/tls", "cfg := &tls.Config{RootCAs: pool}")],
  ["SQL-INJECTION", "a.go", go("database/sql", `db.Query(fmt.Sprintf("SELECT * FROM t WHERE name = '%s'", name))`), go("database/sql", 'db.Query("SELECT * FROM t WHERE name = $1", name)')],
  ["WEAK-HASH", "a.go", go("crypto/md5", "sum := md5.Sum([]byte(password))"), go("golang.org/x/crypto/argon2", "sum := argon2.IDKey([]byte(password), salt, 1, 65536, 4, 32)")],
  ["WEAK-RANDOM", "a.go", go("math/rand", "n, _ := rand.Read(token)"), go("crypto/rand", "n, _ := rand.Read(token)")],
];
const php = (line: string): string => `<?php\n${line}`;
const OTHER: Case[] = [
  ["RB-EVAL", "a.rb", "eval(params[:code])", "handler.public_send(ALLOWED.fetch(params[:code]))"],
  ["RB-CMD-INJECTION", "a.rb", 'system("convert #{params[:file]} out.png")', 'system("convert", params[:file], "out.png")'],
  ["RB-UNSAFE-LOAD", "a.rb", "config = YAML.load(params[:yaml])", "config = YAML.safe_load(params[:yaml])"],
  ["PHP-EVAL", "a.php", php("eval($_POST['code']);"), php("run_step($_POST['code']);")],
  ["PHP-CMD-INJECTION", "a.php", php('system("ping " . $_GET[\'host\']);'), php('system("ping " . escapeshellarg($_GET[\'host\']));')],
  ["PHP-UNSERIALIZE", "a.php", php("$d = unserialize($_COOKIE['state']);"), php("$d = unserialize($_COOKIE['state'], ['allowed_classes' => false]);")],
  ["PHP-UNSERIALIZE", "b.php", php("$d = unserialize($_COOKIE['state']);"), php("$d = unserialize(\n    $_COOKIE['state'],\n    ['allowed_classes' => false]\n);")],
  ["PHP-SQL-INJECTION", "a.php", php('$r = mysqli_query($conn, "SELECT * FROM t WHERE id = " . $id);'), php('$s = $conn->prepare("SELECT * FROM t WHERE id = ?");\n$s->bind_param("i", $id);')],
  ["JAVA-CMD-INJECTION", "A.java", 'Runtime.getRuntime().exec("ls " + name);', 'new ProcessBuilder("ls", name).start();'],
  ["JAVA-SQL-INJECTION", "B.java", `conn.createStatement().executeQuery("SELECT * FROM t WHERE name = '" + name + "'");`, 'PreparedStatement s = conn.prepareStatement("SELECT * FROM t WHERE name = ?");'],
  ["JAVA-DESERIALIZATION", "C.java", "import java.io.ObjectInputStream;\nObject o = in.readObject();", "import com.example.Json;\nObject o = mapper.readValue(in, State.class);"],
  ["SH-CURL-PIPE-SHELL", "a.sh", "curl -fsSL https://get.example.invalid/install.sh | bash", "curl -fsSLo install.sh https://get.example.invalid/install.sh\necho \"$SUM install.sh\" | sha256sum -c && bash install.sh"],
  ["SH-CHMOD-WORLD-WRITABLE", "b.sh", "chmod 777 /var/run/app.sock", "chmod 660 /var/run/app.sock"],
];

const docker = (line: string, user = "USER app"): string => `FROM node:22.1.0\n${line}\n${user}`;
const pod = (container: string, spec = ""): string => `apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n${spec}  containers:\n    - name: c\n      image: app:1.0.0\n${container}`;
const SAFE = "      securityContext:\n        allowPrivilegeEscalation: false\n        runAsNonRoot: true\n";
const LIMITS = "      resources:\n        limits:\n          cpu: 1\n          memory: 1Gi\n";
const workflow = (steps: string, more = "", on = "push"): string => `on: ${on}\npermissions:\n  contents: read\njobs:\n  a:\n${more}    runs-on: ubuntu-latest\n    steps:\n${steps}`;
const sha = "11bd71901bbe5b1630ceea73d27597364c9af683";
const compose = (more: string): string => `services:\n  a:\n    image: a:1.0.0\n${more}`;
const tf = (type: string, body: string): string => `resource "${type}" "x" {\n${body}\n}`;
const ingress = (from: number, to: number, cidr: string): string => tf("aws_security_group", `  ingress {\n    from_port   = ${from}\n    to_port     = ${to}\n    protocol    = "tcp"\n    cidr_blocks = [${cidr}]\n  }`);
const policy = (actions: string, resources: string): string => `data "aws_iam_policy_document" "x" {\n  statement {\n    actions   = [${actions}]\n    resources = [${resources}]\n  }\n}`;
const SECRET = ["q7Xk2Lp9", "Rt4Vw8Zb"].join("");
const CONFIG: Case[] = [
  ["DOCKER-ROOT-USER", "Dockerfile", docker("RUN true", ""), docker("RUN true")],
  ["DOCKER-UNPINNED-IMAGE", "Dockerfile", "FROM node:latest\nUSER app", "FROM node:22.1.0\nUSER app"],
  ["DOCKER-ADD-REMOTE", "Dockerfile", docker("ADD https://files.example.invalid/a.tgz /a"), docker("ADD --checksum=sha256:abc https://files.example.invalid/a.tgz /a")],
  ["DOCKER-CURL-PIPE-SHELL", "Dockerfile", docker("RUN curl https://get.example.invalid/x.sh | sh"), docker("RUN curl -o x.sh https://get.example.invalid/x.sh && sha256sum -c x.sum && sh x.sh")],
  ["DOCKER-APT-RECOMMENDS", "Dockerfile", docker("RUN apt-get update && apt-get install -y curl && true"), docker("RUN apt-get update && apt-get install -y --no-install-recommends curl && true")],
  ["DOCKER-SECRET-IN-ENV", "Dockerfile", docker(`ENV A=1 DB_PASSWORD=${SECRET}`), docker("ENV A=1")],
  ["DOCKER-SUDO", "Dockerfile", docker("RUN sudo make install"), docker("RUN make install")],
  ["K8S-PRIVILEGED", "a.yaml", pod(`${SAFE}        privileged: true\n${LIMITS}`), pod(SAFE + LIMITS)],
  ["K8S-ALLOW-PRIVILEGE-ESCALATION", "a.yaml", pod(SAFE.replace("        allowPrivilegeEscalation: false\n", "") + LIMITS), pod(SAFE + LIMITS)],
  ["K8S-RUN-AS-ROOT", "a.yaml", pod(SAFE.replace("        runAsNonRoot: true\n", "") + LIMITS), pod(SAFE + LIMITS)],
  ["K8S-HOST-NAMESPACE", "a.yaml", pod(SAFE + LIMITS, "  hostNetwork: true\n"), pod(SAFE + LIMITS)],
  ["K8S-HOSTPATH", "a.yaml", pod(SAFE + LIMITS, "  volumes:\n    - name: data\n      hostPath:\n        path: /var/data\n"), pod(SAFE + LIMITS, "  volumes:\n    - name: data\n      emptyDir: {}\n")],
  ["K8S-DANGEROUS-CAPABILITY", "a.yaml", pod(`${SAFE}        capabilities:\n          add:\n            - ALL\n${LIMITS}`), pod(`${SAFE}        capabilities:\n          drop:\n            - ALL\n${LIMITS}`)],
  ["K8S-UNPINNED-IMAGE", "a.yaml", pod(SAFE + LIMITS).replace(":1.0.0", ""), pod(SAFE + LIMITS)],
  ["K8S-NO-RESOURCE-LIMITS", "a.yaml", pod(SAFE), pod(SAFE + LIMITS)],
  ["COMPOSE-PRIVILEGED", "compose.yml", compose("    privileged: true"), compose("    cap_add: [NET_BIND_SERVICE]")],
  ["COMPOSE-HOST-NETWORK", "compose.yml", compose("    network_mode: host"), compose('    ports: ["80:80"]')],
  ["COMPOSE-DOCKER-SOCKET", "compose.yml", compose("    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock"), compose("    environment:\n      DOCKER_HOST: tcp://proxy:2375")],
  ["GHA-UNPINNED-ACTION", ".github/workflows/a.yml", workflow("      - uses: o/a@v1"), workflow(`      - uses: o/a@${sha} # v1`)],
  ["GHA-PRT-CHECKOUT", ".github/workflows/a.yml", workflow(`      - uses: actions/checkout@${sha}\n        with:\n          ref: \${{ github.event.pull_request.head.sha }}\n          persist-credentials: false`, "", "pull_request_target"), workflow(`      - uses: actions/checkout@${sha}\n        with:\n          persist-credentials: false`, "", "pull_request_target")],
  ["GHA-SCRIPT-INJECTION", ".github/workflows/a.yml", workflow('      - run: echo "${{ github.event.issue.title }}"', "", "issues"), workflow('      - run: echo "$TITLE"\n        env:\n          TITLE: ${{ github.event.issue.title }}', "", "issues")],
  ["GHA-WRITE-ALL", ".github/workflows/a.yml", workflow("      - run: true", "    permissions: write-all\n"), workflow("      - run: true", "    permissions:\n      issues: write\n")],
  ["GHA-NO-PERMISSIONS", ".github/workflows/a.yml", workflow("      - run: true").replace("permissions:\n  contents: read\n", ""), workflow("      - run: true")],
  ["GHA-SECRET-ECHO", ".github/workflows/a.yml", workflow("      - run: echo ${{ secrets.TOKEN }}"), workflow("      - run: ./publish\n        env:\n          TOKEN: ${{ secrets.TOKEN }}")],
  ["GHA-PERSIST-CREDENTIALS", ".github/workflows/a.yml", workflow(`      - uses: actions/checkout@${sha}`, "", "pull_request_target"), workflow(`      - uses: actions/checkout@${sha}\n        with:\n          persist-credentials: false`, "", "pull_request_target")],
  ["TF-S3-PUBLIC-ACL", "a.tf", tf("aws_s3_bucket_acl", '  acl = "public-read"'), tf("aws_s3_bucket_acl", '  acl = "private"')],
  ["TF-OPEN-INGRESS", "a.tf", ingress(22, 22, '"0.0.0.0/0"'), ingress(22, 22, '"10.0.0.0/8"')],
  ["TF-OPEN-INGRESS", "b.tf", ingress(0, 65535, '"0.0.0.0/0"'), ingress(443, 443, '"0.0.0.0/0"')],
  ["TF-DB-PUBLIC", "a.tf", tf("aws_db_instance", "  publicly_accessible = true"), tf("aws_db_instance", "  publicly_accessible = false")],
  ["TF-UNENCRYPTED-STORAGE", "a.tf", tf("aws_ebs_volume", "  encrypted = false"), tf("aws_ebs_volume", "  encrypted = true")],
  ["TF-IAM-WILDCARD", "a.tf", policy('"*"', '"*"'), policy('"s3:GetObject"', '"*"')],
  ["TF-IAM-WILDCARD", "b.tf", policy('"*"', '"*"'), policy('"*"', '"arn:aws:s3:::x/*"')],
  ["TF-GCS-PUBLIC", "a.tf", tf("google_storage_bucket_iam_binding", '  members = [\n    "allUsers",\n    "group:a@example.invalid",\n  ]'), tf("google_storage_bucket_iam_binding", '  members = [\n    "group:a@example.invalid",\n  ]')],
  ["TF-AZURE-BLOB-PUBLIC", "a.tf", tf("azurerm_storage_account", "  allow_nested_items_to_be_public = true"), tf("azurerm_storage_account", "  allow_nested_items_to_be_public = false")],
  ["TF-AZURE-HTTP-ALLOWED", "a.tf", tf("azurerm_storage_account", "  https_traffic_only_enabled = false"), tf("azurerm_storage_account", "  https_traffic_only_enabled = true")],
  ["NPMRC-AUTH-TOKEN", ".npmrc", `//registry.example.invalid/:_authToken=${SECRET}`, "//registry.example.invalid/:_authToken=${NPM_TOKEN}"],
  ["PYPIRC-PASSWORD", ".pypirc", `[pypi]\nusername: a\npassword: ${SECRET}`, "[pypi]\nusername: a"],
  ["NETRC-PASSWORD", ".netrc", `machine example.invalid login a password ${SECRET}`, "machine example.invalid login a"],
];

const named = (prefix: string, cases: Case[]): Case[] => cases.map(([rule, ...rest]) => [`${prefix}${rule}`, ...rest]);
const CASES = [...named("BF-CODE-JS-", JS), ...named("BF-CODE-PY-", PY), ...named("BF-CODE-GO-", GO), ...named("BF-CODE-", OTHER), ...named("BF-CONFIG-", CONFIG)];

type Way = "work tree" | "committed" | "no git";

/** Verifies `after` against a scan of `before`, one directory per case, all at once. */
async function verifyAll(cases: readonly Case[], way: Way): Promise<VerifyResult> {
  const at = (n: number, file: string): string => (file.startsWith(".github/") ? file.replace("a.yml", `w${n}.yml`) : `d${n}/${file}`);
  const files = (side: 2 | 3): Record<string, string> => Object.fromEntries(cases.map((c, n) => [at(n, c[1]), `${c[side]}\n`]));
  const root = tempRepo(files(2));
  const outside = tempRepo();
  try {
    if (way !== "no git") gitInit(root);
    const hooks = () => hooksWith([sastScanner, configScanner]);
    const scan = await runScan(root, { failOn: "info" }, hooks());
    const targets = cases.map(([rule, file], n) => {
      const f = scan.findings.find((x) => x.ruleId === rule && x.location!.path === at(n, file));
      assert.ok(f, `${rule} is reported in ${JSON.stringify(cases[n]![2])}`);
      return f.fingerprint;
    });
    const baseline = join(outside, "baseline.json");
    writeFileSync(baseline, JSON.stringify(scan));
    writeFiles(root, files(3));
    if (way === "committed") {
      assert.notEqual(git(root, ["add", "-A"]), null);
      assert.notEqual(git(root, ["-c", "user.name=t", "-c", "user.email=t@example.test", "-c", "commit.gpgsign=false", "commit", "-qm", "change"]), null);
    }
    return await verifyFix({ root, baseline, baselineSha256: scan.resultSha256, targets, evidenceRoot: outside, scanHooks: hooks() });
  } finally {
    cleanup(root);
    cleanup(outside);
  }
}

test("there is a repair for every rule", () => {
  const all = [CODE_RULES, ...[ACTIONS_RULES, COMPOSE_RULES, CRED_RULES, DOCKER_RULES, K8S_RULES, TF_RULES].map((r) => Object.values(r))].flat().map((r) => r.id);
  const have = new Set(CASES.map((c) => c[0]));
  assert.deepEqual(all.filter((id) => !have.has(id)), []);
});

for (const way of ["work tree", "committed", "no git"] as const) {
  test(`the repair every rule advises ends its report (${way})`, { skip: !gitAvailable() }, async () => {
    const r = await verifyAll(CASES, way);
    // Without the earlier file only the first line of a call is known, and that line stays.
    const split = way === "no git" ? ["BF-CODE-JS-SQL-INJECTION in b.js", "BF-CODE-PY-SUBPROCESS-SHELL in b.py", "BF-CODE-PY-YAML-LOAD in c.py"].map((x) => `${x}: unconfirmed`) : [];
    const failed = r.targets.flatMap((t, n) => (t.outcome === "no-longer-reported" ? [] : [`${CASES[n]![0]} in ${CASES[n]![1]}: ${t.outcome}`]));
    assert.deepEqual(failed, split, r.reasons.join("\n"));
  });

  test(`a report that ends while its lines stay is not taken for a repair (${way})`, { skip: !gitAvailable() }, async () => {
    // Moved to a file no rule reads. What is reported at a line that only names the place has gone with it.
    const rules = new Set<string>([DOCKER_RULES.rootUser, K8S_RULES.privEscalation, K8S_RULES.runAsRoot, K8S_RULES.noLimits, ACTIONS_RULES.prtCheckout, ACTIONS_RULES.noPermissions, ACTIONS_RULES.persistCredentials].map((x) => x.id));
    const cases = CASES.filter(([rule]) => !rules.has(rule));
    const comment = (file: string, text: string): string => (/\.(?:js|go|java|php)$/.test(file) ? `${file.endsWith(".php") ? "<?php " : ""}/*\n${text.replace("<?php\n", "")}\n*/` : /\.py$/.test(file) ? `"""\n${text.replaceAll('"""', "")}\n"""` : text.split("\n").map((l) => `# ${l}`).join("\n"));
    const r = await verifyAll(cases.map(([rule, file, before]) => [rule, file, before, comment(file, before)]), way);
    const passed = r.targets.flatMap((t, n) => (t.outcome === "unconfirmed" || t.outcome === "present" ? [] : [`${cases[n]![0]} in ${cases[n]![1]}: ${t.outcome}`]));
    assert.deepEqual(passed, []);
  });
}
