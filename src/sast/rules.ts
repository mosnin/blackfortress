// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// BlackFortress code rules. Each rule is a line-level pattern with guard
// conditions; see rule.ts for the fields. Patterns favour precision: they
// look for the risky call combined with evidence of dynamic input on the
// same statement, not for the call alone.

import { LIT, PASSWORD_CONTEXT, SECRET_CONTEXT, SQL_KEYWORDS, literalCall, literalFirstArg, type Adjustment, type CodeRule, type MatchContext } from "./rule.js";
import { isExamplePath, isTestPath } from "../rules/paths.js";
import { adjustSqlFinding } from "./sql.js";

const SUPERGLOBAL = String.raw`\$_(?:GET|POST|REQUEST|COOKIE|SERVER|FILES)\b`;

/** SHA-1 is part of the Pwned Passwords range protocol. Only the address of that API counts, not a mention of the service. */
const BREACH_CHECK = /pwnedpasswords\.com\/range/i;

/**
 * Weak-hash and weak-random rules infer a security use from nearby words.
 * That inference is weak in test code, and wrong for a breach lookup.
 */
function adjustProximityMatch(m: MatchContext): Adjustment | null {
  if (/^[^)]{0,40}sha-?1/i.test(m.tail) && BREACH_CHECK.test(m.around)) return { severity: "low", confidence: 0.3, note: "Rated low because the code around it uses the Pwned Passwords API, whose protocol requires SHA-1. Check that the hash is not stored." };
  return adjustInTests(m);
}

function adjustInTests(m: MatchContext): Adjustment | null {
  if (!isTestPath(m.path) && !isExamplePath(m.path)) return null;
  return { severity: "low", note: "Rated low because the security use is inferred from nearby words and this is test or example code." };
}

/** `pickle.loads(pickle.dumps(x))`: the bytes were made on the spot, so nothing untrusted is loaded. */
function isSerializerRoundTrip(m: MatchContext): boolean {
  const head = /^(\w+)\.loads\s*\(\s*\1\.dumps\s*\(/.exec(m.tail);
  if (!head) return false;
  let depth = 1;
  let quote = "";
  for (let i = head[0].length; i < m.tail.length; i++) {
    const c = m.tail[i]!;
    if (quote !== "") {
      if (c === "\\") i++;
      else if (c === quote) quote = "";
    } else if (c === '"' || c === "'") quote = c;
    else if (c === "(") depth++;
    // dumps(...) must be the whole first argument of loads.
    else if (c === ")" && --depth === 0) return /^\s*[,)]/.test(m.tail.slice(i + 1));
  }
  return false;
}

const JS_RULES: CodeRule[] = [
  {
    id: "BF-CODE-JS-EVAL",
    title: "eval or new Function with dynamic code",
    description: "Code passed to eval() or new Function() is built at run time. If any part of it comes from user input, an attacker can run arbitrary JavaScript in the process. Replace it with JSON.parse for data, a lookup table for dispatch, or a sandboxed expression evaluator.",
    remediation: "Remove eval/new Function; use JSON.parse, a lookup table or a safe expression parser.",
    severity: "high",
    confidence: 0.8,
    cwe: ["CWE-95"],
    languages: ["js"],
    trigger: /(?<![\w$.])(?:eval|new\s+Function)\s*\(/g,
    excludes: [literalCall(String.raw`eval|new\s+Function`)],
  },
  {
    id: "BF-CODE-JS-CMD-INJECTION",
    title: "Shell command built from a template or concatenation",
    description: "child_process exec/execSync runs its argument through a shell. Building that string with a template literal or concatenation lets shell metacharacters in the inserted value run extra commands. Use execFile or spawn with an argument array and no shell, and validate the inputs.",
    remediation: "Use execFile/spawn with an argument array instead of exec with an interpolated string.",
    severity: "high",
    confidence: 0.8,
    cwe: ["CWE-78"],
    languages: ["js"],
    trigger: /(?:(?<![\w$.])|(?<=\b(?:child_process|childProcess|cp)\.))(?:exec|execSync)\s*\(/g,
    requires: [/^\w+\s*\(\s*(?:\x60[^\x60]*\$\{|[^,)]*\+)/],
  },
  {
    id: "BF-CODE-JS-SQL-INJECTION",
    title: "SQL query built from a template or concatenation",
    description: "A SQL statement is assembled with string interpolation or concatenation and passed straight to a query function. Values inserted this way can change the query. Use parameter placeholders ($1, ?) with a values array, or the driver's tagged-template API that parameterizes automatically.",
    remediation: "Pass values as query parameters instead of interpolating them into SQL.",
    severity: "high",
    confidence: 0.8,
    cwe: ["CWE-89"],
    languages: ["js"],
    adjust: adjustSqlFinding,
    trigger: /\.(?:query|execute|raw|whereRaw|\$queryRawUnsafe|\$executeRawUnsafe)\s*\(/g,
    continuation: 1,
    requires: [new RegExp(String.raw`^\.[\w$]+\s*\(\s*(?:\x60[^\x60]*${SQL_KEYWORDS}[^\x60]*\$\{|(["'])(?:(?!\1).)*${SQL_KEYWORDS}(?:(?!\1).)*\1\s*\+)`, "i")],
  },
  {
    id: "BF-CODE-JS-XSS",
    title: "HTML sink assigned a dynamic value",
    description: "innerHTML, outerHTML, insertAdjacentHTML, document.write and dangerouslySetInnerHTML parse their input as HTML. A value that contains user data can inject script (cross-site scripting). Assign text with textContent, build elements with the DOM API, or sanitize with a maintained HTML sanitizer first.",
    remediation: "Use textContent or DOM APIs, or sanitize the HTML before inserting it.",
    severity: "high",
    confidence: 0.7,
    cwe: ["CWE-79"],
    languages: ["js"],
    trigger: /\.(?:innerHTML|outerHTML)\s*\+?=(?!=)|(?<![\w$.])document\.write(?:ln)?\s*\(|\.insertAdjacentHTML\s*\(|\bdangerouslySetInnerHTML\s*=\s*\{/g,
    excludes: [
      new RegExp(String.raw`^\.(?:innerHTML|outerHTML)\s*\+?=\s*${LIT}\s*;?\s*$`),
      new RegExp(String.raw`^document\.write(?:ln)?\s*\(\s*${LIT}\s*\)`),
      new RegExp(String.raw`^\.insertAdjacentHTML\s*\(\s*${LIT}\s*,\s*${LIT}\s*\)`),
      new RegExp(String.raw`^dangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:\s*${LIT}\s*\}\s*\}`),
      /\b(?:DOMPurify\.sanitize|sanitizeHtml|sanitizeHTML|sanitize|escapeHtml|escapeHTML)\s*\(/,
    ],
  },
  {
    id: "BF-CODE-JS-TLS-DISABLED",
    title: "TLS certificate verification disabled",
    description: "Setting rejectUnauthorized to false or NODE_TLS_REJECT_UNAUTHORIZED to 0 accepts any certificate, so anyone on the network path can read and alter the traffic. Keep verification on; to trust a private CA pass it with the ca option or NODE_EXTRA_CA_CERTS.",
    remediation: "Remove rejectUnauthorized:false / NODE_TLS_REJECT_UNAUTHORIZED=0 and trust the needed CA explicitly.",
    severity: "high",
    confidence: 0.9,
    cwe: ["CWE-295"],
    languages: ["js"],
    trigger: /\brejectUnauthorized\s*:\s*false\b|\bNODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0\b|\bprocess\.env\[\s*['"]NODE_TLS_REJECT_UNAUTHORIZED['"]\s*\]\s*=\s*['"]?0\b/g,
  },
  {
    id: "BF-CODE-JS-WEAK-RANDOM",
    title: "Math.random used for a security value",
    description: "Math.random is not a cryptographically secure generator; its output can be predicted. Tokens, secrets, passwords, session or record identifiers generated with it can be guessed. Use crypto.randomBytes, crypto.randomUUID or crypto.getRandomValues.",
    remediation: "Generate the value with crypto.randomBytes, crypto.randomUUID or crypto.getRandomValues.",
    severity: "medium",
    confidence: 0.7,
    cwe: ["CWE-338"],
    languages: ["js"],
    adjust: adjustInTests,
    trigger: /\bMath\.random\s*\(/g,
    lineRequires: SECRET_CONTEXT,
  },
  {
    id: "BF-CODE-JS-WEAK-HASH",
    title: "MD5 or SHA-1 used near password handling",
    description: "MD5 and SHA-1 are fast, broken hashes. Used for passwords they allow offline brute force and collisions. Store passwords with a slow, salted function such as scrypt, argon2 or bcrypt.",
    remediation: "Hash passwords with crypto.scrypt, argon2 or bcrypt instead of MD5/SHA-1.",
    severity: "medium",
    confidence: 0.7,
    cwe: ["CWE-327", "CWE-916"],
    languages: ["js"],
    adjust: adjustProximityMatch,
    trigger: /\bcreateHash\s*\(\s*['"](?:md5|md4|sha1|sha-1)['"]/gi,
    near: { pattern: PASSWORD_CONTEXT, before: 3, after: 3 },
  },
  {
    id: "BF-CODE-JS-REDOS",
    title: "Regular expression built from user input",
    description: "A RegExp is compiled from request data. An attacker can supply a pattern with catastrophic backtracking and stall the event loop (ReDoS), or change what the match accepts. Escape the input before compiling it, or match with plain string functions.",
    remediation: "Escape user input before building a RegExp, or avoid dynamic patterns.",
    severity: "low",
    confidence: 0.6,
    cwe: ["CWE-1333"],
    languages: ["js"],
    trigger: /(?<![\w$.])(?:new\s+)?RegExp\s*\(/g,
    requires: [/^(?:new\s+)?RegExp\s*\([^)]*(?:\b(?:req|request)\.(?:query|params|body|headers)\b|\bctx\.(?:query|params|request)\b|\b(?:userInput|searchTerm|searchQuery)\b|\.searchParams\.get\s*\()/],
    excludes: [/escape/i],
  },
  {
    id: "BF-CODE-JS-OPEN-REDIRECT",
    title: "Redirect target taken from the request",
    description: "The redirect location comes straight from request data, so an attacker can craft a link on your domain that forwards users to a phishing site. Redirect only to relative paths or to an allow-list of known destinations.",
    remediation: "Validate the redirect target against an allow-list or only allow relative paths.",
    severity: "medium",
    confidence: 0.8,
    cwe: ["CWE-601"],
    languages: ["js"],
    trigger: /\.redirect\s*\(\s*(?:\d{3}\s*,\s*)?(?:req|request|ctx(?:\.request)?)\.(?:query|params|body|headers)\b/g,
  },
  {
    id: "BF-CODE-JS-PATH-TRAVERSAL",
    title: "File path built from request data",
    description: "A filesystem call uses a path that includes request parameters. Sequences such as ../ let a caller read or write files outside the intended directory. Resolve the path against a fixed base directory and check that the result stays inside it, or reduce the input to path.basename.",
    remediation: "Resolve against a fixed base directory and reject paths that escape it.",
    severity: "high",
    confidence: 0.7,
    cwe: ["CWE-22"],
    languages: ["js"],
    trigger: /(?:\bfs(?:\.promises)?\.|\bfsp\.|(?<![\w$.]))(?:readFile|readFileSync|createReadStream|createWriteStream|writeFile|writeFileSync|appendFile|appendFileSync|unlink|unlinkSync|readdir|readdirSync|rm|rmSync)\s*\(|\.sendFile\s*\(|\.download\s*\(/g,
    requires: [/\b(?:req|request)\.(?:params|query|body|files?)\b|\bctx\.(?:params|query|request)\b/],
    excludes: [/\bbasename\s*\(|\{\s*root\s*:/],
  },
  {
    id: "BF-CODE-JS-JWT-NONE",
    title: "JWT accepts or produces the 'none' algorithm",
    description: "Allowing the 'none' algorithm lets anyone forge a token without a signature. Pin the expected signing algorithm (for example HS256 or RS256) when verifying and never sign with 'none'.",
    remediation: "Restrict algorithms to the one your keys use, e.g. { algorithms: ['RS256'] }.",
    severity: "high",
    confidence: 0.9,
    cwe: ["CWE-347"],
    languages: ["js"],
    trigger: /\balgorithms\s*:\s*\[[^\]]*['"]none['"]|\balgorithm\s*:\s*['"]none['"]/gi,
  },
  {
    id: "BF-CODE-JS-JWT-DECODE",
    title: "JWT decoded without verifying its signature",
    description: "jwt.decode returns the claims without checking the signature. If the result is used for authentication or authorization, any client can forge it. Use jwt.verify with the expected key and algorithm.",
    remediation: "Use jwt.verify with a pinned algorithm for anything that drives access decisions.",
    severity: "medium",
    confidence: 0.5,
    cwe: ["CWE-347"],
    languages: ["js"],
    trigger: /\b(?:jwt|jsonwebtoken|JWT)\.decode\s*\(/g,
  },
  {
    id: "BF-CODE-JS-CORS-CREDENTIALS",
    title: "CORS allows any origin together with credentials",
    description: "A wildcard or reflected origin combined with credentials lets any website make authenticated requests on behalf of a signed-in user and read the responses. List the trusted origins explicitly when credentials are allowed.",
    remediation: "Replace the wildcard or reflected origin with an explicit allow-list of origins.",
    severity: "medium",
    confidence: 0.7,
    cwe: ["CWE-942"],
    languages: ["js"],
    trigger: /\borigin\s*:\s*(?:['"]\*['"]|true\b)|\b(?:set|setHeader|header)\s*\(\s*['"]Access-Control-Allow-Origin['"]\s*,\s*['"]\*['"]/g,
    near: { pattern: /\bcredentials\s*:\s*true\b|Access-Control-Allow-Credentials['"]\s*,\s*['"]?true/, before: 5, after: 5 },
  },
];

const PY_RULES: CodeRule[] = [
  {
    id: "BF-CODE-PY-SUBPROCESS-SHELL",
    title: "subprocess with shell=True and a dynamic command",
    description: "With shell=True the command string is interpreted by /bin/sh, so any inserted value can add commands. Pass an argument list without shell=True, or quote every value with shlex.quote.",
    remediation: "Call subprocess with a list of arguments and shell=False.",
    severity: "high",
    confidence: 0.8,
    cwe: ["CWE-78"],
    languages: ["python"],
    trigger: /\bsubprocess\.(?:call|run|Popen|check_call|check_output|getoutput|getstatusoutput)\s*\(/g,
    continuation: 3,
    requires: [/shell\s*=\s*True|^subprocess\.get(?:status)?output/],
    excludes: [literalFirstArg(String.raw`subprocess\.\w+`), /^subprocess\.\w+\s*\(\s*\[/],
  },
  {
    id: "BF-CODE-PY-OS-SYSTEM",
    title: "os.system or os.popen with a dynamic command",
    description: "os.system and os.popen run their argument through the shell. A command built from variables can be extended with shell metacharacters. Use subprocess.run with an argument list.",
    remediation: "Replace with subprocess.run([...]) using an argument list.",
    severity: "high",
    confidence: 0.8,
    cwe: ["CWE-78"],
    languages: ["python"],
    trigger: /\bos\.(?:system|popen)\s*\(/g,
    excludes: [literalCall(String.raw`os\.\w+`)],
  },
  {
    id: "BF-CODE-PY-EVAL",
    title: "eval or exec with dynamic input",
    description: "eval and exec run arbitrary Python. If the argument contains user data an attacker gets code execution. Use ast.literal_eval for literals, json for data, or explicit dispatch.",
    remediation: "Use ast.literal_eval, json.loads or explicit dispatch instead of eval/exec.",
    severity: "high",
    confidence: 0.8,
    cwe: ["CWE-95"],
    languages: ["python"],
    trigger: /(?<![\w.])(?:eval|exec)\s*\(/g,
    excludes: [literalCall("eval|exec")],
  },
  {
    id: "BF-CODE-PY-UNSAFE-DESERIALIZATION",
    title: "pickle or marshal deserialization",
    description: "pickle, marshal and similar formats execute code while loading. Deserializing data an attacker can influence leads to remote code execution. Use JSON or another data-only format, or sign and verify the payload before loading.",
    remediation: "Use a data-only format such as JSON, or authenticate the payload before unpickling.",
    severity: "high",
    confidence: 0.7,
    cwe: ["CWE-502"],
    languages: ["python"],
    continuation: 2,
    excludeWhen: isSerializerRoundTrip,
    trigger: /\b(?:pickle|cPickle|_pickle|marshal|dill|jsonpickle)\.(?:loads?|Unpickler|decode)\s*\(|\bshelve\.open\s*\(/g,
  },
  {
    id: "BF-CODE-PY-YAML-LOAD",
    title: "yaml.load without a safe loader",
    description: "yaml.load with the default or full loader can construct arbitrary Python objects, which leads to code execution on untrusted input. Use yaml.safe_load or pass Loader=yaml.SafeLoader.",
    remediation: "Use yaml.safe_load(...) or yaml.load(..., Loader=yaml.SafeLoader).",
    severity: "high",
    confidence: 0.8,
    cwe: ["CWE-502"],
    languages: ["python"],
    trigger: /\byaml\.(?:load|load_all|unsafe_load|full_load)\s*\(/g,
    continuation: 2,
    excludes: [/^yaml\.(?:load|load_all)\s*\([^\n]*?Loader\s*=\s*(?:yaml\.)?C?SafeLoader/],
  },
  {
    id: "BF-CODE-PY-TLS-VERIFY",
    title: "TLS certificate verification disabled",
    description: "verify=False, check_hostname=False or an unverified SSL context accepts any certificate, exposing the connection to interception. Keep verification on and point verify at a CA bundle if you need a private CA.",
    remediation: "Remove verify=False and supply the CA bundle path instead.",
    severity: "high",
    confidence: 0.8,
    cwe: ["CWE-295"],
    languages: ["python"],
    trigger: /\bverify\s*=\s*False\b|\bssl\._create_unverified_context\s*\(|\bcheck_hostname\s*=\s*False\b/g,
  },
  {
    id: "BF-CODE-PY-WEAK-HASH",
    title: "MD5 or SHA-1 used near password handling",
    description: "MD5 and SHA-1 are fast, broken hashes and unsuitable for passwords. Use hashlib.scrypt, argon2 or bcrypt with a per-user salt.",
    remediation: "Hash passwords with hashlib.scrypt, argon2-cffi or bcrypt.",
    severity: "medium",
    confidence: 0.7,
    cwe: ["CWE-327", "CWE-916"],
    languages: ["python"],
    adjust: adjustProximityMatch,
    trigger: /\bhashlib\.(?:md5|sha1)\s*\(|\bhashlib\.new\s*\(\s*['"](?:md5|sha1)['"]/gi,
    near: { pattern: PASSWORD_CONTEXT, before: 3, after: 3 },
  },
  {
    id: "BF-CODE-PY-SQL-INJECTION",
    title: "SQL query built with an f-string, % or concatenation",
    description: "The statement passed to execute is formatted with the values in it, so quotes in a value can change the query. Pass the values as the second argument to execute and use the driver's placeholders (%s, ?, :name).",
    remediation: "Use cursor.execute(sql, params) with placeholders instead of string formatting.",
    severity: "high",
    confidence: 0.8,
    cwe: ["CWE-89"],
    languages: ["python"],
    adjust: adjustSqlFinding,
    trigger: /\.(?:execute|executemany|executescript|raw|extra)\s*\(/g,
    continuation: 1,
    requires: [new RegExp(String.raw`^\.\w+\s*\(\s*(?:[fF][rR]?(["'])(?:(?!\1).)*${SQL_KEYWORDS}(?:(?!\1).)*\{|(["'])(?:(?!\2).)*${SQL_KEYWORDS}(?:(?!\2).)*\2\s*(?:%|\+|\.format\s*\())`, "i")],
  },
  {
    id: "BF-CODE-PY-FLASK-DEBUG",
    title: "Flask app run with debug=True",
    description: "The Werkzeug debugger enabled by debug=True allows arbitrary code execution from the browser if the app is reachable. Turn debug off outside local development, for example from an environment flag that defaults to off.",
    remediation: "Remove debug=True or derive it from an environment flag that defaults to False.",
    severity: "medium",
    confidence: 0.8,
    cwe: ["CWE-489"],
    languages: ["python"],
    trigger: /\.run\s*\(/g,
    continuation: 2,
    requires: [/debug\s*=\s*True\b/],
    fileRequires: /\bflask\b|\bFlask\b/,
  },
  {
    id: "BF-CODE-PY-MKTEMP",
    title: "tempfile.mktemp creates a race-prone temporary file name",
    description: "mktemp returns a name without creating the file, so another process can create or link it first. Use tempfile.mkstemp, NamedTemporaryFile or TemporaryDirectory.",
    remediation: "Use tempfile.mkstemp or tempfile.NamedTemporaryFile.",
    severity: "medium",
    confidence: 0.9,
    cwe: ["CWE-377"],
    languages: ["python"],
    trigger: /\btempfile\.mktemp\s*\(/g,
  },
  {
    id: "BF-CODE-PY-WEAK-RANDOM",
    title: "random module used for a security value",
    description: "The random module is a predictable PRNG. Tokens, passwords or identifiers generated with it can be guessed. Use the secrets module (secrets.token_urlsafe, secrets.choice).",
    remediation: "Use secrets.token_urlsafe, secrets.token_hex or secrets.choice.",
    severity: "medium",
    confidence: 0.7,
    cwe: ["CWE-338"],
    languages: ["python"],
    adjust: adjustInTests,
    trigger: /(?<![\w.])random\.(?:random|randint|randrange|choice|choices|getrandbits|sample|uniform)\s*\(/g,
    lineRequires: SECRET_CONTEXT,
  },
];

const GO_RULES: CodeRule[] = [
  {
    id: "BF-CODE-GO-CMD-INJECTION",
    title: "Shell command from a non-constant string",
    description: "exec.Command(\"sh\", \"-c\", ...) hands a string to the shell; when that string is a variable, a request value, or built with + or fmt.Sprintf, inserted values can add commands. Call the program directly with separate arguments.",
    remediation: "Call exec.Command(program, args...) without a shell.",
    severity: "high",
    confidence: 0.8,
    cwe: ["CWE-78"],
    languages: ["go"],
    trigger: /\bexec\.Command(?:Context)?\s*\(/g,
    // The command string is anything but a single plain string literal.
    requires: [new RegExp(String.raw`^exec\.Command(?:Context)?\s*\((?:[^,"]*,\s*)?"(?:\/(?:usr\/)?bin\/)?(?:ba|z|da)?sh"\s*,\s*"-c"\s*,\s*(?!${LIT}\s*[,)])\S`)],
  },
  {
    id: "BF-CODE-GO-TLS-SKIP-VERIFY",
    title: "InsecureSkipVerify enabled",
    description: "InsecureSkipVerify: true disables certificate and host name checks, so the connection can be intercepted. Leave it false and add the needed CA to RootCAs.",
    remediation: "Remove InsecureSkipVerify and configure RootCAs for private CAs.",
    severity: "high",
    confidence: 0.9,
    cwe: ["CWE-295"],
    languages: ["go"],
    trigger: /\bInsecureSkipVerify\s*:\s*true\b/g,
  },
  {
    id: "BF-CODE-GO-SQL-INJECTION",
    title: "SQL query built with fmt.Sprintf or concatenation",
    description: "The query string is formatted with the values in it before it reaches the database. Use placeholders ($1 or ?) and pass the values as arguments to Query/Exec.",
    remediation: "Use db.Query(sql, args...) with placeholders.",
    severity: "high",
    confidence: 0.8,
    cwe: ["CWE-89"],
    languages: ["go"],
    trigger: /\.(?:Query|QueryRow|Exec|QueryContext|QueryRowContext|ExecContext)\s*\(/g,
    requires: [new RegExp(String.raw`^\.\w+\s*\((?:\s*ctx\s*,)?\s*(?:fmt\.Sprintf\s*\(\s*"[^"]*${SQL_KEYWORDS}|"[^"]*${SQL_KEYWORDS}[^"]*"\s*\+)`, "i")],
  },
  {
    id: "BF-CODE-GO-WEAK-HASH",
    title: "MD5 or SHA-1 used near password handling",
    description: "MD5 and SHA-1 are unsuitable for passwords. Use golang.org/x/crypto/argon2, scrypt or bcrypt.",
    remediation: "Hash passwords with argon2, scrypt or bcrypt.",
    severity: "medium",
    confidence: 0.7,
    cwe: ["CWE-327", "CWE-916"],
    languages: ["go"],
    adjust: adjustProximityMatch,
    trigger: /\b(?:md5|sha1)\.(?:New|Sum)\s*\(/g,
    near: { pattern: PASSWORD_CONTEXT, before: 3, after: 3 },
  },
  {
    id: "BF-CODE-GO-WEAK-RANDOM",
    title: "math/rand used for a security value",
    description: "math/rand is predictable. Tokens or secrets generated with it can be guessed. Use crypto/rand.",
    remediation: "Use crypto/rand (rand.Read or rand.Text) for tokens and secrets.",
    severity: "medium",
    confidence: 0.7,
    cwe: ["CWE-338"],
    languages: ["go"],
    adjust: adjustInTests,
    trigger: /\brand\.(?:Int\w*|Uint\w*|Read|Float\w*|Perm|N)\s*\(/g,
    lineRequires: SECRET_CONTEXT,
    fileRequires: /"math\/rand(?:\/v2)?"/,
  },
];

const RUBY_RULES: CodeRule[] = [
  {
    id: "BF-CODE-RB-EVAL",
    title: "eval with dynamic input",
    description: "eval runs arbitrary Ruby; a string that includes user data gives an attacker code execution. Use explicit dispatch (public_send with an allow-list) or a data format parser.",
    remediation: "Replace eval with an allow-listed public_send or a parser.",
    severity: "high",
    confidence: 0.8,
    cwe: ["CWE-95"],
    languages: ["ruby"],
    trigger: /(?<![\w.:])eval\b/g,
    excludes: [new RegExp(String.raw`^eval\b\s*\(?\s*${LIT}\s*\)?\s*$`)],
  },
  {
    id: "BF-CODE-RB-CMD-INJECTION",
    title: "Shell command with string interpolation",
    description: "system, exec, spawn, backticks and %x() with an interpolated string pass it to the shell, so interpolated values can add commands. Pass the program and arguments separately: system('ls', dir).",
    remediation: "Pass arguments separately, e.g. system(\"cmd\", arg), or use Open3 with an array.",
    severity: "high",
    confidence: 0.8,
    cwe: ["CWE-78"],
    languages: ["ruby"],
    trigger: /(?<![\w.:])(?:system|exec|spawn|IO\.popen|Open3\.\w+)\s*\(?\s*"[^"]*#\{|\x60[^\x60]*#\{|%x[({[][^)}\]]*#\{/g,
  },
  {
    id: "BF-CODE-RB-UNSAFE-LOAD",
    title: "YAML.load or Marshal.load on possibly untrusted data",
    description: "YAML.load (on older Psych) and Marshal.load can instantiate arbitrary objects and lead to code execution. Use YAML.safe_load with permitted_classes, or JSON.",
    remediation: "Use YAML.safe_load or JSON.parse.",
    severity: "high",
    confidence: 0.6,
    cwe: ["CWE-502"],
    languages: ["ruby"],
    trigger: /\b(?:YAML|Psych)\.(?:load|unsafe_load|load_file)\s*\(|\bMarshal\.load\s*\(/g,
    excludes: [/permitted_classes|safe_load/],
  },
];

const PHP_RULES: CodeRule[] = [
  {
    id: "BF-CODE-PHP-EVAL",
    title: "eval with a variable",
    description: "eval executes PHP code; a variable argument that carries user data gives an attacker code execution. Remove eval and use explicit logic or a data parser.",
    remediation: "Remove eval and use explicit logic.",
    severity: "high",
    confidence: 0.8,
    cwe: ["CWE-95"],
    languages: ["php"],
    trigger: /(?<![\w>:$])(?:eval|create_function)\s*\(/g,
    requires: [/\$/],
  },
  {
    id: "BF-CODE-PHP-CMD-INJECTION",
    title: "Shell command with request data",
    description: "A shell function receives data from $_GET, $_POST or another request superglobal. Shell metacharacters in that data run extra commands. Avoid the shell, or wrap every value in escapeshellarg and validate it against an allow-list.",
    remediation: "Validate the input and wrap it with escapeshellarg, or avoid the shell entirely.",
    severity: "high",
    confidence: 0.9,
    cwe: ["CWE-78"],
    languages: ["php"],
    trigger: /(?<![\w>:$])(?:system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec)\s*\(|\x60[^\x60]*\$_/g,
    requires: [new RegExp(SUPERGLOBAL)],
    excludes: [/escapeshellarg|escapeshellcmd/],
  },
  {
    id: "BF-CODE-PHP-UNSERIALIZE",
    title: "unserialize on request data",
    description: "unserialize on attacker-controlled data can instantiate arbitrary classes and trigger gadget chains (object injection). Use json_decode, or pass ['allowed_classes' => false].",
    remediation: "Use json_decode, or unserialize with ['allowed_classes' => false].",
    severity: "high",
    confidence: 0.9,
    cwe: ["CWE-502"],
    languages: ["php"],
    trigger: /(?<![\w>:$])unserialize\s*\(/g,
    requires: [new RegExp(String.raw`${SUPERGLOBAL}|php://input`)],
    excludes: [/allowed_classes['"]\s*=>\s*false/],
  },
  {
    id: "BF-CODE-PHP-SQL-INJECTION",
    title: "SQL query built with concatenation or interpolation",
    description: "The query passed to the database contains variables inserted by concatenation or string interpolation. Use prepared statements with bound parameters (mysqli::prepare or PDO::prepare).",
    remediation: "Use prepared statements with bound parameters.",
    severity: "high",
    confidence: 0.8,
    cwe: ["CWE-89"],
    languages: ["php"],
    trigger: /(?<![\w>:$])(?:mysqli_query|mysql_query|pg_query|sqlsrv_query)\s*\(|->(?:query|exec|multi_query|real_query)\s*\(/g,
    requires: [/["']\s*\.\s*\$|"[^"]*\$\w|\$\w+\s*\.\s*["']/],
  },
];

const JAVA_RULES: CodeRule[] = [
  {
    id: "BF-CODE-JAVA-CMD-INJECTION",
    title: "Command built by string concatenation",
    description: "Runtime.exec with a concatenated string, or a shell invoked with -c and a concatenated command, lets inserted values change the command. Pass the program and arguments as a String[] or List to ProcessBuilder.",
    remediation: "Use ProcessBuilder with separate arguments and no shell.",
    severity: "high",
    confidence: 0.8,
    cwe: ["CWE-78"],
    languages: ["java"],
    trigger: /\bRuntime\.getRuntime\s*\(\s*\)\s*\.exec\s*\(|\bnew\s+ProcessBuilder\s*\(/g,
    requires: [/^Runtime\.getRuntime\s*\(\s*\)\s*\.exec\s*\([^;]*\+|^new\s+ProcessBuilder\s*\([^;]*"(?:\/bin\/)?(?:ba|z)?sh"\s*,\s*"-c"\s*,[^;]*\+/],
  },
  {
    id: "BF-CODE-JAVA-SQL-INJECTION",
    title: "SQL statement built by string concatenation",
    description: "A SQL string is concatenated with values and executed. Use PreparedStatement with ? placeholders and setString/setInt for the values.",
    remediation: "Use PreparedStatement with ? placeholders and bound values.",
    severity: "high",
    confidence: 0.8,
    cwe: ["CWE-89"],
    languages: ["java"],
    trigger: /\.(?:executeQuery|executeUpdate|executeLargeUpdate|execute|addBatch|prepareStatement|createQuery|createNativeQuery)\s*\(/g,
    requires: [/^\.\w+\s*\(\s*(?:"[^"]*"\s*\+|[\w.]+\s*\+\s*")/],
  },
  {
    id: "BF-CODE-JAVA-DESERIALIZATION",
    title: "Java native deserialization",
    description: "ObjectInputStream.readObject on untrusted bytes can run gadget chains present on the classpath. Avoid Java serialization for external data, or install an ObjectInputFilter that allow-lists the expected classes.",
    remediation: "Use a data format such as JSON, or set an ObjectInputFilter allow-list.",
    severity: "low",
    confidence: 0.6,
    cwe: ["CWE-502"],
    languages: ["java"],
    trigger: /\.readObject\s*\(\s*\)/g,
    fileRequires: /\bObjectInputStream\b/,
  },
];

const SHELL_RULES: CodeRule[] = [
  {
    id: "BF-CODE-SH-CURL-PIPE-SHELL",
    title: "Remote script piped straight into an interpreter",
    description: "Downloading a script and piping it into a shell runs whatever the server returns at that moment, with no integrity check. Download to a file, verify a pinned checksum or signature, then run it.",
    remediation: "Download to a file, verify a pinned sha256 or signature, then execute it.",
    severity: "high",
    confidence: 0.9,
    cwe: ["CWE-494"],
    languages: ["shell"],
    trigger: /\b(?:curl|wget)\b[^|;&]*\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:(?:ba|z|da|k|fi)?sh|python[0-9.]*|perl|ruby|node)\b|\b(?:ba|z)?sh\s+(?:-c\s+)?["']?(?:<\(|\$\()\s*(?:curl|wget)\b/g,
  },
  {
    id: "BF-CODE-SH-CHMOD-WORLD-WRITABLE",
    title: "chmod grants world write access",
    description: "Mode 777 (or o+w) lets every local user modify the file or directory, which allows tampering and privilege escalation. Grant only the permissions needed, for example 755 for executables and 644 for files.",
    remediation: "Use the least permissive mode needed, e.g. 755 or 644.",
    severity: "medium",
    confidence: 0.9,
    cwe: ["CWE-732"],
    languages: ["shell"],
    trigger: /\bchmod\s+(?:-[a-zA-Z]+\s+)*(?:0?777|(?:a|ugo|o)?\+rwx|o\+w|a\+w)(?=\s|$|;)/g,
  },
];

/** Every built-in code rule. */
export const CODE_RULES: readonly CodeRule[] = [...JS_RULES, ...PY_RULES, ...GO_RULES, ...RUBY_RULES, ...PHP_RULES, ...JAVA_RULES, ...SHELL_RULES];
