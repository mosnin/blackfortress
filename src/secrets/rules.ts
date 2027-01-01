// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Secret detection rules, written from the token formats each provider
// documents publicly. Order matters: when two rules match overlapping text on
// a line, the earlier rule wins, so specific formats come before broad ones.

import type { Severity } from "../model.js";
import { isExamplePath, isTestPath } from "../rules/paths.js";
import { shannonEntropy } from "./entropy.js";
import { hasRandomPart, isHumanWritten, isSyntheticBody, pemKeyBody } from "./shape.js";

export interface SecretRule {
  id: string;
  title: string;
  description: string;
  severity: Severity;
  /** Base confidence before path and context adjustments. */
  confidence: number;
  /** Global regular expression with the `d` flag. */
  pattern: RegExp;
  /** Capture group holding the secret value (0 for the whole match). */
  valueGroup: number;
  /** Lowercase substrings; the line must contain one of them before the pattern runs. */
  keywords?: string[];
  /** Broad rule: skipped in lockfiles, minified files and very long lines. */
  generic?: boolean;
  /** Extra check on the extracted value. */
  validate?: (value: string, ctx: RuleContext) => boolean;
  /**
   * Runs after `validate`, for findings only (redaction masks everything
   * `validate` accepts). Returns null when the value is no credential, or
   * adjustments to the finding. Without it, provider-format rules drop bodies
   * made of words, sequences or repeats.
   */
  assess?: (value: string, ctx: RuleContext) => Assessment | null;
  /** When this matches the file text, confidence is raised to `confidence`. */
  contextBoost?: { pattern: RegExp; confidence: number };
  /** Value is the header of a PEM block; the body is read from following lines. */
  pem?: boolean;
}

export interface Assessment {
  severity?: Severity;
  /** Replaces the rule's base confidence. */
  confidence?: number;
  /** Appended to the description: why the severity differs from the rule's. */
  note?: string;
}

export interface RuleContext {
  path: string;
  line: string;
  /** Whole match text. */
  match: string;
  /** For the generic rule: whether the value was quoted. */
  quoted: boolean;
  /** The line after the value. */
  after?: string;
}

/** Substrings that mark a value as a placeholder rather than a real secret. */
export const PLACEHOLDER_MARKERS = [
  "changeme",
  "change_me",
  "change-me",
  "example",
  "xxxx",
  "your_",
  "your-",
  "yourpassword",
  "<",
  ">",
  "${",
  "{{",
  "%(",
  "process.env",
  "os.environ",
  "getenv",
  "placeholder",
  "dummy",
  "sample",
  "redacted",
  "todo",
  "fixme",
  "****",
  "...",
  "replace_me",
  "replaceme",
  "insert_",
  "fake",
  "mock",
  "lorem",
];

export function looksLikePlaceholder(value: string): boolean {
  const v = value.toLowerCase();
  if (PLACEHOLDER_MARKERS.some((m) => v.includes(m))) return true;
  if (/^\$\w|^\$\{|^%\w+%$|^\{\w+\}$/.test(value)) return true;
  return /^(.)\1+$/.test(value);
}

function charClasses(v: string): number {
  return [/[a-z]/, /[A-Z]/, /[0-9]/, /[^A-Za-z0-9]/].filter((re) => re.test(v)).length;
}

/** Shell scripts and Dockerfiles, where an assigned value usually has no quotes. */
const SHELL_FILE = /\.(?:sh|bash|zsh|ksh|envrc)$|(?:^|\/)(?:Dockerfile(?:\.[\w-]+)?|\.(?:envrc|bashrc|zshrc|profile|bash_profile))$/i;
const CONFIG_FILE = /(?:^|\/)\.env(?:\.[\w-]+)?$|\.(?:env|ini|properties|ya?ml|toml|conf|cfg|tfvars|cnf)$/i;

/** Gate for the generic assignment rule. */
export function genericValueLooksSecret(value: string, ctx: RuleContext): boolean {
  if (!ctx.quoted && !CONFIG_FILE.test(ctx.path)) {
    if (!SHELL_FILE.test(ctx.path) || !ctx.match.slice(0, ctx.match.lastIndexOf(value)).includes("=")) return false;
    // Variables, command substitution and options are code.
    if (/[$()|&\\]|^-/.test(value)) return false;
  }
  if (value.length < 16) return false;
  if (looksLikePlaceholder(value)) return false;
  if (/^(?:https?:|file:|\/|\.\/|\.\.\/|~)/i.test(value)) return false;
  if (/^[a-z]+(?:[._/-][a-z]+)+$/i.test(value)) return false;
  // A constant name. A random upper case value has digits and no "_".
  if (/^[A-Z][A-Z0-9_]+$/.test(value) && (value.includes("_") || value.replace(/[^0-9]/g, "").length < 2 || isHumanWritten(value))) return false;
  // Identifier-like words (camelCase or PascalCase with an optional numeric suffix).
  if (/^[A-Za-z][a-z]+(?:[A-Z][a-z]+)*[0-9]*$/.test(value)) return false;
  if (charClasses(value) < 2) return false;
  if (/process\.env|os\.environ|getenv\(/.test(ctx.line)) return false;
  return shannonEntropy(value) >= (isHumanWritten(value) ? GENERIC_MIN_ENTROPY : randomEntropyFloor(value));
}

const GENERIC_MIN_ENTROPY = 3.5;
/** How far a random value may fall below the average for its alphabet and length: about three standard deviations. */
const ENTROPY_MARGIN = 0.5;
const floors = new Map<string, number>();

/**
 * The least entropy to ask of a value that does not read as typed by a
 * person. A short value, or one in hex or base32, cannot reach a fixed 3.5
 * bits per character even when it is perfectly random.
 */
export function randomEntropyFloor(value: string): number {
  const size = /^(?:[0-9a-f]+|[0-9A-F]+)$/.test(value) ? 16 : /^(?:[A-Z2-7]+|[a-z2-7]+)$/.test(value) ? 32 : /^(?:[0-9A-Z]+|[0-9a-z]+)$/.test(value) ? 36 : 62;
  const n = Math.min(value.length, 128);
  const key = `${size}/${n}`;
  let floor = floors.get(key);
  if (floor === undefined) {
    floor = Math.min(GENERIC_MIN_ENTROPY, expectedEntropy(size, n) - ENTROPY_MARGIN);
    floors.set(key, floor);
  }
  return floor;
}

/** Mean entropy per character of n characters drawn evenly from an alphabet: each symbol's count is binomial. */
function expectedEntropy(size: number, n: number): number {
  const p = 1 / size;
  let sum = 0;
  let chance = (1 - p) ** n;
  for (let c = 1; c <= n; c++) {
    chance *= ((n - c + 1) / c) * (p / (1 - p));
    sum -= chance * (c / n) * Math.log2(c / n);
  }
  return size * sum;
}

/** Documentation keys published by vendors for examples; never real credentials. */
export const KNOWN_EXAMPLE_VALUES: ReadonlySet<string> = new Set([
  "AKIAIOSFODNN7EXAMPLE",
  "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
]);

const VENDOR_PREFIX = /^(?:AKIA|ASIA|ABIA|ACCA|gh[pousr]_|github_pat_|glpat-|xox[abprs]-|[sr]k_live_|AIza|sk-ant-(?:api|admin)\d{2}-|sk-(?:proj|svcacct|admin)-|sk-|npm_|pypi-AgE|SK|SG\.|key-)/;
const VENDOR_PLACEHOLDER = /example|placeholder|redacted|changeme|<|>|\$\{|\{\{|\*{3,}|\.\.\./i;

/** Short enough to turn up in a random token by chance, so these count only when little of the body is random. */
const VENDOR_SOFT_PLACEHOLDER = /x{4,}|your[_-]/i;

/**
 * Gate for vendor-format rules: the random part after the vendor prefix must
 * not be a placeholder (all one character, "xxxx", "EXAMPLE", template
 * syntax), a published documentation key, or too low in entropy to be random.
 */
export function vendorValueLooksReal(value: string): boolean {
  if (KNOWN_EXAMPLE_VALUES.has(value)) return false;
  const body = value.replace(VENDOR_PREFIX, "");
  if (body.length === 0) return false;
  if (VENDOR_PLACEHOLDER.test(body)) return false;
  if (VENDOR_SOFT_PLACEHOLDER.test(body) && !hasRandomPart(body)) return false;
  const compact = body.replace(/[^A-Za-z0-9]/g, "");
  if (/^(.)\1+$/.test(compact)) return false;
  // Short repeating runs such as "abcabcabc" or "0123456789012345...".
  if (/^(?:(.{2,4})\1{3,}|(.)\2{7,})/.test(compact) && !hasRandomPart(body)) return false;
  if (compact.length >= 16 && shannonEntropy(compact) < 2.4) return false;
  return true;
}

/** A placeholder marker in a provider value, unless the rest is random and the marker is there by chance. */
function isMarkedPlaceholder(value: string): boolean {
  return looksLikePlaceholder(value) && !hasRandomPart(vendorBody(value));
}

/** Prefixes only one provider uses, so a value that starts with one is either that token or a stand-in. */
const UNIQUE_PREFIX = /^(?:gh[pousr]_|github_pat_|glpat-|xox[abprs]-|[sr]k_(?:live|test)_|sk-ant-|npm_|pypi-|AIza|AKIA|ASIA|SG\.)/;

/** The part of a provider value that the provider generates. */
function vendorBody(value: string): string {
  return value.replace(/^https:\/\/[^/]+\/(?:services|workflows|triggers)\//, "").replace(VENDOR_PREFIX, "");
}

/** True when a provider rule matches this value, so that rule has judged it already, whatever its answer. */
function hasProviderRule(value: string): boolean {
  return SECRET_RULES.some((r) => {
    if (r.generic || r.pem) return false;
    r.pattern.lastIndex = 0;
    const hit = r.pattern.test(value);
    r.pattern.lastIndex = 0;
    return hit;
  });
}

/** Default assessment for provider-format rules. */
export function assessVendorValue(value: string): Assessment | null {
  return isSyntheticBody(vendorBody(value)) ? null : {};
}

function inSampleCode(path: string): boolean {
  return isTestPath(path) || isExamplePath(path);
}

/** Names a secret or another resource without containing one: "env:NAME", a URN, a cookie name, a plain URL. */
export function looksLikeReference(value: string): boolean {
  if (/^(?:urn|arn):[a-z0-9][a-z0-9-]*:/i.test(value)) return true;
  const named = /^(?:env|vault|ssm|secretsmanager|keyring|keychain|doppler|sops|secretref|__(?:Host|Secure)-)[:/]*([\w./-]+)$/i.exec(value);
  if (named) return isHumanWritten(named[1]!);
  return /^(?!otpauth:)[a-z][a-z0-9+.-]*:\/\/[^\s@?]*$/i.test(value);
}

/** Assignment names where a value a person made up is still a working credential. */
const PASSWORD_NAME = /pass|pwd|credential/i;
/** Names added for recall: only a random value counts, since these also name records and cache entries. */
const LOOSE_KEY = "(?:master|hmac|session|webhook|service|admin|root|cookie|jwt|crypto|cipher|decryption|encrypt)[_-]?key";
/** What often follows the telling word in a name: "secret_key_base", "API_KEY_PROD", "tokenV2", "apiKeys". */
const NAME_SUFFIX = String.raw`(?:[_-]?(?:base|prod|production|staging|stage|dev|live|test|primary|secondary|old|new|v?\d{1,3})|s)?`;
/** A type between the name and "=": TypeScript, Python and Rust ("password: str ="), Go ("apiKey string ="). */
const TYPE_ANNOTATION = String.raw`(?:[?!]?\s*:\s*[A-Za-z&][\w.<>[\]| ]{0,40}?(?=\s*=[^=>])|\s+string(?=\s*=[^=>]))?`;
const LOOSE_KEY_NAME = new RegExp(`${LOOSE_KEY}${NAME_SUFFIX}["']?${TYPE_ANNOTATION}\\s*(?:=>|:=|=|:)`, "i");

function assessGeneric(value: string, ctx: RuleContext): Assessment | null {
  if (looksLikeReference(value)) return null;
  const human = isHumanWritten(value);
  if (UNIQUE_PREFIX.test(value) && isSyntheticBody(vendorBody(value))) return null;
  const name = ctx.match.slice(0, Math.max(0, ctx.match.lastIndexOf(value)));
  if (human && LOOSE_KEY_NAME.test(name)) return null;
  if (!inSampleCode(ctx.path)) return human ? { confidence: 0.35 } : {};
  if (human && !PASSWORD_NAME.test(name)) return null;
  return { severity: "low", note: "Rated low because it is in test, example or documentation code and has no provider format to confirm it." };
}

function decodeBasic(value: string): string | null {
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(value)) return null;
  const text = Buffer.from(value, "base64").toString("latin1");
  return /^[\x20-\x7e]+$/.test(text) && text.includes(":") ? text : null;
}

function assessAuthHeader(value: string, ctx: RuleContext): Assessment | null {
  if (hasProviderRule(value) || /^eyJ[\w-]+\.eyJ/.test(value) || isSyntheticBody(vendorBody(value))) return null;
  if (/\bbasic\s+\S+$/i.test(ctx.match)) {
    const pair = decodeBasic(value);
    if (pair === null) return null;
    const user = pair.slice(0, pair.indexOf(":"));
    const password = pair.slice(pair.indexOf(":") + 1);
    const real = password !== "" && dbPasswordLooksReal(password) && !isTrivialPassword(password, user);
    // Many APIs take the key as the user name and leave the password empty.
    const keyAsUser = user.length >= 16 && !looksLikePlaceholder(user) && !isHumanWritten(user) && !isSyntheticBody(vendorBody(user));
    if (!real && !keyAsUser) return null;
  } else if (isHumanWritten(value) || shannonEntropy(value) < randomEntropyFloor(value)) {
    return null;
  }
  if (!inSampleCode(ctx.path)) return {};
  return { severity: "low", note: "Rated low because it is in test, example or documentation code and has no provider format to confirm it." };
}

/** HS256, the shortest signature JWA registers, is 32 bytes: 43 base64url characters. */
const JWT_MIN_SIGNATURE = 43;

function assessJwt(value: string): Assessment | null {
  return value.slice(value.lastIndexOf(".") + 1).length < JWT_MIN_SIGNATURE ? null : {};
}

const DB_PLACEHOLDER_PASSWORDS = new Set(["password", "pass", "passwd", "pwd", "secret", "changeme", "test", "user", "username", "example", "xxx", "postgres", "mysql", "root"]);

function dbPasswordLooksReal(value: string): boolean {
  if (DB_PLACEHOLDER_PASSWORDS.has(value.toLowerCase())) return false;
  if (looksLikePlaceholder(value)) return false;
  return !/^[$%{<*]/.test(value);
}

const COMMON_PASSWORDS = new Set(["admin", "hunter2", "letmein", "qwerty", "guest", "default", "123456", "12345678", "password1", "password123", "passw0rd", "p", "pw", "dev", "local", "docker", "app", "db"]);

function isTrivialPassword(password: string, user: string): boolean {
  const p = password.toLowerCase();
  return p.length <= 2 || p === user.toLowerCase() || COMMON_PASSWORDS.has(p);
}

type HostKind = "local" | "single-label" | "routable";
const EXPOSURE: Record<HostKind, number> = { local: 0, "single-label": 1, routable: 2 };

function classifyHost(host: string): HostKind {
  const h = host.toLowerCase().replace(/^\[|\]$/g, "");
  if (h === "" || h === "localhost" || h === "::1" || h === "0.0.0.0" || h === "host.docker.internal" || /^127\.\d+\.\d+\.\d+$/.test(h)) return "local";
  // Names reserved for testing and documentation (RFC 2606, RFC 6761).
  if (/(?:^|\.)(?:test|example|invalid|localhost)$|(?:^|\.)example\.(?:com|net|org)$/.test(h)) return "local";
  return h.includes(".") || h.includes(":") ? "routable" : "single-label";
}

/** The most exposed host of a comma-separated list, as replica sets and clusters have. */
function mostExposed(hosts: string): HostKind {
  const names = hosts.split(",").map((h) => h.replace(/:\d*$/, "")).filter((h) => h !== "");
  return names.map(classifyHost).reduce((a, b) => (EXPOSURE[b] > EXPOSURE[a] ? b : a), "local");
}

function assessDatabaseUrl(password: string, ctx: RuleContext): Assessment | null {
  const user = /:\/\/([^:]*):/.exec(ctx.match)?.[1] ?? "";
  const target = /^@([^/?#\s"'`;)]*)(?:\/([\w-]*))?/.exec(ctx.after ?? "");
  const host = mostExposed(target?.[1] ?? "unknown.host");
  const trivial = isTrivialPassword(password, user) || password === target?.[2];
  const made = trivial || password.length < 8 || isHumanWritten(password);
  if (host !== "routable" && trivial) return { severity: "low", confidence: 0.3, note: "Rated low because the host is not reachable from elsewhere and the password is trivial." };
  if (host === "local") {
    return made
      ? { severity: "low", confidence: 0.4, note: "Rated low because the host is local or a reserved documentation name." }
      : { severity: "medium", confidence: 0.5, note: "Rated medium because the host is local or a reserved documentation name, but the password looks generated and may be used elsewhere." };
  }
  if (made && inSampleCode(ctx.path)) return { severity: "low", note: "Rated low because it is in test, example or documentation code and the password looks made up." };
  return {};
}

const ROTATE = "Revoke the credential with the provider and issue a new one, remove it from the source and from git history, and load it at run time from a secret manager or environment variable.";

export const SECRET_RULES: readonly SecretRule[] = [
  {
    id: "BF-SECRET-AWS-ACCESS-KEY",
    title: "AWS access key ID",
    description: `An AWS access key ID is committed to the repository. Paired with its secret key it grants API access to the AWS account. ${ROTATE}`,
    severity: "critical",
    confidence: 0.9,
    pattern: /\b((?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16})\b/dg,
    valueGroup: 1,
    keywords: ["akia", "asia", "abia", "acca"],
  },
  {
    id: "BF-SECRET-AWS-SECRET-KEY",
    title: "AWS secret access key",
    description: `An AWS secret access key is assigned in the source. It signs AWS API requests for the account. ${ROTATE}`,
    severity: "critical",
    confidence: 0.85,
    pattern: /(?:aws.{0,20}?secret|secret_?access_?key)[\w.-]{0,20}["']?\s*(?:=>|:=|=|:)\s*["'`]?([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])/dgi,
    valueGroup: 1,
    keywords: ["secret"],
    validate: (v) => !KNOWN_EXAMPLE_VALUES.has(v) && !isMarkedPlaceholder(v) && shannonEntropy(v) >= 3.5,
  },
  {
    id: "BF-SECRET-GITHUB-TOKEN",
    title: "GitHub token",
    description: `A GitHub personal access, OAuth, app or refresh token is committed. It can read or change repositories with the owner's permissions. ${ROTATE}`,
    severity: "high",
    confidence: 0.95,
    // Apps and workflows have been given `ghs_APPID_JWT` since 2026. A JWT may end in a dash, where \b finds no end.
    pattern: /\b(gh[pousr]_[A-Za-z0-9]{36,251}\b|github_pat_[A-Za-z0-9_]{70,255}\b|gh[pousr]_[A-Za-z0-9]{1,40}_eyJ[A-Za-z0-9_-]{10,500}\.[A-Za-z0-9_-]{10,4000}\.[A-Za-z0-9_-]{10,2000})/dg,
    valueGroup: 1,
    keywords: ["ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"],
  },
  {
    id: "BF-SECRET-GITLAB-TOKEN",
    title: "GitLab personal access token",
    description: `A GitLab personal access token is committed. ${ROTATE}`,
    severity: "high",
    confidence: 0.95,
    pattern: /\b(glpat-[A-Za-z0-9_-]{20,})(?![A-Za-z0-9_-])/dg,
    valueGroup: 1,
    keywords: ["glpat-"],
  },
  {
    id: "BF-SECRET-SLACK-TOKEN",
    title: "Slack token",
    description: `A Slack bot, user, app or refresh token is committed. It can read and post messages in the workspace. ${ROTATE}`,
    severity: "high",
    confidence: 0.9,
    pattern: /\b(xox[abprs]-[A-Za-z0-9-]{10,})(?![A-Za-z0-9-])/dg,
    valueGroup: 1,
    keywords: ["xox"],
    validate: (v) => /\d/.test(v) && !isMarkedPlaceholder(v) && vendorValueLooksReal(v),
  },
  {
    id: "BF-SECRET-SLACK-WEBHOOK",
    title: "Slack incoming webhook URL",
    description: `A Slack webhook URL is committed; anyone with it can post into the channel. ${ROTATE}`,
    severity: "high",
    confidence: 0.9,
    pattern: /(https:\/\/hooks\.slack\.com\/(?:services|workflows|triggers)\/[A-Za-z0-9_/]{20,})/dg,
    valueGroup: 1,
    keywords: ["hooks.slack.com"],
  },
  {
    id: "BF-SECRET-STRIPE-LIVE-KEY",
    title: "Stripe live secret or restricted key",
    description: `A Stripe live-mode secret or restricted key is committed. It can create charges, refunds and read customer data. ${ROTATE}`,
    severity: "critical",
    confidence: 0.95,
    pattern: /\b((?:sk|rk)_live_[A-Za-z0-9]{20,})\b/dg,
    valueGroup: 1,
    keywords: ["_live_"],
  },
  {
    id: "BF-SECRET-GOOGLE-API-KEY",
    title: "Google API key",
    description: `A Google API key is committed. Unless it is restricted to specific APIs and referrers, it can be used to consume quota billed to the project. ${ROTATE}`,
    severity: "high",
    confidence: 0.85,
    pattern: /\b(AIza[0-9A-Za-z_-]{35})(?![0-9A-Za-z_-])/dg,
    valueGroup: 1,
    keywords: ["aiza"],
  },
  {
    id: "BF-SECRET-GCP-SERVICE-ACCOUNT",
    title: "Google Cloud service account private key",
    description: `A service account key file with its private key is committed. It authenticates as the service account with all of its IAM roles. ${ROTATE}`,
    severity: "critical",
    confidence: 0.95,
    pattern: /"private_key"\s*:\s*"(-----BEGIN [A-Z ]*PRIVATE KEY-----[^"]{20,})"/dg,
    valueGroup: 1,
    keywords: ["private_key"],
    assess: (v) => (pemKeyBody(v.replace(/^-----BEGIN [A-Z ]*-----/, "").replace(/-----END [A-Z ]*-----[\s\S]*$/, "")) === null ? null : {}),
  },
  {
    id: "BF-SECRET-AZURE-STORAGE-KEY",
    title: "Azure storage account key",
    description: `An Azure storage account key (AccountKey=) is committed. It grants full access to the storage account. ${ROTATE}`,
    severity: "critical",
    confidence: 0.95,
    pattern: /\bAccountKey=([A-Za-z0-9+/]{86}==)/dg,
    valueGroup: 1,
    keywords: ["accountkey="],
  },
  {
    id: "BF-SECRET-ANTHROPIC-KEY",
    title: "Anthropic API key",
    description: `An Anthropic API key is committed; usage is billed to its owner. ${ROTATE}`,
    severity: "high",
    confidence: 0.95,
    pattern: /\b(sk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{80,})(?![A-Za-z0-9_-])/dg,
    valueGroup: 1,
    keywords: ["sk-ant-"],
  },
  {
    id: "BF-SECRET-OPENAI-KEY",
    title: "OpenAI API key",
    description: `An OpenAI API key is committed; usage is billed to its owner. ${ROTATE}`,
    severity: "high",
    confidence: 0.9,
    pattern: /\b(sk-(?:(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,}|[A-Za-z0-9]{48}|(?!ant-)[A-Za-z0-9_-]{10,300}T3BlbkFJ[A-Za-z0-9_-]{10,}))(?![A-Za-z0-9_-])/dg,
    valueGroup: 1,
    keywords: ["sk-"],
  },
  {
    id: "BF-SECRET-NPM-TOKEN",
    title: "npm access token",
    description: `An npm access token is committed. It can publish packages as its owner, a supply-chain risk for every consumer. ${ROTATE}`,
    severity: "high",
    confidence: 0.9,
    pattern: /\b(npm_[A-Za-z0-9]{36})\b/dg,
    valueGroup: 1,
    keywords: ["npm_"],
  },
  {
    id: "BF-SECRET-PYPI-TOKEN",
    title: "PyPI API token",
    description: `A PyPI upload token is committed. It can publish releases of the owner's projects. ${ROTATE}`,
    severity: "high",
    confidence: 0.95,
    pattern: /\b(pypi-AgE[A-Za-z0-9_-]{50,})(?![A-Za-z0-9_-])/dg,
    valueGroup: 1,
    keywords: ["pypi-age"],
  },
  {
    id: "BF-SECRET-TWILIO-API-KEY",
    title: "Twilio API key",
    description: `A Twilio API key SID is committed. Together with its secret it can send messages and calls billed to the account. ${ROTATE}`,
    severity: "high",
    confidence: 0.6,
    pattern: /\b(SK[0-9a-fA-F]{32})\b/dg,
    valueGroup: 1,
    keywords: ["sk"],
    contextBoost: { pattern: /twilio/i, confidence: 0.85 },
  },
  {
    id: "BF-SECRET-SENDGRID-KEY",
    title: "SendGrid API key",
    description: `A SendGrid API key is committed. It can send email from the account's verified domains. ${ROTATE}`,
    severity: "high",
    confidence: 0.95,
    pattern: /\b(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})(?![A-Za-z0-9_-])/dg,
    valueGroup: 1,
    keywords: ["sg."],
  },
  {
    id: "BF-SECRET-MAILGUN-KEY",
    title: "Mailgun API key",
    description: `A Mailgun private API key is committed. ${ROTATE}`,
    severity: "high",
    confidence: 0.6,
    pattern: /\b(key-[0-9a-f]{32})\b/dg,
    valueGroup: 1,
    keywords: ["key-"],
    contextBoost: { pattern: /mailgun/i, confidence: 0.85 },
  },
  {
    id: "BF-SECRET-DISCORD-BOT-TOKEN",
    title: "Discord bot token",
    description: `A Discord bot token is committed. It controls the bot in every server it has joined. ${ROTATE}`,
    severity: "high",
    confidence: 0.6,
    pattern: /\b([MNO][A-Za-z0-9_-]{23,27}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,40})(?![A-Za-z0-9_-])/dg,
    valueGroup: 1,
    validate: (v) => /\d/.test(v) && shannonEntropy(v) >= 3.5,
    contextBoost: { pattern: /discord/i, confidence: 0.85 },
  },
  {
    id: "BF-SECRET-TELEGRAM-BOT-TOKEN",
    title: "Telegram bot token",
    description: `A Telegram bot token is committed. It controls the bot and reads its messages. ${ROTATE}`,
    severity: "high",
    confidence: 0.85,
    pattern: /\b(\d{8,10}:AA[A-Za-z0-9_-]{33})(?![A-Za-z0-9_-])/dg,
    valueGroup: 1,
    keywords: [":aa"],
  },
  {
    id: "BF-SECRET-PRIVATE-KEY",
    title: "Private key",
    description: `A PEM or OpenPGP private key block is committed. Anyone with it can impersonate the key holder or decrypt data meant for it. ${ROTATE}`,
    severity: "high",
    confidence: 0.9,
    pattern: /-----BEGIN ((?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?)-----/dg,
    valueGroup: 0,
    keywords: ["-----begin"],
    pem: true,
  },
  {
    id: "BF-SECRET-JWT",
    title: "JSON Web Token",
    description: "A signed JSON Web Token is committed. If it has not expired it can be replayed as a bearer credential. Remove it and, if it was issued by a live system, revoke it or rotate the signing key.",
    severity: "medium",
    confidence: 0.7,
    // The first part has an end, or a long run of beginnings would be searched again from each of them.
    pattern: /\b(eyJ[A-Za-z0-9_-]{10,2000}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})(?![A-Za-z0-9_-])/dg,
    valueGroup: 1,
    keywords: ["eyj"],
    assess: assessJwt,
  },
  {
    id: "BF-SECRET-DATABASE-URL",
    title: "Database connection string with a password",
    description: `A database or broker URL includes an inline password. ${ROTATE}`,
    severity: "high",
    confidence: 0.8,
    pattern: /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql|sqlserver):\/\/[^:\s/@'"]*:([^@\s'"/]+(?:@[^@\s'"/?#]+)*)@/dg,
    valueGroup: 1,
    keywords: ["://"],
    validate: (v) => dbPasswordLooksReal(v),
    assess: assessDatabaseUrl,
  },
  {
    id: "BF-SECRET-AUTH-HEADER",
    title: "Hard-coded Authorization header",
    description: `An Authorization header is written with its credential in place. ${ROTATE}`,
    severity: "medium",
    confidence: 0.5,
    pattern: /\bauthorization["'\]]{0,2}\s*(?:=>|:=|=|:|,)\s*["'`]?(?:bearer|basic|token)\s+([A-Za-z0-9._~+/=-]{16,})/dgi,
    valueGroup: 1,
    keywords: ["authorization"],
    generic: true,
    validate: (v) => !looksLikePlaceholder(v),
    assess: assessAuthHeader,
  },
  {
    id: "BF-SECRET-GENERIC",
    title: "Hard-coded secret in an assignment",
    description: `A high-entropy value is assigned to a name that suggests a password, secret, token or key. ${ROTATE}`,
    severity: "medium",
    confidence: 0.5,
    pattern: new RegExp(
      String.raw`(?<![A-Za-z0-9])[A-Za-z0-9_.-]*?(?:password|passwd|pwd|passphrase|secret(?:[_-]?key)?|token|api[_-]?key|apikey|access[_-]?key|auth[_-]?key|private[_-]?key|client[_-]?secret|credentials?|signing[_-]?key|encryption[_-]?key|${LOOSE_KEY})${NAME_SUFFIX}["']?${TYPE_ANNOTATION}\s*(?:=>|:=|=|:)\s*(?:\[\s*)?(?:(["'\x60])([^"'\x60\s]{16,})\1|([^\s"'\x60,;#[][^\s"'\x60,;]{15,}))`,
      "dgi",
    ),
    valueGroup: -1,
    keywords: ["pass", "pwd", "secret", "token", "key", "credential"],
    generic: true,
    validate: genericValueLooksSecret,
    assess: assessGeneric,
  },
];
