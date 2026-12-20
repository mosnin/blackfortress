// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Secret detection rules, written from the token formats each provider
// documents publicly. Order matters: when two rules match overlapping text on
// a line, the earlier rule wins, so specific formats come before broad ones.

import type { Severity } from "../model.js";
import { shannonEntropy } from "./entropy.js";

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
  /** When this matches the file text, confidence is raised to `confidence`. */
  contextBoost?: { pattern: RegExp; confidence: number };
  /** Value is the header of a PEM block; the body is read from following lines. */
  pem?: boolean;
}

export interface RuleContext {
  path: string;
  line: string;
  /** Whole match text. */
  match: string;
  /** For the generic rule: whether the value was quoted. */
  quoted: boolean;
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

const CONFIG_FILE = /(?:^|\/)\.env(?:\.[\w-]+)?$|\.(?:env|ini|properties|ya?ml|toml|conf|cfg|tfvars|cnf)$/i;

/** Gate for the generic assignment rule. */
export function genericValueLooksSecret(value: string, ctx: RuleContext): boolean {
  if (!ctx.quoted && !CONFIG_FILE.test(ctx.path)) return false;
  if (value.length < 16) return false;
  if (looksLikePlaceholder(value)) return false;
  if (/^(?:https?:|file:|\/|\.\/|\.\.\/|~)/i.test(value)) return false;
  if (/^[a-z]+(?:[._-][a-z]+)+$/i.test(value)) return false;
  if (/^[A-Z][A-Z0-9_]+$/.test(value)) return false;
  // Identifier-like words (camelCase or PascalCase with an optional numeric suffix).
  if (/^[A-Za-z][a-z]+(?:[A-Z][a-z]+)*[0-9]*$/.test(value)) return false;
  if (charClasses(value) < 2) return false;
  if (/process\.env|os\.environ|getenv\(/.test(ctx.line)) return false;
  return shannonEntropy(value) >= 3.5;
}

/** Documentation keys published by vendors for examples; never real credentials. */
export const KNOWN_EXAMPLE_VALUES: ReadonlySet<string> = new Set([
  "AKIAIOSFODNN7EXAMPLE",
  "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
]);

const VENDOR_PREFIX = /^(?:AKIA|ASIA|ABIA|ACCA|gh[pousr]_|github_pat_|glpat-|xox[abprs]-|[sr]k_live_|AIza|sk-ant-(?:api|admin)\d{2}-|sk-(?:proj|svcacct|admin)-|sk-|npm_|pypi-AgE|SK|SG\.|key-)/;
const VENDOR_PLACEHOLDER = /x{4,}|example|placeholder|your[_-]|redacted|changeme|<|>|\$\{|\{\{|\*{3,}|\.\.\./i;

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
  const compact = body.replace(/[^A-Za-z0-9]/g, "");
  if (/^(.)\1+$/.test(compact)) return false;
  // Short repeating runs such as "abcabcabc" or "0123456789012345...".
  if (/^(.{1,4})\1{3,}/.test(compact)) return false;
  if (compact.length >= 16 && shannonEntropy(compact) < 3.0) return false;
  return true;
}

const DB_PLACEHOLDER_PASSWORDS = new Set(["password", "pass", "passwd", "pwd", "secret", "changeme", "test", "user", "username", "example", "xxx", "postgres", "mysql", "root"]);

function dbPasswordLooksReal(value: string): boolean {
  if (DB_PLACEHOLDER_PASSWORDS.has(value.toLowerCase())) return false;
  if (looksLikePlaceholder(value)) return false;
  return !/^[$%{<*]/.test(value);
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
    pattern: /(?:aws.{0,20}?secret|secret_?access_?key)[\w.-]{0,20}["']?\s*(?:=>|:=|=|:)\s*["']?([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])/dgi,
    valueGroup: 1,
    keywords: ["secret"],
    validate: (v) => !KNOWN_EXAMPLE_VALUES.has(v) && !looksLikePlaceholder(v) && shannonEntropy(v) >= 3.5,
  },
  {
    id: "BF-SECRET-GITHUB-TOKEN",
    title: "GitHub token",
    description: `A GitHub personal access, OAuth, app or refresh token is committed. It can read or change repositories with the owner's permissions. ${ROTATE}`,
    severity: "high",
    confidence: 0.95,
    pattern: /\b(gh[pousr]_[A-Za-z0-9]{36,251}|github_pat_[A-Za-z0-9_]{70,255})\b/dg,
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
    validate: (v) => /\d/.test(v) && !looksLikePlaceholder(v) && vendorValueLooksReal(v),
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
    pattern: /\b(sk-(?:(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,}|[A-Za-z0-9]{48}|(?!ant-)[A-Za-z0-9_-]{10,}T3BlbkFJ[A-Za-z0-9_-]{10,}))(?![A-Za-z0-9_-])/dg,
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
    pattern: /\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})(?![A-Za-z0-9_-])/dg,
    valueGroup: 1,
    keywords: ["eyj"],
  },
  {
    id: "BF-SECRET-DATABASE-URL",
    title: "Database connection string with a password",
    description: `A database or broker URL includes an inline password. ${ROTATE}`,
    severity: "high",
    confidence: 0.8,
    pattern: /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql|sqlserver):\/\/[^:\s/@'"]+:([^@\s'"/]+)@/dg,
    valueGroup: 1,
    keywords: ["://"],
    validate: (v) => dbPasswordLooksReal(v),
  },
  {
    id: "BF-SECRET-GENERIC",
    title: "Hard-coded secret in an assignment",
    description: `A high-entropy value is assigned to a name that suggests a password, secret, token or key. ${ROTATE}`,
    severity: "medium",
    confidence: 0.5,
    pattern: /(?<![A-Za-z0-9])[A-Za-z0-9_.-]*?(?:password|passwd|pwd|passphrase|secret(?:[_-]?key)?|token|api[_-]?key|apikey|access[_-]?key|auth[_-]?key|private[_-]?key|client[_-]?secret|credentials?|signing[_-]?key|encryption[_-]?key)["']?\s*(?:=>|:=|=|:)\s*(?:(["'`])([^"'`\s]{16,})\1|([^\s"'`,;#][^\s"'`,;]{15,}))/dgi,
    valueGroup: -1,
    keywords: ["pass", "pwd", "secret", "token", "key", "credential"],
    generic: true,
    validate: genericValueLooksSecret,
  },
];
