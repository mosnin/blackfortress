// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Deterministic generator for fake, format-valid secret values. Values are
// built at test time so that no token-shaped string is committed.

const UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const LOWER = "abcdefghijklmnopqrstuvwxyz";
const DIGITS = "0123456789";
export const ALNUM = UPPER + LOWER + DIGITS;
export const UPPER_NUM = UPPER + DIGITS;
export const HEX = "0123456789abcdef";
export const B64 = ALNUM + "+/";
export const URLSAFE = ALNUM + "-_";

export class Fake {
  private state: number;
  constructor(seed: number) {
    this.state = seed >>> 0;
  }
  private next(): number {
    // xorshift32
    let x = this.state;
    x ^= x << 13;
    x >>>= 0;
    x ^= x >>> 17;
    x ^= x << 5;
    x >>>= 0;
    this.state = x;
    return x;
  }
  chars(alphabet: string, n: number): string {
    let s = "";
    for (let i = 0; i < n; i++) s += alphabet[this.next() % alphabet.length];
    return s;
  }
}

function b64url(s: string): string {
  return Buffer.from(s).toString("base64url");
}

/** Values for every placeholder in test/fixtures/secrets/positives.tmpl. */
export function fakeValues(seed = 20261220): Record<string, string> {
  const f = new Fake(seed);
  return {
    AWS_ACCESS_KEY: "AKIA" + f.chars(UPPER_NUM, 16),
    AWS_SECRET_KEY: f.chars(B64, 40),
    GITHUB_TOKEN: "ghp" + "_" + f.chars(ALNUM, 36),
    GITHUB_PAT: "github" + "_pat_" + f.chars(ALNUM, 22) + "_" + f.chars(ALNUM, 59),
    GITLAB_TOKEN: "glpat" + "-" + f.chars(ALNUM, 20),
    SLACK_TOKEN: "xox" + "b-" + f.chars(DIGITS, 12) + "-" + f.chars(DIGITS, 13) + "-" + f.chars(ALNUM, 24),
    SLACK_WEBHOOK: "https://hooks.slack" + ".com/services/T" + f.chars(UPPER_NUM, 8) + "/B" + f.chars(UPPER_NUM, 8) + "/" + f.chars(ALNUM, 24),
    STRIPE_KEY: "sk" + "_live_" + f.chars(ALNUM, 24),
    STRIPE_RK: "rk" + "_live_" + f.chars(ALNUM, 24),
    GOOGLE_KEY: "AI" + "za" + f.chars(URLSAFE, 35),
    PEM_LINE_1: f.chars(B64, 64),
    PEM_LINE_2: f.chars(B64, 64),
    PEM_LINE_3: f.chars(B64, 40) + "==",
    AZURE_KEY: f.chars(B64, 86) + "==",
    ANTHROPIC_KEY: "sk-" + "ant-api03-" + f.chars(URLSAFE, 93) + "AA",
    OPENAI_PROJ_KEY: "sk-" + "proj-" + f.chars(URLSAFE, 60),
    OPENAI_LEGACY_KEY: "sk-" + f.chars(ALNUM, 48),
    NPM_TOKEN: "npm" + "_" + f.chars(ALNUM, 36),
    PYPI_TOKEN: "pypi-" + "AgEIcHlwaS5vcmc" + f.chars(URLSAFE, 60),
    TWILIO_KEY: "SK" + f.chars(HEX, 32),
    SENDGRID_KEY: "SG" + "." + f.chars(URLSAFE, 22) + "." + f.chars(URLSAFE, 43),
    MAILGUN_KEY: "key" + "-" + f.chars(HEX, 32),
    DISCORD_TOKEN: "M" + f.chars(ALNUM, 23) + "." + f.chars(ALNUM, 6) + "." + f.chars(ALNUM, 27),
    TELEGRAM_TOKEN: f.chars("123456789", 9) + ":AA" + f.chars(ALNUM, 33),
    JWT: "eyJ" + b64url('{"alg":"HS256","typ":"JWT"}').slice(3) + "." + b64url(JSON.stringify({ sub: f.chars(DIGITS, 8), iat: 1700000000 })) + "." + f.chars(URLSAFE, 43),
    DB_PASSWORD: f.chars(ALNUM, 20),
    DB_PASSWORD_2: f.chars(ALNUM, 18),
    GENERIC_SECRET: f.chars(ALNUM, 28),
    GENERIC_PASSWORD: f.chars(ALNUM, 10) + "!" + f.chars(ALNUM, 10),
  };
}

/** Replaces {{NAME}} placeholders. Throws on an unknown name. */
export function fillTemplate(template: string, values: Record<string, string>): string {
  return template.replace(/\{\{([A-Z0-9_]+)\}\}/g, (_, name: string) => {
    const v = values[name];
    if (v === undefined) throw new Error(`no fake value for ${name}`);
    return v;
  });
}
