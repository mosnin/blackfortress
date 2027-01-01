// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Ratings that depend on context: lowered, never silent.

import { test } from "node:test";
import assert from "node:assert/strict";
import { scanCode } from "../../src/sast/index.js";

function sev(path: string, text: string): string[] {
  return scanCode(path, text).map((f) => f.severity);
}

test("SQL f-string that inserts only identifiers is medium, values stay high", () => {
  const medium = [
    'db.execute(f"SELECT * FROM {table} WHERE id = ?", (i,))',
    'db.execute(f"SELECT id, {col} FROM users ORDER BY {col} LIMIT 5")',
    'db.execute(f"INSERT INTO {self.table} ({cols}) SELECT 1")',
    'db.execute(f"UPDATE t SET {col} = ? WHERE {key} = ?", (a, b))',
    'db.execute(f"SELECT * FROM {schema}.{table}")',
  ];
  for (const l of medium) assert.deepEqual(sev("app/a.py", l + "\n"), ["medium"], l);
  const high = [
    `db.execute(f"SELECT * FROM users WHERE name = '{name}'")`,
    'db.execute(f"SELECT * FROM users WHERE id = {uid}")',
    'db.execute(f"SELECT * FROM {table} WHERE id = {uid}")',
    'db.execute(f"SELECT * FROM users WHERE {clause}")',
    'db.execute(f"SELECT * FROM users LIMIT {n}")',
    'db.execute(f"INSERT INTO t (a) VALUES ({v})")',
    'db.execute(f"SELECT * FROM t WHERE a IN ({ids})")',
    `db.execute(f"SELECT * FROM t ORDER BY {request.args['sort']}")`,
    'db.execute(f"SELECT * FROM {table}" + tail)',
    'db.execute("SELECT * FROM t WHERE id = %s" % uid)',
    `db.execute(f"SELECT * FROM a"); db.execute(f"SELECT * FROM {t}"); db.execute(f"SELECT 1 FROM a WHERE x = {v}")`,
  ];
  for (const l of high) assert.deepEqual(sev("app/a.py", l + "\n"), ["high"], l);
});

test("SQL template literal in JavaScript follows the same rule", () => {
  assert.deepEqual(sev("src/a.js", "db.query(`SELECT * FROM ${table} WHERE id = $1`, [id]);\n"), ["medium"]);
  assert.deepEqual(sev("src/a.js", "db.query(`SELECT * FROM users WHERE id = ${id}`);\n"), ["high"]);
  assert.deepEqual(sev("src/a.js", "db.query(`SELECT * FROM users ORDER BY ${req.query.sort}`);\n"), ["high"]);
});

test("a placeholder inside a quoted value is a value, whatever word precedes it", () => {
  for (const q of ["SELECT id FROM t WHERE email = 'user.${name}'", "SELECT id FROM t WHERE bio LIKE '%from ${name}%'", "SELECT id FROM t WHERE city = 'x' AND name = 'Join ${name}'", "SELECT * FROM t WHERE host = '10.0.${x}'", "SELECT * FROM t WHERE a = 'it''s from ${x}'", 'SELECT * FROM t WHERE a = "from ${x}"']) {
    assert.deepEqual(sev("src/a.js", "db.query(`" + q + "`);\n"), ["high"], q);
    if (!q.includes('"')) assert.deepEqual(sev("app/a.py", `db.execute(f"${q.replace(/\$\{/g, "{")}")\n`), ["high"], q);
  }
  for (const q of ['SELECT * FROM "${table}" WHERE id = $1', "SELECT * FROM t WHERE a = 'x' ORDER BY ${col}"]) assert.deepEqual(sev("src/a.js", "db.query(`" + q + "`);\n"), ["medium"], q);
});

test("an identifier that request input reaches keeps the high rating", () => {
  const js = [
    "const { sort } = req.query;\nawait db.query(`SELECT * FROM users ORDER BY ${sort}`);\n",
    "const { sort = 'id' } = req.query;\nawait db.query(`SELECT * FROM users ORDER BY ${sort}`);\n",
    "const t = req.query.table;\nconst rows = await db.query(`SELECT * FROM ${t}`);\n",
    "const { query: { sort } } = req;\nawait db.query(`SELECT * FROM users ORDER BY ${sort}`);\n",
    "const q = req.query;\nconst s = q.sort;\nconst order = s ?? 'id';\nawait db.query(`SELECT * FROM users ORDER BY ${order}`);\n",
    "const order = `${req.query.sort} DESC`;\nawait db.query(`SELECT * FROM users ORDER BY ${order}`);\n",
    "app.get('/x', (req, res) => list(req.query.t));\nfunction list(t) { db.query(`SELECT * FROM ${t}`); }\n",
  ];
  for (const t of js) assert.deepEqual(sev("src/a.js", t), ["high"], t);
  const py = [
    "sort = request.args.get('sort')\ncur.execute(f\"SELECT * FROM users ORDER BY {sort}\")\n",
    "col = request.args['col']\ncur.execute(f\"SELECT * FROM users WHERE {col} = 1\")\n",
    'def warm(cur):\n    for table in ("users", "orders"):\n        cur.execute(f"SELECT count(*) FROM {table}")\n\n@app.get("/export")\ndef export(cur: Annotated[Cursor, Depends(get_cursor)], table: str):\n    cur.execute(f"SELECT * FROM {table}")\n',
  ];
  for (const t of py) assert.ok(sev("app/a.py", t).every((s) => s === "high"), t);
  // Importing a web framework is not handling requests.
  assert.deepEqual(sev("app/a.py", 'from flask import g\ndb.execute(f"SELECT * FROM {table}")\n'), ["medium"]);
  // The name leads to literals only, so a request elsewhere in the file does not matter.
  assert.deepEqual(sev("src/a.js", "app.get('/x', (req, res) => 1);\nconst table = 'users';\ndb.query(`SELECT * FROM ${table}`);\n"), ["medium"]);
  assert.deepEqual(sev("app/a.py", '@app.get("/x")\ndef x(request):\n    for t in ("a", "b"):\n        db.execute(f"SELECT * FROM {t}")\n'), ["low"]);
});

test("a parameter after a call in the signature is still a parameter", () => {
  const text = 'def warm(cur):\n    for table in ("users", "orders"):\n        cur.execute(f"SELECT count(*) FROM {table}")\n\ndef export(cur: Annotated[Cursor, make(1)], table: str):\n    cur.execute(f"SELECT * FROM {table}")\n';
  assert.deepEqual(sev("app/a.py", text), ["medium", "medium"]);
});

test("identifiers from string literals in the file are low; any other binding is not", () => {
  const loop = 'for t in ("a", "b"):\n    db.execute(f"SELECT * FROM {t}")\n';
  assert.deepEqual(sev("app/a.py", loop), ["low"]);
  assert.deepEqual(sev("app/a.py", '[db.execute(f"SELECT * FROM {k}") for k in ("a", "b")]\n'), ["low"]);
  assert.deepEqual(sev("app/a.py", 'k = "x" if flag else "y"\ndb.execute(f"SELECT {k} FROM t")\n'), ["low"]);
  for (const extra of ["t = load()\n", "def g(t):\n    pass\n", "for t in names:\n    pass\n", "t, u = pair\n", "u, t = pair\n", "t += x\n", "with f() as t:\n    pass\n", "def g(\n    a,\n    t=None,\n):\n    pass\n", "t: str = load()\n", "if (t := load()):\n    pass\n"]) {
    assert.deepEqual(sev("app/a.py", extra + loop), ["medium"], extra);
  }
});

test("lowered findings say why", () => {
  const [f] = scanCode("app/a.py", 'db.execute(f"SELECT * FROM {t}")\n');
  assert.match(f!.description, /Rated medium because/);
  assert.ok(f!.confidence < 0.5);
});

test("weak hash near a password: medium in source, low in tests and for a breach lookup", () => {
  const line = 'const h = createHash("sha1").update(password).digest("hex");\n';
  assert.deepEqual(sev("src/a.ts", line), ["medium"]);
  assert.deepEqual(sev("test/a.test.ts", line), ["low"]);
  assert.deepEqual(sev("src/a.ts", line + 'await fetch("https://api.pwnedpasswords.com/range/" + h.slice(0, 5));\n'), ["low"]);
  assert.deepEqual(sev("src/a.ts", line.replace("sha1", "md5") + 'await fetch("https://api.pwnedpasswords.com/range/" + h.slice(0, 5));\n'), ["medium"]);
  // A comment or a mention of the service lowers nothing.
  for (const mention of ["// see haveibeenpwned\n", "// https://api.pwnedpasswords.com/range/\n", 'const about = "haveibeenpwned";\n']) assert.deepEqual(sev("src/a.ts", mention + line), ["medium"], mention);
});

test("high-severity rules keep their severity in test code", () => {
  assert.deepEqual(sev("tests/test_a.py", "x = pickle.loads(blob)\n"), ["high"]);
  assert.deepEqual(sev("test/a.js", "eval(req.body.x);\n"), ["high"]);
});
