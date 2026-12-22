// Fixture: safe look-alikes. No line in this file may produce a finding.
const { execFile } = require("child_process");

function handler(req, res, db, el) {
  const two = eval("1 + 1"); // safe: BF-CODE-JS-EVAL
  // eval(req.body.expr) safe: BF-CODE-JS-EVAL
  const msg = "never call eval(userInput)"; // safe: BF-CODE-JS-EVAL
  const out = await page.evaluate(() => document.title); // safe: BF-CODE-JS-EVAL
  execFile("ls", ["-la", req.query.dir], cb); // safe: BF-CODE-JS-CMD-INJECTION
  const m = pattern.exec(input + suffix); // safe: BF-CODE-JS-CMD-INJECTION
  exec("ls -la", cb); // safe: BF-CODE-JS-CMD-INJECTION
  db.query("SELECT * FROM users WHERE id = $1", [req.params.id]); // safe: BF-CODE-JS-SQL-INJECTION
  const rows = await sql`SELECT * FROM users WHERE id = ${id}`; // safe: BF-CODE-JS-SQL-INJECTION
  const url = new URL(`${base}/users/${id}`); // safe: BF-CODE-JS-SQL-INJECTION
  el.innerHTML = ""; // safe: BF-CODE-JS-XSS
  el.textContent = req.query.message; // safe: BF-CODE-JS-XSS
  el.innerHTML = DOMPurify.sanitize(html); // safe: BF-CODE-JS-XSS
  if (el.innerHTML === expected) done(); // safe: BF-CODE-JS-XSS
  const agent = new https.Agent({ rejectUnauthorized: true }); // safe: BF-CODE-JS-TLS-DISABLED
  const help = "do not set rejectUnauthorized: false in production"; // safe: BF-CODE-JS-TLS-DISABLED
  const jitter = Math.random() * 250; // safe: BF-CODE-JS-WEAK-RANDOM
  const resetToken = crypto.randomBytes(32).toString("hex"); // safe: BF-CODE-JS-WEAK-RANDOM
  const re = new RegExp(escapeRegExp(req.query.pattern)); // safe: BF-CODE-JS-REDOS
  const digits = new RegExp("^[0-9]+$"); // safe: BF-CODE-JS-REDOS
  res.redirect("/login"); // safe: BF-CODE-JS-OPEN-REDIRECT
  res.redirect(allowList.get(req.query.next) ?? "/"); // safe: BF-CODE-JS-OPEN-REDIRECT
  fs.readFile(path.join(uploads, path.basename(req.params.name)), cb); // safe: BF-CODE-JS-PATH-TRAVERSAL
  fs.readFile("./config.json", cb); // safe: BF-CODE-JS-PATH-TRAVERSAL
  res.sendFile(req.params.name, { root: publicDir }); // safe: BF-CODE-JS-PATH-TRAVERSAL
  jwt.verify(token, key, { algorithms: ["RS256"] }); // safe: BF-CODE-JS-JWT-NONE
  const claims = jwt.verify(req.headers.authorization, key); // safe: BF-CODE-JS-JWT-DECODE
}

app.use(cors({ origin: allowedOrigins, credentials: true })); // safe: BF-CODE-JS-CORS-CREDENTIALS

function etag(buffer) {
  return crypto.createHash("md5").update(buffer).digest("hex"); // safe: BF-CODE-JS-WEAK-HASH
}

app.use(cors({ origin: "https://app.invalid", methods: ["GET"] }));

/*
  Block comment with dangerous text: eval(req.body.x); exec(`rm ${x}`);
  el.innerHTML = userInput; // safe: BF-CODE-JS-XSS
*/

// Public read-only API: wildcard origin without credentials is fine.
app.use("/public", cors({ origin: "*" })); // safe: BF-CODE-JS-CORS-CREDENTIALS
