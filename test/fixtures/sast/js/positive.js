// Fixture: every line marked "expect:" must produce that rule and nothing else.
const { exec, execSync } = require("child_process");
const fs = require("fs");

function handler(req, res, db, el) {
  const result = eval(req.body.expr); // expect: BF-CODE-JS-EVAL
  const fn = new Function("a", req.query.body); // expect: BF-CODE-JS-EVAL
  exec(`ls -la ${req.query.dir}`, cb); // expect: BF-CODE-JS-CMD-INJECTION
  execSync("git log " + req.query.ref); // expect: BF-CODE-JS-CMD-INJECTION
  db.query(`SELECT * FROM users WHERE id = ${req.params.id}`); // expect: BF-CODE-JS-SQL-INJECTION
  db.execute("DELETE FROM sessions WHERE user = '" + name + "'"); // expect: BF-CODE-JS-SQL-INJECTION
  el.innerHTML = req.query.message; // expect: BF-CODE-JS-XSS
  document.write("<p>" + location.hash + "</p>"); // expect: BF-CODE-JS-XSS
  const view = <div dangerouslySetInnerHTML={{ __html: props.bio }} />; // expect: BF-CODE-JS-XSS
  const agent = new https.Agent({ rejectUnauthorized: false }); // expect: BF-CODE-JS-TLS-DISABLED
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0"; // expect: BF-CODE-JS-TLS-DISABLED
  const resetToken = Math.random().toString(36).slice(2); // expect: BF-CODE-JS-WEAK-RANDOM
  const userId = Math.floor(Math.random() * 1e9); // expect: BF-CODE-JS-WEAK-RANDOM
  const re = new RegExp(req.query.pattern); // expect: BF-CODE-JS-REDOS
  res.redirect(req.query.next); // expect: BF-CODE-JS-OPEN-REDIRECT
  fs.readFile(path.join(uploads, req.params.name), cb); // expect: BF-CODE-JS-PATH-TRAVERSAL
  res.sendFile(__dirname + "/files/" + req.query.file); // expect: BF-CODE-JS-PATH-TRAVERSAL
  jwt.verify(token, key, { algorithms: ["HS256", "none"] }); // expect: BF-CODE-JS-JWT-NONE
  const claims = jwt.decode(req.headers.authorization); // expect: BF-CODE-JS-JWT-DECODE
}

function storePassword(password) {
  return crypto.createHash("md5").update(password).digest("hex"); // expect: BF-CODE-JS-WEAK-HASH
}

app.use(cors({
  origin: "*", // expect: BF-CODE-JS-CORS-CREDENTIALS
  credentials: true,
}));
