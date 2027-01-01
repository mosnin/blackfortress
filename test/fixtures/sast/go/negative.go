// Fixture: safe look-alikes. No line in this file may produce a finding.
package main

import (
	"crypto/md5"
	"crypto/rand"
	"crypto/tls"
	"database/sql"
	"os/exec"
)

func handler(db *sql.DB, name string, data []byte) {
	exec.Command("git", "log", name).Run() // safe: BF-CODE-GO-CMD-INJECTION
	exec.Command("sh", "-c", "ls -la").Run() // safe: BF-CODE-GO-CMD-INJECTION
	exec.Command("sh", "-c", `echo done`, "arg0").Run() // safe: BF-CODE-GO-CMD-INJECTION
	cfg := &tls.Config{InsecureSkipVerify: false} // safe: BF-CODE-GO-TLS-SKIP-VERIFY
	db.Query("SELECT * FROM users WHERE name = $1", name) // safe: BF-CODE-GO-SQL-INJECTION
	sum := md5.Sum(data) // safe: BF-CODE-GO-WEAK-HASH
	token := make([]byte, 32)
	rand.Read(token) // safe: BF-CODE-GO-WEAK-RANDOM
	_, _, _ = cfg, sum, token
}
