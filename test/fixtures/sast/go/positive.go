// Fixture: every line marked "expect:" must produce that rule and nothing else.
package main

import (
	"crypto/md5"
	"crypto/tls"
	"database/sql"
	"fmt"
	"math/rand"
	"os/exec"
)

func handler(db *sql.DB, name string, password string) {
	exec.Command("sh", "-c", "ls "+name).Run() // expect: BF-CODE-GO-CMD-INJECTION
	exec.Command("/bin/bash", "-c", fmt.Sprintf("grep %s log", name)) // expect: BF-CODE-GO-CMD-INJECTION
	exec.Command("sh", "-c", r.URL.Query().Get("cmd")).Output() // expect: BF-CODE-GO-CMD-INJECTION
	exec.CommandContext(ctx, "bash", "-c", userCmd).Run() // expect: BF-CODE-GO-CMD-INJECTION
	cfg := &tls.Config{InsecureSkipVerify: true} // expect: BF-CODE-GO-TLS-SKIP-VERIFY
	db.Query(fmt.Sprintf("SELECT * FROM users WHERE name = '%s'", name)) // expect: BF-CODE-GO-SQL-INJECTION
	db.Exec("DELETE FROM users WHERE name = '" + name + "'") // expect: BF-CODE-GO-SQL-INJECTION
	sum := md5.Sum([]byte(password)) // expect: BF-CODE-GO-WEAK-HASH
	token := fmt.Sprint(rand.Int63()) // expect: BF-CODE-GO-WEAK-RANDOM
	_, _, _, _ = cfg, sum, token, db
}
