<?php
// Fixture: safe look-alikes. No line in this file may produce a finding.
$calc->eval($expression); // safe: BF-CODE-PHP-EVAL
system("ping -c 1 " . escapeshellarg($_GET['host'])); // safe: BF-CODE-PHP-CMD-INJECTION
exec("ls -la", $lines); // safe: BF-CODE-PHP-CMD-INJECTION
$data = json_decode($_COOKIE['state'], true); // safe: BF-CODE-PHP-UNSERIALIZE
$data = unserialize($_COOKIE['state'], ['allowed_classes' => false]); // safe: BF-CODE-PHP-UNSERIALIZE
$stmt = $mysqli->prepare("SELECT * FROM users WHERE id = ?"); // safe: BF-CODE-PHP-SQL-INJECTION
$r = $mysqli->query('SELECT * FROM users'); // safe: BF-CODE-PHP-SQL-INJECTION
# system($_GET['cmd']); commented out safe: BF-CODE-PHP-CMD-INJECTION
