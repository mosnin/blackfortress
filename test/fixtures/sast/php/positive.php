<?php
// Fixture: every line marked "expect:" must produce that rule and nothing else.
eval($_POST['code']); // expect: BF-CODE-PHP-EVAL
system("ping -c 1 " . $_GET['host']); // expect: BF-CODE-PHP-CMD-INJECTION
$out = shell_exec("cat " . $_REQUEST['file']); // expect: BF-CODE-PHP-CMD-INJECTION
$data = unserialize($_COOKIE['state']); // expect: BF-CODE-PHP-UNSERIALIZE
$r = mysqli_query($conn, "SELECT * FROM users WHERE id = " . $id); // expect: BF-CODE-PHP-SQL-INJECTION
$r = $mysqli->query("SELECT * FROM users WHERE name = '$name'"); // expect: BF-CODE-PHP-SQL-INJECTION
