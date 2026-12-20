# Fixture: every line marked "expect:" must produce that rule and nothing else.
import hashlib
import os
import pickle
import random
import subprocess
import tempfile

import requests
import yaml
from flask import Flask, request

app = Flask(__name__)


def handler(cursor, user_input, host):
    subprocess.run(f"ping -c 1 {host}", shell=True)  # expect: BF-CODE-PY-SUBPROCESS-SHELL
    subprocess.check_output(  # expect: BF-CODE-PY-SUBPROCESS-SHELL
        "tar xf " + user_input,
        shell=True,
    )
    os.system("rm -rf " + user_input)  # expect: BF-CODE-PY-OS-SYSTEM
    os.popen(f"cat {user_input}")  # expect: BF-CODE-PY-OS-SYSTEM
    value = eval(request.args["expr"])  # expect: BF-CODE-PY-EVAL
    exec(user_input)  # expect: BF-CODE-PY-EVAL
    obj = pickle.loads(request.data)  # expect: BF-CODE-PY-UNSAFE-DESERIALIZATION
    cfg = yaml.load(request.data)  # expect: BF-CODE-PY-YAML-LOAD
    requests.get("https://internal.invalid", verify=False)  # expect: BF-CODE-PY-TLS-VERIFY
    cursor.execute(f"SELECT * FROM users WHERE name = '{user_input}'")  # expect: BF-CODE-PY-SQL-INJECTION
    cursor.execute("DELETE FROM t WHERE id = %s" % user_input)  # expect: BF-CODE-PY-SQL-INJECTION
    path = tempfile.mktemp(suffix=".txt")  # expect: BF-CODE-PY-MKTEMP
    reset_token = "".join(random.choices("abcdef0123456789", k=32))  # expect: BF-CODE-PY-WEAK-RANDOM


def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()  # expect: BF-CODE-PY-WEAK-HASH


if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)  # expect: BF-CODE-PY-FLASK-DEBUG
