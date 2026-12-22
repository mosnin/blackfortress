# Fixture: safe look-alikes. No line in this file may produce a finding.
import ast
import hashlib
import json
import random
import secrets
import shlex
import subprocess
import tempfile

import requests
import yaml
from flask import Flask

app = Flask(__name__)


def handler(cursor, user_input, host):
    """Docstring mentioning eval(user_input) and os.system(cmd) is not code."""
    subprocess.run(["ping", "-c", "1", host])  # safe: BF-CODE-PY-SUBPROCESS-SHELL
    subprocess.run("ls -la", shell=True)  # safe: BF-CODE-PY-SUBPROCESS-SHELL
    os.system("make clean")  # safe: BF-CODE-PY-OS-SYSTEM
    value = ast.literal_eval(user_input)  # safe: BF-CODE-PY-EVAL
    # value = eval(user_input)  safe: BF-CODE-PY-EVAL
    obj = json.loads(user_input)  # safe: BF-CODE-PY-UNSAFE-DESERIALIZATION
    blob = pickle.dumps(obj)  # safe: BF-CODE-PY-UNSAFE-DESERIALIZATION
    same = pickle.loads(pickle.dumps(obj)) == obj  # safe: BF-CODE-PY-UNSAFE-DESERIALIZATION
    copy = pickle.loads(pickle.dumps(make(")", 2), protocol=4))  # safe: BF-CODE-PY-UNSAFE-DESERIALIZATION
    cfg = yaml.safe_load(user_input)  # safe: BF-CODE-PY-YAML-LOAD
    cfg2 = yaml.load(user_input, Loader=yaml.SafeLoader)  # safe: BF-CODE-PY-YAML-LOAD
    requests.get("https://internal.invalid", verify="/etc/ssl/ca.pem")  # safe: BF-CODE-PY-TLS-VERIFY
    cursor.execute("SELECT * FROM users WHERE name = %s", (user_input,))  # safe: BF-CODE-PY-SQL-INJECTION
    message = f"SELECT is a keyword {user_input}"  # safe: BF-CODE-PY-SQL-INJECTION
    fd, path = tempfile.mkstemp(suffix=".txt")  # safe: BF-CODE-PY-MKTEMP
    reset_token = secrets.token_urlsafe(32)  # safe: BF-CODE-PY-WEAK-RANDOM
    color = random.choice(["red", "green"])  # safe: BF-CODE-PY-WEAK-RANDOM


def file_checksum(data):
    return hashlib.md5(data).hexdigest()  # safe: BF-CODE-PY-WEAK-HASH


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080)  # safe: BF-CODE-PY-FLASK-DEBUG
