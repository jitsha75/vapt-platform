"""Builds a deliberately vulnerable sample project for tests and demos.

Secret-looking values are assembled at runtime so that the repository itself
never contains anything that looks like a real credential.
"""

from __future__ import annotations

import zipfile
from pathlib import Path

FAKE_GH_TOKEN = "gh" + "p_" + "Zq8" + "Lm2Vt7Rk4Wn9Ys1Xc6Bd3Fg5Hj0Pa8Qe2Ru"
FAKE_AWS_ID = "AK" + "IA" + "QZ7RM4TB2XKCPW9N"

FILES = {
    "app/main.py": """
import os
import sqlite3
import subprocess
import pickle
import hashlib

import requests
import yaml
from flask import Flask, request

app = Flask(__name__)
AWS_ACCESS_KEY_ID = "{aws}"


@app.route("/user")
def user():
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    uid = request.args.get("id")
    cur.execute("SELECT * FROM users WHERE id = '%s'" % uid)
    return str(cur.fetchall())


@app.route("/ping")
def ping():
    host = request.args.get("host")
    return subprocess.check_output("ping -c 1 " + host, shell=True)


@app.route("/load")
def load():
    return str(pickle.loads(request.data))


def config(text):
    return yaml.load(text)


def fetch(url):
    return requests.get(url, verify=False)


def legacy_hash(pw):
    return hashlib.md5(pw.encode()).hexdigest()


if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)
""",
    "requirements.txt": "flask==0.12.2\nrequests==2.19.0\npyyaml==5.3\njinja2==2.10\n",
    "web/server.js": """
const express = require('express');
const { exec } = require('child_process');
const app = express();
const GITHUB_TOKEN = '{gh}';

app.get('/search', (req, res) => {
  db.query(`SELECT * FROM items WHERE name = '${req.query.q}'`, (e, rows) => res.json(rows));
});

app.get('/run', (req, res) => {
  exec(req.query.cmd, (err, out) => res.send(out));
});

app.get('/go', (req, res) => res.redirect(req.query.next));

app.listen(3000);
""",
    "web/package.json": '{"name":"web","version":"1.0.0","dependencies":{"express":"4.16.0","lodash":"4.17.4","jsonwebtoken":"8.5.0"}}\n',
    "web/package-lock.json": """{
  "name": "web", "version": "1.0.0", "lockfileVersion": 2, "requires": true,
  "packages": {
    "": {"name": "web", "version": "1.0.0", "dependencies": {"lodash": "4.17.4"}},
    "node_modules/lodash": {"version": "4.17.4", "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.4.tgz"}
  },
  "dependencies": {"lodash": {"version": "4.17.4"}}
}
""",
    "Dockerfile": """FROM python:3.6
ADD . /app
RUN pip install -r /app/requirements.txt
ENV DB_PASSWORD=supersecret123
EXPOSE 5000
CMD python /app/app/main.py
""",
    "k8s/deployment.yaml": """apiVersion: apps/v1
kind: Deployment
metadata:
  name: demo
spec:
  replicas: 1
  selector:
    matchLabels: {app: demo}
  template:
    metadata:
      labels: {app: demo}
    spec:
      containers:
        - name: demo
          image: demo:latest
          securityContext:
            privileged: true
            runAsUser: 0
""",
}


def build(dest: Path) -> Path:
    dest.mkdir(parents=True, exist_ok=True)
    for rel, body in FILES.items():
        p = dest / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body.replace("{gh}", FAKE_GH_TOKEN).replace("{aws}", FAKE_AWS_ID).lstrip("\n"))
    return dest


def build_zip(zip_path: Path, workdir: Path) -> Path:
    src = build(workdir)
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for p in src.rglob("*"):
            if p.is_file():
                zf.write(p, p.relative_to(src))
    return zip_path


if __name__ == "__main__":
    import sys

    out = Path(sys.argv[1] if len(sys.argv) > 1 else "sample-app.zip")
    import tempfile

    with tempfile.TemporaryDirectory() as d:
        build_zip(out, Path(d) / "src")
    print(out)
