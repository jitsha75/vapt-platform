# VAPT Platform

A vulnerability assessment platform that scans three kinds of target and puts every result into one prioritised findings list:

- **Source code as a ZIP upload:** SAST, hard-coded secrets, vulnerable dependencies and infrastructure-as-code checks.
- **Docker apps on your machine:** image CVEs, container hardening (CIS Docker Benchmark checks), and a passive web scan of the running app.
- **Web apps and APIs by URL:** passive ZAP baseline scan plus Nuclei checks, only after scope authorisation.

This is Phase 1 (MVP) of the [architecture and build plan](https://claude.ai/artifact/71SAdCL68ktHAnSwZzQRsF).

## Quick start (self-hosted)

You need Docker with Compose v2.24 or later.

```bash
cp .env.example .env          # then set VAPT_SECRET_KEY and POSTGRES_PASSWORD
docker compose up -d --build
docker compose exec web vapt create-admin --email you@example.com --name "Your Name"
```

Open http://localhost:8080 and sign in. The first build takes several minutes because it installs the scanners.

### Start and stop

After the first setup you only need these scripts:

```bash
./scripts/start.sh            # starts Docker if needed, starts the platform and opens http://localhost:8080
./scripts/start.sh --rebuild  # the same, but rebuilds the image first (after git pull)
./scripts/stop.sh             # stops everything; your data is kept
./scripts/status.sh           # shows what is running and the recent logs
./scripts/stop.sh --wipe      # stops and deletes all data (asks you to confirm)
```

On first run `start.sh` creates `.env` and fills in random secrets for you.

### Scan your code

1. Create a project, then **Add a target → Source code (ZIP upload)**.
2. Choose **Code: SAST, secrets, dependencies, IaC** and press **Scan**.

The ZIP is extracted inside the code worker with zip-slip, symlink and zip-bomb checks. Nothing in it is executed. The extracted copy is deleted when the scan finishes.

### Scan a Docker app running on your machine

1. Start your app with Docker as usual, for example `docker run -d --name my-mvp -p 3000:3000 my-mvp:latest`.
2. **Add a target → Running container**, with the container name (`my-mvp`).
3. Choose **Container: posture, image and web app checks** and enter the port the app listens on *inside* the container.

ZAP and Nuclei run as short-lived containers that join the app container's network, so they reach it on `localhost` without any port being exposed.

For an app started outside Docker, add a **Web app or API URL** target such as `http://localhost:3000`. The scanner reaches it through `host.docker.internal`.

## What runs

| Target | Tools | Licence |
| --- | --- | --- |
| Code | Semgrep CE engine with the bundled rule pack in `vapt/rules` | LGPL-2.1 engine, rules ours |
| Code | Bandit, Gitleaks, Trivy (fs), Checkov, Hadolint | Apache-2.0, MIT, Apache-2.0, Apache-2.0, GPL-3.0 |
| Image or container | Trivy (image), Dockle, built-in posture checks on `docker inspect` | Apache-2.0 |
| Running app | OWASP ZAP baseline (passive), Nuclei with intrusive, fuzzing and DoS templates excluded | Apache-2.0, MIT |

Semgrep registry rules are not used. Their licence does not allow use inside a commercial hosted service, so the platform ships its own rules. Each tool runs as a separate process or container.

## Findings and priority

Every tool's output is normalised into one finding model. Findings with the same fingerprint merge, so Semgrep and Bandit reporting the same SQL injection on the same line become one finding with both tools listed. A finding that a later scan no longer reports, from tools that all ran successfully, is marked **fixed**. If it comes back, it reopens as a **regression**.

Priority runs from P1 (fix now) to P4 (backlog). It starts from severity and is then adjusted:

- A CVE in the CISA Known Exploited Vulnerabilities list is always P1.
- An FIRST EPSS exploit probability of 50% or more raises the priority. Below 1%, an unexposed high finding is lowered.
- A finding confirmed against the running app, an internet-facing target or a business-critical asset raises the priority.
- An exposed credential is never lower than P2.

Each finding shows the reason for its priority. Reports are available as HTML, PDF, SARIF (for GitHub code scanning) and CSV.

## Scope gate and permanent block list

Active tests are ZAP and Nuclei, plus any future active module. Before one runs, the target must pass these checks in order:

1. **Permanent block list** (`vapt/data/blocklist.txt`). This covers government and military namespaces (`.gov.in`, `.nic.in`, `.mil.in`, `.res.in`, foreign `gov`/`mil` domains), all of `.bank.in` and `.sbi`, the organisations notified as Critical Information Infrastructure under IT Act s.70, financial market infrastructure and regulators, and major central public sector enterprises. There is no override. Operators can add hosts with `VAPT_EXTRA_BLOCKLIST_FILE` but cannot remove any. The check also follows CNAMEs and, for IP targets, reverse DNS.
2. **Cloud metadata and link-local addresses** are always refused.
3. **Local and private addresses** are allowed only when `VAPT_ALLOW_LOCAL_TARGETS=true`, which is the self-hosted default.
4. **Anything else** needs a verified, in-date authorisation for that host: a DNS TXT record, a file at `/.well-known/vapt-verify.txt`, or an uploaded signed letter with the analyst's declaration.

The gate is checked when the scan is created and again right before traffic is sent. Every decision, including refusals, is written to the audit log. Run `vapt check-host <name>` to test a host against the block list.

## Hosted, invite-only deployment (e.g. a subdomain)

1. Create an Ubuntu 22.04 or 24.04 server, ideally in an Indian region, with at least 4 vCPU and 8 GB RAM.
2. At your DNS provider, add an A record for the subdomain (for example `vapt`) pointing at the server's IP.
3. On the server, as root:

```bash
curl -fsSL -o install.sh https://raw.githubusercontent.com/jitsha75/vapt-platform/main/deploy/install.sh  # or scp it over
bash install.sh vapt.your-domain.in you@your-domain.in
```

The script sets up the firewall (ports 22, 80 and 443 only), automatic security updates and Docker. It asks you to add a read-only deploy key to the repository, writes `.env` with fresh secrets, then builds and starts the stack. It creates your admin account, printing the password once, and sets up nightly database backups kept for 14 days.

To run the steps by hand instead:

```bash
cp .env.example .env   # set VAPT_SECRET_KEY, POSTGRES_PASSWORD
echo "VAPT_DOMAIN=vapt.your-domain.in" >> .env
docker compose -f docker-compose.yml -f deploy/docker-compose.hosted.yml up -d --build
docker compose exec web vapt create-admin --email you@your-domain.in
```

Hosted mode adds HTTPS through Caddy, secure cookies and HSTS. It turns off local and private targets, so the platform cannot be pointed at its own network, and it pulls images only from registries. Users are created by an admin; there is no self sign-up. Use the **Viewer** role for clients who only need to read findings and download reports.

Known limits of Phase 1 in hosted mode: the runtime worker uses the server's Docker socket to start ZAP and Nuclei, and there is no tenant isolation between projects. Keep the deployment invite-only until Phase 2 moves scanners to isolated job runners.

## Development

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'
pytest -q
python tests/sample_app.py sample-app.zip   # a deliberately vulnerable project for demos
```

Layout:

```
vapt/
  web/          FastAPI app, templates, static files
  scanners/     tool adapters (code.py: code queue, runtime.py: runtime queue) and scan profiles
  normalize/    finding model, fingerprints, OWASP 2025 mapping, per-tool parsers
  engine.py     scan creation, PostgreSQL job queue, ingest, dedupe, lifecycle
  scope.py      scope gate and ownership verification
  blocklist.py  permanent block list loader and matcher
  scoring.py    P1 to P4 priority
  intel.py      CISA KEV and FIRST EPSS, cached for 24 hours
  reports.py    HTML, PDF, SARIF, CSV
  safezip.py    safe extraction of uploads
```

Phase 1 uses PostgreSQL as the job queue (`FOR UPDATE SKIP LOCKED`) so the stack is one database and three app containers. The plan moves orchestration to Temporal in Phase 2.

## Legal

Scan only systems you own or have written permission to test. Unauthorised testing can attract liability under the IT Act 2000 (s.43, s.66 and s.70). Automated scanning supports, but does not replace, a manual penetration test or an audit by a CERT-In empanelled auditor where a regulator requires one.
