# ReconLens

Passive external attack-surface reconnaissance, security posture scoring, scan diffing, and reporting platform built with FastAPI and SQLite.

> **Authorized Use Only:** Only scan domains you own or have explicit written permission to assess. All ReconLens checks are strictly passive (public DNS, Certificate Transparency, Shodan InternetDB, RDAP, Wayback Machine, and standard TLS/HTTP homepage inspection).

---

## Features

- **Passive Multi-Source Collectors** (async with per-source timeouts):
  - **DNS & Email Posture** via Cloudflare DoH (`A`, `AAAA`, `MX`, `NS`, `TXT`, `_dmarc`, SPF & DMARC evaluation)
  - **Subdomain Discovery** via `crt.sh` and HackerTarget
  - **IP & Port Intelligence** via Shodan InternetDB (open ports, hostnames, CPEs, tags, CVEs)
  - **Domain Registration** via RDAP (registrar, registration/expiration dates, statuses, nameservers)
  - **Historical Attack Surface** via Wayback Machine CDX
  - **Web & TLS Surface** (TLS certificate & protocol inspection, redirect chain, security headers, CORS reflection check, cookie flag audit, `robots.txt` / `security.txt`, technology fingerprinting)
  - **GitHub OSINT & Public Leak-Surface Intelligence** (Dual-Mode: Zero-Key public repo/issue/org metadata + manual dork launcher, or Enhanced Token Mode with optional `GITHUB_TOKEN` for live code dorks; cross-merges extracted subdomains and never stores raw file contents or secret values)
- **SSRF Protection:** Strict domain syntax validation, private/loopback/link-local/CGNAT/reserved IP rejection, DNS rebinding protection, and per-hop redirect validation.
- **Risk Scoring & Diff Engine:** Transparent 0–100 risk scoring (Grades `A`–`F`), CWE/OWASP mapping, actionable remediations, and automatic diffing against the previous scan of the same domain.
- **Caching & Rate Limiting:** 15-minute SQLite scan cache (exempt from rate limits) and per-IP sliding-window rate limiting on live scans (default: 10 live scans per 10 minutes).
- **Exports & Reporting:** Download any scan as JSON or a structured Markdown security audit report, or print/save as PDF from the web UI.

---

## Local Setup

### Prerequisites

- Python 3.12+

### 1. Create a virtual environment and install dependencies

**Windows (PowerShell):**

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
```

**Linux / macOS:**

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
```

### 2. Configure environment variables (optional)

Copy `.env.example` to `.env` and adjust as needed, or export variables in your shell:

```powershell
Copy-Item .env.example .env
```

### 3. Run the application

```powershell
.venv\Scripts\python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8000 --reload
```

> **Windows Application Control Note:** Running `.venv\Scripts\python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8000` avoids launching standalone script shims like `.venv\Scripts\uvicorn.exe` that Windows App Control may block.

Open `http://127.0.0.1:8000` in your browser. Interactive OpenAPI docs are available at `http://127.0.0.1:8000/docs`.

### 4. Run tests

```powershell
.venv\Scripts\python.exe -m pytest
```

---

## Environment Variables

| Variable | Default | Description |
| --- | --- | --- |
| `RECON_ACCESS_KEY` | *(empty)* | Optional shared secret. When set, `POST /api/recon` and `DELETE /api/history/{scan_id}` require `X-Recon-Key: <key>` or `Authorization: Bearer <key>`. |
| `RECONLENS_DB_PATH` | `data/reconlens.db` | Path to the SQLite database file. Parent directories are created automatically. |
| `PORT` | `8000` | Port Uvicorn binds to in Docker / Render deployments. |
| `RECON_TRUST_PROXY` | `auto` | Controls `X-Forwarded-For` handling for rate limiting (`auto`, `true`, `false`). `auto` trusts `X-Forwarded-For` only when the immediate TCP peer is a loopback or private proxy IP. |
| `RECON_RATE_LIMIT_MAX` | `10` | Maximum live scans allowed per IP within the rate-limit window. |
| `RECON_RATE_LIMIT_WINDOW_SECONDS` | `600` | Sliding rate-limit window duration in seconds (default: 10 minutes). |
| `GITHUB_TOKEN` | *(empty)* | Optional free read-only GitHub Personal Access Token to enable live GitHub code-dork searches (`Enhanced Token Mode`). Never exposed in API responses or exports. |

---

## GitHub OSINT Dual-Mode

ReconLens supports two passive GitHub OSINT modes while strictly collecting **metadata only** (never raw file contents, git blobs, or secret values):

1. **Zero-Key Basic Mode (`GITHUB_TOKEN` unset):**
   - Queries public GitHub repositories, issues/PRs, and related organizations/users matching the target domain.
   - Generates zero-rate-limit manual GitHub Dork Launcher links (`Configs & .env`, `Secrets & Keys`, `API Specs`, `Staging Hosts`, `Commit History`, `Pull Requests`, `Public Gists`, `Issues/Errors`).
2. **Enhanced Token Mode (`GITHUB_TOKEN` set):**
   - Automatically unlocks live `/search/code` dork scans across 5 categories (`exposed_configs`, `potential_secrets`, `api_specs`, `staging_endpoints`, `cicd_workflows`) with rate-limit throttling and graceful `403`/`429` handling.
   - Flags hits as `Potential (Verify Manually)` findings (`GH-CONF-01`, `GH-SEC-01`, `GH-API-01`, `GH-STG-01`) and cross-merges extracted subdomains into the main subdomain inventory.

### Setting an Optional Free Read-Only `GITHUB_TOKEN`

A fine-grained read-only GitHub Personal Access Token with **no repository write scopes** (public-repo read access only) is free to generate in GitHub **Settings -> Developer settings -> Personal access tokens**.

**Locally (PowerShell):**

```powershell
$env:GITHUB_TOKEN = "github_pat_your_readonly_token"
.venv\Scripts\python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

**Locally (Linux / macOS or `.env`):**

```bash
export GITHUB_TOKEN="github_pat_your_readonly_token"
```

**On Render:**

1. Open your ReconLens web service in the Render Dashboard -> **Environment**.
2. Add or edit `GITHUB_TOKEN` with your free read-only token and save (triggers redeploy automatically).
3. Leave `GITHUB_TOKEN` blank to stay in Zero-Key Basic Mode.

---

## API Reference

### Health Check

- **`GET /api/health`**
  - Returns service and SQLite status plus whether `RECON_ACCESS_KEY` authentication is active:
    ```json
    {
      "status": "ok",
      "db_status": "ok",
      "auth_required": false
    }
    ```

### Run / Retrieve Domain Recon

- **`POST /api/recon`**
  - **Auth:** Required only if `RECON_ACCESS_KEY` is configured (`X-Recon-Key` or `Authorization: Bearer`).
  - **Rate Limit:** 10 live scans per 10 minutes per client IP (`429 Too Many Requests` with `Retry-After` header when exceeded). Cached responses (`cached: true`) do **not** consume rate-limit quota.
  - **Request Body:**
    ```json
    {
      "domain": "example.com",
      "refresh": false
    }
    ```
  - **Responses:**
    - `200 OK` — Full `ReconReport` JSON (serves cached report if scanned within the last 15 minutes and `refresh` is `false`).
    - `400 Bad Request` / `422 Unprocessable Entity` — Invalid domain format or SSRF-blocked target (private/loopback/internal IP or hostname).
    - `401 Unauthorized` — Missing or invalid `RECON_ACCESS_KEY`.
    - `429 Too Many Requests` — Rate limit exceeded (`Retry-After` header included).

### Scan History

- **`GET /api/history?limit=50`**
  - Returns a list of `HistoryItem` summaries ordered newest-first.
- **`GET /api/history/{scan_id}`**
  - Returns the full stored `ReconReport` (`404` if not found).
- **`DELETE /api/history/{scan_id}`**
  - **Auth:** Required only if `RECON_ACCESS_KEY` is configured.
  - Deletes the specified scan (`404` if not found).

### Export Report

- **`GET /api/export/{scan_id}?format=json|markdown`**
  - Downloads the scan report as an attachment (`Content-Disposition: attachment`) in either JSON (`application/json`) or Markdown (`text/markdown`) format.

---

## Docker

Build and run locally with Docker:

```bash
docker build -t reconlens .
docker run --rm -p 8000:8000 -e RECON_ACCESS_KEY=your-secret reconlens
```

To persist SQLite scan history across container restarts:

```bash
docker run --rm -p 8000:8000 -v reconlens_data:/app/data reconlens
```

---

## Deploying to Render (Free Tier)

This repository includes a `render.yaml` Blueprint configured for Render's **free** web service plan.

### Option A: Blueprint Deploy (Recommended)

1. Push this repository to GitHub or GitLab.
2. In the [Render Dashboard](https://dashboard.render.com/), click **New +** -> **Blueprint**.
3. Connect your repository; Render automatically detects `render.yaml` (`plan: free`, `runtime: python`, health check `/api/health`).
4. Optionally set `RECON_ACCESS_KEY` (to protect live scans/deletes) and `GITHUB_TOKEN` (optional free read-only PAT for Enhanced GitHub code dorks) when prompted.
5. Click **Apply** to deploy.

### Option B: Manual Web Service

1. Click **New +** -> **Web Service** and connect your repo.
2. Configure:
   - **Runtime:** Python 3
   - **Plan:** Free
   - **Build Command:** `pip install -r requirements.txt`
   - **Start Command:** `uvicorn backend.main:app --host 0.0.0.0 --port $PORT`
   - **Health Check Path:** `/api/health`
3. Add environment variables:
   - `PYTHON_VERSION=3.12.10`
   - `RECONLENS_DB_PATH=data/reconlens.db`
   - `RECON_TRUST_PROXY=true`
   - `RECON_ACCESS_KEY=<optional-secret>`
   - `GITHUB_TOKEN=<optional-readonly-github-token>`

> **Note on Render Free Tier:** Free Render web services spin down after inactivity and use an ephemeral filesystem, so SQLite history in `data/reconlens.db` resets on redeploy or instance restart.
