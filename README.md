# SENTINELSCOPE

**Netlify Cloud Security Dashboard + Outbound Windows LAN Scanning Agent**

SENTINELSCOPE separates global web access from private local network scanning:

1. **Cloud Dashboard (`public/` + `netlify/functions/` + `db/schema.ts`):** Hosted on **Netlify**, backed by **Netlify Database (Postgres + Drizzle ORM)**, **Netlify AI Gateway**, and **keyless public + optional VirusTotal v3 threat intelligence**.
2. **Windows LAN Agent (`lan-agent/`):** Runs locally on your Windows 10/11 PC, connects **outbound** over HTTPS to your Netlify site, scans authorized private networks (discovery, TCP ports, service banners, TLS, HTTP security headers), and syncs live telemetry, findings, and reports back to the dashboard without exposing your LAN to the internet.

> **Authorized Use Only:** SENTINELSCOPE must be used only on devices and networks that the operator owns or has explicit permission to assess.

---

## Architecture Overview

- `public/` — Static dashboard UI (`index.html`, `login.html`, CSS, client JS including `riskTrend.js`, SVG icon, `manifest.json`)
- `netlify/functions/` — TypeScript serverless REST API endpoints (`/api/*`) + Netlify Scheduled Function (`scheduled-scanner.ts` running every 15 minutes)
- `db/schema.ts` — Drizzle ORM Postgres schema for **Netlify Database**:
  - `scans` (assessment metadata, summary, logs, check matrix, optional `schedule_id`)
  - `devices` (discovered LAN hosts, MAC/OUI vendor, open ports JSONB)
  - `findings` (severity-ordered security findings and remediations)
  - `users` (bcrypt-hashed `admin` and `analyst` accounts)
  - `agents` (enrolled LAN agents with SHA-256 `ssk_` token hashes and live heartbeat info)
  - `app_settings` (cloud settings and queued agent job parameters)
  - `scan_schedules` (daily/weekly UTC schedules, operator authorization audit trail `confirmed_by` / `confirmed_at`)
  - `alerts` (missed offline runs, new devices, newly opened ports, new critical/high findings)
  - `login_rate_limits` (Postgres-backed login failure tracking: 5 failed attempts per username + IP in 15 minutes)
- `lib/` — Auth/session signing & rate limiting (`auth.ts`), validators (`validators.ts`), risk scoring (`risk.ts`), scan comparison (`diff.ts`), HTML/JSON reports (`reports.ts`), PDF report generation (`pdfReport.ts`), scheduled scan runner & alerts (`schedules.ts`), threat intel (`threatIntel.ts`), and Netlify AI Gateway client (`aiGuide.ts`)
- `lan-agent/` — Standalone Windows / Linux / macOS Python LAN agent (`agent.py`, `sentinelscope/agent/`, `sentinelscope/scanner/`, `sentinelscope/analysis/`)

---

## Key Cloud API Endpoints

- **Auth & Health:** `GET /api/health`, `GET /api/auth/status`, `POST /api/auth/login` (with Postgres 5/15m rate limit + `Retry-After`), `POST /api/auth/logout`
- **Users & Agents:** `GET/POST /api/users`, `POST /api/users/change-password`, `DELETE /api/users/:username`, `GET/POST /api/agents`, `DELETE /api/agents/:agentId`, `POST /api/agent/heartbeat`, `POST /api/agent/jobs/:scanId/update`
- **Scans & Reports:** `GET/POST /api/scans`, `GET/DELETE /api/scans/:scanId`, `POST /api/scans/:scanId/cancel`, `GET /api/scans/compare`, `GET /api/scans/:scanId/export/json`, `GET /api/scans/:scanId/export/html`, `GET /api/scans/:scanId/export/pdf`
- **Schedules & Alerts:** `GET/POST /api/schedules`, `PATCH/DELETE /api/schedules/:scheduleId`, `GET/POST /api/alerts`, plus `scheduled-scanner` cron (`*/15 * * * *`)
- **Threat Intel & AI:** `GET /api/integrations/status`, `POST /api/integrations/settings`, `POST /api/threat-intel/lookup`, `POST /api/scans/:scanId/virustotal-enrich`, `POST /api/assistant/chat`

---

## Deploy the Dashboard to Netlify

1. Connect this Git repository to **Netlify** (Netlify automatically installs `package.json`, provisions **Netlify Database**, generates Drizzle migrations from `db/schema.ts`, and enables **Netlify AI Gateway**).
2. Set the following **Environment Variables** in your Netlify site settings:
   - `SENTINELSCOPE_ADMIN_USER` — initial Admin username (e.g. `admin`)
   - `SENTINELSCOPE_ADMIN_PASSWORD` — initial Admin password (minimum 8 characters)
   - `SENTINELSCOPE_SECRET_KEY` — long random string used to sign `HttpOnly` session cookies
   - `VIRUSTOTAL_API_KEY` *(optional)* — preconfigured VirusTotal v3 API key for multi-engine AV verdicts (when unset, public feeds via Shodan InternetDB, Google DoH, CIRCL Hashlookup, and live HTTPS checks still run automatically)
   - `SENTINELSCOPE_AI_MODEL` *(optional)* — default AI Gateway model (defaults to `gpt-4o-mini`; also configurable by Admins via the UI)
3. Deploy the site and sign in at `https://<your-site>.netlify.app/login`.

---

## Running Automated Tests

```powershell
# TypeScript check
npm run typecheck

# Node unit tests (Demo/Risk Trend, PDF export, Schedules & Alerts, Login Rate Limiting)
node --test tests/*.test.mjs

# LAN Agent unit & integration tests
cd lan-agent
python -m pytest -v
```

---

## Local Development (`netlify dev`)

```powershell
npm install
$env:SENTINELSCOPE_ADMIN_USER="admin"
$env:SENTINELSCOPE_ADMIN_PASSWORD="YourStrongPassword123"
$env:SENTINELSCOPE_SECRET_KEY="replace-with-random-secret"
npx netlify dev
```

---

## Running the Local Windows LAN Agent (`lan-agent/`)

1. Sign in to your Netlify dashboard and open **Cloud & Agents**.
2. Enroll a new LAN Agent (e.g. `Home-Windows-PC`) and copy the generated command.
3. On your Windows 10/11 machine inside the private network, run from `lan-agent/`:

```powershell
cd lan-agent
python agent.py --server https://<site>.netlify.app --agent-id agt-xxxx --token ssk_...
```

Or double-click `lan-agent\start_lan_agent.bat`.

### Running LAN Agent Tests

```powershell
cd lan-agent
python -m pytest -v
```
