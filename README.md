# SENTINELSCOPE

**Netlify Cloud Security Dashboard + Outbound Windows LAN Scanning Agent**

SENTINELSCOPE separates global web access from private local network scanning:

1. **Cloud Dashboard (`public/` + `netlify/functions/` + `db/schema.ts`):** Hosted on **Netlify**, backed by **Netlify Database (Postgres + Drizzle ORM)**, **Netlify AI Gateway**, and **keyless public + optional VirusTotal v3 threat intelligence**.
2. **Windows LAN Agent (`lan-agent/`):** Runs locally on your Windows 10/11 PC, connects **outbound** over HTTPS to your Netlify site, scans authorized private networks (discovery, TCP ports, service banners, TLS, HTTP security headers), and syncs live telemetry, findings, and reports back to the dashboard without exposing your LAN to the internet.

> **Authorized Use Only:** SENTINELSCOPE must be used only on devices and networks that the operator owns or has explicit permission to assess.

---

## Architecture Overview

- `public/` — Static dashboard UI (`index.html`, `login.html`, CSS, client JS, SVG icon, `manifest.json`)
- `netlify/functions/` — TypeScript serverless REST API endpoints (`/api/*`)
- `db/schema.ts` — Drizzle ORM Postgres schema for **Netlify Database** (`scans`, `devices`, `findings`, `app_settings`, `users`, `agents`)
- `lib/` — Auth/session signing, validators, risk scoring, scan comparison, JSON/HTML report generation, threat intel, and Netlify AI Gateway client
- `lan-agent/` — Standalone Windows Python LAN agent (`agent.py`, `sentinelscope/agent/`, `sentinelscope/scanner/`, `sentinelscope/analysis/`)

---

## Deploy the Dashboard to Netlify

1. Connect this Git repository to **Netlify** (Netlify automatically installs `package.json`, provisions **Netlify Database**, generates Drizzle migrations from `db/schema.ts`, and enables **Netlify AI Gateway**).
2. Set the following **Environment Variables** in your Netlify site settings:
   - `SENTINELSCOPE_ADMIN_USER` — initial Admin username (e.g. `admin`)
   - `SENTINELSCOPE_ADMIN_PASSWORD` — initial Admin password (minimum 8 characters)
   - `SENTINELSCOPE_SECRET_KEY` — long random string used to sign `HttpOnly` session cookies
   - `VIRUSTOTAL_API_KEY` *(optional)* — personal VirusTotal v3 API key for multi-engine AV verdicts (when unset, keyless public feeds via Shodan InternetDB, Google DoH, CIRCL Hashlookup, and live HTTPS checks still run automatically)
3. Deploy the site and sign in at `https://<your-site>.netlify.app/login`.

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
