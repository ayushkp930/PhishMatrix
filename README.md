# PhishMatrix 8.0 · GitHub-Only Hybrid Phishing Triage Console

PhishMatrix 8.0 is a passive phishing investigation workbench designed to run **without Vercel** — strictly through **GitHub** (GitHub Pages + GitHub Codespaces / local Python).

It restores the full multi-mode SOC console (**URL / Domain / IP**, **Email / .EML**, **HTML Sample**, **File Hash**, **Bulk Scan**, and **WHOIS Lookup**) and upgrades **VirusTotal v3**, **WHOIS/RDAP**, and local phishing detection heuristics.

> **Accuracy note:** No passive phishing tool can guarantee literally 100% zero-miss detection on unseen zero-day links or paraphrased social engineering. PhishMatrix combines deterministic evidence rules, VirusTotal v3 exact-URL/domain/IP/hash intel, multi-tier WHOIS/RDAP domain-age signals, Unicode 18.0 confusable detection, and the bundled 15-feature Kaggle URL logistic model — while reporting source coverage honestly (`INCONCLUSIVE` when live reputation is unavailable or stale).

---

## Hybrid Architecture (Zero Vercel)

| Mode | Where it runs | What works |
| --- | --- | --- |
| **GitHub Pages (instant static)** | Deployed automatically by `.github/workflows/pages.yml` (`_site/`) | Pure browser JS engine (`static/engine.js`): URL/brand/confusable/shortener/dynamic-DNS/payload/entropy rules, bundled `url_model.json`, email/EML BEC & attachment analysis, inert HTML analyzer, bulk scan, Sigma/Splunk/KQL/YARA generator, and **live browser RDAP WHOIS** (`rdap.org`, CORS-supported). |
| **Live Python Backend** | **Local Python** or **one-click GitHub Codespaces** (`.devcontainer/devcontainer.json`) | Everything above **plus** exact-URL/domain/IP/file **VirusTotal v3**, **WhoisXML / IP2WHOIS / APILayer HTTPS WHOIS APIs**, expanded **port-43 WHOIS** (28 TLDs), opt-in **email live link enrichment**, **635k Kaggle historical index**, ReportLab PDF exports, 15+ OSINT feeds, and Sigma/YARA pack download (`/api/v1/rules/pack.zip`). |

Because VirusTotal API v3 does not allow browser CORS requests and static JS cannot keep secret API keys safe, live VirusTotal lookups always run on your Python backend (local or Codespaces). Optionally, connect the GitHub Pages UI to your Codespaces/localhost backend via **API & Mode** using `PHISHMATRIX_CORS_ORIGINS` and `PHISHMATRIX_API_TOKEN`.

---

## Run Locally (Full Live API Mode)

Requires Python 3.11+.

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
Copy-Item .env.example .env
# Edit .env with your keys (never commit .env!)
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Open `http://127.0.0.1:8000`.

### Minimum `.env` for VirusTotal + WHOIS

```env
VT_API_KEY=your_virustotal_key
PHISHMATRIX_VT_SHARE=1
# Optional: include query strings in VT URL lookups (off by default for privacy)
PHISHMATRIX_VT_URL_QUERY_SHARE=0
# Optional: submit unknown (404) URLs to VT for fresh scanning
PHISHMATRIX_VT_SUBMIT=0

# Optional HTTPS WHOIS API fallback (recommended when port 43 is blocked)
WHOISXML_API_KEY=
IP2WHOIS_API_KEY=
APILAYER_WHOIS_API_KEY=
```

Other optional providers keep their existing names (`WEBRISK_API_KEY`, `URLSCAN_API_KEY`, `ABUSEIPDB_API_KEY`, `ABUSECH_AUTH_KEY`, `OTX_API_KEY`, `PULSEDIVE_API_KEY`, `GREYNOISE_API_KEY`, `SHODAN_API_KEY`, `MALSHARE_API_KEY`, `MAILBOXLAYER_API_KEY`, `HTTPBL_API_KEY`, `IP_API_KEY`, `GROQ_API_KEY`, `GEMINI_API_KEY`, `OPENROUTER_API_KEY`).

---

## Run via GitHub Pages & Codespaces

1. **GitHub Pages (static UI + live RDAP):** Enable **Settings → Pages → Source: GitHub Actions**. Every push to `main` builds `_site/` via `python scripts/build_pages.py` and deploys automatically.
2. **GitHub Codespaces (live VT + WHOIS):** Add `VT_API_KEY`, `PHISHMATRIX_VT_SHARE=1`, and optional WHOIS API keys in **Settings → Secrets and variables → Codespaces**, then open a Codespace on the repo. Port `8000` forwards automatically.
3. **Optional bridge (Pages → Backend):** Set `PHISHMATRIX_CORS_ORIGINS=https://<your-user>.github.io` and `PHISHMATRIX_API_TOKEN=<random-secret>` on your backend so strangers cannot drain your API quotas.

---

## Zero-API-Key Enterprise Layer (v8.1.0)

PhishMatrix runs **full local phishing triage with zero paid API keys** using:

| Module | Responsibility |
| --- | --- |
| `app/config.py` | Validated settings (`load_settings()`), JSON structured logging (`configure_logging()`), thread-safe `Metrics` (`/metrics` JSON & `?format=prom`) |
| `app/ioc_store.py` | SQLite WAL + in-memory Bloom filter + CIDR netblock matcher + CISA KEV store + auditable `feed_state` telemetry |
| `sync_feeds.py` | Atomic CLI/background syncer with TTL expiry, deduplication, retries/backoff, and bounded 20 MiB streaming |
| `app/engines/keyless_intel.py` | Cached, rate-limited **DoH** (`A`/`AAAA`/`MX`/`TXT` SPF/DMARC/`NS`), **crt.sh** CT churn, and **RIPEstat** ASN/BGP ownership context |
| `app/engines/artifacts.py` | Inert file/attachment magic-byte verification (PE, ELF, Mach-O, PDF, ZIP/OOXML, RAR, 7z, PNG/JPEG/GIF, OLE2, LNK, HTML/script), MD5/SHA-1/SHA-256 normalization |
| `app/engines/dom_hunter.py` | Hidden DOM (`display:none`/`opacity:0`/`font-size:0`), `data:`/`base64` HTML/SVG lures, and multi-cue obfuscated JS detection |
| `app/email_parser.py` | `Received:` hop-chain delay/skew analysis, `From`/`Reply-To`/`Return-Path`/`Message-ID` alignment matrix, attachment magic-byte spoofing checks |
| `app/scoring.py` & `app/engines/soc_generator.py` | Schema `2.0`, deterministic family-capped scores, `confidence` (`HIGH`/`MEDIUM`/`LOW`), `provenance`, and `analyst_note` per rule |

### Syncing Free Threat Feeds (`sync_feeds.py`)

```powershell
# Sync all live free feeds (OpenPhish, Phishing.Database, Spamhaus DROP, CISA KEV, Feodo, SSLBL; URLhaus/ThreatFox if free ABUSECH_AUTH_KEY is set)
.\.venv\Scripts\python.exe sync_feeds.py --all

# Offline / local snapshot import example
.\.venv\Scripts\python.exe sync_feeds.py --openphish-file feed.txt --spamhaus-file drop.txt --kev-file kev.json --json
```

**Recommended sync schedule (cron / Windows Task Scheduler):**
- Every 6 hours: `openphish`, `phishing_db_links`, `urlhaus`, `threatfox`
- Daily: `spamhaus_drop`, `feodo`, `sslbl`
- Weekly: `cisa_kev`

**Upstream feed notes (2025–2026 reality):**
- **OpenPhish Community**, **Phishing.Database**, **Spamhaus DROP** (EDROP is now consolidated into `drop.txt`), and **CISA KEV** work completely keyless.
- **abuse.ch URLhaus & ThreatFox** retired legacy anonymous CSV dumps; set a **free** `ABUSECH_AUTH_KEY` from `https://auth.abuse.ch/` (or pass `--urlhaus-file` / `--threatfox-file`) to sync them.
- **Feodo Tracker** and **SSLBL** have reduced/retired upstream availability post-takedowns; `sync_feeds.py` marks `404`/`410` cleanly as `retired_or_moved` without failing the rest of the sync.

### New Enterprise Endpoints (v8.1.0)

| Endpoint | Purpose |
| --- | --- |
| `GET /health` | Status, `schema_version: "2.0"`, mode, WAF, and live SQLite `ioc_db` summary |
| `GET /metrics` | Runtime metrics JSON (`?format=prom` for Prometheus text format) |
| `GET /api/v1/ioc/status` | Active IOC/CIDR/KEV counts, Bloom size, and per-feed `Last-Synced` telemetry |
| `POST /api/v1/ioc/sync` | Trigger atomic feed sync from the console or automation |
| `GET /api/v1/kev?q=...` | Search local CISA KEV catalog for vulnerability/product context |
| `POST /api/v1/artifact-scan` | Inert base64 file magic-byte verification (max 1 MiB) + SHA-256/MD5 IOC lookup |

## New & Upgraded API Endpoints (v8.0.0)

| Endpoint | Purpose |
| --- | --- |
| `GET /api/v1/capabilities` | Boolean flags showing configured live providers & mode (never leaks secret values) |
| `POST /api/v1/scan` | Full URL/domain/IP triage (VT URL+domain+IP, multi-tier WHOIS/RDAP, heuristics, ML, feeds) |
| `POST /api/v1/whois` | Dedicated WHOIS/RDAP dossier lookup (Authoritative RDAP → HTTPS WHOIS API → `rdap.org` → port-43 WHOIS) |
| `POST /api/v1/virustotal` | Dedicated VirusTotal v3 lookup (`auto`, `url`, `domain`, `ip`, `hash`) |
| `POST /api/v1/hash-lookup` | Combined MalShare + VirusTotal Files metadata triage |
| `POST /api/v1/email-scan` | Offline BEC/MIME/Unicode email analysis + optional `enrich_links: true` (max 3 links, throttled) |
| `POST /api/v1/html-scan` | Inert HTML credential-form, webhook, and ClickFix analyzer |
| `POST /api/v1/bulk-scan` | Up to 8 indicators assessed independently |
| `GET /api/v1/rules/pack.zip` | Downloadable Sigma + YARA pack |

---

## Key Detection Upgrades (v8.0.0)

- **VirusTotal v3 exact URL lookup:** RFC-4648 unpadded base64url `/api/v3/urls/{id}` with query stripping by default (`PHISHMATRIX_VT_URL_QUERY_SHARE=0`). `malicious >= 2` reaches `MALICIOUS`; `malicious == 1` or `suspicious >= 2` adds `TI_VT_URL_WEAK` (`30` pts, `SUSPICIOUS`); `malicious == 0, suspicious == 1` stays `INCONCLUSIVE`; `0/0` counts as `CLEAN` only if analyzed within **30 days**.
- **Multi-tier WHOIS / RDAP:** Adds `WHOISXML_API_KEY`, `IP2WHOIS_API_KEY`, `APILAYER_WHOIS_API_KEY`, safe single-hop `rdap.org` redirect validation, and 28-TLD port-43 WHOIS fallback. Scores `NRD_24H` (`40`), `NRD_30D` (`35`), `WHOIS_HOLD_STATUS` (`25`, `clientHold`/`serverHold`), and `WHOIS_SHORT_LIFESPAN` (`10`, registration cap `50`).
- **Expanded URL heuristics:** Split `URL_BRANDS` (50+ global & Indian brands) from conservative email `BRANDS` (14 brands), reused Unicode 18.0 confusables skeleton matching for URL domains, and added `URL_SHORTENER`, `URL_DYNAMIC_DNS`, `URL_RISKY_PAYLOAD`, `URL_HIGH_ENTROPY_SUBDOMAIN` (lure-gated), and `URL_EMBEDDED_URL_LURE`.
- **Opt-in email live link enrichment:** When `enrich_links: true`, checks up to 3 unique non-allowlisted links in a 12s throttled budget without transmitting email bodies (`EMAIL_LIVE_MALICIOUS_LINK` = 80 pts `HIGH_CONFIDENCE_PHISHING`, `EMAIL_LIVE_SUSPICIOUS_LINK` = 35 pts `SUSPICIOUS`).

---

## Local Verification

```powershell
# Python unit & integration tests (incl. YARA + pySigma validation)
.\.venv\Scripts\python.exe -m pytest -q

# Browser JS engine checks
node --check static/engine.js
node --check static/workbench.js
node tests/test_engine_js.mjs

# Synthetic rule benchmark & static GitHub Pages build
.\.venv\Scripts\python.exe -m scripts.evaluate_rules
.\.venv\Scripts\python.exe scripts/build_pages.py
```

See [SECURITY.md](SECURITY.md) for security boundaries and reporting guidance. MIT license.
 
 