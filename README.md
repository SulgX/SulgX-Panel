<p align="center">
  <img src="img/SulgX.png" alt="SulgX" width="720" />
</p>

<p align="center">
  <a href="README-fa.md">🇮🇷 فارسی</a>
</p>

# SulgX Panel v2.0.0

[![Release](https://img.shields.io/badge/Release-v2.0.0-brightgreen?style=for-the-badge)](https://github.com/SulgX/SulgX-Panel/releases)
[![Python](https://img.shields.io/badge/Python-3.11%2B-blue?style=for-the-badge&logo=python)](https://www.python.org/)
[![License](https://img.shields.io/badge/License-SulgX%20Attribution-lightgrey?style=for-the-badge)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Railway%20%7C%20Render%20%7C%20Dockfly%20%7C%20Back4app%20%7C%20Scalingo%20%7C%20Cloady-lightgrey?style=for-the-badge)](https://github.com/SulgX/SulgX-Panel)

> **A lightweight, self-hosted subscription management panel for VLESS, VMess, Trojan and Shadowsocks over WebSocket + TLS, with Telegram proxies (MTProto / WEB), a Telegram bot, live traffic analytics and per-user volume control.**
>
> Built entirely in a single Python file, with an embedded web panel and a SQLite database. Deploy it on any single-port host, open the panel, create an inbound, and share the subscription link — clients connect over standard WebSocket + TLS on port 443.

---

## 📸 Panel Screenshots

Real screenshots of the v2.0.0 panel in all three themes (dark, blue-dark, light), layered in one view (the inbound name is redacted):

**Login — one password, bilingual panel**

![Login](docs/screenshots/login-3themes-final.png)

**Dashboard — traffic, requests, uptime, CPU and memory, protocol counts**

![Dashboard](docs/screenshots/dashboard-3themes-final.png)

**Inbounds — inbounds table, proxy lines and listener status (inbound name redacted)**

![Inbounds](docs/screenshots/inbounds-3themes-final.png)

**Telegram — bot settings (bot not configured)**

![Telegram](docs/screenshots/telegram-3themes-final.png)

---

## 🎬 Installation Videos

Short video guides (English, with subtitles) — all domains, IPs and passwords shown are examples.

**Install on a VPS — Ubuntu, Docker, `./install.sh`, Caddy for HTTPS, raw proxy ports**

<video src="img/SulgX-Panel-install-VPS.mp4" controls width="100%"></video>

**Install on PaaS — fork, pick a platform, environment variables, deploy**

<video src="img/SulgX-Panel-install-PaaS.mp4" controls width="100%"></video>

---

## ✨ Key Features

### 🔐 Security & Access
- **Robust Authentication:** JWT-based sessions with HTTP-only, secure cookies.
- **Anti-Brute Force:** Per-IP login lockout and rate limiting on logins and API calls.
- **CSRF Protection:** Full cross-site request forgery protection across the panel.
- **Encrypted Secrets:** Proxy passwords stored encrypted; secrets masked in the UI.
- **Audit Logging:** Login attempts logged with IP, user agent and result.

### 📡 Protocols & Inbounds
- **VLESS, VMess, Trojan, Shadowsocks (AEAD 2022)** over WebSocket / XHTTP + TLS.
- **Full Lifecycle:** Create, edit, toggle, and safely delete inbounds.
- **Granular Control:** Per-inbound traffic limits, expiration, max connections and IP limits.
- **Advanced Routing:** Custom path, SNI, host, TLS fingerprint, Fragment and ECH per inbound.
- **Built-in DoH:** DNS-over-HTTPS relay, including ECH record lookup with resolver pinning.

### 💬 Telegram Proxies & Bot
- **MTProto and WEB proxies** on the panel's own domain, with per-user secrets — the WEB proxy runs over WebSocket on port 443 with the help of telemt.
- **Smart Telegram Bot:** Bilingual (EN/FA), creates and revokes inbounds, sends traffic, expiry and quota alerts, and tests proxies from the panel.
- **DC Reachability Probe:** Check Telegram data-center reachability from the panel.

### 📊 Real-Time Analytics
- **Live Speed Engine:** Real upload/download speed per session, in the dashboard and in Active Users.
- **Volume Counter:** Per-inbound and per-user used / limit / remaining traffic, always in agreement.
- **Online Users:** Live connected users, devices and sessions from a single snapshot.
- **Dynamic Metrics:** 24-hour traffic bars and usage distribution by protocol.

### 🔗 Subscriptions & Sharing
- **Per-inbound and group subscription links**, standard JSON configs, and subscription links for popular clients.
- **Clean IP & Safe Scanner:** Clean-IP lists, a safe port-443 scanner, and proxy lines with testing.
- **Three Themes:** Dark, blue-dark and light, with correct RTL/LTR layout in English and Persian.
- **Intelligent Keep-Alive (Anti-Sleep):** Dual-mode keep-alive pings keep the panel awake on free hosts.

---

## 🚀 Quick Start & Deployment

> [!NOTE]
> The project runs natively through its **Dockerfile**. Simply fork the repo, set your environment variables, and let the platform build it for you.
> No manual start commands or Gunicorn configuration are required for the recommended platforms.

### 🍴 Step 1: Fork & Configure

1. Fork this repository to your own GitHub account.
2. (Optional) For maximum stability, you can pin your deployments to the **release tag** `v2.0.0` instead of the `Beta` branch.

### ☁️ Step 2: Choose a Platform

All platforms listed below support **WebSocket**, can deploy directly from a **Dockerfile**, and **do not require a credit card or phone number** – only an email or GitHub account.

- [**Railway**](https://railway.app/) ← Paid plan required — the free tier blocks proxies/VPNs ("Upgrade required"); upgrading to a paid plan lifts the restriction
- [**Render**](https://render.com/) ← Free tier with persistent disks
- [**Dockfly**](https://dockfly.app/) ← Minimal & simple
- [**Back4app**](https://www.back4app.com/) ← Parse-based, generous free tier
- [**Scalingo**](https://scalingo.com/) ← French PaaS, 30-day free trial
- [**Cloady**](https://cloady.io/) ← Single-port host; the panel and the WEB proxy run on port 443 (raw TCP protocols need published raw ports)

> Other platforms such as **Koyeb**, **Fly.io**, **Northflank**, or **Zeabur** also work with SulgX, but they require a credit card or phone number for registration.

### 🚀 Step 3: Deploy with the Dockerfile

1. **Connect your forked repo** in your chosen platform.
2. The platform will automatically detect the included `Dockerfile` and build the application.
3. **Environment Variables** – add the following variables in the platform's dashboard:

| Variable | Example | Description |
|----------|---------|-------------|
| `ADMIN_PASSWORD` | `StrongPass!123` | Panel login password (min 8 chars, uppercase, lowercase, digits). |
| `SECRET_KEY` | `random_long_string` | Secret key used to sign JWT cookies. |
| `DOMAIN` | `sulgx.up.railway.app` | Your public domain. *Highly recommended for correct link generation.* |
| `DB_PATH` | `/data/panel.db` | Path for the SQLite database. **Important:** If your platform supports persistent volumes (see table below), mount a volume at `/data` to keep your data safe. |
| `PORT` | `8000` | (optional) The port your app listens on. Most platforms ignore this and use their own. |

4. **Persist your data**

   Platforms that support persistent volumes let you keep your database across restarts. For platforms that don't (or if you need extra safety), connect an external PostgreSQL database by setting the `DATABASE_URL` environment variable.

5. **Access the panel**

   Once deployed, open your app's public URL and navigate to `/panel`. Log in with the password you set in `ADMIN_PASSWORD`.

### 📌 Platform-Specific Notes

**🔹 Railway**
- Persistent volume: **Yes**. Attach a volume at mount path `/data`.
- Keep-Alive mode: `Simple` works best.
- Paid plan required: the free tier blocks proxies/VPNs ("Upgrade required").

**🔹 Render**
- Persistent disk: **Yes**. Attach a disk at mount path `/data`.
- Keep-Alive mode: `Simple`. (Render sleeps after 15 min, but the keep-alive will wake it up.)

**🔹 Dockfly**
- Persistent volume: **Yes**, but you must configure it in the service settings with mount path `/data`.
- Keep-Alive mode: `Advanced` is strongly recommended to prevent the container from sleeping.

**🔹 Back4app**
- Persistent volume: **No**. It is recommended to set `DB_PATH` to `/tmp/panel.db` and use an external PostgreSQL (`DATABASE_URL`) for production data.
- Keep-Alive: The free tier stays awake. `Simple` mode is sufficient.

**🔹 Scalingo**
- Persistent storage: **No** on the free trial. Use an external `DATABASE_URL` if you need permanent storage.
- The 30-day free trial requires only an email. After the trial, the service becomes paid.
- Keep-Alive mode: `Simple`.

**🔹 Cloady**
- The panel and the WEB proxy run on the single public port (443). MTProto, SOCKS5 and HTTP proxies need published raw TCP ports on this host.

---

## ☁️ Deployment Platforms

| Platform | Free Tier | WebSocket | Sleep Mode | Persistent Volume | Card Required | Phone Required |
|----------|-----------|-----------|------------|-------------------|---------------|----------------|
| **Railway** | Paid plan required (free tier blocks proxies/VPNs) | ✅ | No (with keep-alive) | ✅ (1 GB) | Yes | No |
| **Render** | 750 h/month | ✅ | Yes (15 min) | ✅ (1 GB) | No | No |
| **Dockfly** | 1 project (256 MB) | ✅ | No | ✅ | No | No |
| **Back4app** | 0.25 CPU, 256 MB | ✅ | No | No | No | No |
| **Scalingo** | 30-day free trial | ✅ | No | No | No | No |

> [!NOTE]
> Free-tier limits and pricing are subject to change. Always check the provider's official website for the most up-to-date information.
> For platforms that do not offer persistent storage, you can connect an external PostgreSQL database by setting the `DATABASE_URL` environment variable. This will override the SQLite file and keep your data permanently safe.

---

## 📁 Repository Architecture

| File | Purpose |
|------|---------|
| `main.py` | **Core application** – backend, WebSocket tunnels, and embedded HTML/JS frontend. |
| `telegram.py` | **Telegram proxy engine** – MTProto/WEB proxy handling and bot helpers. |
| `Dockerfile` | **Container build** – creates a slim Python 3.11 image and starts the panel. |
| `entrypoint.sh` | **Container entrypoint** – environment setup and startup. |
| `requirements.txt` | **Python dependencies** – pinned versions for consistent builds. |
| `SulgX-config.toml` | **Deploy template** – default environment values. |
| `docker-compose.yml` | **Compose deployment** – run the panel with Docker Compose. |
| `render.yaml` | **Render blueprint** – automates deployment on Render. |
| `Procfile` | **Start command** (optional) – if you prefer non-Docker deployment. |
| `install.sh` | **Install helper** – setup script. |
| `.dockerignore` / `.gitignore` | **Ignore rules** – keeps logs, caches, and the database out of version control. |
| `static/fonts/` | **Bundled fonts** – panel fonts. |
| `img/` | **Logo** – the SulgX logo shown above. |
| `docs/screenshots/` | **Panel screenshots** – the real screenshots shown above. |
| `README-fa.md` | **Persian version** of this README. |

---

## ⚖️ License

SulgX Panel is released under the [SulgX License](LICENSE) — free to use, copy, modify and distribute, provided you visibly credit **SulgX** (name + link to this repository) in any use, redistribution or derivative work.

---

## ⚖️ Strict Disclaimer

> [!WARNING]
> **READ CAREFULLY BEFORE DEPLOYING**
> - **Attribution Required:** Anyone who uses, copies, modifies or distributes this software must visibly credit **SulgX** (see the [SulgX License](LICENSE)).
> - **No Platform Abuse:** Do not abuse the free tiers of cloud providers by creating multiple accounts with temporary emails.
> - **Reporting:** If you see someone distributing this panel without crediting SulgX, please report it to the respective hosting provider.
> - **Zero Liability:** The developer assumes absolutely **zero** liability for any damages, billing overages, or Terms of Service violations incurred. You are solely responsible for your traffic.

---

✨ **Change Log v2.0.0**

- **Full security audit & fix round:** 114 findings from a complete code audit fixed — login lockout, CSRF protection, an independent encryption key for proxy passwords, backup secret exclusion, DoH validation, and a non-root container user.
- **Telegram bot reliability:** Deleting or revoking an inbound now reaches the proxy child; webhook retries and verification, real pagination, per-chat language, and a server-side proxy test.
- **Link correctness:** Expiry is now enforced on every subscription output; WebSocket/XHTTP ports are forced to the public port; IPv6 addresses are bracketed and paths are deterministic.
- **Traffic accounting:** One unified accounting path for all traffic including WEB; remaining-volume figures now agree everywhere; each byte is charged exactly once.
- **Live speed:** Real per-session upload/download speed for WEB and every other protocol, sampled from live counters.
- **Live connections:** Online and connected counts now come from a single snapshot, with a true idle timeout and panel-local day/month figures.
- **Public-domain learning restored:** Generated links carry the real panel domain again — never localhost — on hosts without a configured domain.
- **Listener status:** The protocol cards now reflect the actual inbounds; new proxies show an active listener and a copyable link immediately.
- **No placeholder domains:** No emitted link or subscription carries a placeholder domain anymore.
- **Remaining volume:** The used/limit/remaining counters are computed from the effective value (including unflushed bytes) in the panel and in every output.
- **WEB proxy data path:** Session creation, upload and download now reach the proxy child — pages open, the Telegram ping answers, and sessions appear in Active Users.
- **WEB token links:** Token-path WEB links work again; the authorization header is passed through to the child.
- **WEB session listing:** The session limit now matches the child, so live WEB sessions are visible.
- **WEB quota & charging:** The quota gate no longer blocks live traffic; only bytes that were actually relayed are counted.
- **WEB upload speed:** Upload throughput fixed with a shared connection to the proxy child — the per-batch round-trip dropped sharply.
- **Live upload display:** Live upload speed now shows correctly in both the dashboard and Active Users.
- **Connection dead phase fixed:** The WebSocket handshake limiter now applies only to failed attempts, so valid connections are accepted immediately — the 60–120 second dead period at connect time is gone.
- **WEB bridge links:** Bridge links now resolve behind proxies that forward a different host; the capability is verified against every plausible public host.
- **Shadowsocks logging:** Every Shadowsocks close now logs its reason and byte counts — no more silent EOF with no server log line.
- **Proxy request counting:** Proxy sessions are now counted in total requests.
- **ECH done correctly:** Live-verified ECH presets, a resolver choice (Cloudflare or Google), live validation of ECH configs, and the built-in DoH now returns and pins the ECH record for a domain.

✨ **Change Log v1.5.7**

- **Keep‑Alive Fix:** Corrected a `NameError` in the simple keep‑alive loop that prevented it from running.
- **Telegram Bot Inbound Creation:** Fixed a crash when creating an inbound via Telegram (`NameError` on missing `body`) and completed the INSERT statement with all new columns (`udp_enabled`, `bypass_*`, etc.).
- **Scanner WebSocket Authentication:** The scanner WebSocket now requires a valid JWT token, preventing unauthenticated use.
- **CORS Policy Correction:** Changed `allow_credentials` to `False` to avoid browser errors caused by combining credentials with a wildcard origin.
- **Subs File Error Handling:** Replaced bare `except:` blocks in `load_subs` and `save_subs` with proper error logging.
- **SQL Injection Hardening:** The template lookup in `notify_telegram_event` now uses a parameterised query instead of string interpolation.
- **DoH Upstream Validation:** Only `https://` URLs are now accepted as DoH upstreams, blocking insecure `http://` entries.
- **Usage Sync Performance:** `sync_usage_to_db` now takes a snapshot outside the main lock, greatly reducing lock contention and dashboard response time under load.
- **Telegram HTML Injection Prevention:** User‑controlled fields (IP, UA, location) are now HTML‑escaped before being sent as Telegram messages.
- **Traffic Stats Consistency:** Removed duplicate daily‑traffic writes from `flush_traffic_buffer` so that monthly, daily, and per‑user usage figures always match.

✨ **Change Log v1.5.6**

- **Country Bypass Correction:** bypass fixed.
- **Per‑Inbound UDP Control:** Added a UDP toggle to the inbound form, a `udp_enabled` database column, and conditional `packet_encoding` / routing rules across all subscription formats and the VLESS link.
- **Ping & Statistics Support:** Injected `policy` and `stats` sections into every generated Xray JSON config so clients can display real‑time latency and traffic data.
- **Performance Improvement on Inbound List:** Batched active‑connection counting to eliminate the N+1 query pattern, making the dashboard load significantly faster.
- **Proxy Bulk‑Delete Stability:** The bulk‑delete endpoint now returns proper success/error responses, and the front‑end correctly refreshes the list after deletion.
- **Session Expiry Handling:** Every authenticated API call now redirects to the login page on a 401 response, preventing a broken UI after session timeout.
- **Proxy Test Progress & Stop:** A progress bar and a Stop button were added to the Proxy Lines section, allowing users to cancel an ongoing batch test.
- **Default Inbound Column Mismatch Fix:** Automatic column/value synchronisation when inserting the initial “This Server is Free” link.
- **Xray Balancer & Multi‑Config Outputs:** `/sub/{uid}/xray-balancer` provides a single load‑balanced config while `/sub/{uid}/xray-config` returns an array of individual per‑IP configs; both now include proper DNS settings.

✨ **Change Log v1.5.5:**

- **Bulk proxy deletion:** Fixed bug preventing selected proxies from being deleted (server‑side correction and response validation).
- **Progress bar and stop button for proxy testing:** Added a progress bar and a Stop button to the Proxy Lines section, with the ability to cancel an ongoing test.
- **Automatic redirect to login page:** When the session expires (401), the user is now automatically sent to the login page.
- **Column count mismatch fix:** Automatic synchronization of column counts and values when inserting the default link (resolves the well‑known “39 values for 40 columns” error).
- **Multi‑IP balancer in Xray Config output:** The raw JSON config now includes all clean IPs with a standard Xray balancer, matching the behavior of Clash and Sing‑Box.

✨ **Change Log v1.5.4:**

- **Per-Inbound Xray DNS Settings:** Added "Xray DNS Mode", "DoH URL", and "Allowed Domains" fields for each inbound. Choose between DoH (DNS over HTTPS), FakeDNS, or system DNS, with an optional custom DoH URL.
- **Proxy Liner:** This feature lets you easily add a proxy (SOCKS or HTTP) to obtain new IPs, so your outbound traffic uses a different IP than the server. (Note: Do not use the proxy scanner for heavy tests like 500 or 1000 items; doing so may result in your account being suspended.)
- **Domain Whitelist:** Define a list of allowed domains per inbound; only these domains are routed through the proxy, while all other traffic is sent directly (with Fragment/Noise) – ideal for selective proxy usage.
- **Country Bypass:** Three new toggles (Bypass Iran, China, Russia) let you decide whether traffic from those countries should go directly without passing through the proxy. Applied across all subscription formats (Xray JSON, Clash Meta, Sing‑Box).
- **Xray Config JSON Link:** A dedicated “Xray Config” button (⚙️) is now available in the inbound list and on the user dashboard, copying the direct URL of the full Xray JSON config – ready to import into v2rayNG, Nekobox, etc.
- **UDP Unblocked:** UDP traffic is no longer blocked in any default subscription output; instead it is routed through the proxy (with optional UDP noise for DPI bypass), fixing voice calls, QUIC/HTTP3, and online games.
- **Performance & Concurrency:** Heavy database queries for subscription endpoints are now executed outside of locks, eliminating bottlenecks during high traffic.
- **Abuse Prevention:** Scanner and proxy-test operations now use reduced concurrency and built-in delays to avoid triggering abuse detection on hosting platforms (Railway, Render, etc.). This also applies to proxy flag retrieval.
- **DoH Setting Persistence:** The DoH enable/disable toggle now correctly saves to the database and survives page reloads.

✨ **Change Log v1.5.3:**

- **Full SplitHTTP Transport (XHTTP) Fixes:**
  - Corrected double handshake (`0x00 0x00`) in stream‑up, packet‑up, and stream‑one modes – connections no longer drop immediately.
  - Closed quota bypass in packet‑up mode; all upload chunks now pass through the adaptive Quota Gate.
  - Eliminated race condition in packet ordering with a dedicated `seq_lock`, preventing TCP stream corruption.
  - Fixed memory leak / deadlock in `_teardown_xhttp`; terminated sessions are now always released properly.
- **Automatic Domain Detection:**
  - `get_domain` now resolves the real hostname from the HTTP `Host` header, eliminating “localhost” in all generated links (Subscription, User Dashboard, Admin Panel).
  - Injected `server_domain` into every `generate_vless_link` call and link‑building endpoint so that configuration exports always carry the correct domain.
- **XHTTP Path Standardization:**
  - Generated paths now include the transport mode and user UUID (e.g., `/xhttp/stream‑up/<uuid>`) to match the widely‑used standard implemented by other panels and clients (v2rayNG, Nekobox, etc.).
  - `dynamic_xhttp_router` was updated to parse the new path format (`/mode/uuid/sessionId/seq`) transparently, while remaining backward‑compatible with legacy paths.
- **SQLite Integrity:**
  - Resolved all “31 values for 32 columns” and “incorrect number of bindings” errors by ensuring every `INSERT` into the `links` table includes the `used_bytes` column.
- **Security Hardening:**
  - SSRF protection added to both WebSocket and XHTTP tunnels – connections to private, loopback, and link‑local addresses are now blocked.
  - DNS resolution in `resolve_domain_to_ip` is wrapped with a 3‑second timeout to prevent slow‑DNS attacks.
- **Docker & Deployment:**
  - Switched to a multi‑stage `Dockerfile` with a non‑root user (`sulgx`) and `gosu` for safer execution.
  - Added `HEALTHCHECK` instruction to the container image, improving reliability on orchestrated platforms (Render, Railway, etc.).

✨ Change Log v1.5.2:
- **UI Overhaul:** Fundamental redesign of the panel UI and frontend code.
- **Inbound Fallback Redirect:** Set a custom redirect URL (e.g., https://google.com) for non‑matching requests.
- **Stealth Address (Reverse Proxy):** Use a reverse proxy address as camouflage.
- **Subscription Filename:** Rename the subscription file as needed.
- **Admin Panel Prefix:** Define a hidden admin path for the panel.
- **Blocked Domains:** Specify blocked domains (one per line).
- **Clash & Sing‑box Sub Links:** Generate subscription links for Clash and Sing‑box clients.
- **Mobile/Tablet Compatibility:** Enhanced responsiveness for mobile and tablet views.
- **Logging Accuracy:** Improved precision of inbound/outbound logs and user usage data.
- **Anti‑Sleep Reinforcement:** Major reinforcement of the Keep‑Alive system.
- **DOH Link:** Added DNS‑over‑HTTPS link (works on some services).
- **IP Profiles:** Assign specific IP profiles to each inbound.

✨ Change Log v1.5.0 (beta):
- **XHTTP Protocol:** Full SplitHTTP transport with packet‑up, stream‑up, and stream‑one modes.
- **Adaptive Quota Gate:** Batches bandwidth checks based on real‑time speed, reducing database load.
- **Raw Downlink Response:** GET responses without chunked encoding for full Xray‑core compatibility.
- **Dynamic XHTTP Router:** Automatic request dispatch using inbound’s custom path – no extra config.
- **Auto ALPN Injection:** Adds `alpn=http/1.1` automatically for XHTTP links when ALPN is missing.
- **XHTTP Diagnostic Tool:** Standalone script (`xhttp_diag.py`) simulates a client to test latency and throughput.
- **Security Enhancement:** Public IP scanner WebSocket endpoint disabled by default to avoid abuse.
- **Performance Optimizations:** Added `uvloop`, updated Dockerfile and platform settings for smoother deployments.

✨ Change Log v1.1.0:
- **UI & UX:** Glass‑morphism interface polished, Blue Theme bug fixed, mobile responsiveness improved.
- **Performance:** Periodic link‑cache cleaning, scanner tasks correctly cancelled on WebSocket close.
- **Anti‑Sleep:** Redesigned Keep‑Alive engine with two modes (Simple/Advanced) switchable in real time.
- **Inbounds:** Fragment (FRAG) support added for DPI bypass, country flags assignable to each inbound.
- **User Dashboard:** Live usage progress bar with color‑coded thresholds (green→yellow→red).
- **Telegram:** Language toggle (EN/FA) fixed, now saves and restores correctly.
- **Database:** Automatic schema migration adds `flag` and `fragment` columns without manual intervention.
- **Bug Fixes:** Settings status cards sync with actual configs, time‑zone/language selectors harmonised.


<p align="center">
  <sub>Dedicated to the people of my homeland Iran, from <a href="https://github.com/SulgX">SulgX</a></sub>
</p>
