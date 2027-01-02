# Tenvaultix 365 Health Check

**Dev site:** https://tenvaultix-365-health-1.onrender.com/demo (Render free plan, redeployed on every push to `main`; the first visit after 15 idle minutes takes about a minute)

**Guides:** [Going live: approvals checklist](docs/APPROVALS_CHECKLIST.md) · [Register the app in Microsoft Entra](docs/AZURE_APP_REGISTRATION.md)

A web app that checks a small business's Microsoft 365 tenant for security gaps and wasted licenses, and
explains each problem in plain English with step-by-step fixes. It's sold as a subscription: one price per
tenant, a scan every week (or every day on higher plans).

```
 Customer                      This app                                  Microsoft
 ────────                      ────────                                  ─────────
 1. "Check my domain"   ──▶   DNS lookups (SPF, DMARC, DKIM)  ──▶      public DNS          (free, no sign-in)
 2. Sign in             ──▶   Microsoft sign-in (work accounts)  ──▶   Entra ID
 3. Admin approves      ──▶   admin-consent link  ──▶                  Microsoft's consent screen
 4. Scan                ──▶   app-only token for *their* tenant  ──▶   Microsoft Graph (read-only)
                              collector → 36 checks → score → findings stored
 5. Report              ◀──   dashboard, full report, Save as PDF, history, team access
```

## What's in it

| Part | File | What it does |
|---|---|---|
| Free domain check | `app/dnscheck.py` | SPF, DMARC and DKIM for any domain, no sign-in. The lead magnet on the home page. |
| Collector | `app/collector.py` | Reads a read-only snapshot of a tenant from Microsoft Graph. Each section fails on its own, so a missing licence or permission becomes "not checked, here's why" rather than a broken scan. |
| Check library | `app/checks/catalog.yaml` + `app/checks/rules.py` | 36 checks. Wording, severity and fix steps live in YAML; the pass/warn/fail logic lives in Python under the same id. |
| Scoring | `app/scoring.py` | 0–100 score weighted by severity, grade A–F, score per area, money wasted, "what changed since last scan". |
| License prices | `app/data/license_prices.yaml` | Microsoft list prices (after the July 2026 increase) used for the money-wasted estimate. Review when Microsoft changes prices. |
| One-click fixes | `app/fixes.py`, `app/templates/fix.html` | Optional fixes for four safe settings (app approvals, app registration, guest invitations, "Anyone" links). Preview → the admin approves one delegated permission on Microsoft's screen → the app changes the setting with the admin's own rights, reads it back, records who/what/when and offers Undo. The admin's token is used once and not kept. History on the dashboard under "Changes made". |
| Azure spend | `app/azure_costs.py`, `app/templates/azure.html` | This month's Azure costs from Azure Cost Management: spent so far, month-end estimate, a daily bar chart, top services and each subscription. Read-only: the customer gives the app the **Cost Management Reader** role (no extra Graph permission). Cached for an hour; Microsoft itself updates costs a few times a day. Rupees use Indian digit grouping. Sample at `/demo/azure`. |
| Problems and health | `app/problems.py`, `/setup`, `/admin/errors`, dashboard | Every failure (sign-in, connect, scan, fix, Azure read, crash) is recorded with its Microsoft code (AADSTS…) and a plain-English fix. `/setup` shows recent server-level problems (codes and advice only); each company's dashboard has a **Connection health** card (last scan, parts blocked by a missing permission, late scans, its own errors); the console's **Errors** page shows everything to the Tenvaultix team, with a one-button credential test. |
| Tenvaultix console | `app/console.py`, `app/licensing.py`, `app/templates/console/` | `/admin`, for the Tenvaultix team only (`TVX_OPS_EMAILS` signed in from `TVX_OPS_TENANT_ID`), with its own sidebar layout. **Overview**: monthly revenue, customers, trials, and a *needs attention* list (licences ending, ended or suspended, trials ending, connected but not paid, more staff than seats, failed scans). **Free trial**: off by default (Pricing, 0 days): a company that connects chooses and pays for a plan on *Plan and billing*, and its first report starts as soon as the payment is confirmed; set a number of days to offer a trial again. **Scorecard** (`app/scorecard.py`): the founder's weekly numbers against the 90-day targets: free checks run, pilots, paying customers, monthly revenue, MSP partners, licence waste found (₹/month), critical risks, trial-to-paid and churn, plus demos and partners typed in each week, saved week by week. Companies connecting, getting a first report or disconnecting are counted in `funnel_events`, which keeps no company id, so the counts survive a disconnect. **Licences**: licence stock per package (each a key like `TVX-BUS-7KQ2-M9XD` that runs 1 to 36 months from the day it's assigned); assign one to any customer who signed up and their plan, seats and end date follow it, take it back to return them to the free trial, or add 5 test licences of each package in one click (`python -m app.cli add-licences <plan> <count>` from the command line). **Customers**: search and filters, CSV export, and a record per company with its licence (plan, valid until, seats, agreed price, monthly/yearly, active/suspended, quick *extend 1 month / 1 year*), contact and billing details (GSTIN, address, notes) and a licence history of who changed what. Customers can be added from their domain **before** they connect; the licence then applies instead of a free trial. **Pricing**: edit every plan's rupee and dollar price, user limit, scan frequency, features, order and visibility, add or delete plans and set the trial length; the public pricing section reads from here. **Backup**: download and restore plans, customers and licences as JSON (needed while the host's disk is temporary). An ended or suspended licence pauses new scans; reports stay. |
| Office blueprint | `app/blueprint.py` + `app/templates/_blueprint.html` | The top of every report: the tenant drawn as an office floor plan an inspector has marked up. Front door = sign-in and MFA, master keys = admins, mailroom = email seals, file room = sharing, one desk per paid license, reception = guests, equipment room = devices. Numbered red marks link to the fix. Fonts are self-hosted under the SIL Open Font License (`app/static/fonts/`). |
| Web app | `app/web.py`, `app/templates/` | Home page with pricing, free check, sample report, sign-in, connect flow, dashboard, report, team access, disconnect. |
| Storage | `app/db.py` | SQLite (one file, for development and small installs) or PostgreSQL (`TVX_DATABASE_URL`, for many customers and several app servers), with the same code: tenants, team members, scan findings, console records, sign-in sessions. Disconnecting deletes everything for that tenant. |
| Scheduler CLI | `app/cli.py` | `scan-due` (run hourly), `scan`, `list`, `set-plan` (recorded in the licence history). |
| AI assistant (optional) | `app/ai.py`, `app/templates/_ai_card.html`, `ask.html`, `plan.html` | Off until a company's owner switches it on. A plain-language briefing at the top of each report, *Ask about my report* (answers come only from that report), a fix plan with a ready-to-send staff message for every failed check, and a second opinion (likely attack / suspicious / probably fine) on forwarding rules, hidden inbox rules and risky apps. English, Spanish, French, German, Portuguese and Arabic (right to left), plus Hindi, Telugu, Tamil, Kannada and Marathi. Names, emails and domains are replaced with labels like *Person 3* before anything is sent to Claude (Anthropic) and put back afterwards; it has no tools and can't change anything. Daily limits per company; the emergency stop pauses it too. Needs `ANTHROPIC_API_KEY`. |
| Online payments | `app/payments.py`, `app/billing.py`, `billing.html`, `invoice.html`, console Billing | Razorpay Subscriptions: the owner enters billing details on *Plan and billing* (`/app/billing`), picks a plan and pays on Razorpay's own page (UPI AutoPay, cards, net banking; cards abroad). Every charge, reported by a signed webhook (`/webhooks/razorpay`) or found with *Check payment*, extends the licence and creates a GST invoice numbered per financial year (`TVX/26-27/00001`): CGST + SGST in the seller's state, IGST elsewhere, no GST on exports with an LUT. Cancel stops renewal; the paid period runs out. Off until the Razorpay keys and the seller's details (console, Billing) are set. Or PayU (`app/payu.py`): the owner pays the first period on PayU's page and approves a standing instruction; our scheduler sends PayU's pre-debit notice three days before each renewal and then charges it (outside UPI AutoPay's busy hours, three tries a day apart), and every payment counts only once PayU's own `verify_payment` confirms it. Cancel revokes the mandate. |
| Connections and investigations | `app/relations.py`, `app/investigate.py`, `connections.html`, `investigation.html` | **Connections** (`/app/connections`): at each scan, fixed rules join the risky people (forwarding, hidden inbox rules, unverified apps, Microsoft alerts) and the admins into a small map and name the links worth acting on: one outside domain collecting mail from several mailboxes, the forward-and-hide takeover pattern, a flagged account that is also an admin, an unverified app approved by a flagged person, a Microsoft alert backed up by the scan, admins with no MFA. Drawn as server-side SVG; only those people are kept (in the scan's meta). **Investigate** (owner only, read-only, no new permissions): reads one person's last 14 days of sign-ins (needs Entra ID P1), 30 days of audit-log security changes, MFA methods, inbox rules, approved apps and roles, numbers each fact (E1, E2, …), and fixed rules give the signals and the verdict (likely compromised / suspicious / no signs) plus explained steps: why (evidence), what changes, what might break, how to undo. Tenvaultix changes nothing. The optional AI write-up gets the masked facts only; every line must cite evidence ids, and lines that don't are dropped and counted. Kept 90 days, 50 per company, each run in the activity log. 30 investigations and 20 AI explanations a day per company. |
| Email threat alerts | `app/email_threats.py`, `_threats_list.html`, `threats.html` | Microsoft's phishing, spam and hacked-account alerts for the last 30 days (Graph `/security/alerts_v2`, Defender for Office 365 source, read-only `SecurityAlert.Read.All`), explained in plain words with what to do: a red warning on the dashboard for an open urgent one (an account blocked for sending spam, a dangerous link clicked), a panel, the full list at `/app/threats`, and check EML-006 in the report. Read at every scan and every 30 minutes by the scheduler for active licences. Which alerts exist depends on the customer's licence. |
| Server checks (optional) | `app/servers.py`, `servers.html` | **Servers** (`/app/servers`): an owner turns server checks on, and the customer's Global Administrator approves a *second* app, **Tenvaultix Server Checks**, which holds only two read-only Microsoft Defender permissions (`Machine.Read.All`, `Vulnerability.Read.All` on WindowsDefenderATP). Companies that never turn it on never see them. We read Microsoft Defender's copy of each server about once a day (scheduler and `scan-due`) and never sign in to a server or install anything. VMware, Hyper-V, physical, Azure or hosted makes no difference, as long as Defender (Defender for Business, Defender for Endpoint, or Defender for Servers, which Azure Arc can deploy) is on it. Fixed rules give the findings, most serious first: security holes with public attack tools, Windows Server out of support or ending within a year (2016: 12 Jan 2027), Exchange other than Exchange Server SE, antivirus off or passive, old virus definitions, servers that stopped reporting, and servers Defender has only seen on the network. Owners can say another antivirus (e.g. Sophos) protects a server; it's then shown as "you told us". *What we couldn't check* lists the blind spots (virtualization host, backups, other antivirus). Kept per server: name, version, cloud or not, protection status, counts of serious holes and the updates that fix them, Exchange version; no IP addresses, users or raw vulnerability list. Turning it off deletes all of it. Sample at `/demo/servers`. Needs `TVX_SERVERS_CLIENT_ID` (setup page, step 3). |
| Sample tenant | `app/demo.py` | "Acme Diagnostics", a made-up company that runs through the real checks for the public sample report. |

### The checks

| Area | Checks |
|---|---|
| Sign-in & MFA | MFA enforcement (security defaults or Conditional Access) · staff without MFA · old sign-in methods blocked |
| Admin & apps | Admins without MFA · number of Global Administrators · staff approving outside apps (consent phishing) · who can register apps |
| Accounts & guests | Inactive accounts · who can invite guests · old guest accounts |
| Email security | SPF · DMARC · DKIM · inbox rules forwarding email outside the company |
| Sharing | "Anyone" links in SharePoint/OneDrive |
| Licenses & cost | Unassigned paid licenses · licenses on blocked accounts · licenses on inactive people (all with $/month) |
| Devices | Intune device compliance |
| Overview | Microsoft Secure Score (shown, not scored) |

Business Basic/Standard tenants don't have Entra ID P1, so the app falls back automatically: MFA status
from each person's registered sign-in methods, and activity from Microsoft 365 usage reports. Conditional
Access, guest sign-ins and Intune show as "not checked: needs Business Premium", which doubles as an
upgrade conversation.

## Try it locally (no Microsoft setup needed)

```bash
cd m365-health
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
TVX_SESSION_SECRET=dev uvicorn app.main:app --reload
```

Open http://localhost:8000. The home page, free domain check, sample report (`/demo`), pricing and privacy
pages all work. Sign-in shows a "not set up yet" page until you complete the steps below.

On **Windows** (PowerShell), from the `m365-health` folder:

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
$env:TVX_SESSION_SECRET="dev"
.venv\Scripts\python -m uvicorn app.main:app
```

On an **Android tablet** with Termux, `bash scripts/termux-host.sh` runs the app **and shares it on the internet**
through a Cloudflare Quick Tunnel (a temporary `https://….trycloudflare.com` link, no Cloudflare account needed).
Add email addresses to let only those people in: `bash scripts/termux-host.sh you@company.com`. Install the
packages first (the first install compiles two packages and can take 10–30 minutes):

```bash
pkg install -y git python rust binutils python-cryptography
export ANDROID_API_LEVEL=$(getprop ro.build.version.sdk)
pip install fastapi uvicorn jinja2 itsdangerous python-multipart msal requests dnspython pyyaml
export TVX_SESSION_SECRET=dev
python -m uvicorn app.main:app
```

Run the tests (81, all offline; Microsoft Graph, sign-in and DNS are faked):

```bash
python -m pytest -q
```

## Connect it to Microsoft (one-time, about 20 minutes)

1. **Register the app** in the Tenvaultix tenant: Microsoft Entra admin center > App registrations > New
   registration.
   - Name: `Tenvaultix 365 Health Check`
   - Supported account types: **Accounts in any organizational directory (multitenant)**
   - Redirect URIs (Web): `https://<your-domain>/auth/callback` and `https://<your-domain>/connect/callback`
2. **Credentials:** Certificates & secrets > upload a certificate (recommended for production) or create a
   client secret.
3. **API permissions:** delegated `User.Read`, plus these Microsoft Graph **application** permissions (all
   read-only). They're also listed, with the reasons customers see, in `app/config.py`.

   `Directory.Read.All`, `AuditLog.Read.All`, `UserAuthenticationMethod.Read.All`, `Policy.Read.All`,
   `RoleManagement.Read.Directory`, `Reports.Read.All`, `SecurityEvents.Read.All`, `MailboxSettings.Read`,
   `SharePointTenantSettings.Read.All`, `DeviceManagementManagedDevices.Read.All`
4. **Publisher verification** (Branding & properties): link your Microsoft partner (Partner Center) account
   so customers' consent screen shows a verified badge instead of "Unverified". Do this before selling.
5. **Configure** the environment variables in `.env.example` (`TVX_CLIENT_ID`, the certificate or secret,
   `TVX_BASE_URL`, `TVX_SESSION_SECRET`, and `TVX_CONTACT_EMAIL` / `TVX_BOOKING_URL` for the "fix it for me"
   buttons). `/setup` on a running server shows the exact redirect URIs to register.

Test it on the Tenvaultix tenant first, then on a friendly client.

### How connecting works

1. The customer signs in with their work account (`/login`, MSAL auth-code flow with PKCE).
2. `/connect/start` sends them to Microsoft's admin-consent screen for *their* tenant, with a one-time `state`.
3. On `/connect/callback` the app checks the `state`, checks that the tenant matches the signed-in user, then
   uses its new app-only access to confirm that the user really is a Global Administrator or Privileged Role
   Administrator. Only then is the tenant created, with that person as owner. A forged callback from a
   non-admin is refused.
4. The first scan runs in the background; the dashboard refreshes until it's done.

The owner can add colleagues by email (they sign in with Microsoft and see the reports) and can disconnect,
which deletes all of that tenant's data immediately.

## Deploy to Render (free, the current dev site)

Render runs the app straight from the `Dockerfile`, no other files needed:

1. **render.com** → sign in with GitHub → **New → Web Service** → pick this repository.
2. Render detects the Dockerfile. Choose instance type **Free** and create the service.
3. **Environment**: add `TVX_BASE_URL` = `https://tenvaultix-365-health-1.onrender.com` and `TVX_SESSION_SECRET` (tap **Generate**). Add the Microsoft
   values (`TVX_CLIENT_ID`, then `TVX_CLIENT_SECRET` or the certificate pair) once the app is registered
   ([guide](docs/AZURE_APP_REGISTRATION.md), step 6).
   Optionally add `TVX_OPS_EMAILS` (your work email) and `TVX_OPS_TENANT_ID` (the Directory (tenant) ID
   on the app registration's Overview page) to open the Tenvaultix console at `/admin`.
   Optionally add `ANTHROPIC_API_KEY` (from the Claude Console, platform.claude.com, with billing set up) to offer the
   AI assistant; set `TVX_AI=off` to hide it again without removing the key.
   For online payments add `TVX_RAZORPAY_KEY_ID`, `TVX_RAZORPAY_KEY_SECRET` (Razorpay Dashboard, Account & Settings,
   API keys; start with the `rzp_test_` test keys) and `TVX_RAZORPAY_WEBHOOK_SECRET` (the secret you choose when adding
   the webhook `https://YOUR-SITE/webhooks/razorpay` with the subscription events), then fill in console, Billing.
   To use PayU instead, add `TVX_PAYU_KEY` and `TVX_PAYU_SALT` (PayU Dashboard, Developer, API Details: the merchant
   key and salt) and ask PayU to switch on Subscriptions for the account. Test keys use PayU's test system; set
   `TVX_PAYU_ENV=live` with the live key and salt for real payments. The webhook `https://YOUR-SITE/webhooks/payu` is
   optional. PayU renewals are charged by the scheduler, so keep `TVX_SCHEDULER=on` (or run `scan-due` hourly).
   Invoices must be kept: take real payments only with PostgreSQL (`TVX_DATABASE_URL`) or a permanent disk.
4. With **Auto-Deploy** on, every push to `main` redeploys.

Free instances sleep after 15 minutes without visitors (the next visit takes about a minute) and their disk is
temporary, so connected tenants and reports are lost on restart: fine for demos, not for customers (see
"Before real customers" below). A paid instance stays awake.

## Deploy to Cloudflare (needs Workers Paid)

The app runs on **Cloudflare Containers**: a small Worker (`src/worker.ts`) receives every request and
forwards it to one container built from `Dockerfile`. `wrangler.jsonc` holds the configuration. Containers
need the **Workers Paid** plan ($5/month).

**Easiest: Cloudflare builds from GitHub (no tokens).** Cloudflare dashboard > **Workers & Pages > Create
application > Import a repository**, authorize Cloudflare's GitHub app, pick this repository and keep the
default deploy command (`npx wrangler deploy`). Every push to `main` then builds the container on Cloudflare
and deploys it. GitHub Actions (`.github/workflows/deploy.yml`) still runs the tests on every push.

**Alternative: deploy from GitHub Actions.** Create a Cloudflare API token (template **Edit Cloudflare
Workers**, plus **Account > Containers > Edit**) and add it with your Account ID as the repository secrets
`CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID`. The workflow's deploy job only runs when that secret
exists, so don't use both options at once.

The site is then at `https://tenvaultix-365-health.<your-subdomain>.workers.dev`. To deploy by hand instead:
`npm ci && npx wrangler deploy` (needs Docker running).

**If the build fails with `A request to the Cloudflare API (/accounts/…/containers/me) failed`** (and the site
says *"There is no container application assigned to this Durable Object namespace"*), Cloudflare refused to set
up the container. Check two things: the account is on **Workers Paid** (Containers aren't available on the Free
plan), and the build's API token has **Account > Containers > Edit** (**My Profile > API Tokens**, edit the token
the Worker's **Settings > Build** uses). Then select **Retry build**.

Settings: public values go in `vars` in `wrangler.jsonc` (`TVX_BASE_URL`, `TVX_CONTACT_EMAIL`,
`TVX_BOOKING_URL`); secrets go in with `npx wrangler secret put` or the dashboard (`TVX_SESSION_SECRET`, `TVX_CLIENT_ID`, and
`TVX_CLIENT_SECRET` or `TVX_CERT_THUMBPRINT` + `TVX_CERT_PRIVATE_KEY` once the Microsoft app is registered). The Worker passes them to the container.

**Before real customers:** the container's disk is temporary. It's reset when the container sleeps after 30
idle minutes or is redeployed, which is fine for a demo but would lose connected tenants and reports. Move the
database to PostgreSQL (set `TVX_DATABASE_URL`, for example to Azure Database for PostgreSQL) and set a fixed
`TVX_SESSION_SECRET` before going live. Scheduled scans (`python -m app.cli scan-due`) also need a trigger,
for example a Cron Trigger on the Worker.

## Deploy to your own server (Azure VM or Hyper-V)

The production setup: one Ubuntu server running Docker, with HTTPS from Caddy (or a Cloudflare Tunnel for an
office server behind a router), automatic scans inside the app (`TVX_SCHEDULER=on`) and nightly database
backups. Everything is in [`deploy/`](deploy/) and the step-by-step guide is
[docs/DEPLOY_SERVER.md](docs/DEPLOY_SERVER.md):

```bash
curl -fsSL https://raw.githubusercontent.com/rajendrakumarc70-hub/tenvaultix-365-health/main/deploy/install.sh -o install.sh
bash install.sh                                  # Docker, the app in /opt/tenvaultix, deploy/.env, nightly backup
sudo nano /opt/tenvaultix/deploy/.env            # domain, Microsoft app values, console access
sudo bash /opt/tenvaultix/deploy/update.sh       # build and start; run again to update
```

**Database:** the server kit runs PostgreSQL in a container next to the app (`COMPOSE_PROFILES=caddy,db`).
For more customers, or to let Microsoft handle backups and patching, use **Azure Database for PostgreSQL**:
set `TVX_DATABASE_URL=postgresql://USER:PASSWORD@SERVER.postgres.database.azure.com:5432/tenvaultix?sslmode=require`
and remove `db` from `COMPOSE_PROFILES`. Without `TVX_DATABASE_URL` the app keeps a single SQLite file, which
is fine for development and a handful of customers. To move existing data from SQLite into PostgreSQL, set
`TVX_DATABASE_URL` and run `python -m app.cli restore <the SQLite file> --yes`.

**Many customers:** the scheduler scans `TVX_SCAN_WORKERS` companies at once (default 4), waits 6 hours before
retrying a company whose scan failed, and deletes reports older than `TVX_KEEP_REPORTS_DAYS` (default 400; each
company's latest is always kept). `WEB_CONCURRENCY` sets the number of app processes (2 in the server kit). With
PostgreSQL, several app servers can share one database: sign-ins and the scheduler's lease live in the database.
Tested with 2,000 companies and 30,000 reports: every page's database work takes under 40 ms.

**Azure App Service / Container Apps:** possible with PostgreSQL (`TVX_DATABASE_URL`), since nothing needs the
local disk any more. The server kit (Azure VM) is still the documented route.

**Scheduled scans:** `TVX_SCHEDULER=on` runs them inside the web app (the server setup turns it on). Without
it, run `python -m app.cli scan-due` every hour from cron. Either way, each company is scanned when its plan's
interval has passed (weekly on the trial and Essentials, daily on Business and Partner, as set on the console's
Pricing page); ended or suspended licences are skipped.

**Database backup:** `python -m app.cli backup <file>` makes a safe copy while the app runs, as a SQLite
file from either database (`deploy/backup.sh` uses it). With Azure Database for PostgreSQL, Azure's own
automatic backups are the main safety net. Plans and licences are changed in the console (`/admin`); from the command line:

```bash
python -m app.cli list
python -m app.cli set-plan <tenant-id> business
```

## Adding a check

1. Add an entry to `app/checks/catalog.yaml` (title, category, severity, why, fix steps, Microsoft link).
2. Add a function with the same id in `app/checks/rules.py`, decorated with `@rule("ID", "<sections it needs>")`.
3. If it needs new data, add a section to `app/collector.py`, and to `tests/fakes.py` and `app/demo.py`.
4. If it needs a new Graph permission, add it to `GRAPH_PERMISSIONS` in `app/config.py` and the app
   registration. Existing customers must re-approve before that check can run; until then it shows as
   "not checked: permission missing".

`tests/test_checks.py` fails if a catalog entry has no rule or the other way round.

## Security notes

- Scanning uses read-only Graph application permissions and can't change anything in a customer tenant.
- One-click fixes are separate and optional: delegated permissions requested only when an admin uses a fix
  (never listed in the app registration, which every connecting customer approves in full), used for that one
  change with the admin's own rights, from a throwaway token cache and without `offline_access`. Every change is
  recorded and can be undone, and the result page shows how to remove the approval. Fixes that could lock people
  out (MFA policies, removing admins) are deliberately not offered.
- No customer passwords are ever seen. Our own credential is a certificate or secret in our tenant, so
  protect it (Key Vault, rotation). Anyone holding it can read every connected tenant.
- Only findings are stored (including names and emails of the accounts a finding is about); raw directory
  data is discarded after each scan.
- Azure spend uses an app-only token for Azure Resource Manager and only works where the customer has assigned
  the read-only **Cost Management Reader** role; it can't see or change resources.
- Error records keep Microsoft's message for the team; public pages (`/setup`) show only codes and advice, and
  never anything from a customer tenant. A crash shows a friendly page and never the stack trace.
- The console logs every team sign-in, change, export and restore, plus attempts by people who aren't on the
  team (console → Security). An **emergency stop** there (or `TVX_EMERGENCY_STOP=on`) pauses all use of
  Microsoft access. Plan for incidents: [docs/INCIDENT_RESPONSE.md](docs/INCIDENT_RESPONSE.md); how to report a
  vulnerability: [SECURITY.md](SECURITY.md).
- HTTPS sites send HSTS, so browsers refuse plain HTTP for a year.
- Sessions are signed cookies (`SameSite=Lax`, `Secure` on HTTPS) tied to a session row in the database: 8 hours,
  ended on the server by Sign out (a form, not a link), "Sign out on every device" or `app.cli
  sign-out-everyone`. The console asks for a fresh sign-in every hour. Every form has a CSRF token, responses carry
  a strict Content-Security-Policy, requests over 5 MB are refused, and the free domain check is rate-limited per
  visitor address (`X-Forwarded-For` is trusted only from a proxy on a private network, read from the right;
  `TVX_CLIENT_IP_HEADER` names a header the proxy always sets, such as Cloudflare's `CF-Connecting-IP`).
- The Microsoft client sends its token only to `graph.microsoft.com` and `management.azure.com`.
- The AI assistant is opt-in per company (owner only). It receives the findings of one report with people's names,
  emails and the company's domains swapped for labels, never raw directory data or Microsoft tokens. Tenant text is
  treated as data, not instructions, and the model has no tools, so a booby-trapped rule name can't make it act.
- Have the privacy page (`app/templates/privacy.html`) reviewed for DPDP (India), GDPR (UK/EU) and the
  other markets you sell in before launch.

## Not built yet

- Server checks: reading other antivirus products through their own read-only API keys (Sophos, ESET...), Azure Arc
  patch results through Azure Resource Graph, and linking servers to admin accounts in Connections (needs Defender's
  logged-on users, one more permission)

- Changing plan in the middle of a subscription (today: cancel, then subscribe again) and emailing invoices (Razorpay emails its own receipts)
- Instant email alerts for new critical findings, and emailing the weekly AI briefing
- Partner view: all customer tenants on one screen, with the partner's logo on reports
- Optional "fix it for me" with a separate, write-enabled app that customers opt into (for investigations: the owner approves each step, every step logged with its undo)
- Automatically giving access to any Global Administrator of a connected tenant (today the owner adds people)
- Microsoft Marketplace listing (transactable SaaS offer; Microsoft takes 3%)
