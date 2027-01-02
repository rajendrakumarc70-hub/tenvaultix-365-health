"""Settings, read from environment variables. See .env.example for the full list."""
from __future__ import annotations

import logging
import os
import secrets
from dataclasses import dataclass
from pathlib import Path

log = logging.getLogger(__name__)

BASE_DIR = Path(__file__).resolve().parent.parent

GRAPH_SCOPE = "https://graph.microsoft.com/.default"
LOGIN_HOST = "https://login.microsoftonline.com"

# Read-only Microsoft Graph application permissions the app registration must request.
# Shown to customers on the Connect page, so each one has a plain-English reason.
GRAPH_PERMISSIONS = [
    ("Directory.Read.All", "Read users, admin roles, licenses, company domains, and which apps have access to company data."),
    ("AuditLog.Read.All", "See when each person last signed in and who has set up MFA (Business Premium tenants)."),
    ("UserAuthenticationMethod.Read.All", "See which sign-in methods (Authenticator app, phone, passkey) each person has registered."),
    ("Policy.Read.All", "Read security defaults, Conditional Access, app-consent, guest-access and guest-invite settings."),
    ("RoleManagement.Read.Directory", "Read who holds admin roles."),
    ("Reports.Read.All", "Read Microsoft 365 usage reports to find unused licenses."),
    ("SecurityEvents.Read.All", "Read your Microsoft Secure Score and Microsoft's recommended actions."),
    ("MailboxSettings.Read", "Read inbox rules to spot email being forwarded outside the company or hidden by a hacker. Never reads email content."),
    ("SharePointTenantSettings.Read.All", "Read SharePoint and OneDrive sharing and sign-in settings."),
    ("DeviceManagementManagedDevices.Read.All", "Read whether Intune-managed devices meet your security rules, are encrypted and still check in."),
    ("SecurityAlert.Read.All", "Read Microsoft's email security alerts: phishing reported by staff, dangerous links clicked, accounts blocked for sending spam. Never reads email content."),
]

# Plans, prices and the trial length live in the database and are edited in the console (see licensing.py).


def _env(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


@dataclass(frozen=True)
class Settings:
    client_id: str
    client_secret: str
    cert_path: str
    cert_thumbprint: str
    base_url: str
    session_secret: str
    database_path: Path
    https_only: bool
    contact_email: str
    booking_url: str
    cert_private_key: str = ""  # PEM text, for hosts that pass secrets as variables (Cloudflare, Render)
    base_url_source: str = "TVX_BASE_URL"  # where base_url came from, shown on /setup
    session_secret_from_env: bool = True  # False when a temporary random key is in use
    version: str = ""  # commit the host deployed, if it tells us (Render does)
    ops_emails: tuple[str, ...] = ()  # Tenvaultix team members who may open /ops (TVX_OPS_EMAILS, comma-separated)
    scheduler: bool = False  # TVX_SCHEDULER=on: run due scans automatically inside the web app
    emergency_stop: bool = False  # TVX_EMERGENCY_STOP=on: stop all use of Microsoft access (see safety.py)
    ops_tenant_id: str = ""  # the Tenvaultix tenant those people sign in from (TVX_OPS_TENANT_ID); both are required
    ops_object_ids: tuple[str, ...] = ()  # TVX_OPS_OBJECT_IDS: if set, the console checks these account IDs, not emails
    database_url: str = ""  # TVX_DATABASE_URL=postgresql://...: PostgreSQL instead of the SQLite file
    client_ip_header: str = ""  # TVX_CLIENT_IP_HEADER, e.g. CF-Connecting-IP: only behind a proxy that always sets it
    scan_workers: int = 4  # TVX_SCAN_WORKERS: how many companies the scheduler scans at the same time
    keep_reports_days: int = 400  # TVX_KEEP_REPORTS_DAYS: delete older reports (each company's latest is kept); 0 = keep
    ai_available: bool = False  # ANTHROPIC_API_KEY is set (and TVX_AI isn't "off"): the AI assistant can be offered
    razorpay_key_id: str = ""  # TVX_RAZORPAY_KEY_ID: online payments (Razorpay Dashboard > Account & Settings > API keys)
    razorpay_key_secret: str = ""  # TVX_RAZORPAY_KEY_SECRET
    razorpay_webhook_secret: str = ""  # TVX_RAZORPAY_WEBHOOK_SECRET: the secret typed when adding the webhook
    payu_key: str = ""  # TVX_PAYU_KEY: PayU merchant key (PayU Dashboard > Developers > API keys), for PayU payments
    payu_salt: str = ""  # TVX_PAYU_SALT: the merchant salt that goes with it (use the version 2 salt)
    payu_live: bool = False  # TVX_PAYU_ENV=live: real money; anything else uses PayU's test system
    payment_provider: str = ""  # TVX_PAYMENT_PROVIDER: razorpay or payu, when both are set up
    servers_client_id: str = ""  # TVX_SERVERS_CLIENT_ID: the separate "Tenvaultix Server Checks" app (optional)
    servers_client_secret: str = ""  # TVX_SERVERS_CLIENT_SECRET; leave empty to use the main certificate instead

    @property
    def has_certificate(self) -> bool:
        return bool((self.cert_private_key or self.cert_path) and self.cert_thumbprint)

    @property
    def microsoft_configured(self) -> bool:
        has_credential = bool(self.client_secret or self.has_certificate)
        return bool(self.client_id and self.base_url and has_credential)

    def client_credential(self):
        """Certificate (preferred in production) or client secret, in the form MSAL expects."""
        if self.has_certificate:
            key = self.cert_private_key or Path(self.cert_path).read_text()
            return {"private_key": key, "thumbprint": self.cert_thumbprint.replace(":", "").upper()}
        return self.client_secret

    @property
    def payu_configured(self) -> bool:
        return bool(self.payu_key and self.payu_salt and self.base_url)

    @property
    def payments_by(self) -> str | None:
        """Which payment company new subscriptions go to: "razorpay", "payu" or None. Subscriptions made earlier
        keep working with the company they were made with, as long as its keys stay set."""
        razorpay = bool(self.razorpay_key_id and self.razorpay_key_secret)
        if self.payment_provider == "payu" and self.payu_configured:
            return "payu"
        if self.payment_provider == "razorpay" and razorpay:
            return "razorpay"
        return "razorpay" if razorpay else "payu" if self.payu_configured else None

    @property
    def servers_configured(self) -> bool:
        """Server checks can be offered: the second app is registered and we can sign in as it."""
        return bool(self.servers_client_id and self.base_url and (self.servers_client_secret or self.has_certificate))

    def servers_credential(self):
        """The server-checks app's own secret, or the same certificate as the main app (upload it to both)."""
        return self.servers_client_secret or (self.client_credential() if self.has_certificate else "")

    def url(self, path: str) -> str:
        return self.base_url.rstrip("/") + path

    @property
    def database(self) -> str | Path:
        """Where the data lives: the PostgreSQL URL when one is set, else the SQLite file."""
        return self.database_url or self.database_path

    @property
    def console_configured(self) -> bool:
        return bool(self.ops_tenant_id and (self.ops_emails or self.ops_object_ids))


def _number(name: str, default: int, low: int, high: int) -> int:
    value = _env(name)
    if not value:
        return default
    try:
        return max(low, min(high, int(value)))
    except ValueError:
        log.warning("%s should be a whole number; using %s", name, default)
        return default


def load_settings() -> Settings:
    session_secret = _env("TVX_SESSION_SECRET")
    session_secret_from_env = bool(session_secret)
    if not session_secret:
        if _env("TVX_ENV") == "production":
            raise RuntimeError("TVX_SESSION_SECRET must be set in production.")
        log.warning("TVX_SESSION_SECRET not set; using a random key. Sign-ins won't survive a restart.")
        session_secret = secrets.token_urlsafe(32)
    # The public address: set explicitly, or the address Render gives the service, or local development.
    base_url, base_url_source = _env("TVX_BASE_URL").rstrip("/"), "TVX_BASE_URL"
    if not base_url and _env("RENDER_EXTERNAL_URL"):
        base_url, base_url_source = _env("RENDER_EXTERNAL_URL").rstrip("/"), "Render"
    if not base_url:
        base_url, base_url_source = "http://localhost:8000", "default"
    return Settings(
        client_id=_env("TVX_CLIENT_ID"),
        client_secret=_env("TVX_CLIENT_SECRET"),
        cert_path=_env("TVX_CERT_PATH"),
        cert_thumbprint=_env("TVX_CERT_THUMBPRINT"),
        base_url=base_url,
        session_secret=session_secret,
        database_path=Path(_env("TVX_DB_PATH", str(BASE_DIR / "data" / "health.db"))),
        https_only=base_url.startswith("https://"),
        contact_email=_env("TVX_CONTACT_EMAIL"),
        booking_url=_env("TVX_BOOKING_URL"),
        cert_private_key=_env("TVX_CERT_PRIVATE_KEY").replace("\\n", "\n"),
        base_url_source=base_url_source,
        session_secret_from_env=session_secret_from_env,
        version=(_env("TVX_VERSION") or _env("RENDER_GIT_COMMIT"))[:7],
        ops_emails=tuple(e.strip(" '\"").lower() for e in _env("TVX_OPS_EMAILS").replace(";", ",").split(",")
                         if e.strip(" '\"")),
        ops_tenant_id=_env("TVX_OPS_TENANT_ID").strip(" '\"").lower(),
        ops_object_ids=tuple(i.strip(" '\"").lower() for i in _env("TVX_OPS_OBJECT_IDS").replace(";", ",").split(",")
                             if i.strip(" '\"")),
        scheduler=_env("TVX_SCHEDULER").lower() in ("on", "1", "true", "yes"),
        emergency_stop=_env("TVX_EMERGENCY_STOP").lower() in ("on", "1", "true", "yes"),
        database_url=_env("TVX_DATABASE_URL") or _env("DATABASE_URL"),
        # Render serves sites through Cloudflare, which sets this header to the visitor's own address.
        client_ip_header=_env("TVX_CLIENT_IP_HEADER") or ("CF-Connecting-IP" if _env("RENDER") else ""),
        scan_workers=_number("TVX_SCAN_WORKERS", 4, 1, 32),
        keep_reports_days=_number("TVX_KEEP_REPORTS_DAYS", 400, 0, 100_000),
        ai_available=bool(_env("ANTHROPIC_API_KEY")) and _env("TVX_AI").lower() not in ("off", "0", "false", "no"),
        razorpay_key_id=_env("TVX_RAZORPAY_KEY_ID").strip(),
        razorpay_key_secret=_env("TVX_RAZORPAY_KEY_SECRET").strip(),
        razorpay_webhook_secret=_env("TVX_RAZORPAY_WEBHOOK_SECRET").strip(),
        servers_client_id=_env("TVX_SERVERS_CLIENT_ID"),
        servers_client_secret=_env("TVX_SERVERS_CLIENT_SECRET"),
    )
