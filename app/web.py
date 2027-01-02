"""Web app: public pages, Microsoft sign-in, connecting a tenant, dashboard and reports.

create_app() takes its dependencies as arguments so tests can pass fakes; app/main.py builds the real one.
"""
from __future__ import annotations

import ipaddress
import logging
import re
import secrets
import threading
import time
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from datetime import datetime, timedelta
from pathlib import Path
from typing import Callable

from fastapi import BackgroundTasks, FastAPI, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.concurrency import run_in_threadpool
from starlette.middleware.sessions import SessionMiddleware
from starlette.responses import PlainTextResponse

from markupsafe import Markup, escape

from . import (ai, azure_costs, blueprint, demo, email_threats, fixes, investigate, licensing, payments, problems,
               relations, safety, scheduler, servers)
from . import billing, payu as payu_api
from .billing import add_billing
from .auth import LoginError, MicrosoftAuth, consent_error_message, is_consent_admin
from .checks import catalog, results_for_domain, run_checks
from .collector import collect
from .config import GRAPH_PERMISSIONS, Settings, load_settings
from .db import Store, utcnow
from .dnscheck import Resolver, SystemResolver, check_domain, lookup_m365_tenant, normalize_domain
from .graph import AuthError, GraphClient, GraphError, app_token_provider, forget_tokens, token_roles
from .licenses import prices_reviewed
from .console import add_console
from .scanner import can_scan, run_scan, scan_interval
from .scoring import compare, sort_for_report, summarize

log = logging.getLogger(__name__)

APP_DIR = Path(__file__).parent
MANUAL_SCAN_GAP = timedelta(minutes=5)
MAX_MEMBERS = 25
EMAIL_RE = re.compile(r"^[^@\s]+@[a-z0-9.-]+\.[a-z]{2,}$", re.I)
HSTS = "max-age=31536000; includeSubDomains"  # browsers then refuse plain HTTP for this site for a year
SESSION_HOURS = 8  # a sign-in lasts this long; Sign out ends it on the server at once
MAX_BODY = 5 * 1024 * 1024  # biggest request accepted (a console backup is at most 2 MB)
SIGNED_IN_KEYS = ("user", "sid", "signed_in_at", "console_seen", "console_denied", "pending_tenant", "connect_tries",
                  "consent_state", "fix_pending", "fix_flow", "next")
SECURITY_HEADERS = {
    "Content-Security-Policy": ("default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
                                "frame-ancestors 'none'; base-uri 'none'; form-action 'self'"),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
}


class BodyLimit:
    """Refuse requests bigger than `limit` bytes before anything reads them, so nobody can fill memory or disk."""

    def __init__(self, app, limit: int):
        self.app, self.limit = app, limit

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        length = dict(scope.get("headers") or []).get(b"content-length", b"")
        if length.isdigit() and int(length) > self.limit:
            return await PlainTextResponse("Request too large.", status_code=413)(scope, receive, send)
        if length or scope.get("method") not in ("POST", "PUT", "PATCH"):
            return await self.app(scope, receive, send)  # the server checks the body matches its declared length
        body, more = bytearray(), True  # no Content-Length (chunked): read it here, up to the limit
        while more:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            body += message.get("body", b"")
            more = message.get("more_body", False)
            if len(body) > self.limit:
                return await PlainTextResponse("Request too large.", status_code=413)(scope, receive, send)
        replayed = False

        async def replay():
            nonlocal replayed
            if not replayed:
                replayed = True
                return {"type": "http.request", "body": bytes(body), "more_body": False}
            return await receive()

        return await self.app(scope, replay, send)


class RateLimiter:
    """Allow `limit` hits per `window` seconds per key (in memory; fine for a single instance)."""

    def __init__(self, limit: int, window: float):
        self.limit, self.window = limit, window
        self._hits: dict[str, deque] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        with self._lock:
            hits = self._hits[key]
            while hits and now - hits[0] > self.window:
                hits.popleft()
            if len(hits) >= self.limit:
                return False
            hits.append(now)
            return True


def _fmt_date(value: str | None) -> str:
    if not value:
        return ""
    return datetime.fromisoformat(value.replace("Z", "+00:00")).strftime("%d %b %Y, %H:%M UTC")


def _safe_next(value: str | None) -> str:
    return value if value and value.startswith("/") and not value.startswith("//") else "/app"


AI_LIST = re.compile(r"^([-•*]|\d+[.)])\s+")


def _ai_inline(text: str) -> str:
    """**bold** and `code` in already-escaped AI text."""
    text = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", text)
    return re.sub(r"`([^`]+)`", r"<code>\1</code>", text)


def _ai_text(text: str | None) -> Markup:
    """What the AI wrote, as safe HTML: everything is escaped first, then paragraphs, lists and bold are allowed."""
    html, items, tag = [], [], ""

    def close_list():
        nonlocal items, tag
        if items:
            html.append(f"<{tag}>" + "".join(f"<li>{i}</li>" for i in items) + f"</{tag}>")
        items, tag = [], ""

    for block in re.split(r"\n\s*\n", str(escape(text or "")).strip()):
        para = []
        for line in (l.strip() for l in block.split("\n")):
            if not line:
                continue
            line = re.sub(r"^#{1,6}\s+(.*)$", r"**\1**", line)
            marker = AI_LIST.match(line)
            if marker:
                if para:
                    html.append("<p>" + "<br>".join(para) + "</p>")
                    para = []
                kind = "ol" if marker[1][0].isdigit() else "ul"
                if tag and tag != kind:
                    close_list()
                tag = kind
                items.append(_ai_inline(line[marker.end():]))
            else:
                close_list()
                para.append(_ai_inline(line))
        close_list()
        if para:
            html.append("<p>" + "<br>".join(para) + "</p>")
    return Markup("".join(html))


def create_app(settings: Settings | None = None, store: Store | None = None,
               graph_factory: Callable[[str], GraphClient] | None = None, resolver: Resolver | None = None,
               auth: MicrosoftAuth | None = None, tenant_lookup=lookup_m365_tenant,
               sleep: Callable[[float], None] = time.sleep,
               delegated_graph: Callable[[str], GraphClient] | None = None,
               credential_check: Callable[[str], None] | None = None,
               arm_factory: Callable[[str], GraphClient] | None = None,
               app_roles: Callable[[str], list[str]] | None = None,
               assistant: "ai.Assistant | None" = None,
               razorpay: "payments.Razorpay | None" = None, payu: "payu_api.PayU | None" = None,
               defender_factory: Callable[[str], GraphClient] | None = None) -> FastAPI:
    settings = settings or load_settings()
    store = store or Store(settings.database)
    resolver = resolver or SystemResolver()
    if razorpay is None and settings.razorpay_key_id and settings.razorpay_key_secret:
        razorpay = payments.Razorpay(settings.razorpay_key_id, settings.razorpay_key_secret)
    if payu is None and settings.payu_configured:
        payu = payu_api.PayU(settings.payu_key, settings.payu_salt, live=settings.payu_live)
    auth = auth or MicrosoftAuth(settings)
    if graph_factory is None:
        def graph_factory(tenant_id: str) -> GraphClient:
            return GraphClient(app_token_provider(settings, tenant_id))
    if delegated_graph is None:
        def delegated_graph(access_token: str) -> GraphClient:  # one-click fixes: the admin's own token
            return GraphClient(lambda: access_token, max_retries=1)

    if arm_factory is None:
        def arm_factory(tenant_id: str) -> GraphClient:  # Azure Resource Manager, for cost data
            return GraphClient(app_token_provider(settings, tenant_id, azure_costs.ARM_SCOPE),
                               root=azure_costs.ARM_ROOT, max_retries=1, timeout=20,
                               sleep=lambda seconds: time.sleep(min(seconds, 5)))  # someone is waiting on the page
    if app_roles is None:
        def app_roles(tenant_id: str) -> list[str]:  # what Microsoft actually granted the app in that tenant
            forget_tokens(tenant_id)
            return token_roles(app_token_provider(settings, tenant_id)())
    if credential_check is None:
        def credential_check(tenant_id: str) -> None:  # raises if Microsoft won't issue the app a token
            app_token_provider(settings, tenant_id)()

    def collect_tenant(tenant_id: str) -> dict:
        return collect(graph_factory(tenant_id), resolver, tenant_id)

    if defender_factory is None:
        def defender_factory(tenant_id: str) -> GraphClient:  # Microsoft Defender, as the server-checks app
            return servers.client_for(settings, tenant_id)

    def refresh_servers(tenant_id: str) -> str:
        return servers.refresh(store, tenant_id, defender_factory)

    def renew_payu() -> int:  # PayU renewals: the notice before each charge, then the charge
        return billing.payu_renew(store, record, payu)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        if settings.scheduler:
            scheduler.start(store, collect_tenant, paused=lambda: stopped() is not None,
                            workers=settings.scan_workers, keep_reports=settings.keep_reports_days,
                            alerts=lambda tid: email_threats.fetch(graph_factory(tid)),
                            servers=refresh_servers if settings.servers_configured else None,
                            payments=renew_payu if payu is not None else None)
        yield

    app = FastAPI(title="Tenvaultix 365 Health Check", docs_url=None, redoc_url=None, openapi_url=None,
                  lifespan=lifespan)

    @app.middleware("http")
    async def live_sessions_only(request: Request, call_next):
        """A sign-in counts only while its session row exists, so Sign out (or "sign out everywhere") also stops a
        copied cookie. Runs inside SessionMiddleware, which is added after it."""
        session = request.scope.get("session")
        if session and session.get("user") and not request.url.path.startswith("/static/"):
            user = session["user"]
            live = await run_in_threadpool(store.check_session, session.get("sid"))
            if not live or live["user_oid"] != user.get("oid") or live["tenant_id"] != user.get("tid"):
                for key in SIGNED_IN_KEYS:
                    session.pop(key, None)
        return await call_next(request)

    app.add_middleware(SessionMiddleware, secret_key=settings.session_secret, session_cookie="tvx_session",
                       max_age=8 * 3600, same_site="lax", https_only=settings.https_only)
    app.mount("/static", StaticFiles(directory=APP_DIR / "static"), name="static")
    templates = Jinja2Templates(directory=APP_DIR / "templates")
    templates.env.filters["date"] = _fmt_date
    templates.env.filters["money"] = lambda v: f"${v:,.0f}" if v else "$0"
    templates.env.filters["cost"] = azure_costs.fmt_money
    templates.env.filters["price"] = licensing.price_text
    templates.env.filters["day"] = lambda d: d.strftime("%d %b %Y") if d else ""
    templates.env.filters["upn"] = lambda person: relations.split_person(person)[1]
    templates.env.filters["isoday"] = lambda s: datetime.fromisoformat(str(s)[:10]).strftime("%d %b %Y") if s else ""
    templates.env.filters["compact"] = azure_costs.compact
    templates.env.tests["onmicrosoft"] = lambda d: str(d).endswith(".onmicrosoft.com")
    templates.env.filters["ai_text"] = _ai_text
    if assistant is None and settings.ai_available:
        assistant = ai.Assistant()
    domain_limiter = RateLimiter(20, 3600)
    sign_in_problem_limiter = RateLimiter(20, 3600)  # the sign-in return address is public; don't let it flood the log
    app.state.store = store

    def add_security_headers(response) -> None:
        for name, value in SECURITY_HEADERS.items():
            response.headers.setdefault(name, value)
        if settings.https_only:
            response.headers.setdefault("Strict-Transport-Security", HSTS)

    def stopped() -> dict | None:
        return safety.stop_state(settings, store)

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        add_security_headers(response)
        if request.url.path.startswith(("/app", "/admin", "/setup", "/logout")):
            response.headers["Cache-Control"] = "no-store"
        return response

    app.add_middleware(BodyLimit, limit=MAX_BODY)  # outermost: before anything reads the body

    def client_ip(request: Request) -> str:
        """The visitor's address. Uvicorn takes it from X-Forwarded-For only when the proxy in front is on a
        trusted (private) network, reading from the right; TVX_CLIENT_IP_HEADER names a header the proxy always
        sets itself (Cloudflare's CF-Connecting-IP), never one a visitor could send past it."""
        if settings.client_ip_header:
            value = request.headers.get(settings.client_ip_header, "").split(",")[0].strip()
            try:
                return str(ipaddress.ip_address(value))
            except ValueError:
                pass
        return request.client.host if request.client else "unknown"

    @app.exception_handler(Exception)
    async def crashed(request: Request, exc: Exception):
        # Runs outside the session middleware, so the page is rendered without the signed-in user.
        log.exception("Unhandled error on %s %s", request.method, request.url.path)
        record("crash", "crash", f"{request.method} {request.url.path}: {type(exc).__name__}: {str(exc)[:200]}")
        response = templates.TemplateResponse(request, "message.html", {
            "settings": settings, "user": None, "csrf": "", "flash": [], "year": utcnow().year,
            "title": "Something went wrong on our side",
            "body": "The app hit an unexpected error. It's been logged. Please try again in a minute.",
            "actions": [("Back to home", "/")], "kind": "error"}, status_code=500)
        add_security_headers(response)
        return response

    # ------------------------------------------------------------ helpers

    def render(request: Request, name: str, status_code: int = 200, **context):
        session = request.session
        session.setdefault("csrf", secrets.token_urlsafe(24))
        base = {
            "settings": settings, "user": session.get("user"), "csrf": session["csrf"],
            "flash": session.pop("flash", []), "year": utcnow().year, "emergency": stopped(),
            "trial_days": store.trial_days(),
        }
        return templates.TemplateResponse(request, name, {**base, **context}, status_code=status_code)

    def message(request: Request, title: str, body: str, *, status_code: int = 200,
                actions: list[tuple[str, str]] | None = None, kind: str = "info"):
        return render(request, "message.html", status_code=status_code, title=title, body=body,
                      actions=actions or [("Back to home", "/")], kind=kind)

    def record(area: str, code: str, detail: str | None = None, tenant_id: str | None = None) -> None:
        """Keep a problem for /setup, /ops and the company's dashboard. Never lets logging break a page."""
        try:
            store.add_problem(area, code, detail, tenant_id)
        except Exception:
            log.exception("Couldn't record problem %s", code)

    def is_ops(user: dict | None) -> bool:
        # The person must sign in from the Tenvaultix tenant. With TVX_OPS_OBJECT_IDS set, their account's permanent
        # object ID decides (Microsoft's advice: an email can be renamed onto another account); otherwise the email.
        if not (user and settings.ops_tenant_id and user["tid"].lower() == settings.ops_tenant_id):
            return False
        if settings.ops_object_ids:
            return user["oid"].lower() in settings.ops_object_ids
        return bool(settings.ops_emails) and user["email"].lower() in settings.ops_emails

    def flash(request: Request, text: str, kind: str = "info") -> None:
        request.session.setdefault("flash", []).append({"kind": kind, "text": text})

    def csrf_ok(request: Request, token: str) -> bool:
        expected = request.session.get("csrf", "")
        return bool(token and expected and secrets.compare_digest(token, expected))

    def membership(request: Request):
        """(user, tenant, role) for the signed-in person; any of them may be None."""
        user = request.session.get("user")
        if not user:
            return None, None, None
        tenant = store.get_tenant(user["tid"])
        role = store.member_role(tenant["id"], user["email"]) if tenant else None
        return user, tenant, role

    def report_context(results: list[dict], *, tenant_name: str, scanned_at: str, meta: dict,
                       previous: list[dict] | None = None, is_demo: bool = False, scan: dict | None = None) -> dict:
        ordered = sort_for_report(results)
        return {
            "tenant_name": tenant_name, "scanned_at": scanned_at, "meta": meta, "scan": scan, "demo": is_demo,
            "summary": summarize(results),
            "problems": [r for r in ordered if r["status"] in ("fail", "warn")],
            "unavailable": [r for r in ordered if r["status"] in ("not_available", "error")],
            "info": [r for r in ordered if r["status"] == "info"],
            "passed": [r for r in ordered if r["status"] == "pass"],
            "changes": compare(previous, results) if previous is not None else None,
            "prices_reviewed": prices_reviewed(),
            "bp": blueprint.build(results, meta.get("facts")),
        }

    # ------------------------------------------------------------ public pages

    def demo_preview() -> dict:
        results = run_checks(demo.snapshot())
        summary = summarize(results)
        urgent = [r for r in sort_for_report(results) if r["status"] in ("fail", "warn")][:4]
        return {**summary, "top": urgent}

    @app.get("/")
    def home(request: Request):
        return render(request, "index.html", preview=demo_preview(), pricing=store.list_plans(public_only=True),
                      trial_days=store.trial_days())

    @app.get("/check")
    def domain_check(request: Request, domain: str = ""):
        name = normalize_domain(domain)
        if not name:
            return render(request, "index.html", status_code=400, domain_value=domain, preview=demo_preview(),
                          pricing=store.list_plans(public_only=True), trial_days=store.trial_days(),
                          domain_error="That doesn't look like a domain. Try something like yourcompany.com.")
        if not domain_limiter.allow(client_ip(request)):
            return message(request, "Slow down a little",
                           "You've run a lot of checks in the last hour. Please try again later.", status_code=429)
        report = check_domain(name, resolver, tenant_lookup=tenant_lookup)
        results = results_for_domain(report)
        return render(request, "domain.html", report=report, results=sort_for_report(results),
                      summary=summarize(results))

    @app.get("/demo")
    def demo_report(request: Request):
        snap = demo.snapshot()
        results = run_checks(snap)
        meta = {"activity_source": snap["activity_source"], "mfa_source": snap["mfa_source"],
                "users": len(snap["users"]), "mailboxes_checked": snap["mailboxes_checked"],
                "domains": [d["name"] for d in snap["tenant"]["domains"]], "features": snap["features"],
                "facts": blueprint.facts(snap)}
        return render(request, "report.html", **report_context(
            results, tenant_name=snap["tenant"]["name"], scanned_at=snap["collected_at"], meta=meta, is_demo=True))

    @app.get("/demo/servers")
    def demo_servers(request: Request):
        view = servers.assess(demo.servers(), demo.SERVER_NOTES)
        return render(request, "servers.html", tenant={"name": "Acme Diagnostics (sample)"}, role=None, demo=True,
                      row={"enabled": 1, "state": "ok", "checked_at": view["checked_at"]}, view=view,
                      configured=True, permissions=servers.PERMISSIONS, can_check=False)

    @app.get("/demo/azure")
    def demo_azure(request: Request):
        costs = demo.azure_costs()
        return render(request, "azure.html", costs=costs, chart=azure_costs.chart(costs["days"]),
                      tenant_name="Acme Diagnostics (sample)", demo=True)

    @app.get("/privacy")
    def privacy(request: Request):
        return render(request, "privacy.html", permissions=GRAPH_PERMISSIONS, server_permissions=servers.PERMISSIONS)

    @app.get("/setup")
    def setup(request: Request):
        user = request.session.get("user")
        if settings.console_configured and not is_ops(user):
            # Once the console is set up, how this server is configured is for the Tenvaultix team only.
            return render(request, "setup_locked.html", console=console_check(user), your_ip=client_ip(request))
        recent = problems.grouped(store.list_problems(limit=50, server_only=True))
        return render(request, "setup.html", permissions=GRAPH_PERMISSIONS, fix_permissions=fixes.FIX_PERMISSIONS,
                      server_permissions=servers.PERMISSIONS,
                      recent_problems=recent[:6], console=console_check(user), your_ip=client_ip(request),
                      scheduler_last=scheduler.last_run(store), database=store.engine)

    def console_check(user: dict | None) -> dict:
        """Whether the console settings are in place and, for the person signed in, whether they match.
        Shows only the signed-in person's own email, tenant and account ID, never the configured values."""
        check = {"emails": len(settings.ops_emails), "object_ids": len(settings.ops_object_ids),
                 "tenant_set": bool(settings.ops_tenant_id),
                 "tenant_looks_right": bool(re.fullmatch(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}",
                                                         settings.ops_tenant_id))}
        if user:
            check["me"] = {"email": user["email"], "tid": user["tid"], "oid": user["oid"],
                           "email_listed": user["email"].lower() in settings.ops_emails,
                           "oid_listed": user["oid"].lower() in settings.ops_object_ids,
                           "by_object_id": bool(settings.ops_object_ids),
                           "tenant_matches": user["tid"].lower() == settings.ops_tenant_id,
                           "allowed": is_ops(user)}
        return check

    @app.get("/healthz")
    def healthz():
        return JSONResponse({"ok": True})

    # ------------------------------------------------------------ sign-in

    @app.get("/login")
    def login(request: Request, next: str = "/app"):
        if not settings.microsoft_configured:
            return message(request, "Sign-in isn't set up yet",
                           "Microsoft sign-in hasn't been configured on this server. The setup page lists what's needed.",
                           actions=[("Setup guide", "/setup"), ("See the sample report", "/demo")])
        request.session["next"] = _safe_next(next)
        return RedirectResponse(auth.start_login(request.session), status_code=303)

    @app.get("/auth/callback")
    def auth_callback(request: Request):
        params = dict(request.query_params)
        fix_flow = request.session.get("fix_flow")
        if fix_flow and params.get("state") and secrets.compare_digest(params["state"], fix_flow.get("state", "")):
            return finish_fix(request, params)
        started_here = "auth_flow" in request.session  # only a sign-in we started is worth recording
        client = client_ip(request)
        if "error" in params:
            request.session.pop("auth_flow", None)
            detail = params.get("error_description", params["error"])
            code = problems.code_for(detail, problems.oauth_code(params["error"]))
            if started_here and sign_in_problem_limiter.allow(client):
                record("sign-in", code, detail)
            return sign_in_failed(request, code, detail)
        try:
            user = auth.finish_login(request.session, params)
        except LoginError as exc:
            code = problems.code_for(str(exc), "sign-in")
            if started_here and sign_in_problem_limiter.allow(client):
                record("sign-in", code, str(exc))
            return sign_in_failed(request, code, str(exc))
        next_page = _safe_next(request.session.pop("next", None))
        store.end_session(request.session.get("sid"))  # signing in again replaces the old session
        request.session["user"] = user
        request.session["sid"] = store.create_session(user, SESSION_HOURS)
        request.session["signed_in_at"] = utcnow().isoformat(timespec="seconds")
        request.session["csrf"] = secrets.token_urlsafe(24)  # a fresh form token for the signed-in session
        return RedirectResponse(next_page, status_code=303)

    def sign_in_failed(request: Request, code: str, detail: str):
        known = code in problems.HINTS
        hint = problems.hint(code)
        body = f"{hint['title']}. {hint['advice']} (Microsoft code {code})" if known else detail[:300]
        return message(request, "Sign-in didn't finish", body,
                       actions=[("Try again", "/login"), ("Setup guide", "/setup")], kind="error")

    @app.get("/logout")
    def logout_page(request: Request):
        """Signing out is a button (a form), so another website can't sign people out with a link."""
        if not request.session.get("user"):
            request.session.clear()
            return RedirectResponse("/", status_code=303)
        return render(request, "logout.html")

    @app.post("/logout")
    def logout(request: Request, csrf: str = Form("")):
        if request.session.get("user") and not csrf_ok(request, csrf):
            return RedirectResponse("/logout", status_code=303)
        store.end_session(request.session.get("sid"))
        request.session.clear()
        return RedirectResponse("/", status_code=303)

    @app.post("/logout/everywhere")
    def logout_everywhere(request: Request, csrf: str = Form("")):
        user = request.session.get("user")
        if not user or not csrf_ok(request, csrf):
            return RedirectResponse("/logout", status_code=303)
        ended = store.end_user_sessions(user["tid"], user["oid"])
        request.session.clear()
        flash(request, f"Signed out on every device ({ended} session{'s' if ended != 1 else ''} ended).", "good")
        return RedirectResponse("/", status_code=303)

    # ------------------------------------------------------------ connecting a tenant

    @app.get("/connect")
    def connect(request: Request):
        user, tenant, role = membership(request)
        if tenant and role:
            return RedirectResponse("/app", status_code=303)
        return render(request, "connect.html", permissions=GRAPH_PERMISSIONS, tenant=tenant)

    def paused_message(request: Request, what: str):
        """Shown while the emergency stop is on. Customers see 'maintenance', never the reason."""
        return message(request, f"{what} is paused",
                       "Tenvaultix has paused connecting, scans and changes for maintenance. Your reports are still "
                       "here; please try again later.", actions=[("Back to dashboard", "/app")])

    @app.get("/connect/start")
    def connect_start(request: Request):
        user = request.session.get("user")
        if not user:
            return RedirectResponse("/login?next=/connect", status_code=303)
        if stopped():
            return paused_message(request, "Connecting")
        state = secrets.token_urlsafe(24)
        request.session["consent_state"] = state
        return RedirectResponse(auth.admin_consent_url(user["tid"], state), status_code=303)

    @app.get("/connect/callback")
    def connect_callback(request: Request, background: BackgroundTasks, state: str = "", tenant: str = "",
                         error: str = "", error_description: str = ""):
        user = request.session.get("user")
        expected = request.session.pop("consent_state", None)
        if not user:
            return message(request, "Please sign in again", "Your session ended during the approval.",
                           actions=[("Sign in", "/login?next=/connect")])
        if not expected or not secrets.compare_digest(state, expected):
            return message(request, "That approval link has expired", "Please start the connection again.",
                           actions=[("Connect Microsoft 365", "/connect")], kind="error")
        if error:
            record("connect", problems.code_for(error_description, error[:40]), error_description or error,
                   user["tid"])
            return message(request, "Not connected", consent_error_message(error, error_description),
                           actions=[("Try again", "/connect"), ("Back to home", "/")], kind="error")
        if tenant.lower() != user["tid"].lower():
            return message(request, "Different organization",
                           "The approval was given for a different Microsoft 365 organization than the one you're "
                           "signed in to. Sign in with an account from the company you want to check.",
                           actions=[("Sign in again", "/logout")], kind="error")
        request.session["pending_tenant"] = user["tid"]
        request.session["connect_tries"] = 0
        forget_tokens(user["tid"])  # tokens from before this approval don't carry its permissions
        return finish_connect(request, background)

    @app.get("/connect/verify")
    def connect_verify(request: Request, background: BackgroundTasks):
        if not request.session.get("user") or not request.session.get("pending_tenant"):
            return RedirectResponse("/connect", status_code=303)
        return finish_connect(request, background)

    def finish_connect(request: Request, background: BackgroundTasks):
        if stopped():
            return paused_message(request, "Connecting")
        user = request.session["user"]
        tenant_id = request.session["pending_tenant"]
        if store.get_tenant(tenant_id):
            request.session.pop("pending_tenant", None)
            return RedirectResponse("/app", status_code=303)
        is_admin, last_error = None, None
        for attempt in range(3):  # Microsoft can take a few seconds to apply a fresh approval
            forget_tokens(tenant_id)  # ask for a new token each time; a cached one may predate the approval
            try:
                is_admin = is_consent_admin(graph_factory(tenant_id), user["oid"])
                break
            except (AuthError, GraphError) as exc:
                log.info("Consent not active yet for %s (attempt %s): %s", tenant_id, attempt + 1, exc)
                last_error = exc
                sleep(3)
        if is_admin is None:
            fallback = problems.graph_code(last_error.status) if isinstance(last_error, GraphError) else "graph-401"
            code = problems.code_for(str(last_error), fallback)
            record("connect", code, str(last_error), tenant_id)
            tries = request.session.get("connect_tries", 0) + 1
            request.session["connect_tries"] = tries
            if tries < 2:
                return message(request, "Almost there",
                               "Microsoft is still applying your approval. This usually takes less than a minute. "
                               "If it happens again, we'll show you what Microsoft says.",
                               actions=[("Try again", "/connect/verify")])
            return connect_blocked(request, tenant_id, code, last_error)
        if not is_admin:
            request.session.pop("pending_tenant", None)
            return message(request, "An admin needs to connect",
                           "Only a Global Administrator or Privileged Role Administrator can connect your company. "
                           "Ask them to sign in here and press Connect.", kind="error")
        request.session.pop("pending_tenant", None)
        request.session.pop("connect_tries", None)
        store.create_tenant(tenant_id, None, user["email"])
        if not can_scan(store.get_tenant(tenant_id)):  # no free trial: the first report comes once they've paid
            flash(request, "Connected. Choose a plan and pay: your first full report starts straight after.", "good")
            return RedirectResponse("/app/billing" if razorpay is not None or payu is not None else "/app",
                                    status_code=303)
        scan_id = store.start_scan(tenant_id)
        background.add_task(run_scan, store, tenant_id, collect_tenant, scan_id)
        flash(request, "Connected. Your first health check is running and usually takes a minute or two.", "good")
        return RedirectResponse("/app", status_code=303)

    def connect_blocked(request: Request, tenant_id: str, code: str, error: Exception | None):
        """The approval still isn't working after a few tries: say what Microsoft is telling us, and what to do."""
        actions = [("Try again", "/connect/verify"), ("Approve again", "/connect/start"), ("Setup guide", "/setup")]
        if isinstance(error, GraphError) and error.forbidden:
            try:
                roles = app_roles(tenant_id)
            except Exception as exc:  # the token itself failed; fall back to the general advice
                log.info("Couldn't read the app's permissions for %s: %s", tenant_id, exc)
                roles = None
            if roles == []:
                body = ("Microsoft accepted the approval but gave the app no application permissions in your "
                        "company. This usually means the permissions in the app registration were added as "
                        "Delegated instead of Application, or admin consent wasn't granted for them. In Microsoft "
                        "Entra admin center open App registrations > Tenvaultix 365 Health Check > API "
                        "permissions. Every Microsoft Graph permission except User.Read should say Type: "
                        "Application and Status: Granted. Fix any that don't, press \"Grant admin consent\", "
                        "then press Try again here.")
            elif roles:
                needed = {"Directory.Read.All", "RoleManagement.Read.Directory"}
                missing = [name for name, _ in GRAPH_PERMISSIONS if name not in roles]
                if needed & set(roles):
                    body = ("Microsoft has granted the permissions but is still switching them on. Wait two or "
                            "three minutes, then press Try again.")
                else:
                    body = (f"The app has {len(roles)} of the {len(GRAPH_PERMISSIONS)} application permissions it "
                            f"needs in your company ({', '.join(roles)}). Still missing: {', '.join(missing)}. "
                            "In App registrations > API permissions, add each missing one as type Application, "
                            "press \"Grant admin consent\", wait a minute, then press Try again.")
            else:
                body = ("Microsoft refused the app's request to read your directory. Check the app registration's "
                        "API permissions are type Application and show Granted, then press Try again.")
        else:
            hint = problems.hint(code)
            body = f"{hint['title']}. {hint['advice']}"
        return message(request, "Not connected yet", f"{body} (Microsoft code: {code})", actions=actions,
                       kind="error")

    # ------------------------------------------------------------ signed-in app

    @app.get("/app")
    def dashboard(request: Request, background: BackgroundTasks):
        user, tenant, role = membership(request)
        if not user:
            return RedirectResponse("/login?next=/app", status_code=303)
        if not tenant:
            return RedirectResponse("/connect", status_code=303)
        if not role:
            return message(request, "Ask your admin for access",
                           f"Your company is connected, but {user['email']} hasn't been added to the report yet. "
                           f"Ask {tenant['connected_by']} to add you under Team access.",
                           actions=[("Sign out", "/logout")])
        latest = store.latest_scan(tenant["id"])
        running = store.running_scan(tenant["id"])
        scans = store.list_scans(tenant["id"])
        if not scans and not running and can_scan(tenant) and not stopped():
            # paid (or a licence was set up) but never scanned: start the first report now, not at the next check
            scan_id = store.start_scan(tenant["id"])
            background.add_task(run_scan, store, tenant["id"], collect_tenant, scan_id)
            running = store.running_scan(tenant["id"])
        summary = summarize(latest["results"]) if latest else None
        return render(request, "dashboard.html", tenant=tenant, role=role, latest=latest, summary=summary,
                      health=connection_health(tenant, latest, scans), costs=store.get_costs(tenant["id"]),
                      running=running, scans=scans, members=store.list_members(tenant["id"]),
                      changes=store.list_fixes(tenant["id"]), fix_catalog=fixes.FIXES,
                      licence=licence_view(tenant, latest), scanning_allowed=can_scan(tenant),
                      billing_on=razorpay is not None or payu is not None, renewing=tenant["id"] in store.renewing_tenants(),
                      threats=email_threats.view(store.list_email_alerts(tenant["id"])),
                      threats_blocked="email_alerts" in ((latest or {}).get("meta") or {}).get("no_permission", []),
                      connections=((latest or {}).get("meta") or {}).get("relations"),
                      servers_card=servers.summary(store.servers_state(tenant["id"]), store.server_notes(tenant["id"])),
                      servers_offered=settings.servers_configured)

    @app.get("/app/threats")
    def threats_page(request: Request):
        user, tenant, role = membership(request)
        if not user:
            return RedirectResponse("/login?next=/app/threats", status_code=303)
        if not (tenant and role):
            return RedirectResponse("/app", status_code=303)
        latest = store.latest_scan(tenant["id"])
        return render(request, "threats.html", tenant=tenant, role=role,
                      threats=email_threats.view(store.list_email_alerts(tenant["id"])),
                      threats_blocked="email_alerts" in ((latest or {}).get("meta") or {}).get("no_permission", []),
                      can_investigate=role == "owner" and can_scan(tenant))

    # ------------------------------------------------------------ server checks (optional, read through Defender)

    def servers_page_context(tenant: dict, role: str) -> dict:
        row = store.servers_state(tenant["id"])
        view = servers.assess(row["data"], store.server_notes(tenant["id"])) if row and row.get("data") else None
        recent = bool(row and row.get("tried_at")) and \
            utcnow() - datetime.fromisoformat(row["tried_at"]) < servers.CHECK_AGAIN_AFTER
        return {"tenant": tenant, "role": role, "row": row, "view": view, "demo": False,
                "configured": settings.servers_configured, "permissions": servers.PERMISSIONS,
                "can_check": bool(row and row.get("enabled")) and can_scan(tenant) and not recent}

    @app.get("/app/servers")
    def servers_page(request: Request):
        user, tenant, role = membership(request)
        if not user:
            return RedirectResponse("/login?next=/app/servers", status_code=303)
        if not (tenant and role):
            return RedirectResponse("/app", status_code=303)
        return render(request, "servers.html", **servers_page_context(tenant, role))

    def servers_owner(request: Request, csrf: str):
        """(user, tenant) when the signed-in person owns the company report and the form is genuine."""
        user, tenant, role = membership(request)
        if not (tenant and role) or not csrf_ok(request, csrf):
            return None, None
        if role != "owner":
            flash(request, "Only the person who connected your company can change server checks.", "warn")
            return None, None
        return user, tenant

    def servers_consent(request: Request, tenant: dict):
        """Off to Microsoft's approval page. Until the admin approves, the page says it's waiting for approval."""
        store.servers_failed(tenant["id"], *servers.classify(AuthError("approval needed")))
        state = secrets.token_urlsafe(24)
        request.session["servers_state"] = state
        return RedirectResponse(servers.consent_url(settings, tenant["id"], state), status_code=303)

    def read_servers_soon(tenant_id: str, wait: float = 0) -> None:
        """Background read after turning on or approving. Microsoft can take a minute to apply an approval, so a
        refusal right after one is tried again a few times."""
        for attempt in range(3):
            if wait or attempt:
                sleep(wait or 20)
            forget_tokens(tenant_id)
            if refresh_servers(tenant_id) not in ("consent", "permission"):
                return

    @app.post("/app/servers/on")
    def servers_on(request: Request, background: BackgroundTasks, csrf: str = Form("")):
        user, tenant = servers_owner(request, csrf)
        if not tenant:
            return RedirectResponse("/app/servers", status_code=303)
        if not settings.servers_configured:
            flash(request, "Server checks aren't available on this Tenvaultix server yet.", "warn")
        elif stopped():
            flash(request, "Server checks are paused for maintenance. Please try again later.", "warn")
        elif not can_scan(tenant):
            flash(request, "Server checks need an active trial or licence. Contact Tenvaultix to keep going.", "warn")
        else:
            store.servers_turn_on(tenant["id"], user["email"])
            store.add_audit(user["email"], "servers.on", tenant["id"], client_ip(request))
            try:  # approved before (turned off and on again)? Then no new approval is needed.
                defender_factory(tenant["id"]).get("/api/machines", {"$top": "1"})
            except GraphError as exc:
                if exc.status != 404:  # 404: approved, but no devices yet
                    return servers_consent(request, tenant)
            except AuthError:
                return servers_consent(request, tenant)
            background.add_task(read_servers_soon, tenant["id"])
            flash(request, "Server checks are on. We're reading your servers from Microsoft Defender now.", "good")
        return RedirectResponse("/app/servers", status_code=303)

    @app.post("/app/servers/approve")
    def servers_approve(request: Request, csrf: str = Form("")):
        user, tenant = servers_owner(request, csrf)
        row = store.servers_state(tenant["id"]) if tenant else None
        if not (row and row.get("enabled")) or not settings.servers_configured or stopped():
            return RedirectResponse("/app/servers", status_code=303)
        return servers_consent(request, tenant)

    @app.get("/app/servers/callback")
    def servers_callback(request: Request, background: BackgroundTasks, state: str = "", tenant: str = "",
                         error: str = "", error_description: str = ""):
        user, company, role = membership(request)
        expected = request.session.pop("servers_state", None)
        if not user:
            return message(request, "Please sign in again", "Your session ended during the approval.",
                           actions=[("Sign in", "/login?next=/app/servers")])
        if not expected or not secrets.compare_digest(state, expected) or not company or role != "owner":
            return message(request, "That approval link has expired", "Please turn server checks on again.",
                           actions=[("Server checks", "/app/servers")], kind="error")
        if error:
            text = f"{error} {error_description}"
            if "AADSTS650052" in text or "AADSTS500011" in text:
                store.servers_failed(company["id"], *servers.classify(AuthError(text)))
                return message(request, "Microsoft Defender isn't set up yet",
                               "Microsoft says your company doesn't have Microsoft Defender for Endpoint or Defender "
                               "for Business yet, so there are no servers to read. Once your servers are added to "
                               "Defender, turn server checks on again.",
                               actions=[("Server checks", "/app/servers")], kind="error")
            record("servers", problems.code_for(error_description, error[:40]), error_description or error,
                   company["id"])
            return message(request, "Server checks weren't approved", consent_error_message(error, error_description),
                           actions=[("Try again", "/app/servers"), ("Back to dashboard", "/app")], kind="error")
        if tenant.lower() != company["id"].lower():
            return message(request, "Different organization",
                           "The approval was given for a different Microsoft 365 organization. Sign in with an "
                           "account from your own company and try again.",
                           actions=[("Server checks", "/app/servers")], kind="error")
        if stopped():
            return paused_message(request, "Server checks")
        store.add_audit(user["email"], "servers.approved", company["id"], client_ip(request))
        forget_tokens(company["id"])
        background.add_task(read_servers_soon, company["id"], 5)
        flash(request, "Approved. We're reading your servers from Microsoft Defender; this page fills in within a "
                       "minute or two.", "good")
        return RedirectResponse("/app/servers", status_code=303)

    @app.post("/app/servers/check")
    def servers_check(request: Request, background: BackgroundTasks, csrf: str = Form("")):
        user, tenant, role = membership(request)
        if not (tenant and role) or not csrf_ok(request, csrf):
            return RedirectResponse("/app/servers", status_code=303)
        ctx = servers_page_context(tenant, role)
        if stopped():
            flash(request, "Server checks are paused for maintenance. Please try again later.", "warn")
        elif not (ctx["row"] and ctx["row"].get("enabled")):
            pass
        elif not ctx["can_check"]:
            flash(request, "We checked a few minutes ago. Microsoft Defender updates most server details a few "
                           "times a day.", "info")
        else:
            background.add_task(refresh_servers, tenant["id"])
            flash(request, "Checking your servers now. Refresh this page in a minute.", "good")
        return RedirectResponse("/app/servers", status_code=303)

    @app.post("/app/servers/off")
    def servers_off(request: Request, csrf: str = Form("")):
        user, tenant = servers_owner(request, csrf)
        if tenant:
            store.servers_turn_off(tenant["id"])
            forget_tokens(tenant["id"])
            store.add_audit(user["email"], "servers.off", tenant["id"], client_ip(request))
            flash(request, "Server checks are off, and we've deleted the server details we had. To withdraw "
                           "Microsoft's permission too, remove \"Tenvaultix Server Checks\" in Microsoft Entra admin "
                           "center > Enterprise applications.", "good")
        return RedirectResponse("/app/servers", status_code=303)

    @app.post("/app/servers/antivirus")
    def servers_antivirus(request: Request, csrf: str = Form(""), server: str = Form(""),
                          antivirus: str = Form("")):
        user, tenant = servers_owner(request, csrf)
        row = store.servers_state(tenant["id"]) if tenant else None
        known = {s["id"]: s["name"] for s in ((row or {}).get("data") or {}).get("servers") or []}
        name = servers.clean_antivirus(antivirus)
        if not tenant or server not in known:
            return RedirectResponse("/app/servers", status_code=303)
        if name is None:
            flash(request, "Type the antivirus product's name, for example Sophos or ESET.", "warn")
        else:
            store.set_server_note(tenant["id"], server, name, user["email"])
            flash(request, f"Noted: {name} protects {known[server]}." if name else
                  f"Removed the antivirus note for {known[server]}.", "good")
        return RedirectResponse("/app/servers#all-servers", status_code=303)

    # ------------------------------------------------------------ connections and account investigations

    def latest_relations(tenant: dict) -> tuple[dict | None, dict | None]:
        """The newest scan and its connections map (None for scans made before the map existed)."""
        latest = store.latest_scan(tenant["id"])
        return latest, ((latest or {}).get("meta") or {}).get("relations")

    def person_findings(latest: dict | None, upn: str) -> list[dict]:
        """The report's problem lines that name this person, as evidence for an investigation."""
        found = []
        for r in (latest or {}).get("results") or []:
            if r["status"] not in ("fail", "warn"):
                continue
            for line in r.get("evidence") or []:
                if upn in str(line).lower():
                    found.append({"title": r["title"], "line": str(line)})
        return found[:8]

    @app.get("/app/connections")
    def connections_page(request: Request):
        user, tenant, role = membership(request)
        if not user:
            return RedirectResponse("/login?next=/app/connections", status_code=303)
        if not (tenant and role):
            return RedirectResponse("/app", status_code=303)
        latest, rel = latest_relations(tenant)
        people = (rel or {}).get("people") or []
        flagged = [{"p": p, "map": relations.graph(p), "reach": relations.reach(p)} for p in people if p["flags"]]
        return render(request, "connections.html", tenant=tenant, role=role, latest=latest, rel=rel,
                      insights=(rel or {}).get("insights") or [], flagged=flagged[:15],
                      clean_admins=[p for p in people if not p["flags"] and p["roles"]],
                      names={p["upn"]: p["name"] for p in people},
                      investigations=store.list_investigations(tenant["id"], 10) if role == "owner" else [],
                      can_investigate=role == "owner" and can_scan(tenant))

    @app.post("/app/investigate")
    def investigate_start(request: Request, csrf: str = Form(""), upn: str = Form(""), back: str = Form("")):
        user, tenant, role = membership(request)
        back = RedirectResponse(_safe_next(back or "/app/connections"), status_code=303)
        if not (tenant and role) or not csrf_ok(request, csrf):
            return back
        upn = upn.strip().lower()
        if role != "owner":
            flash(request, "Only the person who connected your company can investigate accounts.", "warn")
        elif not EMAIL_RE.match(upn):
            flash(request, "Choose a person to investigate.", "warn")
        elif stopped():
            flash(request, "Investigations are paused for maintenance. Please try again later.", "warn")
        elif not can_scan(tenant):
            flash(request, "Investigations need an active trial or licence. Contact Tenvaultix to keep going.", "warn")
        elif store.investigations_today(tenant["id"]) >= investigate.PER_DAY:
            flash(request, "Your company has reached today's limit for investigations. It resets in 24 hours.", "warn")
        else:
            latest, rel = latest_relations(tenant)
            person = next((p for p in (rel or {}).get("people") or [] if p["upn"] == upn), None)
            alerts = [email_threats.explain(a["data"], a.get("first_seen")) for a in store.list_email_alerts(tenant["id"])
                      if any(relations.split_person(w)[1] == upn for w in a["data"].get("people") or [])]
            domains = ((latest or {}).get("meta") or {}).get("domains") or []
            try:
                data = investigate.Investigation(graph_factory(tenant["id"]), domains).run(
                    upn, alerts, person_findings(latest, upn), person)
            except GraphError as exc:
                if exc.status == 404:
                    flash(request, f"We couldn't find {upn} in your company's directory.", "warn")
                else:
                    record("investigate", f"graph-{exc.status}", str(exc)[:300], tenant["id"])
                    flash(request, f"Microsoft didn't answer the investigation (error {exc.status}). Please try again "
                                   "in a few minutes.", "warn")
                return back
            except AuthError as exc:
                record("investigate", "auth", str(exc)[:300], tenant["id"])
                flash(request, "We couldn't sign in to your company's Microsoft 365. Check the connection on the "
                               "dashboard.", "warn")
                return back
            inv_id = store.add_investigation(tenant["id"], data, user["email"])
            store.add_audit(user["email"], "investigate", f"{tenant['id']}: {upn}", client_ip(request))
            log.info("Investigation %s of %s for %s by %s", inv_id, upn, tenant["id"], user["email"])
            return RedirectResponse(f"/app/investigations/{inv_id}", status_code=303)
        return back

    def owned_investigation(request: Request, inv_id: int):
        user, tenant, role = membership(request)
        inv = store.investigation(tenant["id"], inv_id) if tenant and role == "owner" else None
        return user, tenant, role, inv

    @app.get("/app/investigations/{inv_id}")
    def investigation_page(request: Request, inv_id: int, lang: str = ""):
        user, tenant, role, inv = owned_investigation(request, inv_id)
        if not user:
            return RedirectResponse(f"/login?next=/app/investigations/{inv_id}", status_code=303)
        if not inv:
            return message(request, "Investigation not found", "This investigation doesn't exist, has expired, or "
                           "only the person who connected your company can see it.", status_code=404,
                           actions=[("Go to dashboard", "/app")])
        data = inv["data"]
        return render(request, "investigation.html", tenant=tenant, inv=inv, data=data, story=inv["story"],
                      evidence={e["id"]: e for e in data["evidence"]}, ai=ai_state(tenant, role),
                      language=ai_language(tenant, lang), used=store.ai_used_today(tenant["id"], "investigation"),
                      limit=ai.DAILY_LIMITS["investigation"],
                      timeline=sorted((e for e in data["evidence"] if e["at"]), key=lambda e: e["at"], reverse=True))

    @app.post("/app/investigations/{inv_id}/explain")
    def investigation_explain(request: Request, inv_id: int, csrf: str = Form(""), language: str = Form("")):
        user, tenant, role, inv = owned_investigation(request, inv_id)
        page = RedirectResponse(f"/app/investigations/{inv_id}#story", status_code=303)
        if not inv or not csrf_ok(request, csrf):
            return page
        blocked = ai_blocked(tenant, "investigation")
        if blocked:
            flash(request, blocked, "warn")
            return page
        lang = ai_language(tenant, language)
        try:
            latest = store.latest_scan(tenant["id"])
            masker = ai.Masker(((latest or {}).get("meta") or {}).get("domains"))
            story = assistant.investigate(investigate.dossier(inv["data"], masker), masker, lang)
            story, dropped = investigate.verify(story, investigate.evidence_ids(inv["data"]))
            story.update(dropped=dropped, language=lang)
            store.set_investigation_story(tenant["id"], inv_id, story)
        except Exception as exc:
            ai_failed(request, tenant, exc)
        return page

    def licence_view(tenant: dict, latest: dict | None) -> dict:
        """The company's plan and licence, as its dashboard shows them."""
        plan = store.get_plan(tenant["plan"]) or {}
        users = licensing.staff_count(latest.get("meta")) if latest else None
        seats = licensing.seat_limit(tenant, plan)
        return {**licensing.state(tenant), "plan_name": licensing.plan_label(tenant, plan), "users": users,
                "seats": seats, "over_seats": bool(users and seats and users > seats)}

    def connection_health(tenant: dict, latest: dict | None, scans: list[dict]) -> dict:
        """What's stopping this company's checks from working, in plain English, for the dashboard."""
        last = next((s for s in scans if s["status"] != "running"), None)
        blocked = (latest or {}).get("meta", {}).get("no_permission", []) if latest else []
        interval = scan_interval(store, tenant)
        late = bool(latest and can_scan(tenant)
                    and utcnow() - datetime.fromisoformat(latest["started_at"]) > interval + timedelta(days=1))
        recent = problems.grouped(store.list_problems(limit=30, tenant_id=tenant["id"]))[:5]
        items = []
        if last and last["status"] == "failed":
            items.append(("bad", "The last scan failed", last["error"] or ""))
        elif last:
            items.append(("good", "Microsoft access is working", f"Last scan finished {_fmt_date(last['finished_at'])}."))
        if blocked:
            names = ", ".join(problems.SECTIONS.get(b, b) for b in blocked)
            items.append(("warn", f"{len(blocked)} part{'s' if len(blocked) != 1 else ''} of your tenant couldn't be read",
                          f"Missing permission for: {names}. An admin can approve the latest permissions."))
        if late:
            items.append(("warn", "Automatic scans are late",
                          f"Your plan scans every {interval.days} day{'s' if interval.days != 1 else ''}, but the "
                          f"last one was {_fmt_date(latest['started_at'])}. The server may have been asleep."))
        worst = "bad" if any(i[0] == "bad" for i in items) else ("warn" if any(i[0] == "warn" for i in items)
                                                                   else "good")
        return {"items": items, "problems": recent, "worst": worst, "reapprove": bool(blocked) or (
            last is not None and last["status"] == "failed")}

    @app.post("/app/scan")
    def start_scan(request: Request, background: BackgroundTasks, csrf: str = Form("")):
        user, tenant, role = membership(request)
        if not (tenant and role) or not csrf_ok(request, csrf):
            return RedirectResponse("/app", status_code=303)
        if stopped():
            flash(request, "Scans are paused for maintenance. Your reports are still here; please try again later.",
                  "warn")
        elif not can_scan(tenant):
            key = licensing.state(tenant)["key"]
            billing_on = razorpay is not None or payu is not None
            if key == "suspended":
                flash(request, "Your account is paused. Contact Tenvaultix to keep scanning.", "warn")
            elif billing_on:
                flash(request, {"unpaid": "Choose a plan first: your first report starts as soon as you've paid.",
                                "expired": "Your licence has ended. Renew it on Plan and billing to keep scanning."}
                      .get(key, "Your free trial has ended. Choose a plan on Plan and billing to keep scanning."),
                      "warn")
            else:
                ended = {"expired": "Your licence has ended.", "unpaid": "Your company doesn't have a plan yet."}
                flash(request, ended.get(key, "Your free trial has ended.") + " Contact Tenvaultix to keep scanning.",
                      "warn")
        elif store.running_scan(tenant["id"]):
            flash(request, "A scan is already running.")
        else:
            last = store.list_scans(tenant["id"], limit=1)
            if last and utcnow() - datetime.fromisoformat(last[0]["started_at"]) < MANUAL_SCAN_GAP:
                flash(request, "Please wait a few minutes between scans.", "warn")
            else:
                scan_id = store.start_scan(tenant["id"])
                background.add_task(run_scan, store, tenant["id"], collect_tenant, scan_id)
                flash(request, "Scan started. This page refreshes when it's done.", "good")
        return RedirectResponse("/app", status_code=303)

    @app.get("/app/report")
    def latest_report(request: Request):
        user, tenant, role = membership(request)
        latest = store.latest_scan(tenant["id"]) if tenant and role else None
        return RedirectResponse(f"/app/report/{latest['id']}" if latest else "/app", status_code=303)

    @app.get("/app/report/{scan_id}")
    def report(request: Request, scan_id: int, lang: str = ""):
        user, tenant, role = membership(request)
        if not user:
            return RedirectResponse(f"/login?next=/app/report/{scan_id}", status_code=303)
        scan = store.get_scan(scan_id)
        if not (tenant and role and scan and scan["tenant_id"] == tenant["id"] and scan["status"] == "done"):
            return message(request, "Report not found", "This report doesn't exist or isn't yours to see.",
                           status_code=404, actions=[("Go to dashboard", "/app")])
        previous = store.previous_scan(tenant["id"], scan_id)
        state = ai_state(tenant, role)
        state["language"] = ai_language(tenant, lang)
        briefing = store.ai_note(tenant["id"], scan_id, "briefing", state["language"]) if state["enabled"] else None
        return render(request, "report.html", fixable=list(fixes.FIXES) if role == "owner" else [],
                      ai=state, ai_scan=scan_id if state["enabled"] else None, briefing=briefing,
                      **report_context(scan["results"], tenant_name=tenant["name"] or "Your company",
                                       scanned_at=scan["started_at"], meta=scan["meta"],
                                       previous=previous["results"] if previous else None, scan=scan))

    # ------------------------------------------------------------ AI assistant

    def ai_state(tenant: dict, role: str | None) -> dict:
        cfg = store.ai_settings(tenant["id"])
        return {"available": assistant is not None, "enabled": assistant is not None and bool(cfg["enabled"]),
                "switched_on": bool(cfg["enabled"]), "language": cfg["language"], "languages": ai.LANGUAGES,
                "owner": role == "owner", "threats": ai.THREAT_CHECKS, "rtl": ai.RTL}

    def member_scan(request: Request, scan_id: int):
        """(user, tenant, role, scan) when the signed-in person may see this finished scan; scan is None otherwise."""
        user, tenant, role = membership(request)
        scan = store.get_scan(scan_id) if tenant and role else None
        if not (scan and scan["tenant_id"] == tenant["id"] and scan["status"] == "done"):
            return user, tenant, role, None
        return user, tenant, role, scan

    def ai_blocked(tenant: dict, kind: str) -> str | None:
        """Why the AI can't run for this company right now, in plain words; None when it can."""
        if assistant is None:
            return "The AI assistant isn't set up on this server yet."
        if not store.ai_settings(tenant["id"])["enabled"]:
            return "The AI assistant is switched off for your company. The owner can switch it on in the report."
        if stopped():
            return "The AI assistant is paused for maintenance. Please try again later."
        if store.ai_used_today(tenant["id"], kind) >= ai.DAILY_LIMITS[kind]:
            return "Your company has reached today's limit for the AI assistant. It resets in 24 hours."
        return None

    def ai_input(tenant: dict, scan: dict) -> tuple[str, "ai.Masker"]:
        masker = ai.Masker(scan["meta"].get("domains"))
        previous = store.previous_scan(tenant["id"], scan["id"])
        report_text = ai.digest(scan, previous, masker, summary=summarize(scan["results"]),
                                changes=compare(previous["results"], scan["results"]) if previous else None)
        return report_text, masker

    def ai_language(tenant: dict, requested: str | None) -> str:
        return requested if requested in ai.LANGUAGES else store.ai_settings(tenant["id"])["language"]

    def ai_failed(request: Request, tenant: dict, exc: Exception) -> None:
        if not isinstance(exc, ai.AIError):
            log.exception("AI assistant crashed for %s", tenant["id"])
            exc = ai.AIError("The AI assistant hit an unexpected error. It's been logged; please try again.")
        record("ai", "ai-error", str(exc), tenant["id"])
        flash(request, str(exc), "warn")

    @app.post("/app/ai/settings")
    def ai_settings(request: Request, csrf: str = Form(""), enabled: str = Form(""), language: str = Form("en"),
                    next: str = Form("/app")):
        user, tenant, role = membership(request)
        back = _safe_next(next)
        if role != "owner" or not csrf_ok(request, csrf) or assistant is None:
            return RedirectResponse(back, status_code=303)
        on = enabled == "on"
        store.set_ai_settings(tenant["id"], on, language if language in ai.LANGUAGES else "en", user["email"])
        log.info("AI assistant %s for %s by %s", "on" if on else "off", tenant["id"], user["email"])
        flash(request, "The AI assistant is on. It reads your reports with names and email addresses hidden." if on
              else "The AI assistant is off. Nothing more is sent to it.", "good")
        return RedirectResponse(back, status_code=303)

    @app.post("/app/report/{scan_id}/briefing")
    def ai_briefing(request: Request, scan_id: int, csrf: str = Form(""), language: str = Form("")):
        user, tenant, role, scan = member_scan(request, scan_id)
        back = RedirectResponse(f"/app/report/{scan_id}#ai", status_code=303)
        if not scan or not csrf_ok(request, csrf):
            return back
        lang = ai_language(tenant, language)
        if store.ai_note(tenant["id"], scan_id, "briefing", lang):
            return back
        blocked = ai_blocked(tenant, "briefing")
        if blocked:
            flash(request, blocked, "warn")
            return back
        if lang != store.ai_settings(tenant["id"])["language"] and role == "owner":
            store.set_ai_settings(tenant["id"], True, lang, user["email"])  # the owner's choice becomes the default
        try:
            report_text, masker = ai_input(tenant, scan)
            store.save_ai_note(tenant["id"], scan_id, "briefing", lang, assistant.briefing(report_text, masker, lang),
                               user["email"])
        except Exception as exc:  # the report page must still work
            ai_failed(request, tenant, exc)
        return RedirectResponse(f"/app/report/{scan_id}?lang={lang}#ai", status_code=303)

    @app.get("/app/report/{scan_id}/ask")
    def ai_ask_page(request: Request, scan_id: int):
        user, tenant, role, scan = member_scan(request, scan_id)
        if not user:
            return RedirectResponse(f"/login?next=/app/report/{scan_id}/ask", status_code=303)
        if not scan:
            return message(request, "Report not found", "This report doesn't exist or isn't yours to see.",
                           status_code=404, actions=[("Go to dashboard", "/app")])
        return render(request, "ask.html", scan=scan, tenant_name=tenant["name"] or "Your company",
                      ai=ai_state(tenant, role), messages=store.ai_messages(tenant["id"], scan_id, user["email"]),
                      used=store.ai_used_today(tenant["id"], "chat"), limit=ai.DAILY_LIMITS["chat"])

    @app.post("/app/report/{scan_id}/ask")
    def ai_ask(request: Request, scan_id: int, csrf: str = Form(""), question: str = Form(""),
               language: str = Form("")):
        user, tenant, role, scan = member_scan(request, scan_id)
        back = RedirectResponse(f"/app/report/{scan_id}/ask#latest", status_code=303)
        if not scan or not csrf_ok(request, csrf):
            return back
        question = question.strip()[: ai.MAX_QUESTION]
        if not question:
            flash(request, "Type a question first.", "warn")
            return back
        blocked = ai_blocked(tenant, "chat")
        if blocked:
            flash(request, blocked, "warn")
            return back
        try:
            report_text, masker = ai_input(tenant, scan)
            history = store.ai_messages(tenant["id"], scan_id, user["email"], limit=2 * ai.HISTORY_TURNS)
            answer = assistant.answer(report_text, masker, history, question, ai_language(tenant, language))
            store.add_ai_messages(tenant["id"], scan_id, user["email"], question, answer)
        except Exception as exc:
            ai_failed(request, tenant, exc)
        return back

    def plan_target(request: Request, scan_id: int, check_id: str):
        user, tenant, role, scan = member_scan(request, scan_id)
        check = next((r for r in (scan or {}).get("results", []) if r["id"] == check_id
                      and r["status"] in ("fail", "warn")), None)
        return user, tenant, role, scan, check

    @app.get("/app/report/{scan_id}/plan/{check_id}")
    def ai_plan_page(request: Request, scan_id: int, check_id: str, lang: str = ""):
        user, tenant, role, scan, check = plan_target(request, scan_id, check_id)
        if not user:
            return RedirectResponse(f"/login?next=/app/report/{scan_id}/plan/{check_id}", status_code=303)
        if not check:
            return message(request, "Nothing to plan here", "This check has no problem in this report, or the report "
                           "isn't yours to see.", status_code=404, actions=[("Go to dashboard", "/app")])
        language = ai_language(tenant, lang)
        return render(request, "plan.html", scan=scan, check=check, ai=ai_state(tenant, role), language=language,
                      plan=store.ai_note(tenant["id"], scan_id, "plan", f"{check_id}:{language}"),
                      threat=check_id in ai.THREAT_CHECKS)

    @app.post("/app/report/{scan_id}/plan/{check_id}")
    def ai_plan(request: Request, scan_id: int, check_id: str, csrf: str = Form(""), language: str = Form("")):
        user, tenant, role, scan, check = plan_target(request, scan_id, check_id)
        if not check or not csrf_ok(request, csrf):
            return RedirectResponse(f"/app/report/{scan_id}", status_code=303)
        lang = ai_language(tenant, language)
        page = RedirectResponse(f"/app/report/{scan_id}/plan/{check_id}?lang={lang}", status_code=303)
        if store.ai_note(tenant["id"], scan_id, "plan", f"{check_id}:{lang}"):
            return page
        blocked = ai_blocked(tenant, "plan")
        if blocked:
            flash(request, blocked, "warn")
            return page
        try:
            report_text, masker = ai_input(tenant, scan)
            plan = assistant.plan(report_text, masker, check, catalog()["checks"][check_id], lang)
            store.save_ai_note(tenant["id"], scan_id, "plan", f"{check_id}:{lang}", plan, user["email"])
        except Exception as exc:
            ai_failed(request, tenant, exc)
        return page

    # ------------------------------------------------------------ one-click fixes

    def owner_context(request: Request):
        """(user, tenant) when the signed-in person owns the connected company, else (user, None)."""
        user, tenant, role = membership(request)
        return (user, tenant) if role == "owner" else (user, None)

    @app.get("/app/fix/{check_id}")
    def fix_preview(request: Request, check_id: str):
        user, tenant = owner_context(request)
        if not user:
            return RedirectResponse(f"/login?next=/app/fix/{check_id}", status_code=303)
        fix = fixes.FIXES.get(check_id)
        if not fix:
            return message(request, "No one-click fix for this", "Follow the step-by-step guide in the report instead.",
                           status_code=404, actions=[("Go to dashboard", "/app")])
        if not tenant:
            return message(request, "Only the owner can make changes",
                           "One-click fixes are available to the person who connected your company.",
                           status_code=403, actions=[("Go to dashboard", "/app")])
        latest = store.latest_scan(tenant["id"])
        result = next((r for r in (latest or {}).get("results", []) if r["id"] == check_id), None)
        return render(request, "fix.html", fix=fix, result=result, latest=latest)

    @app.post("/app/fix/{check_id}")
    def fix_start(request: Request, check_id: str, csrf: str = Form("")):
        if stopped():
            return paused_message(request, "Changing settings")
        user, tenant = owner_context(request)
        fix = fixes.FIXES.get(check_id)
        if not (fix and tenant and csrf_ok(request, csrf)):
            return RedirectResponse("/app", status_code=303)
        request.session["fix_pending"] = {"check_id": check_id}
        return RedirectResponse(auth.start_fix(request.session, fix.scope, user["email"]), status_code=303)

    @app.post("/app/fixes/{fix_id}/undo")
    def fix_undo(request: Request, fix_id: int, csrf: str = Form("")):
        if stopped():
            return paused_message(request, "Changing settings")
        user, tenant = owner_context(request)
        record = store.get_fix(fix_id)
        if not (tenant and record and record["tenant_id"] == tenant["id"] and csrf_ok(request, csrf)
                and record["action"] == "apply" and record["status"] != "failed" and not record["undone_by"]):
            return RedirectResponse("/app", status_code=303)
        fix = fixes.FIXES[record["check_id"]]
        request.session["fix_pending"] = {"check_id": fix.check_id, "undo_of": fix_id}
        return RedirectResponse(auth.start_fix(request.session, fix.scope, user["email"]), status_code=303)

    def finish_fix(request: Request, params: dict):
        pending = request.session.pop("fix_pending", None) or {}
        back = [("Back to dashboard", "/app")]
        if stopped():
            request.session.pop("fix_flow", None)
            return paused_message(request, "Changing settings")
        if "error" in params:
            request.session.pop("fix_flow", None)
            return message(request, "Nothing was changed",
                           "The approval on Microsoft's page wasn't completed, so we didn't change anything.",
                           actions=back)
        try:
            grant = auth.finish_fix(request.session, params)
        except LoginError as exc:
            user = request.session.get("user") or {}
            record("fix", problems.code_for(str(exc), "fix-approval"), str(exc), user.get("tid"))
            return message(request, "Nothing was changed", str(exc), actions=back, kind="error")
        user, tenant = owner_context(request)
        fix = fixes.FIXES.get(pending.get("check_id", ""))
        if not (fix and tenant):
            return message(request, "Nothing was changed", "This change isn't available to your account.",
                           actions=back, kind="error")
        if grant["tid"] != tenant["id"] or grant["oid"] != user["oid"]:
            return message(request, "Nothing was changed",
                           "Microsoft approved the change with a different account or company. Approve it with the "
                           "same account you're signed in with.", actions=back, kind="error")
        undo_of = store.get_fix(pending["undo_of"]) if pending.get("undo_of") else None
        if undo_of and (undo_of["tenant_id"] != tenant["id"] or undo_of["undone_by"]):
            return message(request, "Nothing was changed", "That change has already been undone.", actions=back)
        action = "undo" if undo_of else "apply"
        try:
            outcome = fixes.apply(fix, delegated_graph(grant["access_token"]),
                                  value=undo_of["before"] if undo_of else None)
        except GraphError as exc:
            log.warning("Fix %s for %s failed: %s", fix.check_id, tenant["id"], exc)
            record("fix", problems.graph_code(exc.status), f"{fix.check_id}: {exc}", tenant["id"])
            store.add_fix(tenant["id"], fix.check_id, action, status="failed", by_email=user["email"],
                          error=f"{exc.status} {exc.code}", undo_of=undo_of["id"] if undo_of else None)
            text = (f"Your Microsoft account isn't allowed to make this change. It needs the {fix.roles} role."
                    if exc.forbidden else f"Microsoft returned an error ({exc.status}). Please try again later.")
            return message(request, "Nothing was changed", text, actions=back, kind="error")
        fix_id = store.add_fix(tenant["id"], fix.check_id, action, before=outcome["before"], after=outcome["after"],
                               status="done" if outcome["verified"] else "unverified", by_email=user["email"],
                               undo_of=undo_of["id"] if undo_of else None)
        log.info("Fix %s %s for %s by %s", fix.check_id, action, tenant["id"], user["email"])
        return RedirectResponse(f"/app/fixes/{fix_id}", status_code=303)

    @app.get("/app/fixes/{fix_id}")
    def fix_result(request: Request, fix_id: int):
        user, tenant, role = membership(request)
        if not user:
            return RedirectResponse(f"/login?next=/app/fixes/{fix_id}", status_code=303)
        record = store.get_fix(fix_id)
        if not (tenant and role and record and record["tenant_id"] == tenant["id"]):
            return message(request, "Change not found", "This change doesn't exist or isn't yours to see.",
                           status_code=404, actions=[("Go to dashboard", "/app")])
        fix = fixes.FIXES[record["check_id"]]
        can_undo = (role == "owner" and record["action"] == "apply" and record["status"] != "failed"
                    and not record["undone_by"])
        return render(request, "fix_result.html", fix=fix, record=record, can_undo=can_undo,
                      before_text=fix.describe(record["before"]), after_text=fix.describe(record["after"]))

    @app.post("/app/team")
    def add_member(request: Request, csrf: str = Form(""), email: str = Form("")):
        user, tenant, role = membership(request)
        if role != "owner" or not csrf_ok(request, csrf):
            return RedirectResponse("/app", status_code=303)
        email = email.strip().lower()
        if not EMAIL_RE.match(email):
            flash(request, "Enter a full work email address, such as name@yourcompany.com.", "warn")
        elif len(store.list_members(tenant["id"])) >= MAX_MEMBERS:
            flash(request, f"You can add up to {MAX_MEMBERS} people.", "warn")
        else:
            store.add_member(tenant["id"], email)
            flash(request, f"{email} can now see the reports after signing in with Microsoft.", "good")
        return RedirectResponse("/app#team", status_code=303)

    @app.post("/app/team/remove")
    def remove_member(request: Request, csrf: str = Form(""), email: str = Form("")):
        user, tenant, role = membership(request)
        if role == "owner" and csrf_ok(request, csrf):
            store.remove_member(tenant["id"], email)
            flash(request, f"Removed {email}.")
        return RedirectResponse("/app#team", status_code=303)

    @app.post("/app/disconnect")
    def disconnect(request: Request, csrf: str = Form(""), confirm: str = Form("")):
        user, tenant, role = membership(request)
        if role != "owner" or not csrf_ok(request, csrf):
            return RedirectResponse("/app", status_code=303)
        if confirm.strip().upper() != "DELETE":
            flash(request, "Type DELETE to confirm.", "warn")
            return RedirectResponse("/app#danger", status_code=303)
        store.delete_tenant(tenant["id"])
        return message(request, "Disconnected and deleted",
                       "We've deleted all reports and team access for your company. To finish, remove our app from "
                       "your tenant: Microsoft Entra admin center > Entra ID > Enterprise apps > "
                       "Tenvaultix 365 Health Check > Properties > Delete.",
                       actions=[("Back to home", "/")], kind="good")

    # ------------------------------------------------------------ Azure spend

    def azure_view(tenant: dict, refresh: bool = False) -> dict:
        """This month's Azure costs: from the cache if under an hour old, else fresh from Microsoft."""
        cached = store.get_costs(tenant["id"])
        if not refresh and azure_costs.is_fresh(cached):
            return cached
        if stopped():  # show what we have; don't use the app's Azure access
            return cached or {"state": "error", "error": "Reading Azure costs is paused for maintenance."}
        try:
            data = azure_costs.fetch(arm_factory(tenant["id"]))
        except Exception as exc:  # a bad answer must not break the page
            log.exception("Azure costs for %s crashed", tenant["id"])
            data = {"state": "error", "error": "Reading Azure costs hit an unexpected error.",
                    "code_text": f"{type(exc).__name__}: {str(exc)[:200]}"}
        if data["state"] == "error":
            record("azure", problems.code_for(data.get("code_text"), "azure-error"),
                   data.get("code_text") or data.get("error"), tenant["id"])
            if cached and cached.get("state") == "ok":  # keep showing the last good figures, marked as old
                data = {**{k: v for k, v in cached.items() if k != "fetched_at"},
                        "stale_error": data.get("error"), "good_at": cached.get("good_at") or cached["fetched_at"]}
        store.save_costs(tenant["id"], data)
        return store.get_costs(tenant["id"])

    @app.get("/app/azure")
    def azure(request: Request):
        user, tenant, role = membership(request)
        if not user:
            return RedirectResponse("/login?next=/app/azure", status_code=303)
        if not (tenant and role):
            return RedirectResponse("/app", status_code=303)
        costs = azure_view(tenant)
        chart = azure_costs.chart(costs["days"]) if costs.get("state") == "ok" else None
        return render(request, "azure.html", costs=costs, chart=chart, tenant_name=tenant["name"] or "Your company",
                      role=role, demo=False)

    @app.post("/app/azure/refresh")
    def azure_refresh(request: Request, csrf: str = Form("")):
        user, tenant, role = membership(request)
        if not (tenant and role) or not csrf_ok(request, csrf):
            return RedirectResponse("/app/azure", status_code=303)
        cached = store.get_costs(tenant["id"])
        if cached and utcnow() - datetime.fromisoformat(cached["fetched_at"]) < timedelta(minutes=5):
            flash(request, "These figures were updated a moment ago. Azure itself updates costs every few hours.")
        else:
            azure_view(tenant, refresh=True)
        return RedirectResponse("/app/azure", status_code=303)

    # ------------------------------------------------------------ Tenvaultix console (/admin)

    add_console(app, store=store, settings=settings, render=render, message=message, flash=flash, csrf_ok=csrf_ok,
                is_ops=is_ops, record=record, credential_check=credential_check, tenant_lookup=tenant_lookup,
                client_ip=client_ip)

    # ------------------------------------------------------------ online payments (/app/billing, Razorpay)

    add_billing(app, store=store, settings=settings, render=render, message=message, flash=flash, csrf_ok=csrf_ok,
                membership=membership, record=record, razorpay=razorpay, payu=payu)

    return app
