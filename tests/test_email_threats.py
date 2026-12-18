from datetime import datetime, timedelta, timezone

from app import email_threats, scheduler
from app.checks import run_checks
from app.graph import GraphError

from .fakes import TENANT, FakeGraph, tenant_routes
from .test_web import ADMIN, OUTSIDER, World, csrf

NOW = datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc)


def raw(title, status="new", days=1, now=NOW, **extra):
    return {"id": title[:12].replace(" ", "-"), "title": title, "status": status, "severity": "high",
            "createdDateTime": (now - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%S.1234567Z"), **extra}


def test_parse_keeps_people_and_emails_but_only_safe_links():
    a = email_threats.parse(raw("Email reported by user as malware or phish", alertWebUrl="https://evil.example/x",
                                evidence=[
        {"@odata.type": "#microsoft.graph.security.userEvidence",
         "userAccount": {"displayName": "Ada Admin", "userPrincipalName": "Ada@Contoso.example"}},
        {"@odata.type": "#microsoft.graph.security.analyzedMessageEvidence", "subject": "Pay now",
         "recipientEmailAddress": "ada@contoso.example", "p1Sender": {"emailAddress": "x@bad.example"},
         "deliveryAction": "delivered", "urls": ["https://bad.example/login"]}]))
    assert a["people"] == ["Ada Admin (ada@contoso.example)"] and a["url"] is None
    assert a["messages"][0]["sender"] == "x@bad.example" and "urls" not in a["messages"][0]
    assert a["created"] == "2026-12-17T12:00:00+00:00"  # 7 decimal places from Microsoft read fine
    ok = email_threats.parse(raw("x", alertWebUrl="https://security.microsoft.com/alerts/1"))
    assert ok["url"] == "https://security.microsoft.com/alerts/1"


def test_alerts_are_explained_in_plain_words():
    hacked = email_threats.explain(email_threats.parse(raw("User restricted from sending email", evidence=[
        {"@odata.type": "#microsoft.graph.security.mailboxEvidence", "displayName": "Bob Staff",
         "primaryAddress": "bob@contoso.example"}])), now=NOW)
    assert hacked["urgency"] == "urgent" and hacked["headline"].startswith("Bob Staff looks hacked")
    assert hacked["new"] is False and hacked["link"] == email_threats.RESTRICTED and hacked["steps"]
    clicked = email_threats.explain(email_threats.parse(raw("A potentially malicious URL click was detected")))
    assert clicked["urgency"] == "urgent" and clicked["headline"].startswith("Someone clicked")
    other = email_threats.explain(email_threats.parse(raw("Something new from Microsoft")))
    assert other["urgency"] == "info" and other["headline"] == "Something new from Microsoft"


def test_view_puts_the_urgent_open_alert_first():
    rows = [{"data": email_threats.parse(raw(t, s, d)), "first_seen": None} for t, s, d in [
        ("Email messages containing malicious URL removed after delivery", "new", 1),
        ("User restricted from sending email", "resolved", 2),
        ("A potentially malicious URL click was detected", "new", 3),
        ("Email reported by user as malware or phish", "new", 10)]]
    v = email_threats.view(rows, now=NOW)
    assert [a["kind"] for a in v["alerts"]] == ["clicked", "reported", "removed", "hacked"]
    assert v["urgent"]["kind"] == "clicked" and v["active"] == 3 and v["week"] == 3 and v["total"] == 4


def test_check_fails_for_an_open_urgent_alert_and_passes_when_there_are_none():
    def check(alerts):
        return next(r for r in run_checks({"email_alerts": alerts, "unavailable": {}}) if r["id"] == "EML-006")
    hacked = email_threats.parse(raw("User restricted from sending email"))
    reported = email_threats.parse(raw("Email reported by user as malware or phish"))
    assert check([hacked, reported])["status"] == "fail"
    assert check([reported])["status"] == "warn"
    assert check([{**hacked, "status": "resolved"}])["status"] == "info"
    assert check([])["status"] == "pass"


def test_scan_saves_alerts_and_the_dashboard_warns(tmp_path):
    w = World(tmp_path)
    ada = w.client(ADMIN)
    w.connect(ada)
    assert [a["id"] for a in w.store.list_email_alerts(TENANT)] == ["fa-1", "fa-2"]
    page = ada.get("/app").text
    assert 'class="banner bad"' in page and "Bob Staff looks hacked" in page and 'href="/app/threats#a-fa-1"' in page
    assert "Email threats" in page and "1</b> open" in page
    full = ada.get("/app/threats").text
    assert "Reset the password and sign the person out everywhere" in full
    assert "https://security.microsoft.com/alerts/fa-1?tid=t" in full and "evil.example" not in full
    assert "“Your invoice is overdue” from billing@lookalike.example" in full and "Resolved" in full
    report = ada.get(f"/app/report/{w.store.latest_scan(TENANT)['id']}").text
    assert "Phishing, spam and hacked-account alerts" in report


def test_missing_permission_asks_the_owner_to_approve(tmp_path):
    routes = tenant_routes(premium=True)
    routes["/security/alerts_v2"] = GraphError(403, "Forbidden", "Missing role SecurityAlert.Read.All")
    w = World(tmp_path, graph_routes=routes)
    ada = w.client(ADMIN)
    w.connect(ada)
    page = ada.get("/app").text
    assert "Switch on email threat alerts" in page and "/connect/start" in page and 'class="banner bad"' not in page
    assert "email_alerts" in w.store.latest_scan(TENANT)["meta"]["no_permission"]


def test_alert_watch_reads_active_companies_every_30_minutes(tmp_path):
    w = World(tmp_path)
    ada = w.client(ADMIN)
    w.connect(ada)
    calls = []

    def alerts(tid):
        calls.append(tid)
        return email_threats.fetch(FakeGraph(w.routes))
    w.routes["/security/alerts_v2"].append(raw("Email sending limit exceeded", days=0,
                                               now=datetime.now(timezone.utc)))
    assert scheduler.watch(w.store, alerts) == 1  # only the new one counts
    assert scheduler.watch(w.store, alerts) is None and calls == [TENANT]  # not again within 30 minutes
    w.store.set_option(scheduler.WATCH_KEY, (datetime.now(timezone.utc) - timedelta(minutes=31)).isoformat())
    assert scheduler.watch(w.store, lambda tid: (_ for _ in ()).throw(GraphError(403, "Forbidden", "no"))) == 0
    w.store.set_option(scheduler.WATCH_KEY, "")
    assert scheduler.watch(w.store, alerts, paused=lambda: True) == 0


def test_alerts_go_with_a_disconnect_and_stay_private(tmp_path):
    w = World(tmp_path)
    ada = w.client(ADMIN)
    w.connect(ada)
    eve = w.client(OUTSIDER)
    assert "Bob Staff" not in eve.get("/app/threats", follow_redirects=True).text
    ada.post("/app/disconnect", data={"csrf": csrf(ada), "confirm": "delete"})
    assert w.store.list_email_alerts(TENANT) == []


def test_sample_report_shows_the_alert_story(tmp_path):
    page = World(tmp_path).client().get("/demo").text
    assert "Phishing, spam and hacked-account alerts" in page and "User restricted from sending email" in page
