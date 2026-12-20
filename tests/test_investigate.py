"""Account investigations: the evidence read from Microsoft, the fixed-rule verdict, the AI write-up with checked
citations, and who may run and see them."""
import json
import re
from types import SimpleNamespace

from fastapi.testclient import TestClient

from app import ai, investigate, safety
from app.db import Store
from app.investigate import Investigation
from app.web import create_app

from .fakes import TENANT, FakeAuth, FakeGraph, FakeWriter, make_settings, tenant_resolver, tenant_routes
from .test_web import ADMIN, OUTSIDER, STAFF, csrf

DOMAINS = ["contoso.example", "contoso.onmicrosoft.com"]
STORY = {"summary": "Person 1's account shows a break-in.",
         "likely_cause": {"text": "Someone signed in from Lagos using an old mail app.", "evidence": ["E3", "E5"]},
         "timeline": [{"when": "18 Dec", "what": "Signed in from Lagos two hours after Mumbai.", "evidence": ["E3"]},
                      {"when": "19 Dec", "what": "Something the evidence doesn't show.", "evidence": ["E99"]}],
         "confidence": "high",
         "next_steps": [{"step": "Reset the password", "why": "To throw the attacker out.", "evidence": ["E3", "X1"]},
                        {"step": "Call the police", "why": "Uncited advice.", "evidence": []}],
         "gaps": []}


def bob(premium=True):
    return Investigation(FakeGraph(tenant_routes(premium)), DOMAINS).run("bob@contoso.example", [], [], None)


# ---------------------------------------------------------------- evidence and verdict

def test_a_hacked_looking_account_is_likely_compromised_with_every_sign_backed_by_evidence():
    data = bob()
    ids = {e["id"] for e in data["evidence"]}
    assert data["verdict"]["key"] == "likely" and data["verdict"]["impact"] == "high"  # an unverified app reaches mail
    keys = [s["key"] for s in data["signals"]]
    assert keys[:2] == ["hidden", "travel"]  # strongest first
    assert {"forwarding", "legacy", "new_method", "away", "failed", "risky_app"} <= set(keys)
    for s in data["signals"]:
        assert s["evidence"] and set(s["evidence"]) <= ids
    texts = [e["text"] for e in data["evidence"]]
    assert any("Lagos, NG" in t and "too far apart" in t for t in texts)
    assert "Signed in once with an old method that skips MFA (IMAP4)" in texts
    assert "Inbox rule 'Send to home' sends email to bob.home@mail.example" in texts
    assert not any("ada@contoso.example" in t and "Inbox rule" in t for t in texts)  # a copy inside the company is fine
    assert data["unknowns"] == []


def test_each_step_says_why_what_changes_what_might_break_and_how_to_undo():
    steps = bob()["steps"]
    titles = [s["title"] for s in steps]
    assert titles[0] == "Reset Bob Staff's password and sign them out everywhere"
    assert "Delete the inbox rule 'Send to home'" in titles and "Delete the inbox rule '..'" in titles
    assert titles.count("Check the new MFA method with the person") == 1
    for s in steps:
        assert s["why"] and s["where"] and s["changes"] and s["breaks"] and s["undo"]
    assert steps[0]["why"] == sorted(steps[0]["why"], key=lambda e: int(e[1:]))


def test_a_clean_admin_shows_no_signs():
    data = Investigation(FakeGraph(tenant_routes()), DOMAINS).run("ada@contoso.example", [], [], None)
    assert data["verdict"]["key"] == "clear" and data["signals"] == [] and data["steps"] == []
    assert "Holds admin roles: Global Administrator" in [e["text"] for e in data["evidence"]]


def test_without_entra_p1_sign_ins_are_listed_as_not_checked():
    data = bob(premium=False)
    assert data["unknowns"][0].startswith("Sign-in history: Needs Microsoft Entra ID P1")
    assert "travel" not in [s["key"] for s in data["signals"]]
    assert "no_mfa" in [s["key"] for s in data["signals"]]


def test_alerts_and_report_findings_become_evidence():
    alert = {"title": "User restricted from sending email", "urgency": "urgent", "status": "new",
             "created": "2026-12-18T10:00:00+00:00"}
    finding = {"title": "Email forwarding outside", "line": "Bob Staff (bob@contoso.example) → bob.home@mail.example"}
    data = Investigation(FakeGraph(tenant_routes()), DOMAINS).run("bob@contoso.example", [alert], [finding], None)
    alert_ev = next(e for e in data["evidence"] if e["kind"] == "alert")
    assert data["signals"][0]["key"] == "alert" and data["signals"][0]["evidence"] == [alert_ev["id"]]
    assert any(e["kind"] == "finding" and "Email forwarding outside" in e["text"] for e in data["evidence"])


def test_the_ai_sees_no_names_or_addresses_and_uncited_lines_are_dropped():
    data = bob()
    masker = ai.Masker(DOMAINS)
    text = investigate.dossier(data, masker)
    assert "@" not in text and "Bob Staff" not in text and "contoso.example" not in text
    assert json.loads(text)["verdict_by_rules"]["verdict"] == "Likely compromised"
    story, dropped = investigate.verify(json.loads(json.dumps(STORY)), investigate.evidence_ids(data))
    assert dropped == 2  # the timeline line citing E99 and the uncited step
    assert [t["evidence"] for t in story["timeline"]] == [["E3"]]
    assert story["next_steps"] == [{"step": "Reset the password", "why": "To throw the attacker out.", "evidence": ["E3"]}]
    story, dropped = investigate.verify({**STORY, "likely_cause": {"text": "x", "evidence": ["E99"]}}, {"E3"})
    assert dropped == 3 and story["likely_cause"] is None


# ---------------------------------------------------------------- the pages

class FakeClaude:
    def __init__(self):
        self.calls = []
        self.beta = SimpleNamespace(messages=SimpleNamespace(create=self._create))

    def _create(self, **kwargs):
        self.calls.append(kwargs)
        assert kwargs["output_config"]["format"]["schema"] is ai.INVESTIGATION_SCHEMA
        return SimpleNamespace(stop_reason="end_turn", content=[SimpleNamespace(type="text", text=json.dumps(STORY))])


class World:
    def __init__(self, tmp_path, premium=True, claude=None):
        self.store = Store(tmp_path / "inv.db")
        self.auth = FakeAuth(ADMIN)
        self.routes = tenant_routes(premium)
        self.claude = claude
        self.app = create_app(settings=make_settings(), store=self.store, graph_factory=lambda tid: FakeGraph(self.routes),
                              resolver=tenant_resolver(), auth=self.auth, tenant_lookup=lambda d: None,
                              sleep=lambda s: None, delegated_graph=lambda token: FakeWriter(),
                              assistant=ai.Assistant(client=claude) if claude else None)

    def client(self, user):
        c = TestClient(self.app)
        self.auth.user = user
        c.get("/login", follow_redirects=True)
        return c

    def connect(self, c):
        location = c.get("/connect/start", follow_redirects=False).headers["location"]
        state = re.search(r"state=([^&]+)", location).group(1)
        c.get(f"/connect/callback?admin_consent=True&tenant={TENANT}&state={state}", follow_redirects=True)


def start(c, upn="bob@contoso.example"):
    return c.post("/app/investigate", data={"csrf": csrf(c), "upn": upn}, follow_redirects=False)


def test_connections_page_and_dashboard_show_the_links(tmp_path):
    w = World(tmp_path)
    ada = w.client(ADMIN)
    w.connect(ada)
    dash = ada.get("/app").text
    assert 'href="/app/connections"' in dash and "linked risk" in dash
    page = ada.get("/app/connections").text
    assert "classic takeover pattern" in page and "Bob Staff" in page and "<svg class=\"map\"" in page
    assert "Investigate Bob Staff" in page and "Admins with no warning signs" in page and "Ada Admin" in page
    assert "Investigate Bob Staff" in ada.get("/app/threats").text


def test_owner_runs_an_investigation_and_it_is_logged(tmp_path):
    w = World(tmp_path)
    ada = w.client(ADMIN)
    w.connect(ada)
    r = start(ada)
    assert r.status_code == 303 and re.match(r"/app/investigations/\d+$", r.headers["location"])
    page = ada.get(r.headers["location"]).text
    assert "Likely compromised" in page and "Decided by fixed rules" in page
    assert "Microsoft itself raised an urgent alert about this account" in page  # the stored alert counts as a sign
    assert 'id="E3"' in page and 'href="#E3"' in page and "How to undo it" in page
    assert "Their mailbox, OneDrive files and Teams chats" in page  # what the account can reach, from the map
    assert "The AI assistant isn't set up on this server yet" in page  # the verdict doesn't need the AI
    assert any(a["action"] == "investigate" and a["detail"].endswith("bob@contoso.example")
               for a in w.store.list_audit())
    assert "Bob Staff" in ada.get("/app/connections").text and "Likely compromised" in ada.get("/app/connections").text


def test_ai_explains_with_names_hidden_and_drops_uncited_lines(tmp_path):
    w = World(tmp_path, claude=FakeClaude())
    ada = w.client(ADMIN)
    w.connect(ada)
    scan_id = w.store.latest_scan(TENANT)["id"]
    ada.post("/app/ai/settings", data={"csrf": csrf(ada), "enabled": "on", "language": "en",
                                       "next": f"/app/report/{scan_id}"})
    url = start(ada).headers["location"]
    inv_id = int(url.rsplit("/", 1)[1])
    ada.post(f"{url}/explain", data={"csrf": csrf(ada), "language": "en"})
    sent = json.dumps(w.claude.calls[0]["system"]) + json.dumps(w.claude.calls[0]["messages"])
    assert "@" not in sent and "Bob Staff" not in sent and "E3" in sent
    page = ada.get(url).text
    assert "Bob Staff&#39;s account shows a break-in." in page  # the label is swapped back for the real name
    assert "Signed in from Lagos two hours after Mumbai." in page
    assert "Something the evidence doesn" not in page and "Call the police" not in page
    assert "2 points without evidence were removed" in page
    assert w.store.ai_used_today(TENANT, "investigation") == 1
    assert w.store.investigation(TENANT, inv_id)["story"]["dropped"] == 2


def test_only_the_owner_can_investigate_or_read_investigations(tmp_path):
    w = World(tmp_path)
    ada = w.client(ADMIN)
    w.connect(ada)
    url = start(ada).headers["location"]
    ada.post("/app/team", data={"csrf": csrf(ada), "email": "bob@contoso.example"})
    viewer = w.client(STAFF)
    page = viewer.get("/app/connections").text
    assert "classic takeover pattern" in page and 'action="/app/investigate"' not in page
    start(viewer, "ada@contoso.example")
    assert len(w.store.list_investigations(TENANT)) == 1
    assert viewer.get(url).status_code == 404
    eve = w.client(OUTSIDER)
    assert "Bob Staff" not in eve.get(url, follow_redirects=True).text
    assert "Bob Staff" not in eve.get("/app/connections", follow_redirects=True).text


def test_limits_pauses_and_unknown_people(tmp_path, monkeypatch):
    w = World(tmp_path)
    ada = w.client(ADMIN)
    w.connect(ada)
    assert start(ada, "nobody@contoso.example").headers["location"] == "/app/connections"
    assert "couldn&#39;t find nobody@contoso.example" in ada.get("/app/connections").text
    start(ada, "not an address")
    safety.turn_on(w.store, "ops@tenvaultix.example")
    start(ada)
    safety.turn_off(w.store)
    assert w.store.list_investigations(TENANT) == []
    monkeypatch.setattr(investigate, "PER_DAY", 1)
    assert "/app/investigations/" in start(ada).headers["location"]
    assert start(ada).headers["location"] == "/app/connections"
    assert "today&#39;s limit for investigations" in ada.get("/app/connections").text


def test_old_scans_without_a_map_ask_for_a_new_scan(tmp_path):
    w = World(tmp_path)
    ada = w.client(ADMIN)
    w.connect(ada)
    latest = w.store.latest_scan(TENANT)
    meta = {k: v for k, v in latest["meta"].items() if k != "relations"}
    with w.store._conn() as db:
        db.execute("UPDATE scans SET meta = ? WHERE id = ?", (json.dumps(meta), latest["id"]))
    assert "Run a scan to build your map" in ada.get("/app/connections").text
    assert "Your map is built at the next scan" in ada.get("/app").text


def test_investigations_are_kept_for_a_while_and_go_with_a_disconnect(tmp_path):
    w = World(tmp_path)
    ada = w.client(ADMIN)
    w.connect(ada)
    data = bob()
    for _ in range(52):
        w.store.add_investigation(TENANT, data, "ada@contoso.example")
    assert len(w.store.list_investigations(TENANT, limit=100)) == 50
    ada.post("/app/disconnect", data={"csrf": csrf(ada), "confirm": "delete"})
    with w.store._conn() as db:
        assert db.one("SELECT COUNT(*) AS n FROM investigations")["n"] == 0
