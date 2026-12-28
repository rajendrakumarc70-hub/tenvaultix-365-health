import json
import re
from datetime import date, datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from app import demo, scheduler, servers
from app.db import Store
from app.graph import AuthError, GraphClient, GraphError
from app.web import create_app

from .fakes import TENANT, FakeAuth, FakeGraph, make_settings, tenant_resolver, tenant_routes
from .test_web import ADMIN, OUTSIDER, STAFF, csrf

NOW = datetime(2026, 12, 28, 9, 40, tzinfo=timezone.utc)
TODAY = NOW.date()


class Refusing:
    """Microsoft Defender before the server-checks app is approved (or for a reason given)."""

    def __init__(self, exc):
        self.exc = exc

    def get(self, *a, **k):
        raise self.exc

    get_all = iter_all = get


class ServersWorld:
    def __init__(self, tmp_path, configured=True):
        self.store = Store(tmp_path / "test.db")
        self.auth = FakeAuth(ADMIN)
        self.defender = Refusing(AuthError("AADSTS700016: Application not found in the directory"))
        self.asked: list[str] = []
        extra = {"servers_client_id": "servers-app-456", "servers_client_secret": "s2"} if configured else {}

        def factory(tenant_id):
            self.asked.append(tenant_id)
            return self.defender

        self.app = create_app(settings=make_settings(**extra), store=self.store,
                              graph_factory=lambda tid: FakeGraph(tenant_routes(premium=True)),
                              resolver=tenant_resolver(), auth=self.auth, tenant_lookup=lambda d: None,
                              sleep=lambda s: None, defender_factory=factory)

    def client(self, user=None) -> TestClient:
        client = TestClient(self.app)
        if user:
            self.auth.user = user
            assert client.get("/login", follow_redirects=True).status_code == 200
        return client

    def connect(self, client):
        location = client.get("/connect/start", follow_redirects=False).headers["location"]
        state = re.search(r"state=([^&]+)", location).group(1)
        return client.get(f"/connect/callback?admin_consent=True&tenant={TENANT}&state={state}", follow_redirects=True)

    def owner(self):
        ada = self.client(ADMIN)
        self.connect(ada)
        return ada

    def turn_on_and_approve(self, ada):
        """Owner turns server checks on; Microsoft's approval page sends them back; we read Defender."""
        token = csrf(ada)
        location = ada.post("/app/servers/on", data={"csrf": token}, follow_redirects=False).headers["location"]
        assert location.startswith(f"https://login.microsoftonline.com/{TENANT}/v2.0/adminconsent?")
        state = re.search(r"state=([^&]+)", location).group(1)
        self.defender = demo.DemoDefender()
        return ada.get(f"/app/servers/callback?admin_consent=True&tenant={TENANT}&state={state}",
                       follow_redirects=True)


@pytest.fixture
def sw(tmp_path):
    return ServersWorld(tmp_path)


# ---------------------------------------------------------------- reading Defender

def test_windows_versions_and_linux_are_servers_but_laptops_are_not():
    assert servers.os_info("WindowsServer2016")["label"] == "Windows Server 2016"
    assert servers.os_info("WindowsServer2012R2")["label"] == "Windows Server 2012 R2"
    assert servers.os_info("WindowsServer2012")["label"] == "Windows Server 2012"
    assert servers.os_info("Windows Server", build=17763)["label"] == "Windows Server 2019"
    assert servers.os_info("WindowsServer", version="10.0.20348.3807")["label"] == "Windows Server 2022"
    assert servers.os_info("WindowsServer")["label"] == "Windows Server"
    assert servers.os_info("Ubuntu")["family"] == "linux"
    for laptop in ("Windows10", "Windows11", "macOS", "iOS", "", None):
        assert servers.os_info(laptop) is None


def test_exchange_versions_from_build_numbers():
    assert servers.exchange_info("15.2.1748.24")["label"] == "Exchange Server 2019"
    assert servers.exchange_info("15.2.1748.24")["supported"] is False
    assert servers.exchange_info("15.2.2562.58") == {"label": "Exchange Server SE", "version": "15.2.2562.58",
                                                      "supported": True, "ended": None}
    assert servers.exchange_info("15.1.2507.77")["label"] == "Exchange Server 2016"
    assert servers.exchange_info("15.0.1497.2")["label"] == "Exchange Server 2013"
    assert servers.exchange_info("") is None


def test_fetch_keeps_servers_only_and_no_addresses():
    facts = demo.servers(NOW)
    names = [s["name"] for s in facts["servers"]]
    assert names == ["APP01", "BACKUP01", "DC01", "EX01", "FS01", "TALLY-SRV"]  # not the laptop, not WEB01
    assert facts["discovered"] == [{"name": "WEB01", "os": "Windows Server 2019", "last_seen": "2026-12-26T09:40:00Z"}]
    by = {s["name"]: s for s in facts["servers"]}
    assert by["FS01"]["vulns"] == {"critical": 2, "high": 1, "exploited": 3, "software": ["Windows Server 2019"],
                                   "updates": ["December 2026 Security Updates"]}
    assert by["EX01"]["exchange"]["label"] == "Exchange Server 2019"
    assert by["TALLY-SRV"]["av"] == {"mode": "off", "signatures": True}
    assert by["APP01"]["where"] == "Azure" and by["DC01"]["where"] == "Office or hosting"
    stored = json.dumps(facts)
    assert "10.0.0.5" not in stored and "CVE-" not in stored  # no IP addresses, no raw vulnerability list


def test_fetch_copes_with_missing_licences_and_no_devices():
    class Partial(demo.DemoDefender):
        def iter_all(self, path, params=None, limit=None):
            if path != "/api/machines":
                raise GraphError(403, "Forbidden", "The application does not have the required permissions")
            yield from super().iter_all(path, params, limit)

    facts = servers.fetch(Partial(NOW), NOW)
    assert facts["antivirus"] == "unavailable" and facts["vulnerabilities"] == "unavailable"
    assert all(s["vulns"] is None for s in facts["servers"])
    view = servers.assess(facts, today=TODAY)
    assert any(title == "Missing updates and security holes" for title, _ in view["blind"])
    assert {r["updates"]["text"] for r in view["rows"]} == {"Unknown"}

    class Empty:
        def get_all(self, path, params=None, limit=None):
            raise GraphError(404, "NotFound", "No machines")

        def iter_all(self, path, params=None, limit=None):
            raise GraphError(404, "NotFound", "No data")

    facts = servers.fetch(Empty(), NOW)
    assert facts["servers"] == [] and facts["vulnerabilities"] == "ok"


def test_rules_put_the_most_serious_first():
    view = servers.assess(demo.servers(NOW), {}, TODAY)
    top = [(f["level"], f["server"]) for f in view["findings"]][:4]
    assert top == [("urgent", "FS01"), ("urgent", "EX01"), ("urgent", "TALLY-SRV"), ("check", "TALLY-SRV")]
    titles = " | ".join(f["title"] for f in view["findings"])
    assert "DC01 runs Windows Server 2016: no security fixes after 12 Jan 2027" in titles
    assert "BACKUP01 hasn't reported to Microsoft Defender for 9 days" in titles
    assert "Defender is only watching on EX01, not blocking" in titles  # passive, and nobody told us why
    assert "WEB01 was seen on your network but isn't protected by Defender" in titles
    assert view["kpis"] == {"servers": 6, "not_protected": 1, "urgent": 3, "checks": 6, "protected": 4}

    later = servers.assess(demo.servers(NOW), {}, date(2027, 1, 13))  # the day after support ends
    dc = [f for f in later["findings"] if f["server"] == "DC01"]
    assert dc[0]["level"] == "urgent" and "gets no security fixes" in dc[0]["title"]


def test_owner_note_about_another_antivirus_replaces_the_passive_warning():
    view = servers.assess(demo.servers(NOW), {"e01": {"antivirus": "Sophos"}}, TODAY)
    assert not any("EX01, not blocking" in f["title"] for f in view["findings"])
    ex = next(r for r in view["rows"] if r["name"] == "EX01")
    assert ex["protection"] == {"text": "Sophos (you told us)", "tone": "info"}
    assert view["blind"][0][0] == "Sophos on EX01"


def test_refusals_are_explained():
    assert servers.classify(AuthError("AADSTS700016: app not found"))[0] == "consent"
    assert servers.classify(AuthError("AADSTS500011: resource principal not found"))[0] == "no-defender"
    assert servers.classify(GraphError(403, "Forbidden", "missing roles"))[0] == "permission"
    assert servers.classify(GraphError(500, "Oops", "x"))[0] == "error"
    assert servers.clean_antivirus("  Sophos   Central ") == "Sophos Central"
    assert servers.clean_antivirus("") == ""
    assert servers.clean_antivirus("<script>") is None


def test_defender_token_only_goes_to_defender():
    sent = []
    client = GraphClient(lambda: sent.append(1) or "t", root=servers.DEFENDER_ROOT, hosts=servers.DEFENDER_HOSTS)
    with pytest.raises(GraphError) as err:
        client.get("https://graph.microsoft.com/v1.0/users")
    assert err.value.code == "unexpectedHost" and sent == []


def test_consent_link_asks_for_the_server_app_only():
    url = servers.consent_url(make_settings(servers_client_id="servers-app-456"), TENANT, "s1")
    assert "client_id=servers-app-456" in url and "client-123" not in url
    assert "api.securitycenter.microsoft.com%2F.default" in url
    assert "redirect_uri=http%3A%2F%2Ftestserver%2Fapp%2Fservers%2Fcallback" in url


# ---------------------------------------------------------------- the page and the switch

def test_off_until_the_owner_turns_it_on(sw):
    ada = sw.owner()
    page = ada.get("/app/servers")
    assert "Server checks: <b>Off</b>" in page.text and "Turn on server checks</button>" in page.text
    assert "Vulnerability.Read.All" in page.text
    assert 'href="/app/servers">Turn on server checks</a>' in ada.get("/app").text  # dashboard card
    assert sw.asked == []  # nothing read from Defender while it's off


def test_turning_on_needs_microsofts_approval_then_reads_the_servers(sw):
    ada = sw.owner()
    page = sw.turn_on_and_approve(ada)
    assert "Server checks: <b>On</b>" in page.text
    assert "FS01 has 3 security holes attackers have tools for" in page.text
    assert "What we couldn't check" in page.text and "The virtualization host" in page.text
    row = sw.store.servers_state(TENANT)
    assert row["enabled"] == 1 and row["state"] == "ok" and row["enabled_by"] == ADMIN["email"]
    dash = ada.get("/app").text
    assert "6 servers" in dash and "3 need attention today" in dash
    assert [a["action"] for a in sw.store.list_audit(prefix="servers.")] == ["servers.approved", "servers.on"]


def test_turning_on_again_needs_no_new_approval(sw):
    ada = sw.owner()
    sw.defender = demo.DemoDefender()  # approved earlier: Defender answers straight away
    page = ada.post("/app/servers/on", data={"csrf": csrf(ada)}, follow_redirects=True)
    assert "Server checks are on" in page.text and "EX01" in page.text


def test_callback_rejects_forged_or_foreign_approvals(sw):
    ada = sw.owner()
    ada.post("/app/servers/on", data={"csrf": csrf(ada)}, follow_redirects=False)
    assert "Waiting for approval" in ada.get("/app/servers").text  # left Microsoft's page without approving
    page = ada.get(f"/app/servers/callback?admin_consent=True&tenant={TENANT}&state=forged")
    assert "expired" in page.text
    assert sw.store.servers_state(TENANT)["state"] == "consent" and sw.asked == [TENANT]  # only the first probe

    location = ada.post("/app/servers/approve", data={"csrf": csrf(ada)}, follow_redirects=False).headers["location"]
    state = re.search(r"state=([^&]+)", location).group(1)
    page = ada.get(f"/app/servers/callback?admin_consent=True&tenant={OUTSIDER['tid']}&state={state}")
    assert "Different organization" in page.text


def test_company_without_defender_is_told_plainly(sw):
    ada = sw.owner()
    location = ada.post("/app/servers/on", data={"csrf": csrf(ada)}, follow_redirects=False).headers["location"]
    state = re.search(r"state=([^&]+)", location).group(1)
    page = ada.get(f"/app/servers/callback?tenant={TENANT}&state={state}&error=invalid_request"
                   "&error_description=AADSTS650052%3A+The+app+needs+access+to+a+service")
    assert "Microsoft Defender isn&#39;t set up yet" in page.text
    assert sw.store.servers_state(TENANT)["state"] == "no-defender"


def test_viewers_see_servers_but_cant_change_anything(sw):
    ada = sw.owner()
    sw.turn_on_and_approve(ada)
    ada.post("/app/team", data={"csrf": csrf(ada), "email": "bob@contoso.example"})
    bob = sw.client(STAFF)
    page = bob.get("/app/servers")
    assert "FS01" in page.text and "Turn off server checks" not in page.text and "Another antivirus?" not in page.text
    bob.post("/app/servers/off", data={"csrf": csrf(bob)})
    bob.post("/app/servers/antivirus", data={"csrf": csrf(bob), "server": "e01", "antivirus": "Sophos"})
    assert sw.store.servers_state(TENANT)["enabled"] == 1 and sw.store.server_notes(TENANT) == {}


def test_other_companies_see_nothing(sw):
    ada = sw.owner()
    sw.turn_on_and_approve(ada)
    eve = sw.client(OUTSIDER)
    assert "FS01" not in eve.get("/app/servers", follow_redirects=True).text
    assert "FS01" not in sw.client().get("/app/servers", follow_redirects=True).text  # signed out


def test_owner_can_say_which_antivirus_protects_a_server(sw):
    ada = sw.owner()
    sw.turn_on_and_approve(ada)
    page = ada.post("/app/servers/antivirus", data={"csrf": csrf(ada), "server": "e01", "antivirus": " Sophos "},
                    follow_redirects=True)
    assert "Noted: Sophos protects EX01." in page.text and "Sophos (you told us)" in page.text
    page = ada.post("/app/servers/antivirus", data={"csrf": csrf(ada), "server": "e01", "antivirus": "<b>x</b>"},
                    follow_redirects=True)
    assert "Type the antivirus product" in page.text
    ada.post("/app/servers/antivirus", data={"csrf": csrf(ada), "server": "not-ours", "antivirus": "ESET"})
    ada.post("/app/servers/antivirus", data={"csrf": "wrong", "server": "f01", "antivirus": "ESET"})
    assert list(sw.store.server_notes(TENANT)) == ["e01"]
    ada.post("/app/servers/antivirus", data={"csrf": csrf(ada), "server": "e01", "antivirus": ""})
    assert sw.store.server_notes(TENANT) == {}


def test_turning_off_deletes_what_we_kept(sw):
    ada = sw.owner()
    sw.turn_on_and_approve(ada)
    ada.post("/app/servers/antivirus", data={"csrf": csrf(ada), "server": "e01", "antivirus": "Sophos"})
    ada.post("/app/servers/off", data={"csrf": "wrong"})
    assert sw.store.servers_state(TENANT)["enabled"] == 1
    page = ada.post("/app/servers/off", data={"csrf": csrf(ada)}, follow_redirects=True)
    assert "deleted the server details" in page.text and "Enterprise applications" in page.text
    assert sw.store.servers_state(TENANT) is None and sw.store.server_notes(TENANT) == {}
    assert "FS01" not in page.text


def test_check_now_is_limited(sw):
    ada = sw.owner()
    sw.turn_on_and_approve(ada)
    reads = len(sw.asked)
    page = ada.post("/app/servers/check", data={"csrf": csrf(ada)}, follow_redirects=True)
    assert "We checked a few minutes ago" in page.text and len(sw.asked) == reads


def test_a_failed_read_keeps_the_last_results(sw):
    ada = sw.owner()
    sw.turn_on_and_approve(ada)
    sw.defender = Refusing(GraphError(403, "Forbidden", "missing application roles"))
    assert servers.refresh(sw.store, TENANT, lambda tid: sw.defender) == "permission"
    page = ada.get("/app/servers")
    assert "Almost there" in page.text and "FS01" in page.text and "Approve on Microsoft" in page.text


def test_not_offered_when_the_server_app_isnt_set_up(tmp_path):
    w = ServersWorld(tmp_path, configured=False)
    ada = w.owner()
    page = ada.get("/app/servers")
    assert "Coming soon to your account" in page.text and "Turn on server checks</button>" not in page.text
    ada.post("/app/servers/on", data={"csrf": csrf(ada)})
    assert w.store.servers_state(TENANT) is None


def test_sample_servers_page_is_public(sw):
    page = sw.client().get("/demo/servers")
    assert page.status_code == 200 and "Sample servers" in page.text and "Sophos (you told us)" in page.text
    assert 'action="/app/servers/' not in page.text  # no forms on the sample


def test_disconnecting_deletes_server_data(sw):
    ada = sw.owner()
    sw.turn_on_and_approve(ada)
    ada.post("/app/servers/antivirus", data={"csrf": csrf(ada), "server": "e01", "antivirus": "Sophos"})
    ada.post("/app/disconnect", data={"csrf": csrf(ada), "confirm": "DELETE"})
    assert sw.store.servers_state(TENANT) is None and sw.store.server_notes(TENANT) == {}


# ---------------------------------------------------------------- daily reads

def test_scheduler_reads_each_company_about_once_a_day(sw):
    ada = sw.owner()
    sw.turn_on_and_approve(ada)
    read = []

    def refresh(tid):
        read.append(tid)
        return servers.refresh(sw.store, tid, lambda t: demo.DemoDefender())

    def a_day_later():
        with sw.store._conn() as db:
            db.execute("UPDATE servers SET tried_at = ?", ((datetime.now(timezone.utc) - timedelta(hours=21))
                                                           .isoformat(timespec="seconds"),))

    assert scheduler.servers_watch(sw.store, refresh) == 0  # just read
    a_day_later()
    assert scheduler.servers_watch(sw.store, refresh, paused=lambda: True) == 0
    assert scheduler.servers_watch(sw.store, refresh) == 1
    assert scheduler.servers_watch(sw.store, refresh) == 0
    a_day_later()
    sw.store.save_licence(TENANT, {"status": "suspended"}, "test", "suspended")
    assert scheduler.servers_watch(sw.store, refresh) == 0  # ended or suspended: last results stay, no new reads
    assert read == [TENANT]


def test_turned_off_during_a_read_stays_off(sw):
    ada = sw.owner()
    sw.turn_on_and_approve(ada)
    facts = demo.servers(NOW)
    sw.store.servers_turn_off(TENANT)
    sw.store.save_servers(TENANT, facts)
    sw.store.servers_failed(TENANT, "error", "x")
    assert sw.store.servers_state(TENANT) is None
