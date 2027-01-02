"""No free trial: a company connects, pays for a plan, and only then gets its first report."""
import pytest
from fastapi.testclient import TestClient

from app import licensing

from .fakes import TENANT
from .test_payu import PayUWorld
from .test_web import ADMIN, World, csrf


@pytest.fixture
def pw(tmp_path):
    world = PayUWorld(tmp_path)
    world.store.set_option("trial_days", "0")
    return world


def test_a_company_without_a_trial_or_licence_is_not_paid_yet():
    st = licensing.state({"plan": "trial"})
    assert st["key"] == "unpaid" and st["label"] == "Not paid yet" and not st["can_scan"]
    assert licensing.state({"plan": "trial", "trial_ends": "2999-01-01T00:00:00+00:00"})["key"] == "trial"
    assert licensing.state({"plan": "trial", "trial_ends": "2000-01-01T00:00:00+00:00"})["key"] == "trial_ended"
    assert licensing.plan_label({"plan": "trial"}, {"name": "Free trial"}) == "No plan yet"
    assert licensing.plan_label({"plan": "essentials", "paid_until": "2999-01-01"}, {"name": "Essentials"}) \
        == "Essentials"


def test_connecting_leads_to_paying_then_the_first_report(pw):
    ada = pw.client(ADMIN)
    r = pw.connect(ada)
    assert r.url.path == "/app/billing" and "Choose a plan and pay" in r.text
    assert not pw.store.list_scans(TENANT) and not pw.store.running_scan(TENANT)
    tenant = pw.store.get_tenant(TENANT)
    assert tenant["trial_ends"] is None and licensing.state(tenant)["key"] == "unpaid"

    dash = ada.get("/app").text
    assert "One step left: choose a plan" in dash and "No plan yet" in dash and "Free trial" not in dash
    assert "first report starts as soon as you've paid for a plan" in dash and 'Press "Run scan now"' not in dash
    assert not pw.store.list_scans(TENANT)  # the dashboard doesn't scan an unpaid company
    page = ada.post("/app/scan", data={"csrf": csrf(ada)}, follow_redirects=True).text
    assert "Choose a plan first" in page and not pw.store.list_scans(TENANT)

    pw.details(ada)
    pw.subscribe(ada)
    sub = pw.sub()
    pw.payu.pay(sub["id"])
    pw.back_from_payu(sub["id"])
    assert licensing.state(pw.store.get_tenant(TENANT))["key"] == "active"
    ada.get("/app")  # the first report starts by itself once they've paid
    assert len(pw.store.list_scans(TENANT)) == 1
    ada.get("/app")
    assert len(pw.store.list_scans(TENANT)) == 1  # and only once


def test_without_online_payment_the_dashboard_points_to_contact(tmp_path):
    world = World(tmp_path)
    world.store.set_option("trial_days", "0")
    ada = world.client(ADMIN)
    assert world.connect(ada).url.path == "/app"
    dash = ada.get("/app").text
    assert "One step left: choose a plan" in dash and "mailto:help@tenvaultix.example" in dash
    page = ada.post("/app/scan", data={"csrf": csrf(ada)}, follow_redirects=True).text
    assert "doesn&#39;t have a plan yet" in page or "doesn't have a plan yet" in page


def test_the_site_stops_offering_a_free_trial(pw):
    visitor = TestClient(pw.app)
    home = visitor.get("/").text
    assert "free trial" not in home.lower() and "days free" not in home
    assert "Get started" in home and "Buy Essentials" in home and "cancel any time" in home
    connect = visitor.get("/connect").text
    assert "Choose a plan" in connect and "free trial" not in connect.lower()

    pw.store.set_option("trial_days", "14")
    home = visitor.get("/").text
    assert "Start free trial" in home and "14-day free trial" in home


def test_the_console_turns_the_trial_off_and_flags_unpaid_companies(tmp_path):
    world = PayUWorld(tmp_path)
    ada = world.client(ADMIN)
    page = ada.get("/admin/pricing").text
    assert "0 = no free trial" in page
    token = csrf(ada)
    page = ada.post("/admin/pricing/trial", data={"csrf": token, "trial_days": "0"}, follow_redirects=True).text
    assert "Free trial off" in page and world.store.trial_days() == 0
    world.connect(ada)
    assert "Connected but not paid" in ada.get("/admin/customers?show=attention").text or \
        "Connected but not paid" in ada.get("/admin").text
    page = ada.post("/admin/pricing/trial", data={"csrf": token, "trial_days": "7"}, follow_redirects=True).text
    assert "New trials now last 7 days" in page and world.store.trial_days() == 7


def test_buy_goes_to_paying_for_that_plan_even_when_already_connected(pw):
    assert 'href="/buy/essentials"' in TestClient(pw.app).get("/").text
    ada = pw.client(ADMIN)
    pw.connect(ada)
    r = ada.get("/buy/essentials", follow_redirects=False)
    assert r.headers["location"] == "/app/billing?plan=essentials#plan-essentials"
    page = ada.get(r.headers["location"]).text
    assert "You chose Essentials" in page  # billing details come first
    r = ada.post("/app/billing/details", data={
        "csrf": csrf(ada), "legal_name": "Contoso Dental", "email": "accounts@contoso.example", "country": "IN",
        "state_code": "29", "address": "Bengaluru", "phone": "9876543210"}, follow_redirects=False)
    assert r.headers["location"] == "/app/billing#plan-essentials"
    page = ada.get("/app/billing").text
    assert 'class="card plan-card chosen" id="plan-essentials"' in page and "Your choice" in page
    pw.subscribe(ada)
    assert "Pay on PayU" in ada.get("/app/billing").text and "Your choice" not in ada.get("/app/billing").text


def test_buy_before_connecting_remembers_the_plan(pw):
    ada = pw.client(ADMIN)
    assert ada.get("/buy/business", follow_redirects=False).headers["location"] == "/connect"
    page = pw.connect(ada)
    assert page.url.path == "/app/billing" and "You chose Business" in page.text
    for wrong in ("partner", "trial", "nope"):
        assert ada.get(f"/buy/{wrong}", follow_redirects=False).headers["location"] == "/#pricing"


@pytest.mark.parametrize("trial", ["0", "14"])
def test_every_console_page_opens_for_a_company_without_a_licence_record(tmp_path, trial):
    """A company that connected on its own (no licence set up in the console first) has no account row. Opening it
    in the console used to crash on the missing price."""
    world = PayUWorld(tmp_path)
    world.store.set_option("trial_days", trial)
    ada = world.client(ADMIN)
    world.connect(ada)
    assert world.store.get_account(TENANT) is None
    staff = TestClient(world.app, raise_server_exceptions=True)
    staff.cookies = ada.cookies
    for path in ("/admin", "/admin/scorecard", "/admin/customers", f"/admin/customers/{TENANT}",
                 "/admin/customers.csv", "/admin/licences", "/admin/billing", "/admin/pricing", "/admin/errors",
                 "/admin/security", "/admin/backup"):
        r = staff.get(path)
        assert r.status_code == 200, path
    assert TENANT in staff.get(f"/admin/customers/{TENANT}").text
