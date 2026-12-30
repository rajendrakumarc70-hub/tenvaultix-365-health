"""The founder scorecard: anonymous funnel counts, the numbers worked out from customers, and the console page."""
import json
from datetime import date, datetime, timedelta, timezone

from app import scorecard
from app.db import Store, utcnow

from .fakes import TENANT
from .test_console import NEWCO, console_world, token
from .test_web import ADMIN, STAFF


def day(offset: int) -> str:
    return (date.today() + timedelta(days=offset)).isoformat()


def test_funnel_counts_keep_no_company_and_survive_a_disconnect(tmp_path):
    store = Store(tmp_path / "s.db")
    store.create_tenant(TENANT, "Contoso", "ada@contoso.example")
    for _ in range(2):  # only the first finished report counts
        scan = store.start_scan(TENANT)
        store.finish_scan(scan, [], {"score": 80, "grade": "B", "problems": 2, "urgent": 1, "waste": 12.5}, {})
    store.delete_tenant(TENANT)
    store.delete_tenant(TENANT)  # deleting again isn't a second disconnect
    assert store.funnel_counts() == {"connected": 1, "first-report": 1, "disconnected": 1}
    assert store.funnel_counts(since=utcnow() + timedelta(minutes=1)) == {}
    with store._conn() as db:  # works on SQLite and PostgreSQL alike
        columns = list(db.one("SELECT * FROM funnel_events LIMIT 1"))
    assert columns == ["id", "kind", "at"]


def test_week_keys_and_labels():
    assert scorecard.week_key(date(2026, 12, 20)) == "2026-W51"
    assert scorecard.week_label("2026-W51") == "14 Dec – 20 Dec 2026"
    assert scorecard.week_key(date(2027, 1, 1)) == "2026-W53"


def row(**extra):
    base = {"connected": True, "plan": "trial", "mrr": 0, "state": {"key": "trial"}, "paid_until": None,
            "last_scan": {"status": "done", "waste": 10, "urgent": 2}}
    return {**base, **extra}


def test_numbers_from_customers(tmp_path):
    store = Store(tmp_path / "s.db")
    customers = [
        row(),                                                                      # a pilot
        row(plan="business", mrr=4999, state={"key": "active"}),                     # paying
        row(plan="partner", mrr=1300, state={"key": "active"}, last_scan=None),      # MSP tenant, no report yet
        row(plan="essentials", state={"key": "expired"}, paid_until=day(-5), connected=False, last_scan=None),
        row(connected=False, last_scan=None),                                       # set up, never connected
    ]
    n = scorecard.build(store, customers, datetime.now(timezone.utc))["n"]
    assert (n["free_checks"], n["pilots"], n["paid"], n["mrr"], n["msp_tenants"]) == (2, 1, 2, 6299, 1)
    assert n["waste_usd"] == 20 and n["waste_inr"] == 20 * scorecard.INR_PER_USD and n["urgent"] == 4
    assert n["ever_paid"] == 3 and n["conversion"] == 100  # three ever paid, but only two free checks: capped
    assert n["churned"] == 1 and n["churn"] == 33
    assert n["demos"] is None and n["partners"] is None


def test_targets_and_history(tmp_path):
    store = Store(tmp_path / "s.db")
    assert scorecard.targets(store) == scorecard.TARGETS
    scorecard.save_targets(store, {**scorecard.TARGETS, "paid": 8})
    assert scorecard.targets(store)["paid"] == 8
    store.set_option(scorecard.OPTION_WEEKS, json.dumps({f"2026-W{w:02d}": {"paid": w} for w in range(1, 40)}))
    scorecard.save_manual(store, "2026-W51", 4, 2, "x" * 500)
    weeks = scorecard.weeks(store)
    assert len(weeks) == scorecard.WEEKS_KEPT and "2026-W01" not in weeks
    assert weeks["2026-W51"] == {"demos": 4, "partners": 2, "note": "x" * 300}
    store.set_option(scorecard.OPTION_WEEKS, "not json")
    assert scorecard.weeks(store) == {}


def test_scorecard_page_is_for_the_team_and_saves_the_week(tmp_path):
    w = console_world(tmp_path)
    ada = w.client(ADMIN)
    w.connect(ada)
    w.store.save_licence(NEWCO, {"plan": "essentials", "price_inr": 1500, "paid_until": day(30)}, "ada", "Customer added")
    assert w.client(STAFF).get("/admin/scorecard").status_code == 404
    page = ada.get("/admin/scorecard").text
    assert "Founder scorecard" in page and "Free checks run" in page and "90-day targets" in page
    assert "₹1,500" in page and "1 of 5" in page  # one paying customer, against the target of 5
    week = scorecard.week_key(date.today())
    assert scorecard.weeks(w.store)[week]["free_checks"] == 1  # this week's numbers were kept
    csrf = token(ada, "/admin/scorecard")
    ada.post("/admin/scorecard/week", data={"csrf": csrf, "demos": "6", "partners": "2", "note": "Two IT firms signed"})
    page = ada.get("/admin/scorecard").text
    assert "Two IT firms signed" in page and scorecard.weeks(w.store)[week]["demos"] == 6
    ada.post("/admin/scorecard/week", data={"csrf": csrf, "demos": "lots"})
    assert scorecard.weeks(w.store)[week]["demos"] == 6
    ada.post("/admin/scorecard/targets", data={"csrf": csrf, "paid": "12", "mrr": "50000"})
    assert scorecard.targets(w.store)["paid"] == 12 and scorecard.targets(w.store)["pilots"] == 10
    w.client(STAFF).post("/admin/scorecard/targets", data={"csrf": csrf, "paid": "1"})
    assert scorecard.targets(w.store)["paid"] == 12
    assert any(a["action"] == "scorecard.week" for a in w.store.list_audit())
