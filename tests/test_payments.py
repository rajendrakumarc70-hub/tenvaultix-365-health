import hashlib
import hmac
import json
import re
from datetime import date, datetime, timedelta

import pytest

from app import billing, payments
from app.db import Store
from app.licensing import FormError
from app.web import create_app

from .fakes import TENANT, FakeGraph, make_settings, tenant_resolver
from .test_web import ADMIN, OUTSIDER, STAFF, World, csrf

WEBHOOK_SECRET = "whsec-test"


def gstin(prefix14: str) -> str:
    """A made-up GSTIN with a correct check digit."""
    for ch in payments.GSTIN_CHARS:
        if payments.gstin_ok(prefix14 + ch):
            return prefix14 + ch
    raise AssertionError("no check digit")


SELLER_GSTIN = gstin("27ABCDE1234F1Z")
BUYER_GSTIN = gstin("29PQRST5678K1Z")
SELLER = {"legal_name": "TenvaultixTech Private Limited", "address": "12 Example Road, Pune 411001",
          "state_code": "27", "gstin": SELLER_GSTIN, "sac": "998314", "invoice_prefix": "TVX",
          "lut": "AD2712260000001", "yearly_months": 10, "usd_abroad": True}
ESSENTIALS = {"id": "essentials", "name": "Essentials", "price_inr": 1999, "price_usd": 39}


class FakeRazorpay:
    def __init__(self):
        self.calls: list[tuple] = []
        self.subs: dict[str, dict] = {}
        self.invoices: dict[str, list[dict]] = {}
        self.payments: dict[str, dict] = {}
        self.fail: Exception | None = None

    def _log(self, *call):
        self.calls.append(call)
        if self.fail:
            raise self.fail

    def create_plan(self, period, amount, currency, name, description):
        self._log("plan", period, amount, currency)
        return {"id": f"plan_{len(self.calls)}"}

    def create_subscription(self, plan_id, total_count, notes):
        self._log("subscribe", plan_id, total_count, notes)
        sid = f"sub_{len(self.subs) + 1}"
        self.subs[sid] = {"id": sid, "status": "created", "short_url": f"https://rzp.io/i/{sid}"}
        return dict(self.subs[sid])

    def fetch_subscription(self, sid):
        self._log("fetch", sid)
        return dict(self.subs[sid])

    def cancel_subscription(self, sid, at_cycle_end=True):
        self._log("cancel", sid, at_cycle_end)
        self.subs[sid]["status"] = "active" if at_cycle_end else "cancelled"
        return dict(self.subs[sid])

    def subscription_invoices(self, sid):
        self._log("invoices", sid)
        return self.invoices.get(sid, [])

    def fetch_payment(self, pid):
        self._log("payment", pid)
        return self.payments[pid]


# ---------------------------------------------------------------- prices, taxes, checks

def buyer(country="IN", state="29", gst=None):
    return {"legal_name": "Contoso Dental Pvt Ltd", "email": "accounts@contoso.example", "country": country,
            "state_code": state if country == "IN" else None, "gstin": gst, "address": "1 Lake View, Bengaluru"}


def test_gst_in_the_same_state_is_split_into_cgst_and_sgst():
    q = payments.quote(ESSENTIALS, "monthly", buyer(state="27"), SELLER)
    assert q["currency"] == "INR" and q["base"] == 199900 and q["total"] == 235882
    assert [(t["name"], t["amount"]) for t in q["taxes"]] == [("CGST", 17991), ("SGST", 17991)]
    assert payments.money(q["total"], "INR") == "₹2,358.82"


def test_gst_in_another_state_is_igst_and_yearly_uses_the_discount():
    q = payments.quote(ESSENTIALS, "monthly", buyer(state="29"), SELLER)
    assert [(t["name"], t["rate"], t["amount"]) for t in q["taxes"]] == [("IGST", 18, 35982)]
    y = payments.quote(ESSENTIALS, "yearly", buyer(state="29"), SELLER)
    assert y["months"] == 10 and y["period_months"] == 12 and y["base"] == 1999000 and y["total"] == 2358820
    assert q["place_of_supply"] == "Karnataka (29)"


def test_customers_abroad_are_exports():
    q = payments.quote(ESSENTIALS, "monthly", buyer(country="AE"), SELLER)
    assert q["currency"] == "USD" and q["total"] == 3900 and q["taxes"] == [] and q["export_note"]
    no_lut = payments.quote(ESSENTIALS, "monthly", buyer(country="AE"), {**SELLER, "lut": None})
    assert no_lut["taxes"][0]["name"] == "IGST" and no_lut["total"] == 4602 and not no_lut["export_note"]
    rupees = payments.quote(ESSENTIALS, "monthly", buyer(country="GB"), {**SELLER, "usd_abroad": False})
    assert rupees["currency"] == "INR" and rupees["total"] == 199900
    with pytest.raises(FormError):
        payments.quote({**ESSENTIALS, "price_usd": None}, "monthly", buyer(country="US"), SELLER)


def test_gstin_and_billing_details_are_checked():
    assert payments.gstin_ok(SELLER_GSTIN) and not payments.gstin_ok(SELLER_GSTIN[:-1] + "0" if
                                                                     SELLER_GSTIN[-1] != "0" else "1")
    b = payments.clean_buyer({"legal_name": "Contoso", "email": "A@Contoso.example", "country": "IN",
                              "gstin": BUYER_GSTIN.lower(), "address": "Bengaluru"})
    assert b["state_code"] == "29" and b["gstin"] == BUYER_GSTIN and b["email"] == "a@contoso.example"
    with pytest.raises(FormError, match="state"):
        payments.clean_buyer({"legal_name": "X", "email": "a@b.example", "country": "IN", "address": "Y"})
    with pytest.raises(FormError, match="GSTIN"):
        payments.clean_buyer({"legal_name": "X", "email": "a@b.example", "country": "IN", "gstin": "29ABC",
                              "address": "Y"})
    abroad = payments.clean_buyer({"legal_name": "X", "email": "a@b.example", "country": "AE", "state_code": "29",
                                   "gstin": BUYER_GSTIN, "address": "Dubai"})
    assert abroad["state_code"] is None and abroad["gstin"] is None
    with pytest.raises(FormError, match="starts with 27"):
        payments.clean_seller({**SELLER, "state_code": "29"})


def test_signatures_fail_closed():
    sig = hmac.new(b"key", b"pay_1|sub_1", hashlib.sha256).hexdigest()
    assert payments.signature_ok("pay_1|sub_1", sig, "key")
    assert not payments.signature_ok("pay_1|sub_2", sig, "key")
    assert not payments.signature_ok("pay_1|sub_1", sig, "")
    assert not payments.signature_ok("pay_1|sub_1", None, "key")


def test_financial_years_and_invoice_numbers():
    assert payments.financial_year(date(2026, 12, 18)) == "26-27"
    assert payments.financial_year(date(2027, 3, 31)) == "26-27"
    assert payments.financial_year(date(2027, 4, 1)) == "27-28"
    number = payments.invoice_number("TVXA", "26-27", 1)
    assert number == "TVXA/26-27/00001" and len(number) <= 16


# ---------------------------------------------------------------- the billing pages

class PayWorld(World):
    def __init__(self, tmp_path, razorpay="fake", seller=True, webhook_secret=WEBHOOK_SECRET, key_id="rzp_live_abc"):
        super().__init__(tmp_path)
        self.rzp = FakeRazorpay() if razorpay == "fake" else None
        if seller:
            self.store.set_option("billing.seller", json.dumps(SELLER))
        keys = {"razorpay_key_id": key_id, "razorpay_key_secret": "key-secret"} if self.rzp else {}
        settings = make_settings(ops_emails=("ada@contoso.example",), ops_tenant_id=TENANT,
                                 razorpay_webhook_secret=webhook_secret, **keys)
        self.app = create_app(settings=settings, store=self.store, graph_factory=lambda tid: FakeGraph(self.routes),
                              resolver=tenant_resolver(), auth=self.auth, tenant_lookup=lambda d: None,
                              sleep=lambda s: None, razorpay=self.rzp)

    def owner(self):
        c = self.client(ADMIN)
        self.connect(c)
        return c

    def details(self, c, **extra):
        form = {"csrf": csrf(c), "legal_name": "Contoso Dental Pvt Ltd", "email": "accounts@contoso.example",
                "country": "IN", "state_code": "29", "gstin": BUYER_GSTIN, "address": "1 Lake View, Bengaluru",
                **extra}
        return c.post("/app/billing/details", data=form, follow_redirects=True)

    def subscribe(self, c, plan="essentials", cycle="monthly"):
        return c.post("/app/billing/subscribe", data={"csrf": csrf(c), "plan": plan, "cycle": cycle},
                      follow_redirects=True)

    def webhook(self, c, event, sub_id, payment=None, event_id=None, secret=WEBHOOK_SECRET, start=None, end=None):
        start = start or int(datetime(2026, 12, 18, 10).timestamp())
        end = end or start + 31 * 86400
        payload = {"subscription": {"entity": {"id": sub_id, "status": "active", "current_start": start,
                                               "current_end": end}}}
        if payment:
            payload["payment"] = {"entity": payment}
        body = json.dumps({"entity": "event", "event": event, "payload": payload, "created_at": start}).encode()
        sig = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
        headers = {"x-razorpay-signature": sig, "content-type": "application/json"}
        if event_id:
            headers["x-razorpay-event-id"] = event_id
        return c.post("/webhooks/razorpay", content=body, headers=headers)


def charge(pid, amount=235882, currency="INR", status="captured"):
    return {"id": pid, "entity": "payment", "amount": amount, "currency": currency, "status": status, "method": "upi"}


@pytest.fixture
def pw(tmp_path):
    return PayWorld(tmp_path)


def test_owner_subscribes_and_a_charge_extends_the_licence_with_an_invoice(pw):
    ada = pw.owner()
    page = ada.get("/app/billing").text
    assert "Billing details" in page and "Choose your plan" not in page
    page = pw.details(ada).text
    assert "Billing details saved" in page and "₹2,358.82" in page and "IGST 18%" in page
    assert "₹23,588.20" in page and "2 months free" in page  # yearly: 10 months charged

    page = pw.subscribe(ada).text
    plan_call = next(c for c in pw.rzp.calls if c[0] == "plan")
    assert plan_call == ("plan", "monthly", 235882, "INR")
    sub_call = next(c for c in pw.rzp.calls if c[0] == "subscribe")
    assert sub_call[2] == 60 and sub_call[3]["tenant_id"] == TENANT
    assert "https://rzp.io/i/sub_1" in page and "I've paid, check now" in page

    start = int(datetime(2026, 12, 18, 10).timestamp())
    end = start + 31 * 86400
    r = pw.webhook(ada, "subscription.charged", "sub_1", charge("pay_1"), event_id="evt_1", start=start, end=end)
    assert r.status_code == 200 and r.json()["status"] == "charge recorded"
    [inv] = pw.store.list_invoices(TENANT)
    fy = payments.financial_year(datetime.now(payments.IST).date())
    assert inv["number"] == f"TVX/{fy}/00001" and inv["total"] == 235882
    assert [t["name"] for t in inv["data"]["taxes"]] == ["IGST"] and inv["data"]["buyer"]["gstin"] == BUYER_GSTIN
    tenant = pw.store.get_tenant(TENANT)
    assert tenant["plan"] == "essentials" and tenant["licence_status"] == "active"
    assert tenant["paid_until"] == (payments.from_unix(end) + timedelta(days=3)).isoformat()
    assert any("Paid ₹2,358.82 online (pay_1), invoice TVX/" in e["summary"] for e in pw.store.licence_events(TENANT))
    assert TENANT in pw.store.renewing_tenants()

    # the same notification again, or the same payment in another notification, does nothing
    assert pw.webhook(ada, "subscription.charged", "sub_1", charge("pay_1"), event_id="evt_1").json()["status"] \
        == "duplicate"
    assert pw.webhook(ada, "subscription.charged", "sub_1", charge("pay_1"), event_id="evt_2").json()["status"] \
        == "charge already recorded"
    pw.webhook(ada, "subscription.charged", "sub_1", charge("pay_2"), event_id="evt_3", start=end,
               end=end + 31 * 86400)
    numbers = [i["number"] for i in pw.store.list_invoices(TENANT)]
    assert numbers == [f"TVX/{fy}/00002", f"TVX/{fy}/00001"]

    page = ada.get("/app/billing").text
    assert "Your subscription" in page and "renews automatically" in page and f"TVX/{fy}/00002" in page
    invoice = ada.get(f"/app/billing/invoices/{inv['id']}").text
    assert "Tax invoice" in invoice and "IGST at 18%" in invoice and SELLER_GSTIN in invoice
    assert "Karnataka (29)" in invoice and "998314" in invoice and "pay_1" in invoice
    dash = ada.get("/app").text
    assert "Plan &amp; billing" in dash and "renews automatically" in dash


def test_webhooks_must_be_signed(pw, tmp_path):
    ada = pw.owner()
    pw.details(ada)
    pw.subscribe(ada)
    r = pw.webhook(ada, "subscription.charged", "sub_1", charge("pay_1"), secret="wrong")
    assert r.status_code == 400 and not pw.store.list_invoices(TENANT)
    assert any(p["code"] == "webhook-signature" for p in pw.store.list_problems())
    other = PayWorld(tmp_path / "x", webhook_secret="")
    assert other.webhook(other.client(), "subscription.charged", "sub_1").status_code == 503


def test_a_wrong_amount_is_not_trusted(pw):
    ada = pw.owner()
    pw.details(ada)
    pw.subscribe(ada)
    pw.webhook(ada, "subscription.charged", "sub_1", charge("pay_1", amount=100), event_id="evt_9")
    assert not pw.store.list_invoices(TENANT)
    assert pw.store.get_tenant(TENANT)["plan"] == "trial"
    assert any(p["code"] == "payment-mismatch" for p in pw.store.list_problems(tenant_id=TENANT))


def test_check_now_finds_a_payment_without_a_webhook(pw):
    ada = pw.owner()
    pw.details(ada)
    pw.subscribe(ada)
    start = int(datetime(2026, 12, 18, 10).timestamp())
    pw.rzp.subs["sub_1"].update(status="active", current_start=start, current_end=start + 31 * 86400)
    pw.rzp.invoices["sub_1"] = [{"status": "paid", "payment_id": "pay_7", "billing_start": start,
                                 "billing_end": start + 31 * 86400}]
    pw.rzp.payments["pay_7"] = charge("pay_7")
    page = ada.post("/app/billing/check", data={"csrf": csrf(ada)}, follow_redirects=True).text
    assert "Payment received" in page
    assert [i["payment_id"] for i in pw.store.list_invoices(TENANT)] == ["pay_7"]
    assert pw.store.get_subscription("sub_1")["status"] == "active"
    page = ada.post("/app/billing/check", data={"csrf": csrf(ada)}, follow_redirects=True).text
    assert "subscription is active" in page and len(pw.store.list_invoices(TENANT)) == 1


def test_cancel_stops_renewal_but_keeps_the_paid_period(pw):
    ada = pw.owner()
    pw.details(ada)
    pw.subscribe(ada)
    pw.webhook(ada, "subscription.charged", "sub_1", charge("pay_1"), event_id="evt_1")
    until = pw.store.get_tenant(TENANT)["paid_until"]
    page = ada.post("/app/billing/cancel", data={"csrf": csrf(ada)}, follow_redirects=True).text
    assert ("cancel", "sub_1", True) in pw.rzp.calls
    assert "You won't be charged again" in page and "Cancelled at period end" in page
    assert pw.store.get_tenant(TENANT)["paid_until"] == until and TENANT not in pw.store.renewing_tenants()
    assert "Subscribe" not in page or "Choose your plan" not in page  # no second subscription while one runs


def test_only_the_owner_can_pay_and_other_companies_see_nothing(pw):
    ada = pw.owner()
    pw.details(ada)
    pw.subscribe(ada)
    pw.webhook(ada, "subscription.charged", "sub_1", charge("pay_1"), event_id="evt_1")
    ada.post("/app/team", data={"csrf": csrf(ada), "email": STAFF["email"]})
    bob = pw.client(STAFF)
    page = bob.get("/app/billing").text
    assert "Only ada@contoso.example" in page and "Open" in page
    calls = len(pw.rzp.calls)
    bob.post("/app/billing/cancel", data={"csrf": csrf(bob)})
    bob.post("/app/billing/subscribe", data={"csrf": csrf(bob), "plan": "business", "cycle": "monthly"})
    assert len(pw.rzp.calls) == calls
    [inv] = pw.store.list_invoices(TENANT)
    eve = pw.client(OUTSIDER)
    assert "Tax invoice" not in eve.get(f"/app/billing/invoices/{inv['id']}", follow_redirects=True).text


def test_payments_stay_off_until_set_up(tmp_path):
    w = PayWorld(tmp_path, seller=False)
    ada = w.owner()
    w.details(ada)
    page = ada.get("/app/billing").text
    assert "Online payment isn't switched on yet" in page
    w.subscribe(ada)
    assert not w.rzp.calls
    off = PayWorld(tmp_path / "off", razorpay=None)
    off_admin = off.owner()
    assert "Plan &amp; billing" not in off_admin.get("/app").text


def test_razorpay_errors_are_shown_and_recorded(pw):
    ada = pw.owner()
    pw.details(ada)
    pw.rzp.fail = payments.PaymentError("Razorpay said: The api key provided is invalid")
    page = pw.subscribe(ada).text
    assert "We couldn&#39;t start the payment" in page and "api key provided is invalid" in page
    assert any(p["code"] == "razorpay-error" for p in pw.store.list_problems(tenant_id=TENANT))


def test_console_billing_settings_and_invoices(pw):
    ada = pw.owner()
    pw.details(ada)
    pw.subscribe(ada)
    pw.webhook(ada, "subscription.charged", "sub_1", charge("pay_1"), event_id="evt_1")
    page = ada.get("/admin/billing").text
    assert "Set-up" in page and "test mode" not in page and "http://testserver/webhooks/razorpay" in page
    assert "Contoso Dental Pvt Ltd" in page and "pay_1" in page
    token = re.search(r'name="csrf" value="([^"]+)"', page).group(1)
    bad = ada.post("/admin/billing", data={**SELLER, "csrf": token, "gstin": SELLER_GSTIN[:-1] + ("A" if SELLER_GSTIN[-1] != "A" else "B")},
                   follow_redirects=True).text
    assert "doesn&#39;t look right" in bad
    ok = ada.post("/admin/billing", data={**SELLER, "csrf": token, "yearly_months": "12", "usd_abroad": ""},
                  follow_redirects=True).text
    assert "Saved." in ok
    saved = json.loads(pw.store.get_option("billing.seller"))
    assert saved["yearly_months"] == 12 and saved["usd_abroad"] is False
    [inv] = pw.store.list_invoices()
    assert "Tax invoice" in ada.get(f"/admin/invoices/{inv['id']}").text
    customer = ada.get(f"/admin/customers/{TENANT}").text
    assert "Online payments" in customer and inv["number"] in customer


def test_billing_records_survive_disconnect_and_backups(pw, tmp_path):
    ada = pw.owner()
    pw.details(ada)
    pw.subscribe(ada)
    pw.webhook(ada, "subscription.charged", "sub_1", charge("pay_1"), event_id="evt_1")
    pw.store.delete_tenant(TENANT)
    assert len(pw.store.list_invoices(TENANT)) == 1 and pw.store.billing_profile(TENANT)
    pw.store.backup_to(tmp_path / "backup.db")
    copy = Store(tmp_path / "restored.db")
    copy.restore_from(tmp_path / "backup.db")
    assert [i["number"] for i in copy.list_invoices()] == [i["number"] for i in pw.store.list_invoices()]
    assert copy.get_subscription("sub_1")["quote"]["total"] == 235882


def test_a_plan_name_with_braces_still_records_the_payment(pw):
    """The licence history line is built with the plan's name, which the team types in the console."""
    plan = pw.store.get_plan("essentials")
    pw.store.save_plan({**plan, "name": "Essentials {2027 offer}"}, "test")
    ada = pw.owner()
    pw.details(ada)
    pw.subscribe(ada)
    r = pw.webhook(ada, "subscription.charged", "sub_1", charge("pay_1"), event_id="evt_1")
    assert r.status_code == 200 and r.json()["status"] == "charge recorded"
    [inv] = pw.store.list_invoices(TENANT)
    assert pw.store.get_tenant(TENANT)["licence_status"] == "active"
    assert any(f"invoice {inv['number']}: Essentials {{2027 offer}}" in e["summary"]
               for e in pw.store.licence_events(TENANT))


def test_test_mode_payments_get_their_own_invoice_series(tmp_path):
    """A payment made with test keys must not use up a number in the real GST series."""
    tw = PayWorld(tmp_path, key_id="rzp_test_abc")
    ada = tw.owner()
    tw.details(ada)
    tw.subscribe(ada)
    assert "test mode" in ada.get("/admin/billing").text
    tw.webhook(ada, "subscription.charged", "sub_1", charge("pay_1"), event_id="evt_1")
    fy = payments.financial_year(datetime.now(payments.IST).date())
    [test_inv] = tw.store.list_invoices(TENANT)
    assert test_inv["number"] == f"TEST/{fy}/00001" and test_inv["data"]["test"] is True
    page = ada.get(f"/app/billing/invoices/{test_inv['id']}").text
    assert "Test invoice" in page and "not a tax invoice" in page and "Tax invoice" not in page
    assert any("Test payment, no real money" in e["summary"] for e in tw.store.licence_events(TENANT))

    # a real charge afterwards starts the real series at 00001, and further tests carry on their own count
    sub = tw.store.get_subscription("sub_1")
    start = int(datetime(2027, 2, 1, 10).timestamp())
    real, new = billing.apply_charge(tw.store, lambda *a: None, sub, charge("pay_2"), start, start + 28 * 86400)
    assert new and real["number"] == f"TVX/{fy}/00001" and "test" not in real["data"]
    again, _ = billing.apply_charge(tw.store, lambda *a: None, sub, charge("pay_3"), start, start + 28 * 86400,
                                    test=True)
    assert again["number"] == f"TEST/{fy}/00002"
    assert "Tax invoice" in ada.get(f"/app/billing/invoices/{real['id']}").text
