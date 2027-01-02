import hashlib
import json
from datetime import date, datetime, time, timedelta

import pytest
from fastapi.testclient import TestClient

from app import billing, payments, payu as payu_api
from app.licensing import add_months
from app.scheduler import payments_tick
from app.web import create_app

from .fakes import TENANT, FakeGraph, make_settings, tenant_resolver
from .test_payments import BUYER_GSTIN, SELLER
from .test_web import ADMIN, STAFF, World, csrf

IST = payments.IST


def sha512(text: str) -> str:
    return hashlib.sha512(text.encode()).hexdigest()


def ist(day: date, hour: int, minute: int = 0) -> datetime:
    return datetime.combine(day, time(hour, minute), IST)


class FakePayU(payu_api.PayU):
    """The real request building and hashing, with PayU's answers made up here."""

    def __init__(self, live: bool = False):
        super().__init__("tstKey", "tstSalt", live=live)
        self.calls: list[tuple[str, object]] = []
        self.txns: dict[str, dict] = {}
        self.charge_status = "captured"
        self.notice = {"status": 1, "action": "MANDATE_PRE_DEBIT", "message": "Request Processed Successfully"}
        self.revoked = {"status": 1, "action": "MANDATE_REVOKE", "message": "Mandate Revoked Successfully"}
        self.fail: Exception | None = None

    def pay(self, txnid: str, amount: str = "2358.82", mode: str = "UPI", mihpayid: str = "403993715525331373"):
        """The customer paid on PayU's page: PayU now has a record of it."""
        self.txns[txnid] = {"mihpayid": mihpayid, "txnid": txnid, "amt": amount, "status": "success",
                            "unmappedstatus": "captured", "mode": mode, "field9": "Transaction Completed Successfully"}

    def command(self, command: str, var1: str) -> dict:
        self.calls.append((command, json.loads(var1) if var1.startswith("{") else var1))
        if self.fail:
            raise self.fail
        if command == "verify_payment":
            row = self.txns.get(var1) or {"mihpayid": "Not Found", "status": "Not Found"}
            return {"status": 1, "msg": "1 out of 1 Transactions Fetched Successfully",
                    "transaction_details": {var1: row}}
        if command == "pre_debit_SI":
            return self.notice
        if command == "si_transaction":
            fields = json.loads(var1)
            txnid = fields["txnid"]
            if self.charge_status == "captured":
                self.pay(txnid, fields["amount"], mihpayid=f"9{len(self.txns):08d}")
            elif self.charge_status == "pending":
                self.txns[txnid] = {"mihpayid": "77", "txnid": txnid, "amt": fields["amount"], "status": "pending",
                                    "unmappedstatus": "pending", "mode": "UPI"}
            return {"status": 1, "message": "Transaction Processed successfully", "details": {txnid: {
                "authpayuid": fields["authpayuid"], "transactionid": txnid, "amount": fields["amount"],
                "status": self.charge_status,
                "field9": "Insufficient funds" if self.charge_status == "failed" else "ok"}}}
        if command in ("mandate_revoke", "upi_mandate_revoke"):
            return self.revoked
        raise AssertionError(command)

    def sent(self, command: str) -> list:
        return [v for c, v in self.calls if c == command]


class PayUWorld(World):
    def __init__(self, tmp_path, live=False, **overrides):
        super().__init__(tmp_path)
        self.payu = FakePayU(live)
        self.store.set_option("billing.seller", json.dumps(SELLER))
        settings = make_settings(ops_emails=("ada@contoso.example",), ops_tenant_id=TENANT, payu_key="tstKey",
                                 payu_salt="tstSalt", scheduler=True, **overrides)
        self.app = create_app(settings=settings, store=self.store, graph_factory=lambda tid: FakeGraph(self.routes),
                              resolver=tenant_resolver(), auth=self.auth, tenant_lookup=lambda d: None,
                              sleep=lambda s: None, payu=self.payu)
        self.problems: list[tuple] = []

    def record(self, area, code, detail=None, tenant_id=None):
        self.problems.append((area, code, detail, tenant_id))
        self.store.add_problem(area, code, detail, tenant_id)

    def owner(self):
        c = self.client(ADMIN)
        self.connect(c)
        return c

    def details(self, c, **extra):
        form = {"csrf": csrf(c), "legal_name": "Contoso Dental Pvt. Ltd.", "email": "accounts@contoso.example",
                "country": "IN", "state_code": "29", "gstin": BUYER_GSTIN, "address": "1 Lake View, Bengaluru",
                "phone": "98765 43210", **extra}
        return c.post("/app/billing/details", data=form, follow_redirects=True)

    def subscribe(self, c, plan="essentials", cycle="monthly"):
        return c.post("/app/billing/subscribe", data={"csrf": csrf(c), "plan": plan, "cycle": cycle},
                      follow_redirects=True)

    def sub(self):
        [sub] = [s for s in self.store.list_subscriptions(TENANT) if s["status"] != "cancelled"]
        return sub

    def back_from_payu(self, txnid, status="success", **extra):
        """PayU's page posting the customer back: from another site, so without our cookie."""
        stranger = TestClient(self.app)
        return stranger.post("/billing/payu/return", data={"txnid": txnid, "status": status, "hash": "x",
                                                           "amount": "2358.82", **extra}, follow_redirects=False)

    def paid_subscription(self, mode="UPI"):
        ada = self.owner()
        self.details(ada)
        self.subscribe(ada)
        sub = self.sub()
        self.payu.pay(sub["id"], mode=mode)
        self.back_from_payu(sub["id"])
        return ada, self.store.get_subscription(sub["id"])

    def renew(self, now):
        return billing.payu_renew(self.store, self.record, self.payu, now)


@pytest.fixture
def pw(tmp_path):
    return PayUWorld(tmp_path)


# ---------------------------------------------------------------- hashes and small rules, as PayU's docs give them

def test_the_payment_form_hash_follows_payus_formula():
    c = {"txnid": "payu0123456789ab", "amount": "2358.82", "productinfo": "Tenvaultix Essentials",
         "firstname": "Contoso Dental", "email": "a@contoso.example", "phone": "9876543210",
         "surl": "https://app.example/billing/payu/return", "furl": "https://app.example/billing/payu/return",
         "si_details": payu_api.si_details(235882, "monthly", date(2027, 1, 4))}
    fields = payu_api.PayU("K3y", "S4lt").checkout(c)
    # key|txnid|amount|productinfo|firstname|email|udf1|udf2|udf3|udf4|udf5||||||si_details|SALT
    expected = sha512(f"K3y|payu0123456789ab|2358.82|Tenvaultix Essentials|Contoso Dental|a@contoso.example"
                      f"|||||||||||{c['si_details']}|S4lt")
    assert fields["hash"] == expected
    assert fields["api_version"] == "7" and fields["si"] == "1" and fields["key"] == "K3y" and "S4lt" not in str(
        {k: v for k, v in fields.items() if k != "hash"})
    si = json.loads(fields["si_details"])
    assert si == {"billingAmount": "2358.82", "billingCurrency": "INR", "billingCycle": "MONTHLY",
                  "billingInterval": 1, "paymentStartDate": "2027-01-04", "paymentEndDate": "2032-01-04"}


def test_the_reverse_hash_is_checked_the_documented_way():
    client = payu_api.PayU("K3y", "S4lt")
    form = {"txnid": "payu01", "amount": "10.00", "productinfo": "P", "firstname": "F", "email": "e@x.example",
            "status": "success"}
    # SALT|status||||||udf5|udf4|udf3|udf2|udf1|email|firstname|productinfo|amount|txnid|key
    form["hash"] = sha512("S4lt|success|||||||||||e@x.example|F|P|10.00|payu01|K3y")
    assert client.response_hash_ok(form)
    assert not client.response_hash_ok({**form, "amount": "1.00"})
    assert not client.response_hash_ok({**form, "hash": ""})


def test_commands_are_signed_with_the_salt_and_go_to_the_test_system():
    class Session:
        def post(self, url, data, timeout):
            self.url, self.data = url, data

            class R:
                status_code = 200

                @staticmethod
                def json():
                    return {"status": 1, "transaction_details": {"t1": {"status": "Not Found"}}}
            return R()

    session = Session()
    client = payu_api.PayU("K3y", "S4lt", session=session)
    assert client.verify("t1") is None
    assert session.url == "https://test.payu.in/merchant/postservice.php?form=2"
    assert session.data == {"key": "K3y", "command": "verify_payment", "var1": "t1",
                            "hash": sha512("K3y|verify_payment|t1|S4lt")}
    live = payu_api.PayU("K3y", "S4lt", live=True, session=session)
    live.verify("t1")
    assert session.url.startswith("https://info.payu.in/") and live.pay_url == "https://secure.payu.in/_payment"


def test_outcomes_amounts_and_text():
    assert payu_api.outcome({"status": "success", "unmappedstatus": "captured"}) == "paid"
    assert payu_api.outcome({"status": "captured"}) == "paid"
    assert payu_api.outcome({"status": "pending"}) == "pending"
    assert payu_api.outcome({"status": "success", "unmappedstatus": "auth"}) == "pending"
    assert payu_api.outcome({"status": "failure", "unmappedstatus": "failed"}) == "failed"
    assert payu_api.outcome(None) == "failed"
    assert payu_api.amount_text(235882) == "2358.82" and payu_api.amount_text(100) == "1.00"
    assert payu_api.to_paise("2358.82") == 235882 and payu_api.to_paise("abc") is None
    assert payu_api.clean("Contoso & Sons (India) Pvt. Ltd.", 60) == "Contoso Sons India Pvt. Ltd."
    assert payments.clean_phone("+91 98765-43210") == "+919876543210" and payments.clean_phone("12345") is None


def test_notices_and_charges_keep_to_the_rules():
    due = date(2027, 2, 4)
    assert not payu_api.notice_due(due, ist(date(2027, 1, 31), 9))
    assert payu_api.notice_due(due, ist(date(2027, 2, 1), 0, 5))
    assert payu_api.debit_date(due, ist(date(2027, 2, 1), 9)) == due
    assert payu_api.debit_date(due, ist(date(2027, 2, 3), 9)) == date(2027, 2, 6)  # a late notice moves it on
    notice = ist(date(2027, 2, 1), 9)
    assert payu_api.charge_due(due, notice, ist(due, 7))
    assert not payu_api.charge_due(due, notice, ist(due, 11))  # UPI AutoPay's busy hours
    assert not payu_api.charge_due(due, notice, ist(due, 18))
    assert not payu_api.charge_due(due, notice, ist(date(2027, 2, 3), 7))
    assert not payu_api.charge_due(due, ist(date(2027, 2, 3), 9), ist(due, 7))  # less than 48 hours' notice


def test_the_provider_setting():
    both = dict(razorpay_key_id="rzp_test_1", razorpay_key_secret="k", payu_key="K", payu_salt="S")
    assert make_settings().payments_by is None
    assert make_settings(payu_key="K", payu_salt="S").payments_by == "payu"
    assert make_settings(payu_key="K", payu_salt="S", base_url="").payments_by is None
    assert make_settings(**both).payments_by == "razorpay"
    assert make_settings(**both, payment_provider="payu").payments_by == "payu"


# ---------------------------------------------------------------- paying

def test_owner_pays_on_payus_page_and_only_payus_own_record_counts(pw):
    ada = pw.owner()
    page = pw.details(ada, phone="").text
    assert "Billing details saved" in page
    page = pw.subscribe(ada).text
    assert "Add a mobile number" in page and not pw.store.list_subscriptions(TENANT)
    pw.details(ada)
    assert pw.store.billing_profile(TENANT)["phone"] == "9876543210"

    r = ada.post("/app/billing/subscribe", data={"csrf": csrf(ada), "plan": "essentials", "cycle": "monthly"},
                 follow_redirects=False)
    sub = pw.sub()
    assert r.headers["location"] == f"/app/billing?pay={sub['id']}#pay" and sub["status"] == "created"
    page = ada.get(r.headers["location"])
    assert 'action="https://test.payu.in/_payment"' in page.text and "Pay on PayU" in page.text
    assert "form-action 'self' https://*.payu.in" in page.headers["content-security-policy"]
    assert "PayU test mode" in page.text
    assert f'name="txnid" value="{sub["id"]}"' in page.text and 'name="si" value="1"' in page.text
    assert 'name="phone" value="9876543210"' in page.text and "tstSalt" not in page.text
    assert ada.get("/app").headers["content-security-policy"].endswith("form-action 'self'")  # nowhere else

    # someone posts "success" to the return address, but PayU has no such payment: nothing happens
    r = pw.back_from_payu(sub["id"])
    assert r.status_code == 303 and r.headers["location"] == f"/app/billing?payu_txn={sub['id']}#pay"
    assert "set-cookie" not in r.headers  # the customer's own sign-in is untouched
    assert pw.store.get_subscription(sub["id"])["status"] == "created" and not pw.store.list_invoices(TENANT)
    assert "confirmation of a payment from PayU" in ada.get(r.headers["location"]).text

    pw.payu.pay(sub["id"])
    pw.back_from_payu(sub["id"])
    sub = pw.store.get_subscription(sub["id"])
    today = datetime.now(IST).date()
    assert sub["status"] == "active" and sub["current_end"] == add_months(today, 1).isoformat()
    mandate = pw.store.payu_mandate(sub["id"])
    assert mandate["authpayuid"] == "403993715525331373" and mandate["mode"] == "UPI" and mandate["charges"] == 1
    [inv] = pw.store.list_invoices(TENANT)
    assert inv["total"] == 235882 and inv["payment_id"] == "403993715525331373"
    tenant = pw.store.get_tenant(TENANT)
    assert tenant["plan"] == "essentials" and tenant["licence_status"] == "active"
    assert tenant["paid_until"] == (add_months(today, 1) + timedelta(days=3)).isoformat()
    assert any(e["by_email"] == "PayU" for e in pw.store.licence_events(TENANT))
    page = ada.get(f"/app/billing?payu_txn={sub['id']}").text
    assert "Payment received" in page and "Your subscription" in page and "handled by PayU" in page
    assert "through PayU (UPI)" in ada.get(f"/app/billing/invoices/{inv['id']}").text
    assert "handled by PayU" in ada.get("/privacy").text

    pw.back_from_payu(sub["id"])  # back again, or PayU's webhook: still one invoice
    r = TestClient(pw.app).post("/webhooks/payu", data={"txnid": sub["id"], "status": "success"})
    assert r.json() == {"status": "paid"} and len(pw.store.list_invoices(TENANT)) == 1
    assert TENANT in pw.store.renewing_tenants()


def test_the_wrong_amount_or_currency_is_refused(pw, tmp_path):
    ada = pw.owner()
    pw.details(ada)
    pw.subscribe(ada)
    sub = pw.sub()
    pw.payu.pay(sub["id"], amount="1.00")
    pw.back_from_payu(sub["id"])
    assert pw.store.get_subscription(sub["id"])["status"] == "created" and not pw.store.list_invoices(TENANT)
    assert any(p["code"] == "payment-mismatch" for p in pw.store.list_problems())

    abroad = PayUWorld(tmp_path / "abroad")
    bob = abroad.owner()
    abroad.details(bob, country="AE", state_code="", gstin="", address="Dubai")
    assert "rupees only" in abroad.subscribe(bob).text and not abroad.store.list_subscriptions(TENANT)


def test_a_payment_started_earlier_is_checked_before_a_new_one(pw):
    ada = pw.owner()
    pw.details(ada)
    pw.subscribe(ada)
    first = pw.sub()
    pw.payu.pay(first["id"])  # paid in another tab, but the customer never came back
    page = pw.subscribe(ada, cycle="yearly").text
    assert "already have a subscription" in page or "gone through" in page
    assert [s["id"] for s in pw.store.list_subscriptions(TENANT)] == [first["id"]]
    assert pw.store.get_subscription(first["id"])["status"] == "active"


def test_check_now_and_only_the_owner_pays(pw):
    ada = pw.owner()
    pw.details(ada)
    pw.subscribe(ada)
    sub = pw.sub()
    page = ada.post("/app/billing/check", data={"csrf": csrf(ada)}, follow_redirects=True).text
    assert "No payment yet" in page
    pw.payu.pay(sub["id"])
    page = ada.post("/app/billing/check", data={"csrf": csrf(ada)}, follow_redirects=True).text
    assert "Payment received" in page and pw.store.get_subscription(sub["id"])["status"] == "active"
    staff = pw.client(STAFF)
    assert "Pay on PayU" not in staff.get("/app/billing").text


def test_payu_being_down_is_explained(pw):
    ada = pw.owner()
    pw.details(ada)
    pw.subscribe(ada)
    pw.payu.fail = payments.PaymentError("Couldn't reach PayU. Please try again in a minute.")
    page = ada.post("/app/billing/check", data={"csrf": csrf(ada)}, follow_redirects=True).text
    assert "couldn&#39;t check with PayU" in page or "couldn't check with PayU" in page
    r = TestClient(pw.app).post("/webhooks/payu", data={"txnid": pw.sub()["id"]})
    assert r.status_code == 502  # PayU sends it again later
    assert TestClient(pw.app).post("/webhooks/payu", data={"txnid": "nobody"}).json() == {"status": "unknown"}


# ---------------------------------------------------------------- renewals

def test_a_renewal_gets_its_notice_then_is_charged(pw):
    ada, sub = pw.paid_subscription(mode="UPI")
    due = date.fromisoformat(pw.store.payu_mandate(sub["id"])["next_debit"])

    assert pw.renew(ist(due - timedelta(days=5), 9)) == 0 and not pw.payu.sent("pre_debit_SI")
    assert pw.renew(ist(due - timedelta(days=3), 9)) == 1
    [notice] = pw.payu.sent("pre_debit_SI")
    assert notice["authpayuid"] == "403993715525331373" and notice["amount"] == "2358.82"
    assert notice["debitDate"] == due.isoformat() and notice["mandateSeqNo"] == 2
    assert notice["invoiceDisplayNumber"] == f"{sub['id']}-2"
    pw.renew(ist(due - timedelta(days=2), 9))
    assert len(pw.payu.sent("pre_debit_SI")) == 1 and not pw.payu.sent("si_transaction")

    assert pw.renew(ist(due, 11)) == 0  # busy hours for UPI AutoPay: wait
    assert pw.renew(ist(due, 14)) == 1
    [charge] = pw.payu.sent("si_transaction")
    assert charge["txnid"] == f"{sub['id']}r2t1" and charge["amount"] == "2358.82" and charge["mandateSeqNo"] == 2
    assert charge["invoiceDisplayNumber"] == notice["invoiceDisplayNumber"] and charge["phone"] == "9876543210"
    mandate = pw.store.payu_mandate(sub["id"])
    assert mandate["charges"] == 2 and mandate["next_debit"] == add_months(due, 1).isoformat()
    assert mandate["notice_for"] is None and mandate["charge_state"] is None
    assert len(pw.store.list_invoices(TENANT)) == 2
    assert pw.store.get_tenant(TENANT)["paid_until"] == (add_months(due, 1) + timedelta(days=3)).isoformat()
    assert pw.store.get_subscription(sub["id"])["current_end"] == add_months(due, 1).isoformat()

    pw.renew(ist(due, 15))  # nothing more this month
    assert len(pw.payu.sent("si_transaction")) == 1


def test_net_banking_needs_no_notice(pw):
    _, sub = pw.paid_subscription(mode="NB")
    due = date.fromisoformat(pw.store.payu_mandate(sub["id"])["next_debit"])
    pw.renew(ist(due - timedelta(days=3), 9))
    assert not pw.payu.sent("pre_debit_SI")
    pw.renew(ist(due, 7))
    [charge] = pw.payu.sent("si_transaction")
    assert "mandateSeqNo" not in charge and pw.store.payu_mandate(sub["id"])["charges"] == 2


def test_failed_renewals_are_tried_three_times_then_stop(pw):
    ada, sub = pw.paid_subscription(mode="CC")
    due = date.fromisoformat(pw.store.payu_mandate(sub["id"])["next_debit"])
    pw.payu.charge_status = "failed"
    pw.renew(ist(due - timedelta(days=3), 9))
    pw.renew(ist(due, 8))
    assert pw.store.get_subscription(sub["id"])["status"] == "pending"
    assert pw.store.payu_mandate(sub["id"])["last_error"] == "Insufficient funds"
    assert "Payment failed, retrying" in ada.get("/app/billing").text
    pw.renew(ist(due, 9))  # not again the same day
    assert len(pw.payu.sent("si_transaction")) == 1
    pw.renew(ist(due + timedelta(days=1), 8))
    pw.renew(ist(due + timedelta(days=2), 8))
    assert [c["txnid"][-2:] for c in pw.payu.sent("si_transaction")] == ["t1", "t2", "t3"]
    pw.renew(ist(due + timedelta(days=3), 8))
    assert pw.store.get_subscription(sub["id"])["status"] == "halted"
    assert len(pw.payu.sent("si_transaction")) == 3 and len(pw.store.list_invoices(TENANT)) == 1
    assert any("Automatic renewal stopped" in e["summary"] for e in pw.store.licence_events(TENANT))
    assert "Choose your plan" in ada.get("/app/billing").text  # they can subscribe again


def test_a_pending_renewal_is_settled_by_the_webhook_and_never_charged_twice(pw):
    _, sub = pw.paid_subscription(mode="UPI")
    due = date.fromisoformat(pw.store.payu_mandate(sub["id"])["next_debit"])
    pw.payu.charge_status = "pending"
    pw.renew(ist(due - timedelta(days=3), 9))
    pw.renew(ist(due, 8))
    txnid = pw.store.payu_mandate(sub["id"])["charge_txnid"]
    assert pw.store.payu_mandate(sub["id"])["charge_state"] == "pending"
    pw.renew(ist(due + timedelta(days=1), 8))  # still pending: wait, no second charge
    assert len(pw.payu.sent("si_transaction")) == 1
    pw.payu.pay(txnid, mihpayid="555")
    r = TestClient(pw.app).post("/webhooks/payu", data={"txnid": txnid, "status": "success"})
    assert r.json() == {"status": "paid"}
    assert pw.store.payu_mandate(sub["id"])["charges"] == 2 and len(pw.store.list_invoices(TENANT)) == 2
    assert TestClient(pw.app).post("/webhooks/payu", data={"txnid": txnid}).json() == {"status": "done"}
    assert pw.store.payu_mandate(sub["id"])["charges"] == 2


def test_a_mandate_revoked_at_the_bank_stops_renewals(pw):
    _, sub = pw.paid_subscription(mode="CC")
    due = date.fromisoformat(pw.store.payu_mandate(sub["id"])["next_debit"])
    pw.payu.notice = {"status": "QC", "action": "MANDATE_PRE_DEBIT", "message": "MANDATE HAS BEEN REVOKED"}
    pw.renew(ist(due - timedelta(days=3), 9))
    assert pw.store.get_subscription(sub["id"])["status"] == "halted" and not pw.payu.sent("si_transaction")


def test_two_servers_cant_start_the_same_renewal(pw):
    _, sub = pw.paid_subscription()
    assert pw.store.claim_payu_charge(sub["id"], 1, 0, f"{sub['id']}r2t1")
    assert not pw.store.claim_payu_charge(sub["id"], 1, 0, f"{sub['id']}r2t1")
    assert payments_tick(pw.store, lambda: 7, owner="a") == 7
    assert payments_tick(pw.store, lambda: 7, owner="b") is None


def test_cancelling_stops_charges_and_revokes_the_mandate(pw):
    ada, sub = pw.paid_subscription(mode="UPI")
    due = date.fromisoformat(pw.store.payu_mandate(sub["id"])["next_debit"])
    page = ada.post("/app/billing/cancel", data={"csrf": csrf(ada)}, follow_redirects=True).text
    assert "Cancelled" in page and pw.store.get_subscription(sub["id"])["cancel_at_end"] == 1
    [revoke] = pw.payu.sent("upi_mandate_revoke")
    assert revoke["authPayuId"] == "403993715525331373"
    pw.renew(ist(due - timedelta(days=3), 9))
    pw.renew(ist(due, 8))
    assert not pw.payu.sent("pre_debit_SI") and not pw.payu.sent("si_transaction")
    assert pw.store.get_subscription(sub["id"])["status"] == "cancelled"
    assert TENANT not in pw.store.renewing_tenants()


def test_a_card_mandate_the_bank_wont_revoke_is_flagged(pw):
    ada, sub = pw.paid_subscription(mode="CC")
    pw.payu.revoked = {"status": 0, "action": "MANDATE_REVOKE", "message": "Something went wrong"}
    ada.post("/app/billing/cancel", data={"csrf": csrf(ada)}, follow_redirects=True)
    assert pw.payu.sent("mandate_revoke")[0]["authpayuid"] == "403993715525331373"
    assert pw.store.get_subscription(sub["id"])["cancel_at_end"] == 1
    assert any(p["code"] == "payu-revoke" for p in pw.store.list_problems())


def test_the_console_explains_the_payu_set_up(pw):
    ada = pw.client(ADMIN)
    page = ada.get("/admin/billing").text
    assert "PayU merchant key and salt" in page and "PayU Subscriptions" in page
    assert "http://testserver/webhooks/payu" in page and "test mode" in page


def test_payu_test_mode_uses_the_test_invoice_series(tmp_path):
    fy = payments.financial_year(datetime.now(IST).date())
    test_world = PayUWorld(tmp_path / "test")
    test_world.paid_subscription()
    [inv] = test_world.store.list_invoices(TENANT)
    assert inv["number"] == f"TEST/{fy}/00001" and inv["data"]["test"] is True

    live_world = PayUWorld(tmp_path / "live", live=True)
    ada = live_world.owner()
    live_world.details(ada)
    page = live_world.subscribe(ada).text
    assert 'action="https://secure.payu.in/_payment"' in page and "PayU test mode" not in page
    sub = live_world.sub()
    live_world.payu.pay(sub["id"])
    live_world.back_from_payu(sub["id"])
    [inv] = live_world.store.list_invoices(TENANT)
    assert inv["number"] == f"TVX/{fy}/00001" and "test" not in inv["data"]
