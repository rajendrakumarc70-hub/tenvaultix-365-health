"""The customer's billing page (/app/billing) and the payment companies' notifications (/webhooks/razorpay,
/webhooks/payu, and PayU's return address /billing/payu/return).

The company's owner enters billing details, picks a plan and pays on Razorpay's or PayU's own page; every charge after
that is automatic. Each charge extends the licence and adds a GST invoice. Other team members can see the plan and
download invoices, but only the owner can subscribe or cancel.

Razorpay charges renewals by itself and tells us. PayU renewals are run by our scheduler (payu_renew below): a notice a
few days before, then the charge, each one confirmed with PayU before it counts.
"""
from __future__ import annotations

import hashlib
import json
import logging
import threading
import time as clock
from datetime import date, datetime, time, timedelta
from typing import Callable

from fastapi import FastAPI, Form, Request
from fastapi.responses import JSONResponse, RedirectResponse
from starlette.concurrency import run_in_threadpool

from . import licensing, payments, payu as payu_api
from .db import Store, utcnow
from .licensing import FormError, add_months

log = logging.getLogger(__name__)

NAMES = {"razorpay": "Razorpay", "payu": "PayU"}


# ---------------------------------------------------------------- shared by both payment companies

def seller_of(store: Store) -> dict:
    return payments.seller_from(store.get_option("billing.seller"))


def apply_charge(store: Store, record: Callable, sub: dict, payment: dict, period_start, period_end,
                 by: str = "Razorpay", test: bool = False) -> tuple[dict | None, bool]:
    """A successful charge on a subscription: an invoice, and the licence extended. Safe to call twice. `test` is a
    payment in the payment company's test mode: its invoice is numbered in the separate TEST series."""
    if payment.get("status") != "captured":
        return None, False
    if int(payment.get("amount") or 0) != sub["total"] or (payment.get("currency") or "") != sub["currency"]:
        record("billing", "payment-mismatch",
               f"{payment.get('id')} on {sub['id']}: {payment.get('amount')} {payment.get('currency')}, "
               f"expected {sub['total']} {sub['currency']}. Licence not extended; check it in {by}.",
               sub["tenant_id"])
        return None, False
    q = sub["quote"]
    buyer = store.billing_profile(sub["tenant_id"]) or sub["buyer"]
    buyer = {k: buyer.get(k) for k in ("legal_name", "email", "country", "state_code", "gstin", "address")}
    current = seller_of(store)
    data = payments.invoice_data(seller=current, buyer=buyer, q=q, payment=payment, period_start=period_start,
                                 period_end=period_end, subscription_id=sub["id"])
    account = store.get_account(sub["tenant_id"]) or {}
    until = payments.paid_until(period_end)
    if until and account.get("paid_until") and account["paid_until"][:10] > until:
        until = account["paid_until"][:10]  # never shorten a licence the team extended by hand
    monthly = round(q["base"] / q["period_months"] / 100, 2) if q["currency"] == "INR" else None
    licence = {"plan": sub["plan"], "status": "active", "paid_until": until, "cycle": sub["cycle"],
               "price_inr": monthly}
    summary = (f"{'Test payment, no real money' if test else 'Paid'} {payments.money(sub['total'], sub['currency'])} "
               f"online ({payment.get('id')}), invoice {{number}}: {q['plan_name']}, "
               f"{payments.CYCLES[sub['cycle']].lower()}, valid until {until}")
    issued = datetime.now(payments.IST).date()
    return store.record_charge(sub, payment["id"], data, current.get("invoice_prefix") or "TVX", issued,
                               licence, summary, by=by, test=test)


# ---------------------------------------------------------------- PayU

def _unix(day: date) -> int:
    return int(datetime.combine(day, time(0), payments.IST).timestamp())


def _today(now: datetime | None = None) -> date:
    return (now or datetime.now(payments.IST)).astimezone(payments.IST).date()


def _paid_amount(row: dict) -> int | None:
    for key in ("amt", "amount", "transaction_amount"):
        if row.get(key) not in (None, ""):
            return payu_api.to_paise(row[key])
    return None


def _payment(row: dict, txnid: str, mode: str | None) -> dict:
    """PayU's record of a successful transaction, in the shape apply_charge and the invoice use."""
    pid = str(row.get("mihpayid") or row.get("payuid") or "").strip()
    return {"id": pid if pid and pid.lower() != "not found" else txnid, "amount": _paid_amount(row),
            "currency": "INR", "status": "captured", "method": (row.get("mode") or mode or "").lower() or None}


def payu_paid(store: Store, record: Callable, sub: dict, mandate: dict, row: dict, txnid: str,
              test: bool = False) -> bool:
    """A charge PayU confirmed as paid (the first payment when the mandate has no charges yet): the invoice, the
    licence, and the next renewal date. Safe to call twice for the same charge."""
    first = mandate["charges"] == 0
    months = sub["quote"]["period_months"]
    start = _today() if first else date.fromisoformat(mandate["next_debit"])
    end = add_months(start, months)
    mode = str(row.get("mode") or "").upper() or None
    payment = _payment(row, txnid, mode)
    apply_charge(store, record, sub, payment, _unix(start), _unix(end), by="PayU", test=test)
    authpayuid = str(row.get("mihpayid") or "").strip() or None
    if not store.payu_paid(sub["id"], mandate["charges"], authpayuid if first else None, mode, end.isoformat()):
        return False  # someone else recorded it a moment ago
    if first and not authpayuid:
        record("billing", "payu-no-mandate", f"PayU confirmed {sub['id']} but sent no mihpayid, so renewals can't be "
               "charged. Check the mandate in PayU's dashboard.", sub["tenant_id"])
    store.update_subscription(sub["id"], status="active", current_end=end.isoformat())
    if first:
        others = [s for s in store.list_subscriptions(sub["tenant_id"])
                  if s["id"] != sub["id"] and s["status"] in payments.LIVE and not s["cancel_at_end"]]
        if others:
            record("billing", "two-subscriptions",
                   f"{sub['id']} was paid while {others[0]['id']} is still active: cancel one so the customer "
                   "isn't charged twice.", sub["tenant_id"])
    return True


def payu_confirm(store: Store, record: Callable, client: payu_api.PayU, sub: dict) -> str:
    """Ask PayU about a subscription's first payment. Returns "paid", "pending", "failed" or "none" (PayU has no
    record of it, for instance when the customer never went to PayU's page)."""
    mandate = store.payu_mandate(sub["id"])
    if not mandate:
        return "none"
    if mandate["charges"]:
        return "paid"
    row = client.verify(sub["id"])
    if row is None:
        return "none"
    result = payu_api.outcome(row)
    if result == "paid":
        if _paid_amount(row) != sub["total"]:
            record("billing", "payment-mismatch",
                   f"PayU {row.get('mihpayid')} on {sub['id']}: {row.get('amt')}, expected "
                   f"{payu_api.amount_text(sub['total'])}. Licence not extended; check it in PayU.", sub["tenant_id"])
            return "failed"
        payu_paid(store, record, sub, mandate, row, sub["id"], test=not client.live)
    return result


def payu_settle(store: Store, record: Callable, client: payu_api.PayU, sub: dict, mandate: dict) -> str:
    """Ask PayU how the latest renewal attempt ended, and record it. Returns paid, pending or failed."""
    txnid = mandate["charge_txnid"]
    row = client.verify(txnid)
    result = payu_api.outcome(row) if row else "pending"
    if result == "paid":  # a wrong amount is recorded as a problem, but the renewal still counts as done
        payu_paid(store, record, sub, mandate, row, txnid, test=not client.live)
    elif result == "failed":
        reason = str((row or {}).get("field9") or (row or {}).get("error_Message") or "declined")[:200]
        store.update_payu_mandate(sub["id"], charge_state="failed", last_error=reason)
        store.update_subscription(sub["id"], status="pending")
    return result


def _stop(store: Store, record: Callable, sub: dict, reason: str) -> None:
    store.update_subscription(sub["id"], status="halted")
    store.update_payu_mandate(sub["id"], last_error=reason[:200])
    store.add_licence_event(sub["tenant_id"], "PayU", f"Automatic renewal stopped: {reason[:150]}")
    record("billing", "payu-stopped", f"{sub['id']}: {reason[:200]}", sub["tenant_id"])


def payu_renew_one(store: Store, record: Callable, client: payu_api.PayU, sub_id: str, now: datetime) -> str:
    """One step for one PayU subscription: what it did, for the log and tests."""
    sub = store.get_subscription(sub_id)
    mandate = store.payu_mandate(sub_id)
    if not sub or not mandate or not mandate["authpayuid"] or sub["status"] not in ("active", "pending"):
        return "skip"
    due = date.fromisoformat(mandate["next_debit"])
    today = _today(now)
    if sub["cancel_at_end"]:
        if today >= due:
            store.update_subscription(sub_id, status="cancelled")
            return "ended"
        return "cancelled"
    if due >= payu_api.mandate_end(mandate["checkout"]):
        store.update_subscription(sub_id, status="completed")
        store.add_licence_event(sub["tenant_id"], "PayU", "The five-year automatic renewal has ended; subscribe "
                                "again to carry on")
        return "completed"
    if mandate["charge_state"] == "pending":
        if now - datetime.fromisoformat(mandate["charge_at"]) < timedelta(minutes=10):
            return "waiting"
        result = payu_settle(store, record, client, sub, mandate)
        if result == "pending" and now - datetime.fromisoformat(mandate["charge_at"]) > timedelta(days=3) \
                and not mandate["last_error"]:
            store.update_payu_mandate(sub_id, last_error="still pending at PayU after 3 days")
            record("billing", "payu-pending", f"{mandate['charge_txnid']} on {sub_id} is still pending after 3 "
                   "days. Check it in PayU's dashboard.", sub["tenant_id"])
        return f"settled {result}"
    upi = (mandate["mode"] or "").upper() == "UPI"
    needs_notice = (mandate["mode"] or "").upper() not in payu_api.NET_BANKING
    seq = mandate["charges"] + 1
    invoice = f"{sub_id}-{seq}"
    if needs_notice and not mandate["notice_for"]:
        if not payu_api.notice_due(due, now):
            return "not yet"
        if today > due + timedelta(days=payments.GRACE_DAYS - 1):
            _stop(store, record, sub, f"PayU wouldn't take the renewal notice: {mandate['last_error'] or 'no answer'}")
            return "stopped"
        debit_on = payu_api.debit_date(due, now)
        answer = client.pre_debit(mandate["authpayuid"], request_id=f"{invoice}-n{now:%H%M%S}", amount=sub["total"],
                                  debit_on=debit_on, invoice=invoice, seq=seq if upi else None)
        if payu_api.accepted(answer):
            store.update_payu_mandate(sub_id, notice_for=debit_on.isoformat(), notice_at=now.isoformat(),
                                      last_error=None)
            return "notice sent"
        reason = str(answer.get("message") or answer.get("msg") or answer.get("status") or "refused")[:200]
        if payu_api.mandate_gone(answer):
            _stop(store, record, sub, f"the mandate is no longer active at the bank ({reason})")
            return "stopped"
        store.update_payu_mandate(sub_id, last_error=f"notice: {reason}")
        return "notice refused"
    if mandate["charge_state"] == "failed":
        if mandate["attempts"] >= payu_api.MAX_ATTEMPTS:
            _stop(store, record, sub, f"{mandate['attempts']} tries failed: {mandate['last_error'] or 'declined'}")
            return "stopped"
        debit_on = datetime.fromisoformat(mandate["charge_at"]).astimezone(payments.IST).date() + timedelta(days=1)
    else:
        debit_on = date.fromisoformat(mandate["notice_for"]) if needs_notice else due
    notice_at = datetime.fromisoformat(mandate["notice_at"]) if mandate["notice_at"] else None
    if not payu_api.charge_due(debit_on, notice_at, now):
        return "not yet"
    txnid = f"{sub_id}r{seq}t{mandate['attempts'] + 1}"
    if not store.claim_payu_charge(sub_id, mandate["charges"], mandate["attempts"], txnid, now):
        return "busy"
    store.update_payu_mandate(sub_id, charge_state="pending")
    phone = (mandate["checkout"].get("phone") or "")
    row = client.charge(mandate["authpayuid"], txnid=txnid, amount=sub["total"], invoice=invoice, phone=phone,
                        email=mandate["checkout"]["email"], seq=seq if upi else None)
    result = payu_api.outcome(row) if row else "pending"
    if result == "failed":
        reason = str((row or {}).get("field9") or "declined")[:200]
        store.update_payu_mandate(sub_id, charge_state="failed", last_error=reason)
        store.update_subscription(sub_id, status="pending")
        return "charge failed"
    # paid or pending: PayU's own record decides, now or at a later step
    return f"charged, {payu_settle(store, record, client, sub, store.payu_mandate(sub_id))}"


def payu_renew(store: Store, record: Callable, client: payu_api.PayU, now: datetime | None = None) -> int:
    """The scheduler's job: notices and renewals for every PayU subscription that's due. Returns how many steps
    did something."""
    now = now or utcnow()
    done = 0
    for sub_id in store.payu_renewing():
        try:
            step = payu_renew_one(store, record, client, sub_id, now)
        except payments.PaymentError as exc:
            log.warning("PayU renewal step for %s failed: %s", sub_id, exc)
            store.update_payu_mandate(sub_id, last_error=str(exc)[:200])
            continue
        except Exception:
            log.exception("PayU renewal step for %s crashed", sub_id)
            continue
        if step not in ("skip", "not yet", "waiting", "cancelled"):
            done += 1
            log.info("PayU %s: %s", sub_id, step)
    return done


class _Throttle:
    """At most `limit` PayU checks a minute for one transaction, whatever is sent to the public addresses."""

    def __init__(self, limit: int = 6, window: float = 60):
        self.limit, self.window, self.hits, self.lock = limit, window, {}, threading.Lock()

    def allow(self, key: str) -> bool:
        now = clock.monotonic()
        with self.lock:
            if len(self.hits) > 5000:
                self.hits.clear()
            recent = [t for t in self.hits.get(key, []) if now - t < self.window]
            if len(recent) >= self.limit:
                return False
            self.hits[key] = [*recent, now]
            return True


def add_billing(app: FastAPI, *, store: Store, settings, render: Callable, message: Callable, flash: Callable,
                csrf_ok: Callable, membership: Callable, record: Callable,
                razorpay: payments.Razorpay | None, payu: payu_api.PayU | None = None) -> None:

    # ------------------------------------------------------------ helpers

    def seller() -> dict:
        return seller_of(store)

    def provider() -> str | None:
        """Where new subscriptions go: TVX_PAYMENT_PROVIDER when both are set up, else whichever is."""
        if settings.payment_provider == "payu" and payu is not None:
            return "payu"
        if razorpay is not None:
            return "razorpay"
        return "payu" if payu is not None else None

    def ready() -> bool:
        return provider() is not None and not payments.seller_missing(seller())

    def client_for(sub: dict):
        """The payment company a subscription was made with, if its keys are still set."""
        return payu if payu_api.is_payu(sub["id"]) else razorpay

    throttle = _Throttle()

    def for_sale() -> list[dict]:
        """Plans a company can buy online: shown on the pricing page, priced, and not "talk to us"."""
        return [p for p in store.list_plans(public_only=True)
                if p["cta"] == "trial" and p["id"] != "trial" and (p.get("price_inr") or p.get("price_usd"))]

    def live(subs: list[dict]) -> dict | None:
        return next((s for s in subs if s["status"] in payments.LIVE), None)

    def who(request: Request):
        """(user, tenant, role, the response to send instead)."""
        user, tenant, role = membership(request)
        if not user:
            return None, None, None, RedirectResponse("/login?next=/app/billing", status_code=303)
        if not tenant:
            return None, None, None, RedirectResponse("/connect", status_code=303)
        if not role:
            return None, None, None, RedirectResponse("/app", status_code=303)
        return user, tenant, role, None

    def owner_post(request: Request, csrf: str):
        user, tenant, role = membership(request)
        if not (tenant and role == "owner" and csrf_ok(request, csrf)):
            return None, None
        return user, tenant

    def charged(sub: dict, payment: dict, period_start, period_end) -> tuple[dict | None, bool]:
        return apply_charge(store, record, sub, payment, period_start, period_end,
                            test=settings.razorpay_key_id.startswith("rzp_test_"))

    def sync_payu(sub: dict) -> int:
        """Ask PayU about a subscription's first payment or its latest renewal. Returns 1 if a charge was new."""
        mandate = store.payu_mandate(sub["id"])
        if not mandate:
            return 0
        if mandate["charges"] == 0:
            return int(payu_confirm(store, record, payu, sub) == "paid")
        if mandate["charge_state"] == "pending":
            return int(payu_settle(store, record, payu, sub, mandate) == "paid")
        return 0

    def sync(sub: dict) -> int:
        """Ask the payment company about a subscription directly: its status, and any charges we haven't recorded.
        Returns how many new charges were recorded."""
        if payu_api.is_payu(sub["id"]):
            return sync_payu(sub)
        remote = razorpay.fetch_subscription(sub["id"])
        end = payments.from_unix(remote.get("current_end"))
        store.update_subscription(sub["id"], status=remote.get("status") or sub["status"],
                                  current_end=end.isoformat() if end else sub.get("current_end"))
        added = 0
        for inv in razorpay.subscription_invoices(sub["id"]):
            if inv.get("status") != "paid" or not inv.get("payment_id"):
                continue
            payment = razorpay.fetch_payment(inv["payment_id"])
            _, new = charged(store.get_subscription(sub["id"]), payment,
                             inv.get("billing_start") or remote.get("current_start"),
                             inv.get("billing_end") or remote.get("current_end"))
            added += int(new)
        return added

    # ------------------------------------------------------------ pages

    def payu_form(sub: dict) -> dict | None:
        mandate = store.payu_mandate(sub["id"]) if payu is not None else None
        return {"action": payu.pay_url, "fields": payu.checkout(mandate["checkout"])} if mandate else None

    @app.get("/buy/{plan_id}")
    def buy(request: Request, plan_id: str):
        """The pricing page's Buy button: straight to paying for that plan. Someone not signed in or not connected
        yet connects first (Plan and billing needs the company), and the plan they chose is kept for afterwards."""
        chosen = next((p for p in for_sale() if p["id"] == plan_id), None)
        if not chosen:
            return RedirectResponse("/#pricing", status_code=303)
        request.session["buy_plan"] = chosen["id"]
        user, tenant, role = membership(request)
        if not (user and tenant):
            return RedirectResponse("/connect", status_code=303)
        if not role:
            return RedirectResponse("/app", status_code=303)
        return RedirectResponse(f"/app/billing?plan={chosen['id']}#plan-{chosen['id']}", status_code=303)

    @app.get("/app/billing")
    def billing(request: Request, pay: str = "", payu_txn: str = "", plan: str = ""):
        user, tenant, role, stop = who(request)
        if stop:
            return stop
        chosen_plan = plan or request.session.get("buy_plan") or ""
        if payu_txn:  # back from PayU's page: say how it went, from what PayU confirmed, not from the address
            back = store.get_subscription(payu_txn[:40])
            if back and back["tenant_id"] == tenant["id"]:
                if back["status"] in payments.LIVE:
                    flash(request, "Payment received, thank you. Your licence is extended and your invoice is below. "
                          "Renewals are automatic.", "good")
                else:
                    flash(request, "We haven't had confirmation of a payment from PayU. If money left your account, "
                          "wait a minute and press Check now; otherwise you can try again.", "warn")
        subs = store.list_subscriptions(tenant["id"])
        profile = store.billing_profile(tenant["id"])
        account = store.get_account(tenant["id"]) or {}
        prefill = profile or {"legal_name": account.get("company") or tenant.get("name"),
                              "email": account.get("contact_email") or user["email"], "country": "IN",
                              "gstin": account.get("gstin"), "address": account.get("address")}
        quotes = []
        if profile:
            for plan in for_sale():
                row = {"plan": plan, "cycles": {}}
                for cycle in payments.CYCLES:
                    try:
                        row["cycles"][cycle] = payments.quote(plan, cycle, profile, seller())
                    except FormError:
                        pass
                if row["cycles"]:
                    quotes.append(row)
        waiting = next((s for s in subs if s["status"] == "created"), None)
        if waiting and client_for(waiting) is None:
            waiting = None  # made with a payment company that's no longer set up
        checkout = payu_form(waiting) if waiting and payu_api.is_payu(waiting["id"]) else None
        current = live(subs)
        plan = store.get_plan(tenant["plan"]) or {}
        page = render(request, "billing.html", tenant=tenant, role=role, owner=role == "owner", ready=ready(),
                      licence={**licensing.state(tenant), "plan_name": licensing.plan_label(tenant, plan)},
                      profile=profile, prefill=prefill, quotes=quotes, current=current, waiting=waiting,
                      highlight=pay, subs=subs, invoices=store.list_invoices(tenant["id"]),
                      states=payments.STATES, countries=payments.COUNTRIES, cycles=payments.CYCLES,
                      fmt=payments.money, seller=seller(), checkout=checkout,
                      by=NAMES.get(provider() or "", ""), current_by=NAMES["payu" if current and
                                                                         payu_api.is_payu(current["id"]) else "razorpay"],
                      phone_needed=provider() == "payu", payu_test=payu is not None and not payu.live,
                      chosen=next((p for p in for_sale() if p["id"] == chosen_plan), None))
        if checkout:  # the one page that posts a form to another site: PayU's payment page
            from .web import SECURITY_HEADERS
            page.headers["Content-Security-Policy"] = SECURITY_HEADERS["Content-Security-Policy"].replace(
                "form-action 'self'", f"form-action 'self' {payu_api.FORM_ACTION}")
        return page

    @app.post("/app/billing/details")
    async def billing_details(request: Request):
        form = await request.form()
        user, tenant = owner_post(request, form.get("csrf", ""))
        if not tenant:
            return RedirectResponse("/app/billing", status_code=303)
        try:
            profile = payments.clean_buyer(dict(form))
        except FormError as exc:
            flash(request, str(exc), "error")
            return RedirectResponse("/app/billing#details", status_code=303)
        await run_in_threadpool(store.save_billing_profile, tenant["id"], profile, user["email"])
        flash(request, "Billing details saved. Your invoices will show them.", "good")
        chosen = request.session.get("buy_plan")
        return RedirectResponse(f"/app/billing#plan-{chosen}" if chosen else "/app/billing#plans", status_code=303)

    @app.post("/app/billing/subscribe")
    def subscribe(request: Request, csrf: str = Form(""), plan: str = Form(""), cycle: str = Form("")):
        user, tenant = owner_post(request, csrf)
        if not tenant:
            return RedirectResponse("/app/billing", status_code=303)
        if not ready():
            flash(request, "Online payment isn't switched on yet. Please contact us to buy a plan.", "warn")
            return RedirectResponse("/app/billing", status_code=303)
        profile = store.billing_profile(tenant["id"])
        if not profile:
            flash(request, "Fill in your billing details first.", "warn")
            return RedirectResponse("/app/billing#details", status_code=303)
        subs = store.list_subscriptions(tenant["id"])
        if live(subs):
            flash(request, "You already have a subscription. To change plan, cancel it first or contact us.", "warn")
            return RedirectResponse("/app/billing", status_code=303)
        chosen = next((p for p in for_sale() if p["id"] == plan), None)
        if not chosen:
            flash(request, "Choose a plan.", "error")
            return RedirectResponse("/app/billing#plans", status_code=303)
        if provider() == "payu":
            return subscribe_payu(request, user, tenant, profile, subs, chosen, cycle)
        try:
            q = payments.quote(chosen, cycle, profile, seller())
            key = payments.plan_key(q)
            plan_id = store.rzp_plan(key)
            if not plan_id:
                plan_id = razorpay.create_plan(
                    cycle, q["total"], q["currency"], f"Tenvaultix {chosen['name']} ({cycle})",
                    f"Tenvaultix 365 Health Check, {q['label']}, "
                    f"{payments.money(q['total'], q['currency'])} incl. taxes")["id"]
                store.save_rzp_plan(key, plan_id)
            for old in subs:  # an earlier payment page that was never used
                if old["status"] == "created" and not payu_api.is_payu(old["id"]):
                    try:
                        razorpay.cancel_subscription(old["id"], at_cycle_end=False)
                    except payments.PaymentError:
                        pass
                    store.update_subscription(old["id"], status="cancelled")
            sub = razorpay.create_subscription(plan_id, payments.TOTAL_COUNT[cycle],
                                               {"tenant_id": tenant["id"], "plan": chosen["id"], "cycle": cycle})
        except FormError as exc:
            flash(request, str(exc), "error")
            return RedirectResponse("/app/billing#plans", status_code=303)
        except payments.PaymentError as exc:
            record("billing", "razorpay-error", f"Subscribe {plan}/{cycle}: {exc}", tenant["id"])
            flash(request, f"We couldn't start the payment. {exc}", "error")
            return RedirectResponse("/app/billing#plans", status_code=303)
        store.add_subscription({"id": sub["id"], "tenant_id": tenant["id"], "plan": chosen["id"], "cycle": cycle,
                                "currency": q["currency"], "total": q["total"], "quote": q, "buyer": profile,
                                "status": sub.get("status") or "created",
                                "short_url": sub["short_url"] if str(sub.get("short_url", "")).startswith("https://") else None},
                               user["email"])
        request.session.pop("buy_plan", None)
        return RedirectResponse(f"/app/billing?pay={sub['id']}#pay", status_code=303)

    def subscribe_payu(request: Request, user: dict, tenant: dict, profile: dict, subs: list[dict], chosen: dict,
                       cycle: str):
        try:
            q = payments.quote(chosen, cycle, profile, seller())
            if q["currency"] != "INR":
                raise FormError("PayU takes payments in rupees only. Please contact us to pay from outside India.")
            phone = (profile.get("phone") or "").lstrip("+")
            if not phone:
                raise FormError("Add a mobile number to your billing details first: PayU sends the renewal "
                                "notices to it.")
            email = profile["email"]
            if payu_api.clean(email, 50) != email:
                raise FormError("PayU accepts email addresses of up to 50 letters, digits, dots, hyphens and "
                                "underscores. Use another address in your billing details.")
            for old in subs:  # an earlier payment page: it may have been paid in another tab
                if payu_api.is_payu(old["id"]) and old["status"] == "created":
                    if payu_confirm(store, record, payu, old) in ("paid", "pending"):
                        flash(request, "A payment you started earlier has gone through or is still being confirmed "
                              "by PayU. Check below before paying again.", "warn")
                        return RedirectResponse("/app/billing", status_code=303)
                    store.update_subscription(old["id"], status="cancelled")
        except FormError as exc:
            flash(request, str(exc), "error")
            return RedirectResponse("/app/billing#details" if "billing details" in str(exc) else
                                    "/app/billing#plans", status_code=303)
        except payments.PaymentError as exc:
            record("billing", "payu-error", f"Subscribe {chosen['id']}/{cycle}: {exc}", tenant["id"])
            flash(request, f"We couldn't start the payment. {exc}", "error")
            return RedirectResponse("/app/billing#plans", status_code=303)
        for old in subs:  # an unused Razorpay payment page, if Razorpay was used before
            if not payu_api.is_payu(old["id"]) and old["status"] == "created":
                store.update_subscription(old["id"], status="cancelled")
        sub_id = payu_api.new_subscription_id()
        back = settings.url("/billing/payu/return")
        checkout = {"txnid": sub_id, "amount": payu_api.amount_text(q["total"]),
                    "productinfo": payu_api.clean(f"Tenvaultix 365 Health Check {q['label']}", 100),
                    "firstname": payu_api.clean(profile["legal_name"], 60) or "Customer", "email": email,
                    "phone": payu_api.clean(phone, 20), "surl": back, "furl": back,
                    "si_details": payu_api.si_details(q["total"], cycle, _today())}
        store.add_subscription({"id": sub_id, "tenant_id": tenant["id"], "plan": chosen["id"], "cycle": cycle,
                                "currency": "INR", "total": q["total"], "quote": q, "buyer": profile,
                                "status": "created"}, user["email"])
        store.add_payu_mandate(sub_id, checkout)
        request.session.pop("buy_plan", None)
        return RedirectResponse(f"/app/billing?pay={sub_id}#pay", status_code=303)

    @app.post("/app/billing/check")
    def check(request: Request, csrf: str = Form("")):
        user, tenant, role = membership(request)
        if not (tenant and role and csrf_ok(request, csrf)):
            return RedirectResponse("/app/billing", status_code=303)
        subs = [s for s in store.list_subscriptions(tenant["id"])
                if s["status"] in payments.LIVE | {"created"} and client_for(s) is not None]
        if not subs:
            flash(request, "There's no payment to check.")
            return RedirectResponse("/app/billing", status_code=303)
        name = NAMES["payu" if payu_api.is_payu(subs[0]["id"]) else "razorpay"]
        try:
            added = sum(sync(s) for s in subs[:3])
        except payments.PaymentError as exc:
            record("billing", f"{name.lower()}-error", f"Check payment: {exc}", tenant["id"])
            flash(request, f"We couldn't check with {name}. {exc}", "error")
            return RedirectResponse("/app/billing", status_code=303)
        if added:
            flash(request, "Payment received, thank you. Your licence is extended and your invoice is below.", "good")
        elif live(store.list_subscriptions(tenant["id"])):
            flash(request, "Your subscription is active. It renews automatically when each period ends."
                  + (" PayU sends you a notice a few days before each charge." if name == "PayU" else ""), "good")
        else:
            flash(request, "No payment yet. If you've just paid, wait a minute and check again.", "warn")
        return RedirectResponse("/app/billing", status_code=303)

    @app.post("/app/billing/cancel")
    def cancel(request: Request, csrf: str = Form("")):
        user, tenant = owner_post(request, csrf)
        if not tenant:
            return RedirectResponse("/app/billing", status_code=303)
        sub = live(store.list_subscriptions(tenant["id"]))
        if not sub or client_for(sub) is None:
            return RedirectResponse("/app/billing", status_code=303)
        if payu_api.is_payu(sub["id"]):
            return cancel_payu(request, user, tenant, sub)
        try:
            remote = razorpay.cancel_subscription(sub["id"], at_cycle_end=True)
        except payments.PaymentError as exc:
            record("billing", "razorpay-error", f"Cancel {sub['id']}: {exc}", tenant["id"])
            flash(request, f"We couldn't cancel it with Razorpay. {exc} Please contact us.", "error")
            return RedirectResponse("/app/billing", status_code=303)
        store.update_subscription(sub["id"], status=remote.get("status") or sub["status"], cancel_at_end=1)
        store.add_licence_event(tenant["id"], user["email"], "Online subscription cancelled: no more charges, "
                                "the licence runs to its end date")
        until = licensing.state(store.get_tenant(tenant["id"]))["ends"]
        flash(request, "Cancelled. You won't be charged again" + (f", and your plan stays active until "
                                                                  f"{until:%d %b %Y}." if until else "."), "good")
        return RedirectResponse("/app/billing", status_code=303)

    def cancel_payu(request: Request, user: dict, tenant: dict, sub: dict):
        """Our scheduler makes the charges, so marking it cancelled stops them at once; the mandate is also revoked at
        the bank, so nothing could be charged even by mistake."""
        store.update_subscription(sub["id"], cancel_at_end=1)
        store.add_licence_event(tenant["id"], user["email"], "Online subscription cancelled: no more charges, "
                                "the licence runs to its end date")
        mandate = store.payu_mandate(sub["id"]) or {}
        if mandate.get("authpayuid"):
            try:
                answer = payu.revoke(mandate["authpayuid"], request_id=f"{sub['id']}-x{utcnow():%m%d%H%M%S}",
                                     upi=(mandate.get("mode") or "").upper() == "UPI")
                if not payu_api.accepted(answer) and not payu_api.mandate_gone(answer):
                    record("billing", "payu-revoke", f"PayU didn't revoke the mandate of {sub['id']} "
                           f"({answer.get('message') or answer.get('msg')}). No more charges will be made; revoke it "
                           "in PayU's dashboard too.", tenant["id"])
            except payments.PaymentError as exc:
                record("billing", "payu-revoke", f"Couldn't reach PayU to revoke {sub['id']} ({exc}). No more charges "
                       "will be made; revoke it in PayU's dashboard too.", tenant["id"])
        until = licensing.state(store.get_tenant(tenant["id"]))["ends"]
        flash(request, "Cancelled. You won't be charged again" + (f", and your plan stays active until "
                                                                  f"{until:%d %b %Y}." if until else "."), "good")
        return RedirectResponse("/app/billing", status_code=303)

    @app.get("/app/billing/invoices/{invoice_id}")
    def invoice(request: Request, invoice_id: int):
        user, tenant, role, stop = who(request)
        if stop:
            return stop
        found = next((i for i in store.list_invoices(tenant["id"], limit=1000) if i["id"] == invoice_id), None)
        if not found:
            return message(request, "Invoice not found", "This invoice doesn't exist or belongs to another company.",
                           status_code=404, actions=[("Billing", "/app/billing")])
        return render(request, "invoice.html", inv=found, d=found["data"], fmt=payments.money,
                      back="/app/billing")

    # ------------------------------------------------------------ Razorpay's notifications

    def handle(event: str, payload: dict) -> str:
        entity = ((payload.get("subscription") or {}).get("entity")) or {}
        sub = store.get_subscription(entity.get("id") or "")
        if not sub:
            return "unknown subscription"
        end = payments.from_unix(entity.get("current_end"))
        store.update_subscription(sub["id"], status=entity.get("status") or sub["status"],
                                  current_end=end.isoformat() if end else sub.get("current_end"))
        payment = ((payload.get("payment") or {}).get("entity")) or {}
        if event == "subscription.charged" and payment.get("id"):
            _, new = charged(store.get_subscription(sub["id"]), payment, entity.get("current_start"),
                             entity.get("current_end"))
            return "charge recorded" if new else "charge already recorded"
        return "status updated"

    @app.post("/webhooks/razorpay")
    async def razorpay_webhook(request: Request):
        body = await request.body()
        secret = settings.razorpay_webhook_secret
        if not secret:
            return JSONResponse({"error": "webhooks are not set up"}, status_code=503)
        if not payments.signature_ok(body, request.headers.get("x-razorpay-signature"), secret):
            await run_in_threadpool(record, "billing", "webhook-signature",
                                    "A Razorpay notification had a wrong signature and was ignored.")
            return JSONResponse({"error": "bad signature"}, status_code=400)
        try:
            data = json.loads(body)
        except ValueError:
            return JSONResponse({"error": "bad body"}, status_code=400)
        event = str(data.get("event") or "")
        event_id = request.headers.get("x-razorpay-event-id") or hashlib.sha256(body).hexdigest()
        if not event.startswith("subscription."):
            return JSONResponse({"status": "ignored"})
        if await run_in_threadpool(store.webhook_seen, event_id, event):
            return JSONResponse({"status": "duplicate"})
        try:
            result = await run_in_threadpool(handle, event, data.get("payload") or {})
        except Exception as exc:  # let Razorpay retry later
            await run_in_threadpool(store.forget_webhook, event_id)
            log.exception("Razorpay webhook %s failed", event)
            await run_in_threadpool(record, "billing", "webhook-error", f"{event}: {type(exc).__name__}: {exc}")
            return JSONResponse({"error": "failed"}, status_code=500)
        return JSONResponse({"status": result})

    # ------------------------------------------------------------ PayU's return address and notifications

    def payu_lookup(txnid: str) -> tuple[dict | None, dict | None]:
        """The subscription a PayU transaction belongs to: its first payment (the subscription's own id) or the
        renewal attempt in progress."""
        if not payu_api.is_payu(txnid) or len(txnid) > 30:
            return None, None
        sub = store.get_subscription(txnid)
        if sub:
            return sub, store.payu_mandate(txnid)
        mandate = store.payu_mandate_for_charge(txnid)
        return (store.get_subscription(mandate["subscription_id"]), mandate) if mandate else (None, None)

    def payu_check(form: dict, where: str) -> str:
        """Whatever was posted, ask PayU itself about the transaction it names, and act only on its answer."""
        txnid = str(form.get("txnid") or "").strip()
        sub, mandate = payu_lookup(txnid)
        if not sub or not mandate or payu is None:
            return "unknown"
        if not payu.response_hash_ok(form):
            log.info("PayU %s for %s had a hash we couldn't match; checking with PayU", where, txnid)
        if txnid == sub["id"]:
            if mandate["charges"]:
                return "paid"
            return payu_confirm(store, record, payu, sub) if throttle.allow(txnid) else "busy"
        if mandate["charge_txnid"] == txnid and mandate["charge_state"] == "pending":
            return payu_settle(store, record, payu, sub, mandate) if throttle.allow(txnid) else "busy"
        return "done"

    @app.post("/billing/payu/return")
    async def payu_return(request: Request):
        """PayU's page posts the customer back here (from PayU's site, so without our sign-in cookie). Nothing here
        touches the session: the redirect lands on the billing page, signed in as before."""
        form = dict(await request.form())
        txnid = str(form.get("txnid") or "")[:30]
        try:
            await run_in_threadpool(payu_check, form, "return")
        except payments.PaymentError as exc:
            await run_in_threadpool(record, "billing", "payu-error", f"Confirm {txnid}: {exc}")
        target = f"/app/billing?payu_txn={txnid}" if payu_api.is_payu(txnid) and txnid.isalnum() else "/app/billing"
        return RedirectResponse(target + "#pay", status_code=303)

    @app.post("/webhooks/payu")
    async def payu_webhook(request: Request):
        if payu is None:
            return JSONResponse({"error": "PayU is not set up"}, status_code=503)
        try:
            form = dict(await request.form())
        except Exception:
            return JSONResponse({"error": "bad body"}, status_code=400)
        try:
            result = await run_in_threadpool(payu_check, form, "webhook")
        except payments.PaymentError as exc:  # let PayU retry later
            await run_in_threadpool(record, "billing", "payu-error", f"Webhook {form.get('txnid')}: {exc}")
            return JSONResponse({"error": "couldn't confirm with PayU"}, status_code=502)
        return JSONResponse({"status": result})
