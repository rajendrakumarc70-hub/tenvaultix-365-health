"""The customer's billing page (/app/billing) and Razorpay's notifications (/webhooks/razorpay).

The company's owner enters billing details, picks a plan and pays on Razorpay's own page; every charge after that is
automatic. Each charge extends the licence and adds a GST invoice. Other team members can see the plan and download
invoices, but only the owner can subscribe or cancel.
"""
from __future__ import annotations

import hashlib
import json
import logging
from datetime import datetime
from typing import Callable

from fastapi import FastAPI, Form, Request
from fastapi.responses import JSONResponse, RedirectResponse
from starlette.concurrency import run_in_threadpool

from . import licensing, payments
from .db import Store
from .licensing import FormError

log = logging.getLogger(__name__)


def add_billing(app: FastAPI, *, store: Store, settings, render: Callable, message: Callable, flash: Callable,
                csrf_ok: Callable, membership: Callable, record: Callable,
                razorpay: payments.Razorpay | None) -> None:

    # ------------------------------------------------------------ helpers

    def seller() -> dict:
        return payments.seller_from(store.get_option("billing.seller"))

    def ready() -> bool:
        return razorpay is not None and not payments.seller_missing(seller())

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

    def apply_charge(sub: dict, payment: dict, period_start, period_end) -> tuple[dict | None, bool]:
        """A successful charge on a subscription: an invoice, and the licence extended. Safe to call twice."""
        if payment.get("status") != "captured":
            return None, False
        if int(payment.get("amount") or 0) != sub["total"] or (payment.get("currency") or "") != sub["currency"]:
            record("billing", "payment-mismatch",
                   f"{payment.get('id')} on {sub['id']}: {payment.get('amount')} {payment.get('currency')}, "
                   f"expected {sub['total']} {sub['currency']}. Licence not extended; check it in Razorpay.",
                   sub["tenant_id"])
            return None, False
        q = sub["quote"]
        buyer = store.billing_profile(sub["tenant_id"]) or sub["buyer"]
        buyer = {k: buyer.get(k) for k in ("legal_name", "email", "country", "state_code", "gstin", "address")}
        current = seller()
        data = payments.invoice_data(seller=current, buyer=buyer, q=q, payment=payment, period_start=period_start,
                                     period_end=period_end, subscription_id=sub["id"])
        account = store.get_account(sub["tenant_id"]) or {}
        until = payments.paid_until(period_end)
        if until and account.get("paid_until") and account["paid_until"][:10] > until:
            until = account["paid_until"][:10]  # never shorten a licence the team extended by hand
        monthly = round(q["base"] / q["period_months"] / 100, 2) if q["currency"] == "INR" else None
        licence = {"plan": sub["plan"], "status": "active", "paid_until": until, "cycle": sub["cycle"],
                   "price_inr": monthly}
        summary = (f"Paid {payments.money(sub['total'], sub['currency'])} online ({payment.get('id')}), "
                   f"invoice {{number}}: {q['plan_name']}, {payments.CYCLES[sub['cycle']].lower()}, "
                   f"valid until {until}")
        issued = datetime.now(payments.IST).date()
        return store.record_charge(sub, payment["id"], data, current.get("invoice_prefix") or "TVX", issued,
                                   licence, summary)

    def sync(sub: dict) -> int:
        """Ask Razorpay about a subscription directly: its status, and any charges we haven't recorded. Returns how
        many new charges were recorded."""
        remote = razorpay.fetch_subscription(sub["id"])
        end = payments.from_unix(remote.get("current_end"))
        store.update_subscription(sub["id"], status=remote.get("status") or sub["status"],
                                  current_end=end.isoformat() if end else sub.get("current_end"))
        added = 0
        for inv in razorpay.subscription_invoices(sub["id"]):
            if inv.get("status") != "paid" or not inv.get("payment_id"):
                continue
            payment = razorpay.fetch_payment(inv["payment_id"])
            _, new = apply_charge(store.get_subscription(sub["id"]), payment,
                                  inv.get("billing_start") or remote.get("current_start"),
                                  inv.get("billing_end") or remote.get("current_end"))
            added += int(new)
        return added

    # ------------------------------------------------------------ pages

    @app.get("/app/billing")
    def billing(request: Request, pay: str = ""):
        user, tenant, role, stop = who(request)
        if stop:
            return stop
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
        plan = store.get_plan(tenant["plan"]) or {}
        return render(request, "billing.html", tenant=tenant, role=role, owner=role == "owner", ready=ready(),
                      licence={**licensing.state(tenant), "plan_name": plan.get("name", tenant["plan"])},
                      profile=profile, prefill=prefill, quotes=quotes, current=live(subs), waiting=waiting,
                      highlight=pay, subs=subs, invoices=store.list_invoices(tenant["id"]),
                      states=payments.STATES, countries=payments.COUNTRIES, cycles=payments.CYCLES,
                      fmt=payments.money, seller=seller())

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
        return RedirectResponse("/app/billing#plans", status_code=303)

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
                if old["status"] == "created":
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
        return RedirectResponse(f"/app/billing?pay={sub['id']}#pay", status_code=303)

    @app.post("/app/billing/check")
    def check(request: Request, csrf: str = Form("")):
        user, tenant, role = membership(request)
        if not (tenant and role and csrf_ok(request, csrf)) or razorpay is None:
            return RedirectResponse("/app/billing", status_code=303)
        subs = [s for s in store.list_subscriptions(tenant["id"]) if s["status"] in payments.LIVE | {"created"}]
        if not subs:
            flash(request, "There's no payment to check.")
            return RedirectResponse("/app/billing", status_code=303)
        try:
            added = sum(sync(s) for s in subs[:3])
        except payments.PaymentError as exc:
            record("billing", "razorpay-error", f"Check payment: {exc}", tenant["id"])
            flash(request, f"We couldn't check with Razorpay. {exc}", "error")
            return RedirectResponse("/app/billing", status_code=303)
        if added:
            flash(request, "Payment received, thank you. Your licence is extended and your invoice is below.", "good")
        elif live(store.list_subscriptions(tenant["id"])):
            flash(request, "Your subscription is active. Razorpay will charge automatically when each period ends.",
                  "good")
        else:
            flash(request, "No payment yet. If you've just paid, wait a minute and check again.", "warn")
        return RedirectResponse("/app/billing", status_code=303)

    @app.post("/app/billing/cancel")
    def cancel(request: Request, csrf: str = Form("")):
        user, tenant = owner_post(request, csrf)
        if not tenant or razorpay is None:
            return RedirectResponse("/app/billing", status_code=303)
        sub = live(store.list_subscriptions(tenant["id"]))
        if not sub:
            return RedirectResponse("/app/billing", status_code=303)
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
            _, new = apply_charge(store.get_subscription(sub["id"]), payment, entity.get("current_start"),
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
