"""PayU India: subscriptions paid by standing instruction (card, UPI AutoPay or net banking), as an alternative to
Razorpay. Set TVX_PAYU_KEY and TVX_PAYU_SALT (the merchant key and salt from PayU's dashboard, not the client id and
secret used for PayU's payment-link APIs), and ask PayU to switch on Subscriptions for the account.

How it fits together:
- The company's owner picks a plan; the billing page shows a button that posts a signed form to PayU's own payment
  page. The customer pays the first period there and approves the automatic renewals (the mandate). No card, bank or
  UPI details ever reach our pages.
- PayU sends the customer back (surl/furl) and may also notify us (webhook). Neither is trusted on its own: each one
  only makes us ask PayU directly (verify_payment, signed with the salt), and what PayU answers is what counts.
- Unlike Razorpay, PayU doesn't charge by itself: our scheduler does. A few days before each renewal it sends the
  pre-debit notice PayU and the card networks require (cards and UPI), then charges the mandate on the due date,
  outside the hours NPCI asks UPI AutoPay to avoid. Every charge is confirmed with verify_payment before it counts.
- Cancelling stops our charges at once and asks PayU to revoke the mandate at the bank.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
from datetime import date, datetime, time, timedelta
from decimal import Decimal, InvalidOperation

import requests

from .payments import IST, PaymentError

PAY_URL = {False: "https://test.payu.in/_payment", True: "https://secure.payu.in/_payment"}
API_URL = {False: "https://test.payu.in/merchant/postservice.php?form=2",
           True: "https://info.payu.in/merchant/postservice.php?form=2"}
FORM_ACTION = "https://*.payu.in"  # PayU's payment page moves between its own hosts after the form is posted
CYCLE = {"monthly": "MONTHLY", "yearly": "YEARLY"}
MANDATE_YEARS = 5  # the customer approves renewals for this long, as with Razorpay; then they subscribe again
UPI_LIMIT = 1_500_000  # paise: UPI AutoPay mandates can't be for more than ₹15,000 a charge
NET_BANKING = {"NB", "ENACH"}  # modes that need no pre-debit notice (PayU sends them for cards and UPI only)
NOTICE_DAYS = 3  # send the pre-debit notice this many days before the charge (at least 48 hours are required)
NOTICE_GAP = timedelta(hours=49)
CHARGE_HOURS = ((6, 10), (13, 17), (22, 23))  # India time; NPCI asks for no UPI AutoPay at 10-13 and 17-21:30
MAX_ATTEMPTS = 3  # tries at one renewal, a day apart; then the subscription stops and the customer pays again
ALLOWED = re.compile(r"[^A-Za-z0-9 ._@/-]")  # the characters PayU accepts in names, product info, email and phone


def amount_text(minor: int) -> str:
    """2358.82 from 235882 paise: the form PayU wants amounts in."""
    whole, paise = divmod(int(minor), 100)
    return f"{whole}.{paise:02d}"


def to_paise(value) -> int | None:
    try:
        return int((Decimal(str(value).strip()) * 100).to_integral_value())
    except (InvalidOperation, ValueError, TypeError):
        return None


def clean(text: str | None, limit: int) -> str:
    """Only the characters PayU allows, one space between words, at most `limit` long."""
    return " ".join(ALLOWED.sub(" ", text or "").split())[:limit].strip()


def new_subscription_id() -> str:
    """16 letters and digits: also the txnid of the first payment (PayU allows 25)."""
    return "payu" + secrets.token_hex(6)


def is_payu(subscription_id: str | None) -> bool:
    return bool(subscription_id) and subscription_id.startswith("payu")


def si_details(total: int, cycle: str, start: date) -> str:
    """The mandate the customer approves: this amount, every month or year, for MANDATE_YEARS."""
    end = date(start.year + MANDATE_YEARS, start.month, min(start.day, 28))
    return json.dumps({"billingAmount": amount_text(total), "billingCurrency": "INR", "billingCycle": CYCLE[cycle],
                       "billingInterval": 1, "paymentStartDate": start.isoformat(),
                       "paymentEndDate": end.isoformat()}, separators=(",", ":"))


def mandate_end(checkout: dict) -> date:
    """The last day the customer approved renewals for."""
    try:
        return date.fromisoformat(json.loads(checkout["si_details"])["paymentEndDate"])
    except (KeyError, ValueError, TypeError):
        return date.max


def in_charge_hours(now: datetime) -> bool:
    local = now.astimezone(IST)
    return any(start <= local.hour < end for start, end in CHARGE_HOURS)


def notice_due(next_debit: date, now: datetime) -> bool:
    return now.astimezone(IST).date() >= next_debit - timedelta(days=NOTICE_DAYS)


def debit_date(next_debit: date, now: datetime) -> date:
    """The date promised in the notice: the renewal date, or later if the notice is going out late, so that the
    charge is always at least 48 hours after the notice."""
    return max(next_debit, now.astimezone(IST).date() + timedelta(days=NOTICE_DAYS))


def charge_due(debit_on: date, notice_at: datetime | None, now: datetime) -> bool:
    start = datetime.combine(debit_on, time(0), IST)
    if notice_at is not None:
        start = max(start, notice_at + NOTICE_GAP)
    return now >= start and in_charge_hours(now)


def outcome(row: dict | None) -> str:
    """"paid", "pending" or "failed" from a transaction PayU reported (verify_payment or si_transaction)."""
    if not row:
        return "failed"
    status = str(row.get("status") or "").lower()
    detail = str(row.get("unmappedstatus") or "").lower()
    if status == "captured" or (status == "success" and detail in ("captured", "")):
        return "paid"
    if status in ("pending", "in-progress", "in progress", "initiated") or detail in (
            "pending", "in progress", "initiated", "auth"):
        return "pending"
    return "failed"


class PayU:
    """The PayU calls the app needs, signed with the merchant key and salt."""

    def __init__(self, key: str, salt: str, live: bool = False, session: requests.Session | None = None,
                 timeout: float = 25):
        self.key, self.salt, self.live = key, salt, live
        self.session, self.timeout = session or requests.Session(), timeout

    @property
    def pay_url(self) -> str:
        return PAY_URL[self.live]

    # ------------------------------------------------------------ the payment page

    def _sha512(self, text: str) -> str:
        return hashlib.sha512(text.encode()).hexdigest()

    def checkout(self, c: dict) -> dict:
        """The fields to post to PayU's payment page for the first payment and the mandate, hash included.
        `c` holds txnid, amount, productinfo, firstname, email, phone, surl, furl and si_details exactly as sent."""
        fields = {"key": self.key, "txnid": c["txnid"], "amount": c["amount"], "productinfo": c["productinfo"],
                  "firstname": c["firstname"], "email": c["email"], "phone": c["phone"], "surl": c["surl"],
                  "furl": c["furl"], "api_version": "7", "si": "1", "si_details": c["si_details"]}
        udf = "|" * 5  # udf1 to udf5, unused
        fields["hash"] = self._sha512(f"{self.key}|{c['txnid']}|{c['amount']}|{c['productinfo']}|{c['firstname']}|"
                                      f"{c['email']}|{udf}|||||{c['si_details']}|{self.salt}")
        return fields

    def response_hash_ok(self, form: dict) -> bool:
        """PayU's reverse hash on what it posts back. Only a first check: the app acts on verify_payment alone."""
        got = str(form.get("hash") or "").lower()
        if not got:
            return False
        udfs = "|".join(str(form.get(f"udf{i}") or "") for i in range(5, 0, -1))
        tail = f"|{udfs}|{form.get('email', '')}|{form.get('firstname', '')}|{form.get('productinfo', '')}|" \
               f"{form.get('amount', '')}|{form.get('txnid', '')}|{self.key}"
        status = form.get("status", "")
        candidates = [f"{self.salt}|{status}|||||{tail}"]
        if form.get("additional_charges"):
            candidates.append(f"{form['additional_charges']}|{self.salt}|{status}|||||{tail}")
        return any(hmac.compare_digest(self._sha512(c), got) for c in candidates)

    # ------------------------------------------------------------ server-to-server commands

    def command(self, command: str, var1: str) -> dict:
        body = {"key": self.key, "command": command, "var1": var1,
                "hash": self._sha512(f"{self.key}|{command}|{var1}|{self.salt}")}
        try:
            resp = self.session.post(API_URL[self.live], data=body, timeout=self.timeout)
        except requests.RequestException as exc:
            raise PaymentError("Couldn't reach PayU. Please try again in a minute.") from exc
        try:
            data = resp.json()
        except ValueError:
            data = None
        if resp.status_code >= 400 or not isinstance(data, dict):
            raise PaymentError(f"PayU error {resp.status_code}." if resp.status_code >= 400
                               else "PayU sent an answer we couldn't read.")
        if str(data.get("msg") or "").lower().startswith("invalid hash"):
            raise PaymentError("PayU refused the request (wrong key or salt).")
        return data

    @staticmethod
    def _var1(fields: dict) -> str:
        return json.dumps(fields, separators=(",", ":"))

    def verify(self, txnid: str) -> dict | None:
        """PayU's own record of a transaction, or None if it has none."""
        data = self.command("verify_payment", txnid)
        row = (data.get("transaction_details") or {}).get(txnid)
        if not isinstance(row, dict) or str(row.get("status") or "").lower() == "not found":
            return None
        return row

    def pre_debit(self, authpayuid: str, *, request_id: str, amount: int, debit_on: date, invoice: str,
                  seq: int | None = None) -> dict:
        """The notice that the customer will be charged `amount` on `debit_on`. Returns PayU's answer."""
        fields = {"authpayuid": authpayuid, "requestId": request_id, "debitDate": debit_on.isoformat(),
                  "amount": amount_text(amount), "invoiceDisplayNumber": invoice}
        if seq is not None:
            fields["mandateSeqNo"] = seq
        return self.command("pre_debit_SI", self._var1(fields))

    def charge(self, authpayuid: str, *, txnid: str, amount: int, invoice: str, phone: str, email: str,
               seq: int | None = None) -> dict | None:
        """Charge the mandate. Returns the transaction PayU reports for `txnid` (status captured, pending or
        failed), or None if it reported none."""
        fields = {"authpayuid": authpayuid, "invoiceDisplayNumber": invoice, "amount": amount_text(amount),
                  "txnid": txnid, "phone": phone, "email": email, "udf2": "", "udf3": "", "udf4": "", "udf5": ""}
        if seq is not None:
            fields["mandateSeqNo"] = seq
        data = self.command("si_transaction", self._var1(fields))
        row = (data.get("details") or {}).get(txnid)
        if isinstance(row, dict):
            return row
        if str(data.get("status")) != "1":
            return {"status": "failed", "field9": str(data.get("msg") or data.get("message") or "")[:200]}
        return None

    def revoke(self, authpayuid: str, *, request_id: str, upi: bool) -> dict:
        """Cancel the mandate at the bank. It can't be restored; the customer would approve a new one."""
        if upi:
            return self.command("upi_mandate_revoke", self._var1({"authPayuId": authpayuid, "requestId": request_id}))
        return self.command("mandate_revoke", self._var1({"authpayuid": authpayuid, "requestId": request_id}))


def accepted(answer: dict) -> bool:
    """Whether a pre-debit or revoke command was accepted (PayU answers status 1)."""
    return str(answer.get("status")) == "1"


def mandate_gone(answer: dict) -> bool:
    """PayU's answer says the mandate was revoked, paused or has ended, so no further charge can work."""
    text = f"{answer.get('message') or answer.get('msg') or ''}".lower()
    return "revoked" in text or "not active" in text or "expired" in text
