"""Online payments with Razorpay Subscriptions: customers subscribe to a plan, Razorpay charges them every month or
year (UPI AutoPay, cards, net banking e-mandates in India; cards in other countries), and each successful charge
extends their licence and gets a GST invoice.

How it fits together:
- The company's owner fills in billing details, picks a plan and is sent to Razorpay's own payment page (the
  subscription's short_url). No payment form or third-party script runs on our pages.
- Razorpay tells us about every charge with a signed webhook (/webhooks/razorpay). "Check payment" on the billing
  page asks Razorpay directly as well, so a missed webhook never leaves a paying customer without a licence.
- Each charge becomes one invoice with a number from an unbroken series per financial year (TVX/26-27/00001...).

Taxes: 18% GST for customers in India (CGST + SGST in the seller's own state, IGST elsewhere). Customers outside
India are an export of services: no GST when the seller has a Letter of Undertaking (LUT), otherwise IGST. The
Tenvaultix team sets the seller's details in the console (Billing); online payment stays off until they're complete.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from datetime import date, datetime, timedelta, timezone

import requests

from .licensing import FormError, add_months, short

API = "https://api.razorpay.com/v1"
GST_RATE = 18
GRACE_DAYS = 3  # the licence runs this long past a billing period, while Razorpay retries a failed charge
TOTAL_COUNT = {"monthly": 60, "yearly": 5}  # charges per subscription: five years, then the customer renews
CYCLES = {"monthly": "Monthly", "yearly": "Yearly"}
LIVE = {"authenticated", "active", "pending"}  # a subscription that is (or will be) charging the customer
IST = timezone(timedelta(hours=5, minutes=30))

STATES = {  # GST state codes
    "01": "Jammu and Kashmir", "02": "Himachal Pradesh", "03": "Punjab", "04": "Chandigarh", "05": "Uttarakhand",
    "06": "Haryana", "07": "Delhi", "08": "Rajasthan", "09": "Uttar Pradesh", "10": "Bihar", "11": "Sikkim",
    "12": "Arunachal Pradesh", "13": "Nagaland", "14": "Manipur", "15": "Mizoram", "16": "Tripura",
    "17": "Meghalaya", "18": "Assam", "19": "West Bengal", "20": "Jharkhand", "21": "Odisha", "22": "Chhattisgarh",
    "23": "Madhya Pradesh", "24": "Gujarat", "26": "Dadra and Nagar Haveli and Daman and Diu", "27": "Maharashtra",
    "29": "Karnataka", "30": "Goa", "31": "Lakshadweep", "32": "Kerala", "33": "Tamil Nadu", "34": "Puducherry",
    "35": "Andaman and Nicobar Islands", "36": "Telangana", "37": "Andhra Pradesh", "38": "Ladakh",
    "97": "Other Territory",
}
COUNTRIES = {
    "IN": "India", "AE": "United Arab Emirates", "SA": "Saudi Arabia", "QA": "Qatar", "OM": "Oman", "KW": "Kuwait",
    "BH": "Bahrain", "US": "United States", "CA": "Canada", "GB": "United Kingdom", "IE": "Ireland",
    "DE": "Germany", "FR": "France", "NL": "Netherlands", "BE": "Belgium", "ES": "Spain", "PT": "Portugal",
    "IT": "Italy", "CH": "Switzerland", "SE": "Sweden", "NO": "Norway", "DK": "Denmark", "FI": "Finland",
    "PL": "Poland", "AU": "Australia", "NZ": "New Zealand", "SG": "Singapore", "MY": "Malaysia",
    "ID": "Indonesia", "TH": "Thailand", "PH": "Philippines", "JP": "Japan", "HK": "Hong Kong", "LK": "Sri Lanka",
    "NP": "Nepal", "BD": "Bangladesh", "ZA": "South Africa", "KE": "Kenya", "NG": "Nigeria", "EG": "Egypt",
    "BR": "Brazil", "MX": "Mexico", "ZZ": "Other (write the country in the address)",
}
SELLER_FIELDS = ("legal_name", "address", "state_code", "gstin", "sac", "invoice_prefix", "lut", "yearly_months",
                 "usd_abroad")
SELLER_REQUIRED = {"legal_name": "Legal name", "address": "Registered address", "state_code": "State",
                   "gstin": "GSTIN", "sac": "SAC code"}
EMAIL = re.compile(r"^[^@\s]+@[a-z0-9.-]+\.[a-z]{2,}$", re.I)
GSTIN = re.compile(r"^[0-9]{2}[A-Z]{5}[0-9]{4}[A-Z][1-9A-Z]Z[0-9A-Z]$")
GSTIN_CHARS = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
SAC = re.compile(r"^[0-9]{6}$")
PREFIX = re.compile(r"^[A-Z0-9]{1,4}$")
EXPORT_NOTE = "Supply meant for export under Letter of Undertaking without payment of integrated tax (IGST)."


class PaymentError(Exception):
    """Razorpay refused or couldn't be reached; the message is safe to show to the person paying."""


# ---------------------------------------------------------------- Razorpay API

class Razorpay:
    """The four Razorpay calls the app needs, with the account's key id and secret (Basic auth)."""

    def __init__(self, key_id: str, key_secret: str, session: requests.Session | None = None, timeout: float = 20):
        self.key_id, self.key_secret = key_id, key_secret
        self.session, self.timeout = session or requests.Session(), timeout

    def _call(self, method: str, path: str, body: dict | None = None, params: dict | None = None) -> dict:
        try:
            resp = self.session.request(method, API + path, auth=(self.key_id, self.key_secret), json=body,
                                        params=params, timeout=self.timeout)
        except requests.RequestException as exc:
            raise PaymentError("Couldn't reach Razorpay. Please try again in a minute.") from exc
        try:
            data = resp.json()
        except ValueError:
            data = {}
        if resp.status_code >= 400:
            detail = (data.get("error") or {}).get("description") if isinstance(data, dict) else None
            raise PaymentError(f"Razorpay said: {detail}" if detail else f"Razorpay error {resp.status_code}.")
        return data

    def create_plan(self, period: str, amount: int, currency: str, name: str, description: str) -> dict:
        return self._call("POST", "/plans", {"period": period, "interval": 1, "item": {
            "name": name[:100], "amount": amount, "currency": currency, "description": description[:250]}})

    def create_subscription(self, plan_id: str, total_count: int, notes: dict) -> dict:
        return self._call("POST", "/subscriptions", {"plan_id": plan_id, "total_count": total_count,
                                                     "quantity": 1, "customer_notify": 1, "notes": notes})

    def fetch_subscription(self, subscription_id: str) -> dict:
        return self._call("GET", f"/subscriptions/{subscription_id}")

    def cancel_subscription(self, subscription_id: str, at_cycle_end: bool = True) -> dict:
        return self._call("POST", f"/subscriptions/{subscription_id}/cancel",
                          {"cancel_at_cycle_end": 1 if at_cycle_end else 0})

    def subscription_invoices(self, subscription_id: str) -> list[dict]:
        """Razorpay's own record of each charge on a subscription (used by "Check payment")."""
        return self._call("GET", "/invoices", params={"subscription_id": subscription_id, "count": 100}).get(
            "items", [])

    def fetch_payment(self, payment_id: str) -> dict:
        return self._call("GET", f"/payments/{payment_id}")


def signature_ok(message: str | bytes, signature: str | None, secret: str | None) -> bool:
    """HMAC-SHA256 check as Razorpay signs things. Fails closed on a missing secret or signature."""
    if not secret or not signature:
        return False
    body = message.encode() if isinstance(message, str) else message
    expected = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature.strip())


# ---------------------------------------------------------------- seller and buyer details

def seller_from(raw: str) -> dict:
    """The seller's details as saved in the console (an option holding JSON)."""
    try:
        data = json.loads(raw or "{}")
    except ValueError:
        data = {}
    data.setdefault("invoice_prefix", "TVX")
    data.setdefault("yearly_months", 12)
    data.setdefault("usd_abroad", False)
    return data


def seller_missing(seller: dict) -> list[str]:
    return [label for key, label in SELLER_REQUIRED.items() if not seller.get(key)]


def gstin_ok(value: str) -> bool:
    """Format and check digit of a GSTIN."""
    if not GSTIN.match(value or ""):
        return False
    total = 0
    for i, ch in enumerate(value[:14]):
        product = GSTIN_CHARS.index(ch) * (2 if i % 2 else 1)
        total += product // 36 + product % 36
    return GSTIN_CHARS[(36 - total % 36) % 36] == value[14]


def clean_seller(form: dict) -> dict:
    gstin = (form.get("gstin") or "").strip().upper()
    state_code = (form.get("state_code") or "").strip()
    sac = (form.get("sac") or "").strip()
    prefix = (form.get("invoice_prefix") or "TVX").strip().upper()
    if gstin and not gstin_ok(gstin):
        raise FormError("That GSTIN doesn't look right. Check it on your GST certificate.")
    if state_code and state_code not in STATES:
        raise FormError("Choose your state.")
    if gstin and state_code and gstin[:2] != state_code:
        raise FormError(f"The GSTIN starts with {gstin[:2]}, which is {STATES.get(gstin[:2], 'another state')}, "
                        f"not {STATES[state_code]}.")
    if sac and not SAC.match(sac):
        raise FormError("The SAC code is 6 digits (your CA can confirm the right one).")
    if not PREFIX.match(prefix):
        raise FormError("The invoice prefix is 1 to 4 capital letters or digits, like TVX.")
    try:
        months = int(form.get("yearly_months") or 12)
    except ValueError:
        months = 0
    if not 1 <= months <= 12:
        raise FormError("A yearly plan charges between 1 and 12 months (12 = no discount, 10 = two months free).")
    return {"legal_name": short(form.get("legal_name"), 120), "address": short(form.get("address"), 300),
            "state_code": state_code or None, "gstin": gstin or None, "sac": sac or None, "invoice_prefix": prefix,
            "lut": short(form.get("lut"), 60), "yearly_months": months,
            "usd_abroad": (form.get("usd_abroad") or "") == "on"}


def clean_buyer(form: dict) -> dict:
    """The customer's billing details, as typed on the billing page."""
    name = short(form.get("legal_name"), 120)
    email = (form.get("email") or "").strip().lower()
    country = (form.get("country") or "").strip().upper()
    state_code = (form.get("state_code") or "").strip()
    gstin = (form.get("gstin") or "").replace(" ", "").strip().upper()
    address = short(form.get("address"), 300)
    raw_phone = (form.get("phone") or "").strip()
    phone = clean_phone(raw_phone)
    if raw_phone and not phone:
        raise FormError("Enter the mobile number with its country code if outside India, digits only, like "
                        "9876543210 or +447700900123.")
    if not name:
        raise FormError("Enter your company's legal name.")
    if not EMAIL.match(email) or len(email) > 200:
        raise FormError("Enter the email address that should receive invoices.")
    if country not in COUNTRIES:
        raise FormError("Choose your country.")
    if not address:
        raise FormError("Enter your billing address.")
    if country == "IN":
        if gstin:
            if not gstin_ok(gstin):
                raise FormError("That GSTIN doesn't look right. It has 15 characters and starts with your state code.")
            state_code = gstin[:2]
        if state_code not in STATES:
            raise FormError("Choose your state, so the invoice shows the right GST.")
    else:
        state_code, gstin = None, None
    return {"legal_name": name, "email": email, "country": country, "state_code": state_code,
            "gstin": gstin or None, "address": address, "phone": phone}


def clean_phone(value: str | None) -> str | None:
    """A mobile number: 10 to 15 digits, a leading + allowed. PayU sends the customer's renewal notices to it."""
    digits = re.sub(r"[\s().-]", "", value or "")
    return digits if re.fullmatch(r"\+?[0-9]{10,15}", digits) else None


# ---------------------------------------------------------------- prices and taxes

def money(minor: int, currency: str) -> str:
    """₹2,358.82 or $39.00 from paise or cents."""
    from .azure_costs import indian_grouping

    whole, cents = divmod(int(minor), 100)
    if currency == "INR":
        return f"₹{indian_grouping(whole)}.{cents:02d}"
    return f"{'$' if currency == 'USD' else currency + ' '}{whole:,}.{cents:02d}"


def quote(plan: dict, cycle: str, buyer: dict, seller: dict) -> dict:
    """What a customer pays for a plan, with GST worked out for where they are. Amounts are in paise or cents."""
    if cycle not in CYCLES:
        raise FormError("Choose monthly or yearly.")
    abroad = buyer["country"] != "IN"
    currency = "USD" if abroad and seller.get("usd_abroad") else "INR"
    price = plan.get("price_usd") if currency == "USD" else plan.get("price_inr")
    if not price:
        raise FormError(f"The {plan.get('name', 'chosen')} plan can't be bought online. Please contact us.")
    months = 1 if cycle == "monthly" else int(seller.get("yearly_months") or 12)
    base = round(float(price) * 100) * months
    taxes = []
    if not abroad and buyer.get("state_code") == seller.get("state_code"):
        half = round(base * GST_RATE / 200)
        taxes = [("CGST", GST_RATE / 2, half), ("SGST", GST_RATE / 2, half)]
    elif not abroad or not seller.get("lut"):
        taxes = [("IGST", GST_RATE, round(base * GST_RATE / 100))]
    total = base + sum(t[2] for t in taxes)
    if abroad:
        place = COUNTRIES[buyer["country"]] if buyer["country"] != "ZZ" else "Outside India"
    else:
        place = f"{STATES[buyer['state_code']]} ({buyer['state_code']})"
    return {
        "plan": plan["id"], "plan_name": plan["name"], "cycle": cycle, "currency": currency, "months": months,
        "period_months": 1 if cycle == "monthly" else 12, "unit_price": round(float(price) * 100),
        "base": base, "taxes": [{"name": n, "rate": r, "amount": a} for n, r, a in taxes], "total": total,
        "export": abroad, "export_note": EXPORT_NOTE if abroad and seller.get("lut") else None,
        "place_of_supply": place,
        "label": f"{plan['name']} plan, {CYCLES[cycle].lower()}",
    }


def plan_key(q: dict) -> str:
    """Razorpay plans can't change price, so each price gets its own plan, created once and reused."""
    return f"{q['plan']}|{q['cycle']}|{q['currency']}|{q['total']}"


# ---------------------------------------------------------------- dates and invoices

def from_unix(value) -> date | None:
    if not value:
        return None
    return datetime.fromtimestamp(int(value), IST).date()


def paid_until(current_end) -> str | None:
    end = from_unix(current_end)
    return (end + timedelta(days=GRACE_DAYS)).isoformat() if end else None


def financial_year(day: date) -> str:
    """Indian financial year, April to March, as 26-27."""
    start = day.year if day.month >= 4 else day.year - 1
    return f"{start % 100:02d}-{(start + 1) % 100:02d}"


def invoice_number(prefix: str, fy: str, seq: int) -> str:
    return f"{prefix}/{fy}/{seq:05d}"  # at most 16 characters, as GST rules require


def invoice_data(*, seller: dict, buyer: dict, q: dict, payment: dict, period_start, period_end,
                 subscription_id: str) -> dict:
    """Everything printed on the invoice, frozen at the time of the charge."""
    start = from_unix(period_start)
    end = from_unix(period_end)
    if start and not end:
        end = add_months(start, q["period_months"])
    period = (f"{start:%d %b %Y} to {(end - timedelta(days=1)) if end else start:%d %b %Y}" if start else "")
    return {
        "seller": {**{k: seller.get(k) for k in SELLER_FIELDS}, "state": STATES.get(seller.get("state_code") or "")},
        "buyer": {**buyer, "country_name": COUNTRIES.get(buyer["country"]),
                  "state": STATES.get(buyer.get("state_code") or "")},
        "line": {"description": f"Tenvaultix 365 Health Check, {q['label']}" + (f" ({period})" if period else ""),
                 "sac": seller.get("sac"), "months": q["months"], "unit_price": q["unit_price"]},
        "base": q["base"], "taxes": q["taxes"], "total": q["total"], "currency": q["currency"],
        "place_of_supply": q["place_of_supply"], "export": q["export"], "export_note": q["export_note"],
        "paid": payment.get("amount"), "payment_id": payment.get("id"), "method": payment.get("method"),
        "subscription_id": subscription_id, "reverse_charge": "No",
    }
