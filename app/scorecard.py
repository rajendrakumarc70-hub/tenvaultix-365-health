"""The founder scorecard (/admin/scorecard): the ten numbers that show whether the business moved this week.

Most are worked out from the database: free checks run, pilots, paying customers, monthly revenue, licence waste
found, critical risks, trial-to-paid conversion and churn. Two are typed in each week by the team: demos done and
MSP partners active. Each time the page is opened, this week's numbers are saved, so a week-by-week history builds up.

Counts of companies that connected, got their first report or disconnected come from `funnel_events`, which keeps no
company id: they survive a disconnect without keeping anything about the company.
"""
from __future__ import annotations

import json
from datetime import date, datetime, timedelta

INR_PER_USD = 88  # approximate, only to show licence waste (worked out in US dollars) in rupees
TARGETS = {"free_checks": 30, "pilots": 10, "paid": 5, "mrr": 25000, "partners": 3}  # the 90-day plan
TARGET_LABELS = {"free_checks": "Free checks run", "pilots": "Pilots active", "paid": "Paying customers",
                 "mrr": "Monthly revenue (₹)", "partners": "MSP partners active"}
WEEKS_KEPT = 26
OPTION_WEEKS, OPTION_TARGETS = "scorecard.weeks", "scorecard.targets"


def week_key(day: date) -> str:
    year, week, _ = day.isocalendar()
    return f"{year}-W{week:02d}"


def week_label(key: str) -> str:
    monday = date.fromisocalendar(int(key[:4]), int(key[6:]), 1)
    sunday = monday + timedelta(days=6)
    return f"{monday:%d %b} – {sunday:%d %b %Y}"


def _load(store, key: str) -> dict:
    try:
        value = json.loads(store.get_option(key) or "{}")
    except ValueError:
        return {}
    return value if isinstance(value, dict) else {}


def targets(store) -> dict[str, int]:
    saved = _load(store, OPTION_TARGETS)
    return {k: int(saved.get(k, v)) for k, v in TARGETS.items()}


def save_targets(store, values: dict[str, int]) -> None:
    store.set_option(OPTION_TARGETS, json.dumps({k: int(values[k]) for k in TARGETS}))


def weeks(store) -> dict[str, dict]:
    return _load(store, OPTION_WEEKS)


def save_manual(store, key: str, demos: int, partners: int, note: str) -> None:
    data = weeks(store)
    data.setdefault(key, {}).update(demos=demos, partners=partners, note=note[:300])
    _save_weeks(store, data)


def _save_weeks(store, data: dict) -> None:
    keep = dict(sorted(data.items())[-WEEKS_KEPT:])
    store.set_option(OPTION_WEEKS, json.dumps(keep))


def build(store, customers: list[dict], now: datetime) -> dict:
    """The numbers, from the console's customer rows (each with its licence state and monthly value)."""
    week_ago, fortnight = now - timedelta(days=7), now - timedelta(days=14)
    ever, this_week = store.funnel_counts(), store.funnel_counts(since=week_ago)
    last_week = store.funnel_counts(since=fortnight, until=week_ago)
    connected = [c for c in customers if c["connected"]]
    reported = [c for c in connected if (c.get("last_scan") or {}).get("status") == "done"]
    free_checks = max(ever.get("first-report", 0), len(reported))  # companies set up before the counts began count too
    paying = [c for c in customers if c["mrr"] > 0]
    ever_paid = [c for c in customers if c["plan"] not in (None, "trial")]
    month_ago = (now - timedelta(days=30)).date().isoformat()
    churned = [c for c in customers if c["state"]["key"] == "expired" and (c.get("paid_until") or "") >= month_ago]
    waste_usd = sum((c["last_scan"].get("waste") or 0) for c in reported)
    urgent = sum((c["last_scan"].get("urgent") or 0) for c in reported)
    verdicts = store.investigation_counts(now - timedelta(days=30))
    month_start = now.date().replace(day=1).isoformat()
    collected = sum(i["total"] for i in store.list_invoices(limit=500)
                    if i["currency"] == "INR" and i["issued_at"][:10] >= month_start) / 100
    key = week_key(now.date())
    manual = weeks(store).get(key, {})
    numbers = {
        "free_checks": free_checks, "free_checks_week": this_week.get("first-report", 0),
        "free_checks_last_week": last_week.get("first-report", 0),
        "connected_week": this_week.get("connected", 0), "disconnected_week": this_week.get("disconnected", 0),
        "pilots": sum(1 for c in connected if c["state"]["key"] == "trial"),
        "paid": len(paying), "mrr": round(sum(c["mrr"] for c in paying)),
        "msp_tenants": sum(1 for c in paying if c["plan"] == "partner"),
        "partners": manual.get("partners"), "demos": manual.get("demos"), "note": manual.get("note", ""),
        "waste_usd": round(waste_usd), "waste_inr": round(waste_usd * INR_PER_USD),
        "urgent": urgent, "likely_compromised": verdicts.get("likely", 0), "investigations": sum(verdicts.values()),
        # customers set up by hand without a free check can push this past 100%, so it stops there
        "conversion": min(100, round(100 * len(ever_paid) / free_checks)) if free_checks else None,
        "ever_paid": len(ever_paid),
        "churned": len(churned),
        "churn": round(100 * len(churned) / (len(paying) + len(churned))) if (paying or churned) else None,
        "collected": round(collected),
    }
    return {"week": key, "week_label": week_label(key), "n": numbers}


def snapshot(store, card: dict) -> None:
    """Keep this week's numbers, so the history table fills in week by week."""
    n = card["n"]
    data = weeks(store)
    data.setdefault(card["week"], {}).update(
        {k: n[k] for k in ("free_checks", "pilots", "paid", "mrr", "waste_inr", "urgent", "conversion")})
    _save_weeks(store, data)


def history(store) -> list[dict]:
    return [{"key": k, "label": week_label(k), **v} for k, v in sorted(weeks(store).items(), reverse=True)]


def progress(card: dict, goal: dict[str, int]) -> list[dict]:
    n = card["n"]
    rows = []
    for k, label in TARGET_LABELS.items():
        value = n.get(k) or 0
        rows.append({"key": k, "label": label, "value": value, "goal": goal[k],
                     "pct": min(100, round(100 * value / goal[k])) if goal[k] else 0})
    return rows
