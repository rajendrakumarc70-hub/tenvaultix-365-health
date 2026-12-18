"""Email threat alerts: phishing, spam and hacked-mailbox alerts that Microsoft raised for a company, explained in
plain words on its dashboard.

Microsoft's email protection (Exchange Online Protection, and Defender for Office 365 on Business Premium and E5)
raises alerts such as "User restricted from sending email" (an account was taken over and is sending spam),
"A potentially malicious URL click was detected" or "Email reported by user as malware or phish". We read the last
30 days of them from Microsoft Graph (GET /security/alerts_v2, read-only SecurityAlert.Read.All), keep what matters,
and say what happened and what to do. Which alerts exist depends on the company's licence; we never change anything.
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

SOURCE = "microsoftDefenderForOffice365"
DAYS = 30
MAX_ALERTS = 200
NEW_HOURS = 24  # an open alert Microsoft raised this recently is marked "new"
DEFENDER = "https://security.microsoft.com/"
RESTRICTED = "https://security.microsoft.com/restrictedentities"
FRACTION = re.compile(r"(\.\d{6})\d+")

# What each kind of Microsoft alert means for a business owner. Matched on the alert's title (lower case).
KINDS = [
    {"key": "hacked", "urgency": "urgent",
     "match": ("user restricted from sending email", "suspicious email sending patterns"),
     "headline": "{who} looks hacked: Microsoft stopped the account sending email",
     "why": "Microsoft blocks an account when it suddenly sends spam or phishing. That almost always means someone "
            "else has the password.",
     "steps": ["Reset the password and sign the person out everywhere: Microsoft 365 admin center > Users > "
               "Active users > select the person > Reset password, then Sign out of all sessions.",
               "Check their inbox rules and forwarding (see the email findings in your report) and delete any they "
               "didn't make.",
               "Check their MFA methods in the Entra admin center and remove any phone or app they don't recognise.",
               "Then unblock them in Microsoft Defender > Email & collaboration > Restricted entities."],
     "link": RESTRICTED},
    {"key": "company-blocked", "urgency": "urgent", "match": ("tenant restricted from sending email",),
     "headline": "Microsoft stopped your whole company sending email",
     "why": "Most of your outgoing email looked like spam, so Microsoft blocked it. A hacked account or a "
            "misconfigured connector is the usual cause.",
     "steps": ["Find and secure the hacked accounts first (reset passwords, sign out everywhere).",
               "Check new mail connectors in the Exchange admin center.",
               "Contact Microsoft support (or the Tenvaultix team) to get sending unblocked."]},
    {"key": "clicked", "urgency": "urgent", "match": ("malicious url click", "potentially malicious url click"),
     "headline": "{who} clicked a dangerous link in an email",
     "why": "The link led to a page that steals passwords or installs malware.",
     "steps": ["Ask the person whether they typed their password on the page.",
               "If they did, or aren't sure: reset the password and sign them out of all sessions now.",
               "Check their MFA methods and inbox rules for anything new."]},
    {"key": "sending-limit", "urgency": "warn", "match": ("email sending limit exceeded",),
     "headline": "{who} sent far more email than usual",
     "why": "A sudden burst of email is often a hacked account sending spam, but can be a genuine mailshot.",
     "steps": ["Ask the person whether they sent it.",
               "If not, treat the account as hacked: reset the password and sign out everywhere."]},
    {"key": "reported", "urgency": "warn",
     "match": ("reported by user as malware or phish", "reported email as malware or phish"),
     "headline": "{who} reported a phishing email",
     "why": "Good catch by your staff. Others may have received the same email.",
     "steps": ["Thank them, and ask whether anyone else got it or clicked on it.",
               "Block the sender: Microsoft Defender > Email & collaboration > Policies & rules > "
               "Tenant Allow/Block Lists.",
               "If someone clicked or replied, reset their password."]},
    {"key": "let-in", "urgency": "warn",
     "match": ("phish delivered due to", "delivered because a user's junk mail folder is disabled",
               "not zapped because zap is disabled"),
     "headline": "A setting let a phishing email reach the inbox",
     "why": "An allow rule, an allowed IP address or a switched-off protection let a known phishing or malware "
            "email through.",
     "steps": ["Review the mail flow rule or IP allow list named in the alert, and remove allow entries you "
               "don't need.",
               "Make sure zero-hour auto purge (ZAP) is on in your anti-spam and anti-malware policies."]},
    {"key": "removed", "urgency": "info", "match": ("removed after delivery",),
     "headline": "Microsoft removed dangerous emails after they arrived",
     "why": "These emails reached inboxes before Microsoft recognised them as phishing or malware, then took them "
            "back out. Someone may have opened them in the meantime.",
     "steps": ["Ask the people listed whether they clicked a link or opened an attachment.",
               "If anyone did, reset their password and sign them out of all sessions."]},
    {"key": "junk-report", "urgency": "info", "match": ("reported by user as junk", "reported by user as not junk"),
     "headline": "{who} reported an email as junk (or not junk)",
     "why": "Staff are using the Report button, which helps Microsoft's filters learn.", "steps": []},
    {"key": "admin", "urgency": "info", "match": ("administrative action submitted", "remediation action taken by admin"),
     "headline": "An admin took action on emails",
     "why": "Someone with admin rights removed or released emails, or blocked a sender.", "steps": []},
]
OTHER = {"key": "other", "urgency": "info", "headline": "{title}", "why": "", "steps": []}
ORDER = {"urgent": 0, "warn": 1, "info": 2}


def kind_of(title: str) -> dict:
    low = (title or "").lower()
    return next((k for k in KINDS if any(m in low for m in k["match"])), OTHER)


def _stamp(value) -> str | None:
    """Microsoft's times (up to 7 decimal places, 'Z') as ISO 8601 that Python reads: 2026-12-18T10:30:00+00:00."""
    when = _when(value)
    return when.isoformat(timespec="seconds") if when else None


def _person(name: str | None, address: str | None) -> str | None:
    name, address = (name or "").strip(), (address or "").strip().lower()
    if name and address and name.lower() != address:
        return f"{name} ({address})"
    return name or address or None


def parse(alert: dict) -> dict:
    """The parts of a Microsoft alert we keep: who, what, when, and the emails involved (never their content)."""
    people, messages = [], []
    for ev in alert.get("evidence") or []:
        kind = (ev.get("@odata.type") or "").rsplit(".", 1)[-1]
        if kind == "mailboxEvidence":
            people.append(_person(ev.get("displayName"), ev.get("primaryAddress") or ev.get("upn")))
        elif kind == "userEvidence":
            account = ev.get("userAccount") or {}
            people.append(_person(account.get("displayName"), account.get("userPrincipalName")))
        elif kind == "analyzedMessageEvidence" and len(messages) < 3:
            sender = (ev.get("p1Sender") or {}).get("emailAddress") or (ev.get("p2Sender") or {}).get("emailAddress")
            messages.append({"subject": (ev.get("subject") or "")[:120], "sender": sender,
                             "recipient": ev.get("recipientEmailAddress"), "delivery": ev.get("deliveryAction"),
                             "location": ev.get("deliveryLocation"), "threats": (ev.get("threats") or [])[:3]})
    if not people:
        people = [m["recipient"] for m in messages if m.get("recipient")]
    url = alert.get("alertWebUrl") or ""
    return {
        "id": alert.get("id"), "title": (alert.get("title") or "Email alert")[:160],
        "severity": alert.get("severity") or "unknown", "status": alert.get("status") or "new",
        "created": _stamp(alert.get("createdDateTime")),
        "last_activity": _stamp(alert.get("lastActivityDateTime") or alert.get("createdDateTime")),
        "description": (alert.get("description") or "")[:400],
        "people": list(dict.fromkeys(p for p in people if p))[:5], "messages": messages,
        "url": url if url.startswith(DEFENDER) else None,
    }


def fetch(graph, now: datetime | None = None) -> list[dict]:
    """The last 30 days of email alerts for one company, newest first."""
    since = ((now or datetime.now(timezone.utc)) - timedelta(days=DAYS)).strftime("%Y-%m-%dT%H:%M:%SZ")
    rows = graph.get_all("/security/alerts_v2", {
        "$filter": f"serviceSource eq '{SOURCE}' and createdDateTime ge {since}", "$top": "100"}, limit=MAX_ALERTS)
    alerts = [parse(a) for a in rows if a.get("id")]
    return sorted(alerts, key=lambda a: a.get("created") or "", reverse=True)


def explain(alert: dict, first_seen: str | None = None, now: datetime | None = None) -> dict:
    """An alert as the dashboard shows it."""
    k = kind_of(alert.get("title"))
    who = alert["people"][0].split(" (")[0] if alert.get("people") else "Someone"
    more = len(alert.get("people") or []) - 1
    if more > 0:
        who += f" and {more} other{'s' if more != 1 else ''}"
    now = now or datetime.now(timezone.utc)
    created = _when(alert.get("created"))  # "new" means Microsoft raised it recently, not that we just saw it
    active = alert.get("status") != "resolved"
    return {**alert, "kind": k["key"], "urgency": k["urgency"], "why": k["why"], "steps": k["steps"],
            "headline": k["headline"].format(who=who, title=alert.get("title")),
            "link": k.get("link"), "active": active, "first_seen": first_seen,
            "new": bool(active and created and now - created < timedelta(hours=NEW_HOURS))}


def _when(value) -> datetime | None:
    if not value:
        return None
    try:
        when = datetime.fromisoformat(FRACTION.sub(r"\1", str(value)).replace("Z", "+00:00"))
    except ValueError:
        return None
    return when if when.tzinfo else when.replace(tzinfo=timezone.utc)


def view(rows: list[dict], now: datetime | None = None) -> dict:
    """Everything the dashboard needs: alerts most urgent first, counts, and the one to shout about."""
    now = now or datetime.now(timezone.utc)
    alerts = [explain(r["data"], r.get("first_seen"), now) for r in rows]
    alerts.sort(key=lambda a: (not a["active"], ORDER[a["urgency"]], -(_when(a["created"]) or now).timestamp()))
    week = now - timedelta(days=7)
    urgent = [a for a in alerts if a["active"] and a["urgency"] == "urgent" and (_when(a["created"]) or now) > week]
    return {"alerts": alerts, "urgent": urgent[0] if urgent else None, "active": sum(a["active"] for a in alerts),
            "week": sum(1 for a in alerts if (_when(a["created"]) or now) > week), "total": len(alerts)}
