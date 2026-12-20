"""Security relationship intelligence: how the risky things in a tenant connect.

A single finding ("Bob forwards email outside") is one dot. Attacks show up as connections between dots: the same
outside address receiving mail from two mailboxes, a hacked-looking account that is also an admin, an unverified app
approved by the same person whose inbox rules hide invoice emails. This module joins the scan's data into a small
map of people and what they're linked to, and names the connections worth acting on.

Built with fixed rules at scan time, never by the AI. To keep our privacy promise (only findings are stored, raw
directory data is discarded), the map holds only people involved in something risky, plus admins, who are the
"keys" an attacker wants. Stored in the scan's meta as `relations`.
"""
from __future__ import annotations

import math
import re

GLOBAL_ADMIN = "62e90394-69f5-4237-9190-012177145e10"
PAIR = re.compile(r"^(.*?) \(([^()\s]+@[^()\s]+)\)$")
MAX_PEOPLE = 60
SEVERITY = {"critical": 0, "high": 1, "medium": 2}


def split_person(text: str) -> tuple[str, str]:
    """'Bob Staff (bob@contoso.example)' -> ('Bob Staff', 'bob@contoso.example'); a bare address works too."""
    text = (text or "").strip()
    m = PAIR.match(text)
    if m:
        return m[1].strip() or m[2], m[2].lower()
    return text, text.lower() if "@" in text else ""


def _domain(address: str) -> str:
    return address.rsplit("@", 1)[-1].lower() if "@" in address else address.lower()


def build(snap: dict) -> dict:
    """The connections map for one scan: people (risky or admin), their links, and the insights."""
    users = {u["id"]: u for u in snap.get("users") or []}
    by_upn = {u["upn"].lower(): u for u in users.values() if u.get("upn")}
    people: dict[str, dict] = {}

    def person(key: str, name: str | None = None) -> dict | None:
        key = (key or "").lower()
        if not key:
            return None
        if key not in people:
            u = by_upn.get(key) or {}
            people[key] = {"upn": key, "name": u.get("name") or name or key, "id": u.get("id"),
                           "enabled": u.get("enabled"), "mfa": u.get("mfa"), "roles": [], "global_admin": False,
                           "forwards_to": [], "hidden_rules": [], "apps": [], "alerts": [], "flags": []}
        return people[key]

    for role in snap.get("roles") or []:
        for uid in role.get("members") or []:
            u = users.get(uid)
            p = u and person(u["upn"], u["name"])
            if p:
                p["roles"].append(role["name"])
                p["global_admin"] |= role.get("template_id") == GLOBAL_ADMIN or role["name"] == "Global Administrator"
    for rule in snap.get("forwarding") or []:
        name, upn = split_person(rule["user"])
        p = person(upn, name)
        if p:
            p["forwards_to"] += [t.lower() for t in rule.get("targets") or [] if t.lower() not in p["forwards_to"]]
            p["flags"].append("forwarding")
    for rule in snap.get("hiding_rules") or []:
        name, upn = split_person(rule["user"])
        p = person(upn, name)
        if p:
            p["hidden_rules"].append(rule.get("why") or "hides emails")
            p["flags"].append("hidden rule")
    for app in snap.get("app_consents") or []:
        for uid in app.get("people_ids") or []:
            u = users.get(uid)
            p = u and person(u["upn"], u["name"])
            if p:
                p["apps"].append({"app": app["app"], "verified": app.get("verified"), "can": app.get("can") or []})
                if not app.get("verified"):
                    p["flags"].append("unverified app")
    for alert in snap.get("email_alerts") or []:
        if alert.get("status") == "resolved":
            continue
        for who in alert.get("people") or []:
            name, upn = split_person(who)
            p = person(upn, name)
            if p:
                p["alerts"].append(alert["title"])
                p["flags"].append("Microsoft alert")
    for p in people.values():
        p["flags"] = list(dict.fromkeys(p["flags"]))
        p["roles"] = sorted(set(p["roles"]))
        p["risk"] = len(p["flags"]) * 2 + (2 if p["global_admin"] else 1 if p["roles"] else 0)
    ranked = sorted(people.values(), key=lambda p: (-p["risk"], p["name"].lower()))[:MAX_PEOPLE]
    return {"people": ranked, "insights": insights(ranked)}


def insights(people: list[dict]) -> list[dict]:
    """The connections worth acting on, most serious first. Each names the people involved and the evidence."""
    found = []
    flagged = [p for p in people if p["flags"]]

    # 1. One outside address (or domain) collects mail from several mailboxes
    by_target: dict[str, list[dict]] = {}
    for p in people:
        for t in p["forwards_to"]:
            by_target.setdefault(_domain(t), []).append(p)
    for domain, who in by_target.items():
        if len(who) >= 2:
            found.append({"key": "shared-destination", "severity": "high",
                          "title": f"{len(who)} mailboxes send email to the same outside place ({domain})",
                          "detail": "Several people forwarding to one outside domain often means one attacker "
                                    "is collecting mail from accounts they've broken into.",
                          "people": [p["upn"] for p in who],
                          "evidence": [f"{p['name']} → {', '.join(t for t in p['forwards_to'] if _domain(t) == domain)}"
                                       for p in who]})

    for p in flagged:
        # 2. The classic takeover pattern: forwarding and hiding in the same mailbox
        if "forwarding" in p["flags"] and "hidden rule" in p["flags"]:
            found.append({"key": "takeover-pattern", "severity": "critical",
                          "title": f"{p['name']}'s mailbox shows the classic takeover pattern",
                          "detail": "Email is copied outside and replies are hidden. That combination is how "
                                    "invoice and bank-detail fraud is usually run from a hacked mailbox.",
                          "people": [p["upn"]],
                          "evidence": [f"Forwards to {', '.join(p['forwards_to'])}"] + [f"Rule {w}" for w in p["hidden_rules"]]})
        # 3. A risky-looking account holds admin keys: the damage could spread to everything
        if p["roles"] and set(p["flags"]) - {"unverified app"}:
            found.append({"key": "admin-at-risk", "severity": "critical" if p["global_admin"] else "high",
                          "title": f"{p['name']} is {'a Global Administrator' if p['global_admin'] else 'an admin'} "
                                   f"and shows signs of trouble",
                          "detail": "If this account is in the wrong hands, the attacker can change settings, "
                                    "create accounts and read data across the whole company.",
                          "people": [p["upn"]],
                          "evidence": [f"Admin roles: {', '.join(p['roles'])}"] + [f"Sign: {f}" for f in p["flags"]]})
        # 4. An unverified app approved by someone who also has other warning signs
        risky_apps = [a for a in p["apps"] if not a.get("verified")]
        if risky_apps and set(p["flags"]) - {"unverified app"}:
            found.append({"key": "app-from-flagged", "severity": "high",
                          "title": f"An unverified app was approved by {p['name']}, who has other warning signs",
                          "detail": "Attackers who get into a mailbox often approve an app so they keep access "
                                    "even after the password is changed.",
                          "people": [p["upn"]],
                          "evidence": [f"{a['app']} can {', '.join(a['can'])}" for a in risky_apps]
                                      + [f"Sign: {f}" for f in p["flags"] if f != "unverified app"]})
        # 5. Microsoft's own alert agrees with what the scan found
        if p["alerts"] and set(p["flags"]) - {"Microsoft alert"}:
            found.append({"key": "alert-confirmed", "severity": "high",
                          "title": f"Microsoft's alert about {p['name']} is backed up by the scan",
                          "detail": "Two independent sources point at the same account, which makes a real "
                                    "break-in much more likely.",
                          "people": [p["upn"]],
                          "evidence": [f"Microsoft: {a}" for a in p["alerts"]]
                                      + [f"Scan: {f}" for f in p["flags"] if f != "Microsoft alert"]})
    # 6. Admins without MFA: the keys anyone could copy
    no_mfa = [p for p in people if p["roles"] and p.get("mfa") is False and p.get("enabled") is not False]
    if no_mfa:
        found.append({"key": "admin-no-mfa", "severity": "high",
                      "title": f"{len(no_mfa)} admin{'s' if len(no_mfa) != 1 else ''} can sign in with just a password",
                      "detail": "A stolen admin password is enough to take over the whole company.",
                      "people": [p["upn"] for p in no_mfa],
                      "evidence": [f"{p['name']}: {', '.join(p['roles'])}, no MFA" for p in no_mfa]})
    return sorted(found, key=lambda i: (SEVERITY[i["severity"]], i["title"]))


def reach(p: dict) -> list[str]:
    """What an attacker could reach through this account, in plain words."""
    items = ["Their mailbox, OneDrive files and Teams chats"]
    if p.get("global_admin"):
        items.append("Every account, setting and file in the company (Global Administrator)")
    elif p.get("roles"):
        items.append(f"Admin powers: {', '.join(p['roles'])}")
    for a in p.get("apps") or []:
        items.append(f"{a['app']}{' (unverified)' if not a.get('verified') else ''} can {', '.join(a['can'])}")
    if p.get("forwards_to"):
        items.append(f"Copies of their email already go to {', '.join(p['forwards_to'])}")
    return items


KIND_LABEL = {"role": "Admin role", "outside": "Forwards to", "app": "Approved app", "app-bad": "Unverified app",
              "alert": "Microsoft alert", "rule": "Inbox rules"}


def _short(text: str, size: int = 24) -> str:
    return text if len(text) <= size else text[: size - 1] + "…"


def graph(p: dict, width: int = 480, height: int = 360) -> dict:
    """A small star-shaped map around one person, for the page to draw as SVG. Positions are worked out here, so the
    page needs no script and no inline styles."""
    links = [("role", role) for role in p.get("roles") or []]
    links += [("outside", t) for t in p.get("forwards_to") or []]
    links += [("app" if a.get("verified") else "app-bad", a["app"]) for a in p.get("apps") or []]
    links += [("alert", title) for title in p.get("alerts") or []]
    if p.get("hidden_rules"):
        n = len(p["hidden_rules"])
        links.append(("rule", f"{n} rule{'s' if n != 1 else ''} hiding email"))
    links = links[:8]
    cx, cy, rx, ry = width / 2, height / 2, width / 2 - 120, height / 2 - 62
    nodes = []
    for i, (kind, label) in enumerate(links):
        angle = -math.pi / 2 + 2 * math.pi * i / max(1, len(links))
        x, y = cx + rx * math.cos(angle), cy + ry * math.sin(angle)
        above = y <= cy + 10  # labels sit above side nodes and away from the centre, so they never touch a line
        nodes.append({"kind": kind, "caption": KIND_LABEL[kind], "label": _short(label), "full": label,
                      "x": round(x, 1), "y": round(y, 1), "ty": round(y - 36 if above else y + 30, 1),
                      "ty2": round(y - 20 if above else y + 46, 1)})
    return {"w": width, "h": height, "cx": cx, "cy": cy, "nodes": nodes, "center": _short(p["name"], 22),
            "risky": bool(p.get("flags")), "more": max(0, len(links) - 8)}
