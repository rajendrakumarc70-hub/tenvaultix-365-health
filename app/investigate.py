"""AI-driven investigation of one person's account: collect the facts, judge them with fixed rules, and (optionally)
let the AI explain them in plain words, citing the evidence for every statement.

Three layers, kept apart on purpose:
1. Evidence: read live from Microsoft when someone presses "Investigate": recent sign-ins (where from, failures,
   old sign-in methods), security changes in the audit log (new MFA methods, password resets, role changes), the
   current MFA methods, inbox rules, apps the person approved, admin roles, Microsoft's alerts about them and the
   report's findings that name them. Read-only, with the permissions the company already approved. Each fact gets
   an id (E1, E2, ...).
2. Verdict: fixed rules turn the evidence into signals and a verdict (likely compromised / suspicious / no signs),
   each signal pointing at the evidence ids behind it. The AI never decides this.
3. Story: the AI writes what probably happened, in order, and what to do. Every line must cite evidence ids; lines
   that cite nothing or ids that don't exist are dropped before anyone sees them, and we say how many.
"""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone

import json

from . import relations
from .collector import MICROSOFT_TENANTS, NEEDS_P1, RISKY_SCOPES, _hides_mail
from .graph import GraphError

PER_DAY = 30  # investigations a company can run in 24 hours (each one makes about ten Microsoft calls)
SIGNIN_DAYS = 14
AUDIT_DAYS = 30
NEW_METHOD_DAYS = 14
TRAVEL_HOURS = 6  # successful sign-ins from two countries closer together than this are physically implausible
LEGACY = {"IMAP4", "POP3", "Authenticated SMTP", "Exchange ActiveSync", "Other clients", "MAPI Over HTTP",
          "Exchange Web Services", "Offline Address Book", "Outlook Anywhere (RPC over HTTP)"}
AUDIT_WORDS = ("security info", "authentication method", "password", "role", "consent", "disable account",
               "enable account", "strongauthentication", "mfa")
METHODS = {
    "microsoftAuthenticatorAuthenticationMethod": "Microsoft Authenticator app",
    "phoneAuthenticationMethod": "Phone (text or call)", "fido2AuthenticationMethod": "Passkey or security key",
    "windowsHelloForBusinessAuthenticationMethod": "Windows Hello", "emailAuthenticationMethod": "Email (password reset only)",
    "softwareOathAuthenticationMethod": "Authenticator code app", "temporaryAccessPassAuthenticationMethod": "Temporary Access Pass",
    "platformCredentialAuthenticationMethod": "Platform passkey",
}
VERDICTS = {
    "likely": ("Likely compromised", "bad", "The evidence fits someone else using this account. Act now."),
    "suspicious": ("Suspicious", "warn", "Some signs need checking with the person today."),
    "clear": ("No signs of compromise found", "good", "Nothing in what we could check points to a break-in."),
}


def _when(value) -> datetime | None:
    if not value:
        return None
    try:
        text = str(value).replace("Z", "+00:00")
        if "." in text:  # Microsoft sends up to 7 decimal places
            head, _, tail = text.partition(".")
            digits = "".join(c for c in tail if c.isdigit())
            text = f"{head}.{digits[:6]}{tail[len(digits):]}"
        when = datetime.fromisoformat(text)
    except ValueError:
        return None
    return when if when.tzinfo else when.replace(tzinfo=timezone.utc)


def _times(n: int) -> str:
    return "once" if n == 1 else "twice" if n == 2 else f"{n} times"


def _day(when: datetime | None) -> str:
    return when.strftime("%d %b %Y, %H:%M UTC") if when else ""


class Investigation:
    def __init__(self, graph, domains: list[str], now: datetime | None = None):
        self.graph = graph
        self.domains = {d.lower() for d in domains or []}
        self.now = now or datetime.now(timezone.utc)
        self.evidence: list[dict] = []
        self.unknowns: list[str] = []
        self.facts: dict = {}

    def _add(self, kind: str, text: str, at: datetime | None = None, source: str = "", weight: str = "") -> str:
        eid = f"E{len(self.evidence) + 1}"
        self.evidence.append({"id": eid, "kind": kind, "text": text, "at": at.isoformat() if at else None,
                              "when": _day(at), "source": source, "weight": weight})
        return eid

    def _try(self, what: str, fn) -> None:
        try:
            fn()
        except GraphError as exc:
            if exc.needs_premium:
                self.unknowns.append(f"{what}: {NEEDS_P1}")
            elif exc.forbidden:
                self.unknowns.append(f"{what}: we don't have permission to read this yet (the owner can approve "
                                     "the latest permissions from the dashboard).")
            else:
                self.unknowns.append(f"{what}: Microsoft returned an error ({exc.status}).")

    # ---------------------------------------------------------------- evidence

    def run(self, upn: str, alerts: list[dict], findings: list[dict], person: dict | None) -> dict:
        user = self.graph.get(f"/users/{upn}", {
            "$select": "id,displayName,userPrincipalName,accountEnabled,createdDateTime"})
        uid = user["id"]
        self.subject = {"upn": (user.get("userPrincipalName") or upn).lower(), "name": user.get("displayName") or upn,
                        "enabled": user.get("accountEnabled"), "created": user.get("createdDateTime")}
        self._try("Sign-in history", lambda: self._signins(uid))
        self._try("Security changes (audit log)", lambda: self._audits(uid))
        self._try("MFA methods", lambda: self._methods(uid))
        self._try("Inbox rules", lambda: self._rules(uid))
        self._try("Apps the person approved", lambda: self._apps(uid))
        self._try("Admin roles", lambda: self._roles(uid))
        for a in alerts:
            self.facts.setdefault("alerts", []).append(self._add(
                "alert", f"Microsoft alert: {a['title']}" + (" (resolved)" if a.get("status") == "resolved" else ""),
                _when(a.get("created")), "Microsoft Defender", "high" if a.get("urgency") == "urgent" else ""))
            if a.get("urgency") == "urgent" and a.get("status") != "resolved":
                self.facts.setdefault("urgent_alerts", []).append(self.evidence[-1]["id"])
        for f in findings:
            self._add("finding", f"Report finding '{f['title']}': {f['line']}", None, "Tenvaultix scan")
        if not user.get("accountEnabled", True):
            self._add("account", "The account is currently blocked from signing in.", None, "Microsoft Entra ID")
        signals = self.signals()
        return {"subject": self.subject, "evidence": self.evidence, "signals": signals,
                "verdict": self.verdict(signals), "steps": self.steps(signals), "unknowns": self.unknowns,
                "reach": relations.reach(person) if person else [],
                "checked_at": self.now.isoformat(timespec="seconds")}

    def _signins(self, uid: str) -> None:
        since = (self.now - timedelta(days=SIGNIN_DAYS)).strftime("%Y-%m-%dT%H:%M:%SZ")
        rows = self.graph.get_all("/auditLogs/signIns", {
            "$filter": f"userId eq '{uid}' and createdDateTime ge {since}", "$top": "200"}, limit=500)
        ok, failed, legacy = [], [], []
        for r in rows:
            loc = r.get("location") or {}
            place = ", ".join(p for p in (loc.get("city"), loc.get("countryOrRegion")) if p) or "an unknown place"
            entry = {"at": _when(r.get("createdDateTime")), "place": place, "country": loc.get("countryOrRegion") or "?",
                     "app": r.get("appDisplayName") or "", "client": r.get("clientAppUsed") or ""}
            if (r.get("status") or {}).get("errorCode", 0) == 0:
                ok.append(entry)
                if entry["client"] in LEGACY:
                    legacy.append(entry)
            else:
                failed.append(entry)
        if not rows:
            self._add("sign-in", f"No sign-ins in the last {SIGNIN_DAYS} days.", None, "Microsoft Entra sign-in logs")
            return
        countries = Counter(e["country"] for e in ok)
        home = countries.most_common(1)[0][0] if countries else None
        self.facts["home_country"] = home
        for place, n in Counter(e["place"] for e in ok).most_common(6):
            last = max(e["at"] for e in ok if e["place"] == place and e["at"])
            eid = self._add("sign-in", f"Signed in from {place} {_times(n)} (last {_day(last)})",
                            last, "Microsoft Entra sign-in logs")
            if home and not place.endswith(home):
                self.facts.setdefault("away", []).append(eid)
        ordered = sorted((e for e in ok if e["at"]), key=lambda e: e["at"])
        for a, b in zip(ordered, ordered[1:]):
            if a["country"] != b["country"] and b["at"] - a["at"] < timedelta(hours=TRAVEL_HOURS):
                hours = (b["at"] - a["at"]).total_seconds() / 3600
                self.facts.setdefault("travel", []).append(self._add(
                    "sign-in", f"Signed in from {a['place']} and then {b['place']} {hours:.1f} hours later: "
                               "too far apart to travel", b["at"], "Microsoft Entra sign-in logs", "high"))
                break
        if failed:
            places = Counter(e["place"] for e in failed).most_common(3)
            last = max(e["at"] for e in failed if e["at"])
            eid = self._add("sign-in", f"{len(failed)} failed sign-in{'s' if len(failed) != 1 else ''}, mostly from "
                                       f"{', '.join(p for p, _ in places)}", last, "Microsoft Entra sign-in logs",
                            "medium" if len(failed) >= 10 else "")
            if len(failed) >= 10:
                self.facts["failed_burst"] = eid
        if legacy:
            last = max(e["at"] for e in legacy if e["at"])
            clients = ", ".join(sorted({e["client"] for e in legacy}))
            self.facts["legacy"] = self._add(
                "sign-in", f"Signed in {_times(len(legacy))} with an old method that skips MFA ({clients})", last,
                "Microsoft Entra sign-in logs", "high")

    def _audits(self, uid: str) -> None:
        since = (self.now - timedelta(days=AUDIT_DAYS)).strftime("%Y-%m-%dT%H:%M:%SZ")
        rows = self.graph.get_all("/auditLogs/directoryAudits", {
            "$filter": f"targetResources/any(t:t/id eq '{uid}') and activityDateTime ge {since}", "$top": "100"},
            limit=200)
        for r in rows:
            activity = r.get("activityDisplayName") or ""
            if not any(w in activity.lower() for w in AUDIT_WORDS):
                continue
            by = ((r.get("initiatedBy") or {}).get("user") or {}).get("userPrincipalName") or \
                 ((r.get("initiatedBy") or {}).get("app") or {}).get("displayName") or "the system"
            at = _when(r.get("activityDateTime"))
            eid = self._add("change", f"{activity} (by {by})", at, "Microsoft Entra audit log",
                            "medium" if "security info" in activity.lower() else "")
            if "security info" in activity.lower() and "delete" not in activity.lower() and at \
                    and self.now - at < timedelta(days=NEW_METHOD_DAYS):
                self.facts.setdefault("new_method", []).append(eid)

    def _methods(self, uid: str) -> None:
        names = []
        for m in self.graph.get_all(f"/users/{uid}/authentication/methods"):
            kind = (m.get("@odata.type") or "").rsplit(".", 1)[-1]
            if kind == "passwordAuthenticationMethod":
                continue
            label = METHODS.get(kind, kind or "Unknown method")
            if m.get("displayName"):
                label += f" ({m['displayName']})"
            created = _when(m.get("createdDateTime"))
            names.append(label)
            if created and self.now - created < timedelta(days=NEW_METHOD_DAYS):
                self.facts.setdefault("new_method", []).append(self._add(
                    "mfa", f"New MFA method added: {label}", created, "Microsoft Entra ID", "medium"))
        self.facts["methods"] = names
        self._add("mfa", ("MFA methods registered: " + ", ".join(names)) if names else "No MFA method registered",
                  None, "Microsoft Entra ID", "" if names else "medium")
        if not names:
            self.facts["no_mfa"] = self.evidence[-1]["id"]

    def _rules(self, uid: str) -> None:
        for rule in self.graph.get_all(f"/users/{uid}/mailFolders/inbox/messageRules"):
            if not rule.get("isEnabled", True):
                continue
            name = rule.get("displayName") or "(no name)"
            why = _hides_mail(rule)
            if why:
                self.facts.setdefault("hidden", []).append(self._add(
                    "rule", f"Inbox rule '{name}' {why}", None, "Exchange Online", "high"))
                self.facts.setdefault("rule_names", {})[self.evidence[-1]["id"]] = name
            actions = rule.get("actions") or {}
            targets = [r["emailAddress"]["address"] for key in ("forwardTo", "forwardAsAttachmentTo", "redirectTo")
                       for r in actions.get(key) or [] if (r.get("emailAddress") or {}).get("address")]
            outside = [t for t in targets if t.rsplit("@", 1)[-1].lower() not in self.domains]
            if outside:
                self.facts.setdefault("forwarding", []).append(self._add(
                    "rule", f"Inbox rule '{name}' sends email to {', '.join(outside)}", None, "Exchange Online", "high"))
                self.facts.setdefault("rule_names", {})[self.evidence[-1]["id"]] = name

    def _apps(self, uid: str) -> None:
        for grant in self.graph.get_all(f"/users/{uid}/oauth2PermissionGrants"):
            risky = sorted({RISKY_SCOPES[s] for s in (grant.get("scope") or "").split() if s in RISKY_SCOPES})
            if not risky:
                continue
            try:
                sp = self.graph.get(f"/servicePrincipals/{grant.get('clientId')}", {
                    "$select": "displayName,appOwnerOrganizationId,verifiedPublisher"})
            except GraphError:
                sp = {}
            if sp.get("appOwnerOrganizationId") in MICROSOFT_TENANTS:
                continue
            verified = bool((sp.get("verifiedPublisher") or {}).get("displayName"))
            eid = self._add("app", f"Approved the app '{sp.get('displayName') or 'Unknown app'}'"
                                   f"{'' if verified else ' (unverified publisher)'}, which can {', '.join(risky)}",
                            None, "Microsoft Entra ID", "" if verified else "medium")
            if not verified:
                self.facts.setdefault("risky_app", []).append(eid)

    def _roles(self, uid: str) -> None:
        roles = [r.get("displayName") for r in self.graph.get_all(
            f"/users/{uid}/memberOf/microsoft.graph.directoryRole", {"$select": "displayName,roleTemplateId"})
            if r.get("displayName")]
        if roles:
            self.facts["admin"] = self._add("role", f"Holds admin roles: {', '.join(roles)}", None,
                                            "Microsoft Entra ID", "medium")
            self.facts["global_admin"] = any(r == "Global Administrator" for r in roles)

    # ---------------------------------------------------------------- rules

    def signals(self) -> list[dict]:
        f, out = self.facts, []

        def add(key, points, text, ids):
            ids = [i for i in (ids if isinstance(ids, list) else [ids]) if i]
            if ids:
                out.append({"key": key, "points": points, "text": text, "evidence": ids})

        add("alert", 3, "Microsoft itself raised an urgent alert about this account", f.get("urgent_alerts", []))
        add("hidden", 3, "An inbox rule hides or deletes emails, a typical step after a break-in", f.get("hidden", []))
        add("travel", 3, "Signed in from two countries too far apart in too little time", f.get("travel", []))
        add("forwarding", 2, "Email is copied to an outside address", f.get("forwarding", []))
        add("legacy", 2, "Signed in with an old method that skips MFA", f.get("legacy"))
        add("new_method", 2, "A new MFA method was added recently, which attackers do to keep access",
            f.get("new_method", []))
        add("away", 1, "Signed in from outside the person's usual country", f.get("away", [])[:3])
        add("failed", 1, "Many failed sign-ins: someone may be guessing the password", f.get("failed_burst"))
        add("risky_app", 1, "Approved an app from an unverified publisher that can reach mail or files",
            f.get("risky_app", []))
        add("no_mfa", 1, "No MFA method, so the password alone opens the account", f.get("no_mfa"))
        return sorted(out, key=lambda s: -s["points"])

    def verdict(self, signals: list[dict]) -> dict:
        points = sum(s["points"] for s in signals)
        keys = {s["key"] for s in signals}
        if points >= 5 or ("alert" in keys and points >= 4):
            key = "likely"
        elif points >= 2:
            key = "suspicious"
        else:
            key = "clear"
        label, tone, meaning = VERDICTS[key]
        impact = "high" if self.facts.get("admin") or self.facts.get("risky_app") else "normal"
        return {"key": key, "label": label, "tone": tone, "meaning": meaning, "points": points, "impact": impact,
                "global_admin": bool(self.facts.get("global_admin"))}

    def steps(self, signals: list[dict]) -> list[dict]:
        """What to do, each explained: why (evidence), what changes, what might stop working, how to undo it."""
        keys = {s["key"]: s["evidence"] for s in signals}
        name = self.subject["name"]
        steps = []
        if keys.keys() & {"alert", "hidden", "travel", "forwarding", "legacy", "new_method"}:
            steps.append({"title": f"Reset {name}'s password and sign them out everywhere",
                          "where": "Microsoft 365 admin center > Users > Active users > select the person > "
                                   "Reset password; then Sign out of all sessions",
                          "why": sorted({e for k in ("alert", "hidden", "travel", "forwarding", "legacy", "new_method")
                                         for e in keys.get(k, [])}, key=lambda e: int(e[1:])),
                          "changes": "Whoever has the password is thrown out within minutes.",
                          "breaks": f"{name} signs in again on every device with the new password.",
                          "undo": "Not needed: the person keeps the new password."})
        names = self.facts.get("rule_names", {})
        for eid in keys.get("forwarding", []) + keys.get("hidden", []):
            steps.append({"title": f"Delete the inbox rule '{names.get(eid, 'unknown')}'",
                          "where": "Outlook on the web (signed in as the person) > Settings > Mail > Rules",
                          "why": [eid], "changes": "Mail stops being copied out or hidden.",
                          "breaks": "Nothing, unless the person really set it up themselves.",
                          "undo": "Re-create the rule if the person confirms they made it."})
        if keys.get("new_method"):
            steps.append({"title": "Check the new MFA method with the person",
                          "where": "Entra admin center > Users > select the person > Authentication methods",
                          "why": keys["new_method"], "changes": "An attacker's phone or app can no longer approve sign-ins.",
                          "breaks": "If it was really theirs, they add it again in a minute.",
                          "undo": "The person registers the method again at aka.ms/mysecurityinfo."})
        for eid in keys.get("risky_app", []):
            steps.append({"title": "Remove the unverified app's access",
                          "where": "Entra admin center > Enterprise apps > select the app > Permissions",
                          "why": [eid], "changes": "The app can no longer read or change mail and files.",
                          "breaks": "The app stops working for this person.",
                          "undo": "The person can approve the app again if it's genuine."})
        if "legacy" in keys:
            steps.append({"title": "Block old sign-in methods for everyone",
                          "where": "See 'Legacy authentication' in your report, or ask the Tenvaultix team",
                          "why": keys["legacy"], "changes": "Passwords alone can no longer be used through old apps.",
                          "breaks": "Very old mail apps stop working until they're updated.",
                          "undo": "Turn the policy off again in Entra > Conditional Access."})
        if self.facts.get("admin") and keys:
            steps.append({"title": f"Take admin rights off {name} until this is cleared",
                          "where": "Entra admin center > Roles & admins",
                          "why": [self.facts["admin"]], "changes": "A hacked account can't change company settings.",
                          "breaks": f"{name} can't do admin work for now.",
                          "undo": "Give the role back once the account is safe."})
        return steps


def evidence_ids(data: dict) -> set[str]:
    return {e["id"] for e in data.get("evidence") or []}


def verify(story: dict, valid: set[str]) -> tuple[dict, int]:
    """Keep only what the AI backed with real evidence ids. Returns the cleaned story and how many lines were dropped."""
    dropped = 0

    def ok(item: dict) -> bool:
        nonlocal dropped
        ids = [i for i in item.get("evidence") or [] if i in valid]
        if not ids:
            dropped += 1
            return False
        item["evidence"] = ids
        return True

    story = dict(story)
    story["timeline"] = [t for t in story.get("timeline") or [] if ok(t)]
    story["next_steps"] = [s for s in story.get("next_steps") or [] if ok(s)]
    cause = story.get("likely_cause") or {}
    if cause and not ok(cause):
        story["likely_cause"] = None
    return story, dropped


def dossier(data: dict, masker) -> str:
    """What the AI is shown: the evidence, signals and verdict, with people and company domains masked."""
    return json.dumps({
        "person": masker.mask(f"{data['subject']['name']} ({data['subject']['upn']})"),
        "verdict_by_rules": {"verdict": data["verdict"]["label"], "impact": data["verdict"]["impact"]},
        "signals": [{"signal": s["text"], "evidence": s["evidence"]} for s in data["signals"]],
        "evidence": [{"id": e["id"], "type": e["kind"], "when": e["when"] or "not dated", "fact": masker.mask(e["text"]),
                      "source": e["source"]} for e in data["evidence"]],
        "could_not_check": data["unknowns"],
    }, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
