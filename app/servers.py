"""Server checks: a company's Windows and Linux servers, read from Microsoft Defender and explained in plain words.

Optional and off until an owner turns it on from the Servers page. A Global Administrator then approves a second
Tenvaultix app, "Tenvaultix Server Checks", which holds only two read-only Microsoft Defender permissions. It is a
separate app on purpose: companies that never turn server checks on never see these permissions, and turning them
off is complete. We delete what we kept, and removing that app in Microsoft Entra withdraws Microsoft's permission.

Where the facts come from: each server runs Microsoft Defender (Defender for Business, Defender for Endpoint, or
Defender for Servers, which Azure Arc can deploy) and reports to Microsoft's cloud. We read Microsoft's copy. We
never sign in to a server, never install anything on it and never send it anything. It makes no difference whether
the server is a VMware or Hyper-V virtual machine, a physical box, in Azure or at a hosting company.

What we keep per server: its name, Windows version, whether it runs in a cloud, whether Defender is reporting and
protecting it, how many serious security holes it has and which updates fix them, and the Exchange version if
Exchange is installed. No IP addresses, no user names and no raw vulnerability list. Fixed rules turn these facts
into findings each time the page is shown, so countdowns such as Windows Server 2016's end of support stay current.
"""
from __future__ import annotations

import logging
import re
import time
from datetime import date, datetime, timedelta, timezone
from urllib.parse import urlencode

from .config import LOGIN_HOST, Settings
from .graph import AuthError, GraphClient, GraphError, app_token_provider

log = logging.getLogger(__name__)

DEFENDER_ROOT = "https://api.security.microsoft.com"
# Microsoft's docs: some Defender APIs still only accept tokens issued for the older resource name.
DEFENDER_SCOPE = "https://api.securitycenter.microsoft.com/.default"
DEFENDER_HOSTS = frozenset({"api.security.microsoft.com", "api.securitycenter.microsoft.com"} |
                           {f"{r}.api.security.microsoft.com" for r in ("us", "eu", "uk", "au", "swa", "ina", "aea")})

# The read-only Microsoft Defender permissions (API: WindowsDefenderATP, type Application) the server-checks app
# requests. Shown on the Servers page and the privacy page, so each has a plain reason.
PERMISSIONS = [
    ("Machine.Read.All", "See your servers' names, Windows versions, whether Defender is reporting from them and "
                         "whether antivirus is on and up to date."),
    ("Vulnerability.Read.All", "See which security holes Microsoft found on each server and which updates fix them."),
]

REFRESH_EVERY = timedelta(hours=20)       # automatic reads: about once a day
CHECK_AGAIN_AFTER = timedelta(minutes=10)  # "Check now" can't be pressed more often than this
NOT_REPORTING_DAYS = 7                    # Defender itself calls a device inactive after seven days
ENDING_SOON_DAYS = 365                    # warn this long before Windows Server support ends
MAX_SERVERS = 500
PAGE_SIZE = 10_000
MAX_VULN_ROWS = 250_000                   # rows of Defender's software list read in one go (it covers every device)

# Windows Server versions: key in Defender's osPlatform, label, build number, last day of security fixes.
# Dates from Microsoft's lifecycle pages (extended support end, Pacific time).
WINDOWS = [
    ("2025", "Windows Server 2025", 26100, date(2034, 11, 14)),
    ("2022", "Windows Server 2022", 20348, date(2031, 10, 14)),
    ("2019", "Windows Server 2019", 17763, date(2029, 1, 9)),
    ("2016", "Windows Server 2016", 14393, date(2027, 1, 12)),
    ("2012r2", "Windows Server 2012 R2", 9600, date(2023, 10, 10)),
    ("2012", "Windows Server 2012", 9200, date(2023, 10, 10)),
    ("2008r2", "Windows Server 2008 R2", 7601, date(2020, 1, 14)),
    ("2008", "Windows Server 2008", 6002, date(2020, 1, 14)),
]
LINUX_WORDS = ("linux", "ubuntu", "debian", "redhat", "rhel", "centos", "suse", "oraclelinux", "amazonlinux",
               "rocky", "alma")
UPGRADE_TO = "Windows Server 2022 or 2025"

# Exchange Server: Microsoft says every version except Exchange Server SE is out of support and should be treated as
# permanently vulnerable. Exchange SE kept the 15.2 version number; its first build was 15.2.2562.
EXCHANGE_SE_BUILD = 2562
EXCHANGE = {  # (major, minor) -> label, end of support
    (15, 1): ("Exchange Server 2016", date(2025, 10, 14)),
    (15, 0): ("Exchange Server 2013", date(2023, 4, 11)),
    (14, 0): ("Exchange Server 2010", date(2020, 10, 13)),
}

AV_MODES = {"0": "on", "1": "passive", "2": "off", "3": "unknown", "4": "passive", "5": "passive"}
EXPLOITED = {"exploitispublic", "exploitisverified", "exploitisinkit"}
CLOUDS = {"azure": "Azure", "aws": "Amazon Web Services", "gcp": "Google Cloud"}
SOFTWARE_WORDS = {"net": ".NET", "sql": "SQL", "iis": "IIS", "openssl": "OpenSSL", "ssh": "SSH", "vmware": "VMware",
                  "php": "PHP", "jre": "JRE", "jdk": "JDK"}
ANTIVIRUS_RE = re.compile(r"^[\w .&+()'-]{2,40}$")


# ---------------------------------------------------------------- reading Defender's answer

def _get(row: dict, key: str):
    """Defender's exports name fields in camelCase; the docs show PascalCase. Accept either."""
    value = row.get(key)
    return row.get(key[:1].upper() + key[1:]) if value is None else value


def os_info(platform: str | None, version: str | None = None, build=None) -> dict | None:
    """What a device runs, or None if it isn't a server (a laptop, a phone, a Mac)."""
    p = re.sub(r"[\s_-]", "", (platform or "").lower())
    if any(word in p for word in LINUX_WORDS):
        return {"key": "linux", "label": "Linux", "ends": None, "family": "linux"}
    if "server" not in p:
        return None
    for key, label, _build, ends in WINDOWS:
        if f"server{key}" in p:
            return {"key": key, "label": label, "ends": ends.isoformat(), "family": "windows"}
    number = _build_number(version, build)
    for key, label, known, ends in WINDOWS:
        if number == known:
            return {"key": key, "label": label, "ends": ends.isoformat(), "family": "windows"}
    return {"key": "", "label": "Windows Server", "ends": None, "family": "windows"}


def _build_number(version: str | None, build) -> int:
    try:
        if build:
            return int(build)
    except (TypeError, ValueError):
        pass
    parts = re.findall(r"\d+", version or "")
    return int(parts[2]) if len(parts) >= 3 else 0


def exchange_info(version: str | None) -> dict | None:
    """Exchange version from its build number, e.g. 15.2.1748.24 -> Exchange Server 2019, out of support."""
    parts = [int(x) for x in re.findall(r"\d+", version or "")[:3]]
    if len(parts) < 2:
        return None
    major, minor = parts[0], parts[1]
    build = parts[2] if len(parts) > 2 else 0
    if (major, minor) == (15, 2):
        if build >= EXCHANGE_SE_BUILD:
            return {"label": "Exchange Server SE", "version": version, "supported": True, "ended": None}
        return {"label": "Exchange Server 2019", "version": version, "supported": False, "ended": "2025-10-14"}
    if (major, minor) in EXCHANGE:
        label, ended = EXCHANGE[(major, minor)]
        return {"label": label, "version": version, "supported": False, "ended": ended.isoformat()}
    if major < 15:
        return {"label": "an old Exchange Server", "version": version, "supported": False, "ended": None}
    return None


def software_label(name: str | None) -> str:
    words = [w for w in re.split(r"[_\s]+", (name or "").strip(" ._")) if w]
    return " ".join(SOFTWARE_WORDS.get(w.lower(), w if w[:1].isdigit() else w.capitalize()) for w in words)


def short_name(dns_name: str) -> str:
    """FS01.contoso.local -> FS01. The full name is kept for the table's small print."""
    return (dns_name or "").split(".")[0].upper() or dns_name


def _where(machine: dict) -> str:
    cloud = str((machine.get("vmMetadata") or {}).get("cloudProvider") or "").lower()
    return CLOUDS.get(cloud, "Office or hosting")


def _not_found_is_empty(fn):
    """Defender answers 404 when a company has no devices yet."""
    try:
        return fn()
    except GraphError as exc:
        if exc.status == 404:
            return []
        raise


def fetch(client, now: datetime | None = None) -> dict:
    """Read Microsoft Defender's copy of the company's servers. Raises AuthError or GraphError if Microsoft refuses
    the first request; later parts that Microsoft won't share (antivirus health, vulnerabilities) are marked
    unavailable instead."""
    now = now or datetime.now(timezone.utc)
    machines = _not_found_is_empty(lambda: client.get_all("/api/machines", {"$top": "10000"}))
    servers: dict[str, dict] = {}
    discovered = []
    for m in machines:
        info = os_info(m.get("osPlatform"), m.get("version"), m.get("osBuild"))
        if not info or not m.get("id"):
            continue
        name = (m.get("computerDnsName") or "").strip() or str(m["id"])[:12]
        if str(m.get("onboardingStatus") or "").lower() != "onboarded":
            discovered.append({"name": short_name(name), "os": info["label"], "last_seen": m.get("lastSeen")})
            continue
        if len(servers) >= MAX_SERVERS:
            continue
        servers[m["id"]] = {
            "id": m["id"], "name": short_name(name), "dns": name.lower(), "os": info, "where": _where(m),
            "health": m.get("healthStatus") or "Unknown", "last_seen": m.get("lastSeen"),
            "risk": m.get("riskScore") or "", "av": {"mode": "unknown", "signatures": None}, "exchange": None,
            "vulns": None, "_cves": {}, "_updates": set(), "_software": set(),
        }
    result = {"checked_at": now.isoformat(timespec="seconds"), "devices": len(machines),
              "antivirus": "ok", "vulnerabilities": "ok", "discovered": discovered[:50]}

    try:
        for row in _not_found_is_empty(lambda: client.get_all("/api/deviceavinfo", {"$top": "10000"})):
            s = servers.get(_get(row, "machineId") or _get(row, "id"))
            if s:
                mode = AV_MODES.get(str(_get(row, "avMode") if _get(row, "avMode") is not None else ""), "unknown")
                up = str(_get(row, "avIsSignatureUpToDate") or "").lower()
                s["av"] = {"mode": mode, "signatures": True if up == "true" else False if up == "false" else None}
    except GraphError as exc:
        if exc.status not in (401, 403):
            raise
        result["antivirus"] = "unavailable"

    try:
        rows = 0
        for row in client.iter_all("/api/machines/SoftwareVulnerabilitiesByMachine", {"pageSize": str(PAGE_SIZE)}):
            rows += 1
            if rows > MAX_VULN_ROWS:
                result["vulnerabilities"] = "partial"
                break
            s = servers.get(_get(row, "deviceId"))
            if s:
                _add_software(s, row)
    except GraphError as exc:
        if exc.status not in (401, 403, 404):
            raise
        result["vulnerabilities"] = "unavailable" if exc.status != 404 else "ok"

    for s in servers.values():
        cves, updates, software = s.pop("_cves"), s.pop("_updates"), s.pop("_software")
        if result["vulnerabilities"] != "unavailable":
            s["vulns"] = {
                "critical": sum(1 for sev, _ in cves.values() if sev == "critical"),
                "high": sum(1 for sev, _ in cves.values() if sev == "high"),
                "exploited": sum(1 for sev, ex in cves.values() if ex and sev in ("critical", "high")),
                "updates": sorted(updates)[:4],
                "software": sorted(software)[:4],
            }
    result["servers"] = sorted(servers.values(), key=lambda s: s["name"])
    return result


def _add_software(server: dict, row: dict) -> None:
    name = str(_get(row, "softwareName") or "").lower()
    if name == "exchange_server" and not server["exchange"]:
        server["exchange"] = exchange_info(str(_get(row, "softwareVersion") or ""))
    cve = _get(row, "cveId")
    if not cve:
        return
    severity = str(_get(row, "vulnerabilitySeverityLevel") or "").lower()
    exploited = str(_get(row, "exploitabilityLevel") or "").lower() in EXPLOITED
    old = server["_cves"].get(cve)
    server["_cves"][cve] = (severity, exploited or bool(old and old[1]))
    if severity in ("critical", "high") and _get(row, "securityUpdateAvailable") is not False:
        update = _get(row, "recommendedSecurityUpdate")
        kb = str(_get(row, "recommendedSecurityUpdateId") or "")
        if update and not str(update).isdigit():
            server["_updates"].add(str(update)[:80])
        elif kb.isdigit() or str(update or "").isdigit():
            server["_updates"].add(f"KB{kb if kb.isdigit() else update}")
        server["_software"].add(software_label(name))


# ---------------------------------------------------------------- turning facts into findings

def _days_since(iso: str | None, today: date) -> int | None:
    if not iso:
        return None
    try:
        return (today - datetime.fromisoformat(str(iso).replace("Z", "+00:00")).date()).days
    except ValueError:
        return None


def _date_text(iso: str) -> str:
    return date.fromisoformat(iso).strftime("%d %b %Y").lstrip("0")


def _plural(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


def assess(facts: dict, notes: dict | None = None, today: date | None = None) -> dict:
    """Facts from fetch() + what the owner told us -> the Servers page: findings (most serious first), one row per
    server, what we couldn't check, and the numbers at the top."""
    today = today or datetime.now(timezone.utc).date()
    notes = notes or {}
    findings, rows = [], []
    vulns_known = facts.get("vulnerabilities") != "unavailable"
    av_known = facts.get("antivirus") != "unavailable"

    def add(level: str, rank: int, s: dict, title: str, detail: str, action: str, source: str = "Microsoft Defender"):
        findings.append({"level": level, "rank": rank, "server": s["name"], "server_id": s["id"], "title": title,
                         "detail": detail, "action": action, "source": source})

    for s in facts.get("servers") or []:
        name, os_ = s["name"], s["os"]
        other_av = (notes.get(s["id"]) or {}).get("antivirus") or ""
        before = len(findings)

        # Windows version support
        support = {"text": "Supported", "tone": "good"}
        if os_.get("ends"):
            ends = date.fromisoformat(os_["ends"])
            left = (ends - today).days
            if left < 0:
                support = {"text": "Out of support", "tone": "bad"}
                add("urgent", 20, s, f"{name} runs {os_['label']}, which gets no security fixes",
                    f"Microsoft stopped security fixes on {_date_text(os_['ends'])}. Every hole found since then "
                    "stays open for attackers.", f"Move what runs on {name} to {UPGRADE_TO}.")
            elif left <= ENDING_SOON_DAYS:
                support = {"text": f"Ends {_date_text(os_['ends'])}", "tone": "warn"}
                add("check", 50, s, f"{name} runs {os_['label']}: no security fixes after {_date_text(os_['ends'])}",
                    f"{_plural(left, 'day')} left. After that, new security holes on this server won't be fixed.",
                    f"Plan the move to {UPGRADE_TO} now.")
        elif os_.get("family") == "windows":
            support = {"text": "Unknown", "tone": "na"}

        # Exchange on the server
        ex = s.get("exchange")
        if ex and not ex.get("supported"):
            since = f" since {_date_text(ex['ended'])}" if ex.get("ended") else ""
            add("urgent", 10, s, f"{name} runs {ex['label']}, which gets no security fixes",
                f"Microsoft has given no security fixes{since}. It says every Exchange version except Exchange Server "
                "SE should be treated as permanently vulnerable, and old Exchange servers are attacked in large "
                "waves.", "Move the mailboxes to Microsoft 365, or upgrade to Exchange Server SE.",
                "Microsoft Defender's software list")

        # Antivirus
        mode = (s.get("av") or {}).get("mode", "unknown")
        if other_av:
            protection = {"text": f"{other_av} (you told us)", "tone": "info"}
        elif mode == "on":
            protection = {"text": "Defender on", "tone": "good"}
        elif mode == "off":
            protection = {"text": "Antivirus off", "tone": "bad"}
            add("urgent", 15, s, f"Antivirus protection is turned off on {name}",
                "Microsoft Defender Antivirus is switched off and you haven't told us another antivirus protects "
                "this server. Ransomware often switches it off first.",
                "Turn Defender's real-time protection back on, or tell us which antivirus you use.")
        elif mode == "passive":
            protection = {"text": "Defender passive", "tone": "warn"}
            add("check", 40, s, f"Defender is only watching on {name}, not blocking",
                "Defender is in passive mode, which usually means another antivirus is in charge.",
                "Tell us which antivirus protects this server, or switch Defender to active mode if nothing else "
                "does.")
        else:
            protection = {"text": "Unknown", "tone": "na"}
        if not other_av and mode in ("on", "passive") and (s.get("av") or {}).get("signatures") is False:
            add("check", 45, s, f"Antivirus updates are out of date on {name}",
                "Defender's virus definitions haven't updated recently, so new threats may not be caught.",
                "Check the server can reach Windows Update or your update server.")

        # Security holes and missing updates
        v = s.get("vulns")
        if v:
            fixes = ", ".join(v.get("updates") or []) or "the latest security updates"
            if v["exploited"]:
                add("urgent", 5, s, f"{name} has {_plural(v['exploited'], 'security hole')} attackers have tools for",
                    "Microsoft Defender found serious holes on this server with public attack tools. These are the "
                    "holes ransomware gangs use to get in.", f"Install {fixes}, then restart the server.")
            elif v["critical"]:
                add("check", 30, s, f"{name} is missing fixes for {_plural(v['critical'], 'critical security hole')}",
                    "No public attack tools for these yet, but critical holes are often attacked soon after.",
                    f"Install {fixes} this week.")

        # Reporting
        days = _days_since(s.get("last_seen"), today)
        if days is not None and days >= NOT_REPORTING_DAYS:
            add("check", 60, s, f"{name} hasn't reported to Microsoft Defender for {_plural(days, 'day')}",
                "It may be switched off, renamed or cut off from the internet. Until it reports, nothing on this "
                "page about it is current.", "If it's still in use, check the Defender service on it is running.")
        elif str(s.get("health") or "").lower() in ("impairedcommunication", "nosensordata",
                                                     "nosensordataimpairedcommunication"):
            add("check", 65, s, f"Defender on {name} can't report properly",
                "Microsoft says Defender's sensor on this server has trouble sending what it sees.",
                "Restart the server, or run Microsoft's Client Analyzer on it.")

        mine = findings[before:]
        worst = "urgent" if any(f["level"] == "urgent" for f in mine) else "check" if mine else "good"
        if not vulns_known or v is None:
            updates = {"text": "Unknown", "tone": "na"}
        else:
            n = v["critical"] + v["high"]
            updates = {"text": str(n), "tone": "bad" if v["exploited"] else "warn" if v["critical"] else
                       "good" if n == 0 else "info"}
        rows.append({**s, "other_av": other_av, "support": support, "protection": protection, "updates": updates,
                     "worst": worst, "reported": "Today" if days == 0 else
                     ("Yesterday" if days == 1 else (f"{days} days ago" if days is not None else "Unknown"))})

    for d in facts.get("discovered") or []:
        findings.append({
            "level": "check", "rank": 70, "server": d["name"], "server_id": "", "source": "Microsoft Defender",
            "title": f"{d['name']} was seen on your network but isn't protected by Defender",
            "detail": "Another device spotted this server, but it has no Defender on it, so nothing can be checked "
                      "and nothing protects it.",
            "action": "Add Defender to it. Defender for Business servers cost $3 per server per month and need "
                      "Microsoft 365 Business Premium or Defender for Business."})

    order = {"urgent": 0, "check": 1}
    findings.sort(key=lambda f: (order[f["level"]], f["rank"], f["server"]))

    blind = []
    for r in rows:
        if r["other_av"]:
            blind.append((f"{r['other_av']} on {r['name']}",
                          f"You told us {r['other_av']} protects this server. We can't read {r['other_av']}, so check "
                          "its own console shows the server as protected and up to date."))
    if not av_known:
        blind.append(("Antivirus status", "Microsoft didn't share antivirus details for your company."))
    if not vulns_known:
        blind.append(("Missing updates and security holes",
                      "Microsoft didn't share these for your company. They need Defender for Business, Defender for "
                      "Endpoint Plan 2 or Defender for Servers."))
    elif facts.get("vulnerabilities") == "partial":
        blind.append(("Some updates", "Your company has a very long software list; we read the first part of it, so "
                                      "a few missing updates may not show here."))
    blind += [
        ("The virtualization host", "If your servers are VMware or Hyper-V virtual machines, we can't see the host "
                                    "they run on, or your hosting company's platform. Ransomware often attacks the "
                                    "host to lock every server at once. Ask your IT person when it was last updated."),
        ("Backups", "We don't check whether your server backups work. Test a restore at least every three months."),
        ("Servers without Defender", "A server with no Defender that no other device has seen won't appear here."),
    ]

    urgent_servers = {f["server"] for f in findings if f["level"] == "urgent"}
    return {
        "findings": findings, "rows": rows, "blind": blind, "checked_at": facts.get("checked_at"),
        "kpis": {
            "servers": len(rows),
            "not_protected": len(facts.get("discovered") or []),
            "urgent": len(urgent_servers),
            "checks": sum(1 for f in findings if f["level"] == "check"),
            "protected": sum(1 for r in rows if r["protection"]["tone"] in ("good", "info")),
        },
    }


def summary(row: dict | None, notes: dict | None = None, today: date | None = None) -> dict | None:
    """The dashboard card: on or off, and the headline numbers when there are facts."""
    if not row or not row.get("enabled"):
        return None
    out = {"state": row.get("state"), "checked_at": row.get("checked_at")}
    if row.get("data"):
        view = assess(row["data"], notes, today)
        out.update(view["kpis"], top=view["findings"][0] if view["findings"] else None)
    return out


# ---------------------------------------------------------------- approval and refreshing

def client_for(settings: Settings, tenant_id: str, sleep=time.sleep) -> GraphClient:
    """Microsoft Defender for one company, signed in as the server-checks app (never the main app)."""
    token = app_token_provider(settings, tenant_id, DEFENDER_SCOPE, client_id=settings.servers_client_id,
                               credential=settings.servers_credential())
    return GraphClient(token, root=DEFENDER_ROOT, hosts=DEFENDER_HOSTS, max_retries=3, timeout=60,
                       sleep=lambda seconds: sleep(min(seconds, 30)))


def consent_url(settings: Settings, tenant_id: str, state: str) -> str:
    """Microsoft's admin approval page for the server-checks app (its permissions only)."""
    query = urlencode({"client_id": settings.servers_client_id, "scope": DEFENDER_SCOPE, "state": state,
                       "redirect_uri": settings.url("/app/servers/callback")})
    return f"{LOGIN_HOST}/{tenant_id}/v2.0/adminconsent?{query}"


def classify(exc: Exception) -> tuple[str, str]:
    """Why Microsoft refused, as (state, plain explanation) for the Servers page."""
    text = str(exc)
    if isinstance(exc, AuthError):
        if "AADSTS500011" in text or "AADSTS650052" in text:
            return "no-defender", ("Microsoft Defender isn't set up in your company yet, so there are no servers to "
                                   "read. Server checks need Defender for Business, Defender for Endpoint or "
                                   "Defender for Servers on your servers.")
        if "AADSTS7000215" in text or "AADSTS700027" in text or "AADSTS7000222" in text:
            return "error", "Tenvaultix's own sign-in for server checks was refused. We've been told; no action needed."
        return "consent", ("A Global Administrator needs to approve the Tenvaultix Server Checks app before we can "
                           "read your servers.")
    if isinstance(exc, GraphError) and exc.forbidden:
        if exc.needs_premium or "not licensed" in text.lower() or "license" in text.lower():
            return "no-defender", ("Your Microsoft licence doesn't include Defender for servers. Server checks need "
                                   "Defender for Business, Defender for Endpoint or Defender for Servers.")
        return "permission", ("Microsoft hasn't given the server-checks app its read-only permissions yet. If you "
                              "just approved, wait a few minutes and press Check now; otherwise approve again.")
    if isinstance(exc, GraphError):
        return "error", f"Microsoft Defender answered with an error ({exc.status}). We'll try again later."
    return "error", "Something went wrong reading your servers. We'll try again later."


def refresh(store, tenant_id: str, client_factory, now: datetime | None = None) -> str:
    """Read Defender now and keep the result. Returns the new state (ok, consent, permission, no-defender, error).
    Never raises: a failure is stored for the page to explain."""
    store.servers_tried(tenant_id)
    try:
        data = fetch(client_factory(tenant_id), now)
    except (AuthError, GraphError) as exc:
        state, detail = classify(exc)
        log.info("Server checks for %s: %s (%s)", tenant_id, state, str(exc)[:200])
        store.servers_failed(tenant_id, state, detail)
        if state == "error":
            store.add_problem("servers", "defender-error", str(exc)[:300], tenant_id)
        return state
    except Exception as exc:  # a reply we didn't expect must not break the page or the scheduler
        log.exception("Reading servers for %s crashed", tenant_id)
        store.add_problem("servers", "crash", f"{type(exc).__name__}: {str(exc)[:200]}", tenant_id)
        store.servers_failed(tenant_id, "error", "Something went wrong reading your servers. We'll try again later.")
        return "error"
    store.save_servers(tenant_id, data)
    return "ok"


def clean_antivirus(text: str) -> str | None:
    """The antivirus name an owner typed, tidied; None if it isn't a plausible product name. Empty clears it."""
    text = " ".join((text or "").split())
    if not text:
        return ""
    return text if ANTIVIRUS_RE.match(text) else None
