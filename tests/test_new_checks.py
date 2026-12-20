"""The 15 checks added in December 2026: what each one collects, and when it passes, warns or fails."""
import copy
from datetime import timedelta

import pytest

from app import demo
from app.checks import catalog, run_checks
from app.collector import _hides_mail, collect

from .fakes import NOW, TENANT, FakeGraph, tenant_resolver, tenant_routes

NEW = ["MFA-004", "ADM-005", "ADM-006", "APP-001", "APP-002", "ACC-004", "ACC-005", "EML-005", "SHR-002",
       "SHR-003", "SHR-004", "DEV-002", "DEV-003", "DEV-004", "GEN-002"]


def by_id(results):
    return {r["id"]: r for r in results}


def scan(routes):
    return collect(FakeGraph(routes), tenant_resolver(), TENANT, now=NOW, workers=2)


def iso(days_from_now: int) -> str:
    return (NOW + timedelta(days=days_from_now)).isoformat()


def test_catalog_has_35_checks_including_the_new_ones():
    assert len(catalog()["checks"]) == 36
    assert set(NEW) <= set(catalog()["checks"])


# ---------------------------------------------------------------- collection

def test_premium_tenant_collects_the_new_sections():
    snap = scan(tenant_routes(premium=True))
    assert snap["unavailable"] == {}
    users = {u["id"]: u for u in snap["users"]}
    assert users["u1"]["mfa_methods"] == ["authenticator", "phone"]
    assert users["u3"]["mfa_methods"] == ["phone"]
    assert snap["admin_consent"] == {"enabled": False}
    assert snap["authorization_policy"]["guestUserRoleId"] == "a0b1b346-4d3e-4e8b-98f8-753987be4970"
    assert snap["sharepoint"] == {"sharing_capability": "externalUserSharingOnly", "guest_resharing": False,
                                  "invite_must_match": True, "legacy_auth": True}
    # only the dot-named rule that buries invoices, not the ordinary newsletter rule
    assert snap["hiding_rules"] == [{"user": "Bob Staff (bob@contoso.example)", "rule": "..",
                                     "why": "moves and marks as read emails mentioning 'Invoice'"}]
    # Microsoft's own apps and harmless permissions are left out
    assert snap["app_consents"] == [{"app": "PDF Helper", "publisher": None, "verified": False, "everyone": False,
                                     "people": 1, "people_ids": ["u2"], "can": ["change all files", "read email"]}]
    assert snap["app_credentials"][0]["app"] == "Accounts sync"
    assert snap["score_actions"] == [{"title": "Ensure all users can complete multifactor authentication",
                                      "points": 7.0, "url": None}]
    lt2 = next(d for d in snap["devices"] if d["name"] == "LT-2")
    assert lt2["encrypted"] is False and lt2["jailbroken"] is False


def test_premium_tenant_results():
    results = by_id(run_checks(scan(tenant_routes(premium=True))))
    expected = {
        "MFA-004": "warn",   # Cara has only text messages; she isn't an admin
        "ADM-005": "warn",   # Ada's admin account is also her mailbox
        "ADM-006": "warn",   # consent is restricted but there's no way to ask
        "APP-001": "warn",   # a secret expires in 10 days
        "APP-002": "fail",   # unverified app can read mail
        "ACC-004": "fail",   # guests see the same directory as staff
        "ACC-005": "pass",
        "EML-005": "fail",
        "SHR-002": "pass", "SHR-003": "fail", "SHR-004": "pass",
        "DEV-002": "fail", "DEV-003": "pass", "DEV-004": "warn",
        "GEN-002": "info",
    }
    assert {cid: results[cid]["status"] for cid in expected} == expected
    assert results["MFA-004"]["evidence"] == ["Cara Idle (cara@contoso.example)"]
    assert results["APP-001"]["evidence"] == ["Accounts sync: secret 'sync' expires on 15 Nov 2026 (10 days left)"]
    assert "unverified publisher" in results["APP-002"]["evidence"][0]
    assert results["DEV-004"]["evidence"] == ["LT-2 (Windows), bob@contoso.example: last seen 41 days ago"]
    assert results["GEN-002"]["evidence"] == ["Ensure all users can complete multifactor authentication (+7 points)"]


def test_business_standard_tenant():
    snap = scan(tenant_routes(premium=False))
    users = {u["id"]: u for u in snap["users"]}
    assert users["u3"]["mfa_methods"] == ["phone"] and users["u1"]["mfa_methods"] == ["authenticator"]
    results = by_id(run_checks(snap))
    assert results["MFA-004"]["status"] == "warn"
    for cid in ("DEV-002", "DEV-003", "DEV-004"):
        assert results[cid]["status"] == "not_available"  # no Intune


# ---------------------------------------------------------------- individual rules

def test_admin_with_only_text_messages_fails():
    snap = scan(tenant_routes(premium=True))
    next(u for u in snap["users"] if u["id"] == "u1")["mfa_methods"] = ["phone"]
    result = by_id(run_checks(snap))["MFA-004"]
    assert result["status"] == "fail"
    assert "Ada Admin (ada@contoso.example): admin (Global Administrator)" in result["evidence"]


@pytest.mark.parametrize("rule,flagged", [
    ({"displayName": "x", "actions": {"delete": True}}, "deletes every incoming email"),
    ({"displayName": "Clean", "conditions": {"subjectContains": ["Payment received"]},
      "actions": {"permanentDelete": True}}, "permanently deletes emails mentioning 'Payment received'"),
    ({"displayName": ".", "conditions": {"senderContains": ["boss@"]}, "actions": {"delete": True}},
     "deletes emails, and has no proper name"),
    ({"displayName": "Newsletters", "conditions": {"senderContains": ["news@"]},
      "actions": {"moveToFolder": "f", "markAsRead": True}}, None),
    ({"displayName": "Invoices", "conditions": {"subjectContains": ["invoice"]}, "actions": {"moveToFolder": "f"}},
     None),  # filing invoices into a folder, still unread, is normal
    ({"displayName": "Forward", "actions": {"forwardTo": [{"emailAddress": {"address": "a@b.example"}}]}}, None),
])
def test_hiding_rule_detection(rule, flagged):
    assert _hides_mail(rule) == flagged


def test_app_credentials_expired_and_long_lived():
    snap = demo.snapshot(NOW)
    snap["app_credentials"] = [
        {"app": "Old form", "kind": "secret", "name": "", "starts": iso(-900), "ends": iso(-5)},
        {"app": "Backup", "kind": "secret", "name": "forever", "starts": iso(-10), "ends": iso(3000)},
        {"app": "Portal", "kind": "certificate", "name": "", "starts": iso(-10), "ends": iso(300)},
    ]
    result = by_id(run_checks(snap))["APP-001"]
    assert result["status"] == "warn"
    assert result["evidence"][0].startswith("Old form: secret expired on")
    assert "more than two years" in result["evidence"][1]
    snap["app_credentials"] = snap["app_credentials"][2:]
    assert by_id(run_checks(snap))["APP-001"]["status"] == "pass"


def test_admin_consent_requests_only_matter_once_consent_is_restricted():
    snap = demo.snapshot(NOW)  # staff can still approve apps themselves
    assert by_id(run_checks(snap))["ADM-006"]["status"] == "info"
    snap["authorization_policy"]["defaultUserRolePermissions"]["permissionGrantPoliciesAssigned"] = [
        "ManagePermissionGrantsForSelf.microsoft-user-default-low"]
    assert by_id(run_checks(snap))["ADM-006"]["status"] == "warn"
    snap["admin_consent"] = {"enabled": True}
    assert by_id(run_checks(snap))["ADM-006"]["status"] == "pass"


def test_verified_apps_only_warn():
    snap = demo.snapshot(NOW)
    snap["app_consents"] = [a for a in snap["app_consents"] if a["verified"]]
    result = by_id(run_checks(snap))["APP-002"]
    assert result["status"] == "warn"
    assert result["evidence"] == ["QuickSign Docs (verified publisher QuickSign Ltd): can open all files for "
                                  "everyone (approved by an admin)"]


def test_guest_access_levels():
    snap = demo.snapshot(NOW)
    for role, status in [("a0b1b346-4d3e-4e8b-98f8-753987be4970", "fail"),
                         ("10dae51f-b6af-4016-8d66-8c2a99b929b3", "pass"),
                         ("2af84b1e-32c8-42b7-82bc-daa82404023b", "pass"), (None, "info")]:
        snap["authorization_policy"]["guestUserRoleId"] = role
        assert by_id(run_checks(snap))["ACC-004"]["status"] == status


def test_rooted_phone_fails():
    snap = demo.snapshot(NOW)
    snap["devices"][5]["jailbroken"] = True
    result = by_id(run_checks(snap))["DEV-003"]
    assert result["status"] == "fail" and result["evidence"][0].startswith("ACME-PH-006")


def test_unreported_sharepoint_settings_are_info_not_failures():
    snap = demo.snapshot(NOW)
    snap["sharepoint"] = {"sharing_capability": "disabled"}  # a scan from before these settings were read
    results = by_id(run_checks(snap))
    assert {results[c]["status"] for c in ("SHR-002", "SHR-003", "SHR-004")} == {"info"}


def test_sample_report_covers_every_new_check():
    results = by_id(run_checks(demo.snapshot()))
    assert all(results[c]["status"] not in ("not_available", "error") for c in NEW)
    assert results["EML-005"]["status"] == "fail" and results["APP-002"]["status"] == "fail"
    assert results["MFA-004"]["status"] == "warn"


def test_older_snapshot_without_new_sections_reports_not_available():
    snap = copy.deepcopy(demo.snapshot(NOW))
    for section in ("hiding_rules", "app_consents", "score_actions"):
        del snap[section]
    results = by_id(run_checks(snap))
    assert results["EML-005"]["status"] == results["APP-002"]["status"] == "not_available"
