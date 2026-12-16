"""The AI assistant: privacy masking, the requests sent to Claude, and the briefing, chat and fix-plan pages.
Claude itself is replaced by a fake client, so these tests cost nothing and need no network."""
import json
import re
from types import SimpleNamespace

import anthropic
import httpx2
import pytest

from app import ai, demo, safety
from app.checks import run_checks
from app.db import Store
from app.scoring import compare, summarize
from app.web import _ai_text, create_app

from .fakes import TENANT, FakeAuth, FakeGraph, FakeWriter, make_settings, tenant_resolver, tenant_routes
from .test_web import ADMIN, STAFF, csrf

BRIEFING = {"headline": "Person 1 is forwarding company mail outside.", "summary": "Two urgent problems.",
            "changes": [], "top_actions": [{"check_id": "EML-004", "action": "Stop the forwarding rule",
                                            "why": "Invoices are being copied out."}],
            "money": "About $66 a month is wasted.", "good_news": "MFA is enforced for everyone."}
PLAN = {"risk": {"level": "likely_attack", "reasons": ["Person 1 forwards mail to a personal address."]},
        "steps": [{"title": "Reset the password", "detail": "Microsoft 365 admin center > Users."}],
        "could_break": "Nothing.", "time_needed": "10 minutes", "who": "Your admin",
        "staff_message": "Please don't forward company email to personal accounts."}


class FakeClaude:
    """Stands in for anthropic.Anthropic(): records each request and answers by the requested output shape."""

    def __init__(self, stop_reason="end_turn", error=None, answer="Fix **MFA** first.\n\n- Person 1 has none."):
        self.calls: list[dict] = []
        self.stop_reason, self.error, self.answer_text = stop_reason, error, answer
        self.beta = SimpleNamespace(messages=SimpleNamespace(create=self._create))

    def _create(self, **kwargs):
        self.calls.append(kwargs)
        if self.error:
            raise self.error
        schema = (kwargs.get("output_config") or {}).get("format", {}).get("schema")
        text = json.dumps(BRIEFING if schema is ai.BRIEFING_SCHEMA else PLAN) if schema else self.answer_text
        return SimpleNamespace(stop_reason=self.stop_reason,
                               content=[SimpleNamespace(type="thinking", thinking=""), SimpleNamespace(type="text", text=text)])


def sample_scan():
    snap = demo.snapshot()
    return {"id": 1, "results": run_checks(snap), "started_at": snap["collected_at"],
            "meta": {"domains": [d["name"] for d in snap["tenant"]["domains"]]}}


def digest_of(scan, masker):
    return ai.digest(scan, None, masker, summary=summarize(scan["results"]), changes=None)


# ---------------------------------------------------------------- privacy

def test_masker_hides_people_and_domains_and_puts_them_back():
    m = ai.Masker(["contoso.example", "contoso.onmicrosoft.com"])
    masked = m.mask("Bob Staff (bob@contoso.example): rule 'Home' sends to bob.home@mail.example")
    assert masked == "Person 1: rule 'Home' sends to Person 2"
    assert m.mask("Why is Bob Staff listed?") == "Why is Person 1 listed?"
    assert m.mask("contoso.example: DMARC is only monitoring.") == "Domain 1: DMARC is only monitoring."
    assert m.unmask({"a": ["Person 1 and Person 2 on Domain 1"]}) == {
        "a": ["Bob Staff and bob.home@mail.example on contoso.example"]}
    assert m.unmask("Person 9 is unknown") == "Person 9 is unknown"


def test_digest_sends_findings_but_no_names_or_addresses():
    scan = sample_scan()
    text = digest_of(scan, ai.Masker(scan["meta"]["domains"]))
    assert "@" not in text and "acmediagnostics.example" not in text
    assert "Ananya Reddy" not in text and "Person 1" in text
    data = json.loads(text)
    ids = {f["id"] for f in data["findings"]}
    assert {"ADM-001", "EML-004", "EML-005", "APP-002"} <= ids
    assert data["since_last_scan"] == "This is the company's first scan."
    assert text == digest_of(scan, ai.Masker(scan["meta"]["domains"]))  # same bytes each time, so it caches


def test_digest_lists_changes_since_last_scan():
    scan = sample_scan()
    earlier = [dict(r, status="pass") if r["id"] == "EML-005" else r for r in scan["results"]]
    text = ai.digest(scan, {"results": earlier}, ai.Masker([]), summary=summarize(scan["results"]),
                     changes=compare(earlier, scan["results"]))
    assert json.loads(text)["since_last_scan"]["new_problems"] == ["Inbox rules that hide or delete email"]


# ---------------------------------------------------------------- requests to Claude

def test_briefing_request_uses_opus_with_fallbacks_caching_and_a_schema():
    fake, scan = FakeClaude(), sample_scan()
    masker = ai.Masker(scan["meta"]["domains"])
    report = digest_of(scan, masker)
    masker._person("ravi@acmediagnostics.example", "Ravi Kumar")  # Person 1 in this masker
    result = ai.Assistant(client=fake).briefing(report, masker, "hi")
    call = fake.calls[0]
    assert call["model"] == "claude-opus-5-5"
    assert call["betas"] == [ai.FALLBACK_BETA] and call["fallbacks"] == "default"
    assert call["cache_control"] == {"type": "ephemeral"}
    assert call["output_config"]["effort"] == "medium"
    assert call["output_config"]["format"] == {"type": "json_schema", "schema": ai.BRIEFING_SCHEMA}
    assert call["system"][0]["text"] == ai.SYSTEM and report in call["system"][1]["text"]
    assert "Hindi" in call["messages"][0]["content"]
    assert "thinking" not in call and "temperature" not in call
    assert result["headline"].startswith(masker.shown["Person 1"])


def test_questions_and_history_are_masked_and_answers_unmasked():
    fake = FakeClaude(answer="Person 1 should add the Authenticator app.")
    masker = ai.Masker(["contoso.example"])
    masker.mask("Bob Staff (bob@contoso.example): no MFA")
    history = [{"role": "user", "content": "Who is bob@contoso.example?"},
               {"role": "assistant", "content": "Bob Staff has no MFA."}]
    answer = ai.Assistant(client=fake).answer("{}", masker, history, "What should Bob Staff do?", "en")
    sent = json.dumps(fake.calls[0]["messages"])
    assert "bob@" not in sent and "Bob Staff" not in sent
    assert fake.calls[0]["output_config"] == {"effort": "low"}
    assert answer == "Bob Staff should add the Authenticator app."


def test_threat_plans_ask_for_a_risk_judgement():
    fake = FakeClaude()
    check = {"id": "APP-002", "title": "Outside apps with access to email or files"}
    plan = ai.Assistant(client=fake).plan("{}", ai.Masker([]), check, {"why": "w", "fix": ["f"]}, "te")
    prompt = fake.calls[0]["messages"][0]["content"]
    assert "attacker is already inside" in prompt and "Telugu" in prompt
    assert fake.calls[0]["output_config"]["format"]["schema"] is ai.PLAN_SCHEMA
    assert plan["risk"]["level"] == "likely_attack"
    other = ai.Assistant(client=FakeClaude()).plan("{}", ai.Masker([]), {"id": "SHR-002", "title": "t"}, {}, "en")
    assert other["steps"]


@pytest.mark.parametrize("fake,text", [
    (FakeClaude(stop_reason="refusal"), "couldn't help"),
    (FakeClaude(stop_reason="max_tokens"), "too long"),
    (FakeClaude(error=anthropic.APIConnectionError(request=httpx2.Request("POST", "https://api.anthropic.com"))),
     "couldn't reach"),
    (FakeClaude(error=anthropic.APIStatusError("boom", response=httpx2.Response(
        500, request=httpx2.Request("POST", "https://api.anthropic.com")), body=None)), "isn't available"),
    (FakeClaude(answer="   "), "didn't return"),
])
def test_failures_become_plain_messages(fake, text):
    with pytest.raises(ai.AIError, match=text):
        ai.Assistant(client=fake).answer("{}", ai.Masker([]), [], "Hello?", "en")


def test_ai_text_is_escaped_and_lightly_formatted():
    html = str(_ai_text("Hi <script>x</script>\n\n**Do this:**\n- one\n- `two`\n\n1. first\n2. second"))
    assert "<script>" not in html and "&lt;script&gt;" in html
    assert "<b>Do this:</b>" in html and "<ul><li>one</li><li><code>two</code></li></ul>" in html
    assert "<ol><li>first</li><li>second</li></ol>" in html


# ---------------------------------------------------------------- the pages

class AIWorld:
    def __init__(self, tmp_path, fake):
        self.store = Store(tmp_path / "ai.db")
        self.auth = FakeAuth(ADMIN)
        self.fake = fake
        self.app = create_app(settings=make_settings(), store=self.store, graph_factory=lambda tid: FakeGraph(
            tenant_routes(premium=True)), resolver=tenant_resolver(), auth=self.auth, tenant_lookup=lambda d: None,
            sleep=lambda s: None, delegated_graph=lambda token: FakeWriter(),
            assistant=ai.Assistant(client=fake) if fake else None)

    def client(self, user):
        from fastapi.testclient import TestClient

        c = TestClient(self.app)
        self.auth.user = user
        c.get("/login", follow_redirects=True)
        return c

    def connect(self, c):
        location = c.get("/connect/start", follow_redirects=False).headers["location"]
        state = re.search(r"state=([^&]+)", location).group(1)
        c.get(f"/connect/callback?admin_consent=True&tenant={TENANT}&state={state}", follow_redirects=True)
        return self.store.latest_scan(TENANT)["id"]

    def switch_on(self, c, scan_id, language="en"):
        return c.post("/app/ai/settings", data={"csrf": csrf(c), "enabled": "on", "language": language,
                                                "next": f"/app/report/{scan_id}"}, follow_redirects=True)


@pytest.fixture
def world(tmp_path):
    return AIWorld(tmp_path, FakeClaude())


def test_no_ai_card_when_the_server_has_no_key(tmp_path):
    w = AIWorld(tmp_path, None)
    ada = w.client(ADMIN)
    scan_id = w.connect(ada)
    assert "Your AI briefing" not in ada.get(f"/app/report/{scan_id}").text
    ada.post("/app/ai/settings", data={"csrf": csrf(ada), "enabled": "on"})
    assert not w.store.ai_settings(TENANT)["enabled"]


def test_owner_switches_it_on_and_viewers_cannot(world):
    ada = world.client(ADMIN)
    scan_id = world.connect(ada)
    page = ada.get(f"/app/report/{scan_id}").text
    assert "Switch on the AI assistant" in page and "AI fix plan" not in page
    ada.post("/app/team", data={"csrf": csrf(ada), "email": STAFF["email"]})
    bob = world.client(STAFF)
    assert "The person who connected your company can switch it on" in bob.get(f"/app/report/{scan_id}").text
    bob.post("/app/ai/settings", data={"csrf": csrf(bob), "enabled": "on"})
    assert not world.store.ai_settings(TENANT)["enabled"]
    ada = world.client(ADMIN)
    page = world.switch_on(ada, scan_id, "ta").text
    assert world.store.ai_settings(TENANT)["enabled"] and world.store.ai_settings(TENANT)["language"] == "ta"
    assert "Write my briefing" in page and "AI second opinion" in page  # EML-004 fails in the test tenant
    assert world.fake.calls == []  # switching on sends nothing


def test_briefing_is_written_once_and_shows_real_names(world):
    ada = world.client(ADMIN)
    scan_id = world.connect(ada)
    world.switch_on(ada, scan_id)
    page = ada.post(f"/app/report/{scan_id}/briefing", data={"csrf": csrf(ada), "language": "en"},
                    follow_redirects=True).text
    sent = json.dumps(world.fake.calls[0]["system"])
    assert "bob@contoso.example" not in sent and "Bob Staff" not in sent
    shown = world.store.ai_note(TENANT, scan_id, "briefing", "en")["content"]["headline"]
    assert not shown.startswith("Person 1")
    assert shown in page and "Stop the forwarding rule" in page
    ada.post(f"/app/report/{scan_id}/briefing", data={"csrf": csrf(ada), "language": "en"})
    assert len(world.fake.calls) == 1  # cached for this report and language


def test_languages_abroad_and_arabic_reads_right_to_left(world):
    ada = world.client(ADMIN)
    scan_id = world.connect(ada)
    page = world.switch_on(ada, scan_id, "es").text
    assert world.store.ai_settings(TENANT)["language"] == "es"
    for name in ("Español", "Français", "Deutsch", "Português", "العربية"):
        assert name in page
    page = ada.post(f"/app/report/{scan_id}/briefing", data={"csrf": csrf(ada), "language": "ar"},
                    follow_redirects=True).text
    assert "in Arabic" in world.fake.calls[0]["messages"][-1]["content"]
    assert 'lang="ar" dir="rtl"' in page
    page = ada.post(f"/app/report/{scan_id}/briefing", data={"csrf": csrf(ada), "language": "fr"},
                    follow_redirects=True).text
    assert 'lang="fr" dir="ltr"' in page
    plan = ada.post(f"/app/report/{scan_id}/plan/EML-004", data={"csrf": csrf(ada), "language": "ar"},
                    follow_redirects=True).text
    assert 'lang="ar" dir="rtl"' in plan


def test_questions_are_answered_saved_and_limited(world, monkeypatch):
    ada = world.client(ADMIN)
    scan_id = world.connect(ada)
    world.switch_on(ada, scan_id)
    assert "What should I fix first" in ada.get(f"/app/report/{scan_id}/ask").text
    page = ada.post(f"/app/report/{scan_id}/ask", data={"csrf": csrf(ada), "question": "Why is bob@contoso.example listed?"},
                    follow_redirects=True).text
    assert "<b>MFA</b>" in page and "Why is bob@contoso.example listed?" in page
    assert "bob@contoso.example" not in json.dumps(world.fake.calls[0]["messages"])
    monkeypatch.setitem(ai.DAILY_LIMITS, "chat", 1)
    page = ada.post(f"/app/report/{scan_id}/ask", data={"csrf": csrf(ada), "question": "And now?"},
                    follow_redirects=True).text
    assert "today&#39;s limit" in page and len(world.fake.calls) == 1


def test_fix_plan_and_second_opinion(world):
    ada = world.client(ADMIN)
    scan_id = world.connect(ada)
    world.switch_on(ada, scan_id)
    page = ada.get(f"/app/report/{scan_id}/plan/EML-004").text
    assert "Get a second opinion and plan" in page
    page = ada.post(f"/app/report/{scan_id}/plan/EML-004", data={"csrf": csrf(ada), "language": "en"},
                    follow_redirects=True).text
    assert "Likely an attack" in page and "Reset the password" in page and "Share on WhatsApp" in page
    assert ada.get(f"/app/report/{scan_id}/plan/MFA-002").status_code == 404  # MFA-002 passes: nothing to plan


def test_ai_errors_are_shown_and_logged(tmp_path):
    w = AIWorld(tmp_path, FakeClaude(stop_reason="refusal"))
    ada = w.client(ADMIN)
    scan_id = w.connect(ada)
    w.switch_on(ada, scan_id)
    page = ada.post(f"/app/report/{scan_id}/briefing", data={"csrf": csrf(ada)}, follow_redirects=True).text
    assert "couldn&#39;t help with that" in page
    assert w.store.ai_note(TENANT, scan_id, "briefing", "en") is None
    assert any(p["area"] == "ai" for p in w.store.list_problems(tenant_id=TENANT))


def test_emergency_stop_pauses_the_ai(world):
    ada = world.client(ADMIN)
    scan_id = world.connect(ada)
    world.switch_on(ada, scan_id)
    safety.turn_on(world.store, "ops@tenvaultix.example")
    page = ada.post(f"/app/report/{scan_id}/ask", data={"csrf": csrf(ada), "question": "Hi"}, follow_redirects=True).text
    assert "paused for maintenance" in page and world.fake.calls == []


def test_disconnect_deletes_everything_the_ai_wrote(world):
    ada = world.client(ADMIN)
    scan_id = world.connect(ada)
    world.switch_on(ada, scan_id)
    ada.post(f"/app/report/{scan_id}/briefing", data={"csrf": csrf(ada)})
    ada.post(f"/app/report/{scan_id}/ask", data={"csrf": csrf(ada), "question": "Hi"})
    ada.post("/app/disconnect", data={"csrf": csrf(ada), "confirm": "DELETE"})
    with world.store._conn() as db:
        for table in ("ai_settings", "ai_notes", "ai_messages"):
            assert db.one(f"SELECT COUNT(*) AS n FROM {table}")["n"] == 0
