"""The connections map: which people it keeps, the connections it names, and the map it draws."""
from app import relations
from app.collector import collect

from .fakes import TENANT, FakeGraph, tenant_resolver, tenant_routes


def person(upn, **extra):
    return {"upn": upn, "name": upn.split("@")[0].title(), "id": None, "enabled": True, "mfa": True, "roles": [],
            "global_admin": False, "forwards_to": [], "hidden_rules": [], "apps": [], "alerts": [], "flags": [],
            "risk": 0, **extra}


def test_map_keeps_only_people_with_warning_signs_and_admins():
    rel = relations.build(collect(FakeGraph(tenant_routes()), tenant_resolver(), TENANT))
    people = {p["upn"]: p for p in rel["people"]}
    assert set(people) == {"bob@contoso.example", "ada@contoso.example"}  # Cara, Dan and the guest aren't risky
    bob, ada = people["bob@contoso.example"], people["ada@contoso.example"]
    assert bob["flags"] == ["forwarding", "hidden rule", "unverified app", "Microsoft alert"]
    assert bob["forwards_to"] == ["bob.home@mail.example"]  # the copy to Ada stays inside the company
    assert bob["apps"] == [{"app": "PDF Helper", "verified": False, "can": ["change all files", "read email"]}]
    assert bob["alerts"] == ["User restricted from sending email"]
    assert ada["global_admin"] and ada["roles"] == ["Global Administrator"] and not ada["flags"]
    assert rel["people"][0] is bob  # most at risk first


def test_insights_name_the_connections_worth_acting_on():
    rel = relations.build(collect(FakeGraph(tenant_routes()), tenant_resolver(), TENANT))
    keys = [i["key"] for i in rel["insights"]]
    assert keys[0] == "takeover-pattern"  # critical first
    assert {"takeover-pattern", "app-from-flagged", "alert-confirmed"} <= set(keys)
    takeover = rel["insights"][0]
    assert takeover["people"] == ["bob@contoso.example"]
    assert "Forwards to bob.home@mail.example" in takeover["evidence"]


def test_one_outside_place_collecting_mail_and_admins_without_mfa_are_flagged():
    people = [person("a@c.example", forwards_to=["x@collector.example"], flags=["forwarding"]),
              person("b@c.example", forwards_to=["y@collector.example"], flags=["forwarding"]),
              person("boss@c.example", roles=["Exchange Administrator"], mfa=False),
              person("gone@c.example", roles=["User Administrator"], mfa=False, enabled=False)]
    found = {i["key"]: i for i in relations.insights(people)}
    assert found["shared-destination"]["people"] == ["a@c.example", "b@c.example"]
    assert "collector.example" in found["shared-destination"]["title"]
    assert found["admin-no-mfa"]["people"] == ["boss@c.example"]  # a blocked account can't sign in anyway
    hacked_admin = person("it@c.example", roles=["Global Administrator"], global_admin=True, flags=["hidden rule"],
                          hidden_rules=["deletes emails"])
    assert relations.insights([hacked_admin])[0]["severity"] == "critical"


def test_reach_says_what_an_attacker_could_get():
    p = person("it@c.example", global_admin=True, roles=["Global Administrator"],
               apps=[{"app": "Mail Sync", "verified": False, "can": ["read email"]}], forwards_to=["z@x.example"])
    items = relations.reach(p)
    assert items[0].startswith("Their mailbox") and "Global Administrator" in items[1]
    assert "Mail Sync (unverified) can read email" in items and any("z@x.example" in i for i in items)


def test_map_is_laid_out_inside_the_picture_with_short_labels():
    p = person("bob@c.example", roles=["Global Administrator"], forwards_to=["a-very-long-address-indeed@example.com"],
               apps=[{"app": "PDF Helper", "verified": False, "can": []}], alerts=["User restricted from sending email"],
               hidden_rules=["hides", "deletes"], flags=["forwarding"])
    g = relations.graph(p)
    assert [n["kind"] for n in g["nodes"]] == ["role", "outside", "app-bad", "alert", "rule"]
    assert g["risky"] and g["nodes"][-1]["label"] == "2 rules hiding email"
    for n in g["nodes"]:
        assert len(n["label"]) <= 24 and 0 < n["x"] < g["w"] and 0 < min(n["ty"], n["ty2"]) and max(n["ty"], n["ty2"]) < g["h"]
    assert g["nodes"][1]["full"] == "a-very-long-address-indeed@example.com"


def test_split_person():
    assert relations.split_person("Bob Staff (Bob@Contoso.example)") == ("Bob Staff", "bob@contoso.example")
    assert relations.split_person("x@y.example") == ("x@y.example", "x@y.example")
    assert relations.split_person("Just a name") == ("Just a name", "")
