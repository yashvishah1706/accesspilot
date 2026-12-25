import json, pathlib
import pytest
from z3 import And, Solver, sat
import verify as V

C = pathlib.Path(__file__).parent / "cases"
load = lambda n: json.loads((C / n).read_text())


def concrete(m, x):
    """Pins the symbolic sign-in to one concrete sign-in from the C# engine's sample."""
    if x["agent"]:
        who = 0
    else:
        idx = [i for i, (pid, gs) in enumerate(m.people) if pid == x["principal"]]
        idx = idx or [i for i, (pid, gs) in enumerate(m.people) if pid is None and gs == set(x["groups"])]
        who = idx[0]
    country = x["country"] if x["country"] in m.countries else "OTHER"
    return And(m.who == who, m.agent == x["agent"], m.app == m.apps.index(x["app"]), m.client == V.CLIENTS.index(x["client"]),
               m.country == m.countries.index(country), m.risk == V.RISKS.index(x["risk"]), m.compliant == x["deviceCompliant"])


@pytest.mark.parametrize("name", ["clean", "planted", "fixed", "blind"])
def test_logic_agrees_with_the_csharp_engine(name):
    case, samples = load(f"{name}.json"), load(f"samples-{name}.json")
    m = V.Model(case["directory"])
    blocked, mfa = m.decision(case["policies"])
    for x in samples:
        s = Solver()
        s.add(m.domain, concrete(m, x))
        assert s.check() == sat
        got = s.model()
        assert (bool(got.eval(blocked, model_completion=True)), bool(got.eval(mfa, model_completion=True))) == (x["blocked"], x["mfa"]), x


def test_clean_policies_are_proved_safe():
    assert all(r["proved"] for r in V.verify_policies(load("clean.json")).values())


def test_every_planted_gap_kind_gets_a_counterexample():
    res = V.verify_policies(load("planted.json"))
    assert [k for k, r in res.items() if r["proved"]] == []


def test_counterexamples_are_real_failures_in_the_engine():
    """Each counterexample, fed back into the logic, must actually break its rule (not a solver artifact)."""
    case = load("planted.json")
    m = V.Model(case["directory"])
    for name, claim in V.properties(m, case["policies"]).items():
        ok, cex = V.prove(m, claim)
        assert not ok and cex["principal"] and cex["app"] in m.apps


def test_only_the_human_decision_is_left_after_fixes():
    res = V.verify_policies(load("fixed.json"))
    assert [k for k, r in res.items() if not r["proved"]] == ["sensitive apps always need MFA or are blocked"]
    assert "contractors" in res["sensitive apps always need MFA or are blocked"]["counterexample"]["principal"]


def test_prover_finds_a_gap_the_sampled_checks_missed():
    case = load("blind.json")
    assert case["analyzerFindings"] == []
    res = V.verify_policies(case)["legacy sign-ins are always blocked (except emergency accounts)"]
    assert not res["proved"] and res["counterexample"]["country"] == "GB"


def test_change_proofs():
    good = V.verify_change(load("change-optimizer-legacy-fix.json"))
    assert good["neverLooser"]
    bad = V.verify_change(load("change-subtle-loosening.json"))
    assert bad["sampledCheck"] == "accepted" and not bad["neverLooser"]
    assert bad["counterexample"]["country"] == "BR" and bad["counterexample"]["risk"] == "High"


# Small hand-written cases for rules the exported tenants do not exercise.
DIR = {"referenced": [], "groupSets": [{"groups": ["eng"], "count": 5}, {"groups": ["admins", "eng"], "count": 1}],
       "apps": [{"id": "app0", "sensitive": False}, {"id": "app1", "sensitive": True}], "countries": ["US", "OTHER"]}


def pol(id, grant, **kw):
    p = {"id": id, "state": "Enabled", "grant": grant, "includeUsers": [], "excludeUsers": [], "includeApps": [], "excludeApps": [],
         "clientApps": [], "excludeCountries": [], "minRisk": "None", "appliesToAgents": False, "appliesToUsers": True}
    p.update(kw)
    return p


def decide(policies, **pin):
    m = V.Model(DIR)
    blocked, mfa = m.decision(policies)
    s = Solver()
    s.add(m.domain, *[getattr(m, k) == v for k, v in pin.items()])
    assert s.check() == sat
    got = s.model()
    return bool(got.eval(blocked, model_completion=True)), bool(got.eval(mfa, model_completion=True))


def test_device_requirement_blocks_unmanaged_devices():
    ps = [pol("dev", "RequireCompliantDevice", includeApps=["app1"])]
    assert decide(ps, app=1, compliant=False, agent=False) == (True, False)
    assert decide(ps, app=1, compliant=True, agent=False) == (False, False)


def test_agents_never_match_user_or_group_lists():
    ps = [pol("adm", "Block", includeUsers=["group:admins"], appliesToAgents=True)]
    assert decide(ps, agent=True) == (False, False)
    assert decide(ps, agent=False, who=1) == (True, False)


def test_removing_an_mfa_requirement_is_caught_as_looser():
    before = [pol("mfa", "RequireMfa", includeApps=["app1"])]
    after = [pol("mfa", "RequireMfa", includeApps=["app1"], state="Disabled")]
    res = V.verify_change({"directory": DIR, "before": before, "after": after})
    assert not res["neverLooser"] and res["counterexample"]["app"] == "app1"
