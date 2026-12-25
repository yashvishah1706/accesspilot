"""Proves properties of AccessPilot's sign-in policies for every possible sign-in, using the Z3 SMT solver.

The checks in the C# code look at sample sign-ins (probes and a month of logs). This module turns the
policies into logic and asks Z3 whether ANY sign-in, by any person or agent in the directory, from any
country, app, client, device state or risk level, can break a rule. "Proved" means no such sign-in exists;
otherwise Z3 returns one concrete sign-in that breaks it.
"""
import json, sys, time
from z3 import And, Bool, BoolVal, If, Implies, Int, Not, Or, Solver, sat, unsat

CLIENTS = ["Browser", "MobileApp", "LegacyAuth"]
RISKS = ["None", "Low", "Medium", "High"]


class Model:
    """One symbolic sign-in over a directory: who (person or agent), app, client, country, risk, device state."""

    def __init__(self, directory, tag=""):
        d = directory
        self.apps = [a["id"] for a in d["apps"]]
        self.sensitive = [i for i, a in enumerate(d["apps"]) if a["sensitive"]]
        self.countries = d["countries"]
        # People are either a specific referenced account or any member of a group combination that exists in the directory.
        self.people = [(r["id"], set(r["groups"])) for r in d["referenced"] if r["exists"]] + [(None, set(g["groups"])) for g in d["groupSets"]]
        self.who, self.app, self.client = Int("who" + tag), Int("app" + tag), Int("client" + tag)
        self.country, self.risk = Int("country" + tag), Int("risk" + tag)
        self.agent, self.compliant = Bool("agent" + tag), Bool("compliant" + tag)
        self.domain = And(0 <= self.who, self.who < len(self.people), 0 <= self.app, self.app < len(self.apps),
                          0 <= self.client, self.client < 3, 0 <= self.country, self.country < len(self.countries),
                          0 <= self.risk, self.risk < 4)

    def in_group(self, g):
        return Or([self.who == i for i, (_, gs) in enumerate(self.people) if g in gs] or [BoolVal(False)])

    def is_id(self, x):
        return Or([self.who == i for i, (pid, _) in enumerate(self.people) if pid == x] or [BoolVal(False)])

    def in_set(self, entries):
        return Or([self.in_group(e[6:]) if e.startswith("group:") else self.is_id(e) for e in entries] or [BoolVal(False)])

    def app_in(self, ids):
        return Or([self.app == self.apps.index(a) for a in ids if a in self.apps] or [BoolVal(False)])

    def country_in(self, cs):
        return Or([self.country == self.countries.index(c) for c in cs if c in self.countries] or [BoolVal(False)])

    def glass(self):
        return And(Not(self.agent), self.in_group("break-glass"))

    def admin(self):
        return And(Not(self.agent), self.in_group("admins"))

    def matches(self, p):
        """Same semantics as Engine.Matches in the C# code."""
        users = And(Not(self.agent),
                    Not(self.in_set(p["excludeUsers"])),
                    BoolVal(True) if not p["includeUsers"] else self.in_set(p["includeUsers"]))
        agents = And(self.agent, BoolVal(not p["includeUsers"]))     # agents never match id or group lists
        who = Or(And(BoolVal(p["appliesToUsers"]), users), And(BoolVal(p["appliesToAgents"]), agents))
        return And(who,
                   Not(self.app_in(p["excludeApps"])),
                   BoolVal(True) if not p["includeApps"] else self.app_in(p["includeApps"]),
                   BoolVal(True) if not p["clientApps"] else Or([self.client == CLIENTS.index(c) for c in p["clientApps"]]),
                   Not(self.country_in(p["excludeCountries"])),
                   self.risk >= RISKS.index(p["minRisk"]))

    def decision(self, policies):
        on = [p for p in policies if p["state"] == "Enabled"]
        block = Or([self.matches(p) for p in on if p["grant"] == "Block"] or [BoolVal(False)])
        mfa = Or([self.matches(p) for p in on if p["grant"] == "RequireMfa"] or [BoolVal(False)])
        device = Or([self.matches(p) for p in on if p["grant"] == "RequireCompliantDevice"] or [BoolVal(False)])
        return Or(block, And(device, Not(self.compliant))), mfa

    def describe(self, m):
        v = lambda x: m.eval(x, model_completion=True)
        pid, groups = self.people[v(self.who).as_long()]
        agent = bool(v(self.agent))
        return {"principal": "an AI agent" if agent else (pid or "a member of " + (",".join(sorted(groups)) or "no groups")),
                "app": self.apps[v(self.app).as_long()], "client": CLIENTS[v(self.client).as_long()],
                "country": self.countries[v(self.country).as_long()], "risk": RISKS[v(self.risk).as_long()],
                "deviceCompliant": bool(v(self.compliant))}


def prove(m, claim):
    """Proves claim for all sign-ins; returns (True, None) or (False, counterexample)."""
    s = Solver()
    s.add(m.domain, Not(claim))
    r = s.check()
    if r == unsat:
        return True, None
    assert r == sat
    return False, m.describe(s.model())


def properties(m, policies):
    blocked, mfa = m.decision(policies)
    person = Not(m.agent)
    sensitive = Or([m.app == i for i in m.sensitive])
    return {
        "legacy sign-ins are always blocked (except emergency accounts)": Implies(And(person, Not(m.glass()), m.client == 2), blocked),
        "emergency accounts are never blocked on a compliant device": Implies(And(m.glass(), m.compliant), Not(blocked)),
        "admins always need MFA or are blocked": Implies(And(m.admin(), Not(m.glass())), Or(mfa, blocked)),
        "high-risk sign-ins by people are always blocked": Implies(And(person, Not(m.glass()), m.risk == 3), blocked),
        "sensitive apps always need MFA or are blocked": Implies(And(person, Not(m.glass()), sensitive), Or(mfa, blocked)),
        "risky AI agent sign-ins are always blocked": Implies(And(m.agent, m.risk >= 2), blocked),
    }


def verify_policies(case):
    m = Model(case["directory"])
    out = {}
    for name, claim in properties(m, case["policies"]).items():
        t = time.perf_counter()
        ok, cex = prove(m, claim)
        out[name] = {"proved": ok, "counterexample": cex, "ms": round((time.perf_counter() - t) * 1000, 1)}
    return out


def verify_change(case):
    """Proves that a change never loosens a decision for anyone except an emergency account."""
    m = Model(case["directory"])
    b0, f0 = m.decision(case["before"])
    b1, f1 = m.decision(case["after"])
    looser = Or(And(b0, Not(b1)), And(f0, Not(f1), Not(b1)))
    t = time.perf_counter()
    ok, cex = prove(m, Implies(Not(m.glass()), Not(looser)))
    return {"neverLooser": ok, "counterexample": cex, "sampledCheck": case.get("sampledCheck"), "ms": round((time.perf_counter() - t) * 1000, 1)}


if __name__ == "__main__":
    folder = sys.argv[1] if len(sys.argv) > 1 else "cases"
    report = {}
    for name in ["clean", "planted", "fixed", "blind"]:
        case = json.load(open(f"{folder}/{name}.json"))
        report[name] = {"sampledFindings": case["analyzerFindings"], "proofs": verify_policies(case)}
    for name in ["optimizer-legacy-fix", "subtle-loosening"]:
        report["change: " + name] = verify_change(json.load(open(f"{folder}/change-{name}.json")))
    json.dump(report, open(f"{folder}/../results.json", "w"), indent=1)
    for k, v in report.items():
        if "proofs" in v:
            failed = [p for p, r in v["proofs"].items() if not r["proved"]]
            print(f"{k}: {6 - len(failed)}/6 proved; sampled findings {len(v['sampledFindings'])}")
            for p in failed:
                print(f"   NOT PROVED: {p}\n      e.g. {v['proofs'][p]['counterexample']}")
        else:
            print(f"{k}: never looser = {v['neverLooser']} (sampled check said: {v['sampledCheck']})" + (f"\n      e.g. {v['counterexample']}" if v["counterexample"] else ""))
