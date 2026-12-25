"""Plants one bug at a time in verify.py and checks the tests fail."""
import pathlib, subprocess, sys
F = pathlib.Path("verify.py")
M = [("Not(self.in_set(p[\"excludeUsers\"])),", ""),
     ("self.risk >= RISKS.index(p[\"minRisk\"])", "self.risk > RISKS.index(p[\"minRisk\"])"),
     ("Not(self.country_in(p[\"excludeCountries\"])),", ""),
     ("return Or(block, And(device, Not(self.compliant))), mfa", "return block, mfa"),
     ("agents = And(self.agent, BoolVal(not p[\"includeUsers\"]))", "agents = self.agent"),
     ("on = [p for p in policies if p[\"state\"] == \"Enabled\"]", "on = [p for p in policies if p[\"state\"] != \"Disabled\"]"),
     ("looser = Or(And(b0, Not(b1)), And(f0, Not(f1), Not(b1)))", "looser = And(b0, Not(b1))"),
     ("s.add(m.domain, Not(claim))", "s.add(Not(claim))")]
caught = 0
old = F.read_text()
for a, b in M:
    assert a in old, a
    F.write_text(old.replace(a, b, 1))
    try:
        r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider", "test_verify.py"], capture_output=True)
    finally:
        F.write_text(old)
    caught += r.returncode != 0
    if r.returncode == 0: print("SURVIVED:", a)
print(f"caught {caught}/{len(M)}")
