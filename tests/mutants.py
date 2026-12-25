"""Plants one bug at a time in the C# source and checks the test runner fails."""
import pathlib, subprocess
S = pathlib.Path("src")
M = [m for m in [("Engine.cs", "case Grant.Block: block = true; break;", "case Grant.Block: break;"),
     ("Engine.cs", "if (p.State == PolicyState.ReportOnly) { (reportOnly ??= new()).Add(p.Id); continue; }", "if (p.State == PolicyState.ReportOnly) { (reportOnly ??= new()).Add(p.Id); }"),
     ("Engine.cs", "if (InSet(p.ExcludeUsers, s.Principal, u)) return false;", ""),
     ("Engine.cs", "if (device && !s.DeviceCompliant) block = true;", ""),
     ("Engine.cs", "if (s.IsAgent ? !p.AppliesToAgents : !p.AppliesToUsers) return false;", ""),
     ("Engine.cs", "if (s.Risk < p.MinRisk) return false;", "if (s.Risk <= p.MinRisk && p.MinRisk != Risk.None) return false;"),
     ("Analyzer.cs", "int hit = glass.Count(g => !p.ExcludeUsers.Contains(g.Id) && !g.Groups.Any(x => p.ExcludeUsers.Contains(\"group:\" + x))", "int hit = glass.Count(g => !p.ExcludeUsers.Contains(g.Id)"),
     ("Optimizer.cs", "if (b.Evaluate(probe).Blocked && !a.Evaluate(probe).Blocked) glass++;", ""),
     ("Optimizer.cs", "impact.DecisionsChanged == 0 ? \"AutoApply\"", "impact.SignInsNewlyBlocked == 0 ? \"AutoApply\""),
     ("Optimizer.cs", "if (pr.Verdict == \"AutoApply\" || approved)", "if (pr.Verdict != \"NeedsReview\" || approved)"),
     ("Optimizer.cs", "return CryptographicOperations.FixedTimeEquals(", "return token.EndsWith(admin) || CryptographicOperations.FixedTimeEquals("),
     ("Optimizer.cs", "var result = current.Where(p => !(old.ContainsKey(p.Id) && !now.ContainsKey(p.Id))).ToList();", "var result = after.ToList();"),
     ("Optimizer.cs", "if (Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(prev + e))) != h) return false;", ""),
     ("AgentRunner.cs", "if (d.Blocked) return store.RecordRefusal", "if (false) return store.RecordRefusal"),
     ("Optimizer.cs", "if (!approved && Optimizer.WhatIf(t, Current, next).DecisionsChanged != 0)", "if (false)"),
     ("RiskScorer.cs", "> MaxKmPerHour) { points += ImpossibleTravelPoints;", "> MaxKmPerHour * 100) { points += ImpossibleTravelPoints;"),
     ("RiskScorer.cs", "if (level != Risk.High)", "if (true)"),
     ("RiskScorer.cs", "if (s.Device != \"\" && !h.Devices.Contains(s.Device))", "if (false)"),
     ("Advisor.cs", "if (t.SignIns.Any(s => !Glass(s) && Looser(s))) return \"loosens protection for real sign-ins\";", ""),
     ("Advisor.cs", "if (Analyzer.Run(t, after).Any(x => x.Key == f.Key)) return \"does not fix the finding\";", ""),
     ("Advisor.cs", "                            return \"would lock out an emergency account\";", "                            { }"),
     ("Advisor.cs", "&& NumbersAreKnown(text, f, current)", ""),
]]
import sys
if len(sys.argv) > 1: M = [M[int(i)] for i in sys.argv[1:]]
caught = 0
for f, a, b in M:
    p = S / f; old = p.read_text(); assert a in old, a
    p.write_text(old.replace(a, b, 1))
    try:
        r = subprocess.run("cd tests && dotnet run -c Release", shell=True, capture_output=True, text=True)
    finally:
        p.write_text(old)
    ok = r.returncode != 0
    caught += ok
    if not ok: print("SURVIVED:", f, a[:70])
print(f"caught {caught}/{len(M)}")
