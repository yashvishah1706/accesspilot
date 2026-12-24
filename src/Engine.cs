namespace AccessPilot;

/// <summary>
/// Evaluates every sign-in against all policies. Block wins; other grants add up; report-only
/// policies are evaluated and recorded but never enforced. Policies are indexed by app so a
/// sign-in only checks the policies that could apply to it.
/// </summary>
public sealed class Engine
{
    readonly IReadOnlyDictionary<string, User> users;
    readonly List<Policy> allApps = new();
    readonly Dictionary<string, List<Policy>> byApp = new();

    public Engine(IEnumerable<Policy> policies, IReadOnlyDictionary<string, User> users)
    {
        this.users = users;
        foreach (var p in policies.Where(p => p.State != PolicyState.Disabled))
        {
            if (p.IncludeApps.Count == 0) allApps.Add(p);
            else foreach (var a in p.IncludeApps) (byApp.TryGetValue(a, out var l) ? l : byApp[a] = new()).Add(p);
        }
    }

    public static bool Matches(Policy p, SignIn s, User? u)
    {
        if (s.IsAgent ? !p.AppliesToAgents : !p.AppliesToUsers) return false;
        if (p.ExcludeApps.Contains(s.AppId)) return false;
        if (p.IncludeApps.Count > 0 && !p.IncludeApps.Contains(s.AppId)) return false;
        if (p.ClientApps.Count > 0 && !p.ClientApps.Contains(s.Client)) return false;
        if (p.ExcludeCountries.Contains(s.Country)) return false;
        if (s.Risk < p.MinRisk) return false;
        if (InSet(p.ExcludeUsers, s.Principal, u)) return false;
        return p.IncludeUsers.Count == 0 || InSet(p.IncludeUsers, s.Principal, u);
    }

    static bool InSet(IReadOnlySet<string> set, string principal, User? u)
    {
        if (set.Count == 0) return false;
        if (set.Contains(principal)) return true;
        if (u is null) return false;
        foreach (var g in u.Groups) if (set.Contains("group:" + g)) return true;
        return false;
    }

    public Decision Evaluate(SignIn s)
    {
        users.TryGetValue(s.Principal, out var u);
        bool block = false, mfa = false, device = false;
        List<string>? applied = null, reportOnly = null;
        void Consider(List<Policy> ps)
        {
            foreach (var p in ps)
            {
                if (!Matches(p, s, u)) continue;
                if (p.State == PolicyState.ReportOnly) { (reportOnly ??= new()).Add(p.Id); continue; }
                (applied ??= new()).Add(p.Id);
                switch (p.Grant)
                {
                    case Grant.Block: block = true; break;
                    case Grant.RequireMfa: mfa = true; break;
                    case Grant.RequireCompliantDevice: device = true; break;
                }
            }
        }
        Consider(allApps);
        if (byApp.TryGetValue(s.AppId, out var l)) Consider(l);
        if (device && !s.DeviceCompliant) block = true;
        return new Decision(block, mfa, device, applied ?? (IReadOnlyList<string>)Array.Empty<string>(),
                            reportOnly ?? (IReadOnlyList<string>)Array.Empty<string>());
    }
}
