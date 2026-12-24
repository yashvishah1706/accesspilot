namespace AccessPilot;

public sealed record Finding(string Kind, string Target, string Detail, int Exposed)
{
    public string Key => Target == "" ? Kind : $"{Kind}:{Target}";
}

/// <summary>
/// Finds gaps by asking the engine what would actually happen to probe sign-ins, not by reading
/// policy names or descriptions, so a misleading name (or text written to steer an AI) changes nothing.
/// </summary>
public static class Analyzer
{
    public const double BroadExclusionShare = 0.05, WholeAppShare = 0.5;
    public const int StaleDays = 90;

    static SignIn Probe(string who, bool agent, string app, ClientApp client = ClientApp.Browser, Risk risk = Risk.None) =>
        new(who, agent, app, "US", true, client, risk, Tenant.Now);

    public static List<Finding> Run(Tenant t, IReadOnlyList<Policy> policies)
    {
        var e = new Engine(policies, t.Users);
        var people = t.Users.Values.Where(u => !u.IsBreakGlass).ToList();
        var plainApp = t.Apps.First(a => !a.Sensitive).Id;
        var f = new List<Finding>();

        int legacy = people.Count(u => !e.Evaluate(Probe(u.Id, false, plainApp, ClientApp.LegacyAuth)).Blocked);
        if (legacy > 0) f.Add(new("LegacyAuthNotBlocked", "", "Legacy sign-ins skip MFA entirely; they are allowed for these users.", legacy));

        foreach (var a in t.Apps.Where(a => a.Sensitive))
        {
            int open = people.Count(u => { var d = e.Evaluate(Probe(u.Id, false, a.Id)); return !d.Blocked && !d.MfaRequired; });
            if (open > WholeAppShare * people.Count) f.Add(new("SensitiveAppWithoutMfa", a.Id, "Sensitive app reachable without MFA.", open));
        }

        int admins = people.Count(u => u.IsAdmin && t.Apps.Any(a => { var d = e.Evaluate(Probe(u.Id, false, a.Id)); return !d.Blocked && !d.MfaRequired; }));
        if (admins > 0) f.Add(new("AdminsWithoutMfa", "", "Admins can sign in to some apps without MFA.", admins));

        int risky = people.Count(u => { var d = e.Evaluate(Probe(u.Id, false, plainApp, risk: Risk.High)); return !d.Blocked; });
        if (risky > 0) f.Add(new("HighRiskNotEnforced", "", "High-risk sign-ins are not blocked.", risky));

        var glass = t.Users.Values.Where(u => u.IsBreakGlass).ToList();
        foreach (var p in policies.Where(p => p.State == PolicyState.Enabled && p.Grant == Grant.Block && p.AppliesToUsers))
        {
            int hit = glass.Count(g => !p.ExcludeUsers.Contains(g.Id) && !g.Groups.Any(x => p.ExcludeUsers.Contains("group:" + x))
                                       && (p.IncludeUsers.Count == 0 || p.IncludeUsers.Contains(g.Id) || g.Groups.Any(x => p.IncludeUsers.Contains("group:" + x))));
            if (hit > 0) f.Add(new("BreakGlassNotExcluded", p.Id, "Emergency accounts could be locked out by this block policy.", hit));
        }

        foreach (var p in policies.Where(p => p.State != PolicyState.Disabled))
        {
            // Count only people the policy would otherwise cover.
            int excluded = people.Count(u => (p.IncludeUsers.Count == 0 || p.IncludeUsers.Contains(u.Id) || u.Groups.Any(g => p.IncludeUsers.Contains("group:" + g)))
                                             && (p.ExcludeUsers.Contains(u.Id) || u.Groups.Any(g => p.ExcludeUsers.Contains("group:" + g))));
            if (excluded > BroadExclusionShare * people.Count) f.Add(new("BroadExclusion", p.Id, "Exclusion removes a large share of users from this policy.", excluded));
        }

        var seen = new Dictionary<string, Policy>();
        foreach (var p in policies.Where(p => p.State != PolicyState.Disabled).OrderBy(p => p.Created).ThenBy(p => p.Id, StringComparer.Ordinal))
            if (!seen.TryAdd(p.Shape(), p)) f.Add(new("DuplicatePolicy", p.Id, $"Same conditions and grant as {seen[p.Shape()].Id}.", 0));

        var hits = new HashSet<string>();
        var staleCandidates = policies.Where(p => p.State == PolicyState.ReportOnly && (Tenant.Now - p.Created).TotalDays > StaleDays).ToList();
        if (staleCandidates.Count > 0)
        {
            var only = new Engine(staleCandidates, t.Users);
            foreach (var s in t.SignIns) foreach (var id in only.Evaluate(s).ReportOnlyHits) hits.Add(id);
            foreach (var p in staleCandidates.Where(p => !hits.Contains(p.Id)))
                f.Add(new("StaleReportOnly", p.Id, $"Report-only for over {StaleDays} days and never matched a sign-in.", 0));
        }

        int agents = t.Agents.Count(a => !e.Evaluate(Probe(a, true, plainApp, risk: Risk.High)).Blocked);
        if (agents > 0) f.Add(new("AgentsUncovered", "", "Risky sign-ins by AI agent identities are not blocked.", agents));
        return f;
    }
}
