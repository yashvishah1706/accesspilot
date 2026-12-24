namespace AccessPilot;

/// <summary>A generated test tenant: people, apps, agent identities, policies and a month of sign-ins.</summary>
public sealed class Tenant
{
    public required Dictionary<string, User> Users { get; init; }
    public required List<App> Apps { get; init; }
    public required List<string> Agents { get; init; }
    public required List<Policy> Policies { get; set; }
    public required List<SignIn> SignIns { get; init; }
    public static readonly DateTime Now = new(2026, 12, 1, 0, 0, 0, DateTimeKind.Utc);

    public IEnumerable<User> Members(string group) => Users.Values.Where(u => u.Groups.Contains(group));

    public static Tenant Generate(int users, int signIns, int seed, bool plantGaps)
    {
        var r = new Random(seed);
        string[] depts = { "sales", "finance", "eng", "hr", "legal", "support", "it-ops", "marketing" };
        var u = new Dictionary<string, User>();
        for (int i = 0; i < users; i++)
        {
            string d = depts[r.Next(depts.Length)];
            bool breakGlass = i < 2, admin = breakGlass || r.NextDouble() < 0.02 || (d == "it-ops" && r.NextDouble() < 0.15);
            var g = new HashSet<string> { d };
            if (admin) g.Add("admins");
            if (breakGlass) g.Add("break-glass");
            if (!admin && r.NextDouble() < 0.10) g.Add("contractors");
            u[$"u{i:D5}"] = new User($"u{i:D5}", d, admin, breakGlass, g);
        }
        var apps = Enumerable.Range(0, 120).Select(i => new App($"app{i:D3}", i % 6 == 0)).ToList();
        var agents = Enumerable.Range(0, 30).Select(i => $"agent{i:D2}").ToList();
        var ids = u.Keys.Where(k => !u[k].IsBreakGlass).ToArray();
        var list = new List<SignIn>(signIns);
        for (int i = 0; i < signIns; i++)
        {
            bool agent = r.NextDouble() < 0.05;
            double c = r.NextDouble(), k = r.NextDouble();
            list.Add(new SignIn(agent ? agents[r.Next(agents.Count)] : ids[r.Next(ids.Length)], agent,
                apps[r.Next(apps.Count)].Id, r.NextDouble() < 0.9 ? "US" : new[] { "CA", "GB", "IN", "DE" }[r.Next(4)],
                r.NextDouble() < 0.8, c < 0.85 ? ClientApp.Browser : c < 0.97 ? ClientApp.MobileApp : ClientApp.LegacyAuth,
                k < 0.94 ? Risk.None : k < 0.98 ? Risk.Low : k < 0.995 ? Risk.Medium : Risk.High,
                Now.AddSeconds(-r.Next(30 * 86400))));
        }
        var t = new Tenant { Users = u, Apps = apps, Agents = agents, Policies = Baseline(apps), SignIns = list };
        if (plantGaps) t.Policies = Planted(t.Policies, apps);
        return t;
    }

    static readonly HashSet<string> BreakGlass = new() { "group:break-glass" };
    static HashSet<T> S<T>(params T[] x) => new(x);

    public static List<Policy> Baseline(List<App> apps) => new()
    {
        new() { Id = "p-legacy", Name = "Block legacy authentication", Grant = Grant.Block, ClientApps = S(ClientApp.LegacyAuth), ExcludeUsers = BreakGlass },
        new() { Id = "p-admin-mfa", Name = "MFA for admins", Grant = Grant.RequireMfa, IncludeUsers = S("group:admins"), ExcludeUsers = BreakGlass },
        new() { Id = "p-sensitive-mfa", Name = "MFA for sensitive apps", Grant = Grant.RequireMfa,
                IncludeApps = apps.Where(a => a.Sensitive).Select(a => a.Id).ToHashSet(), ExcludeUsers = BreakGlass },
        new() { Id = "p-high-risk", Name = "Block high-risk sign-ins", Grant = Grant.Block, MinRisk = Risk.High, ExcludeUsers = BreakGlass },
        new() { Id = "p-agents", Name = "Block risky agent sign-ins", Grant = Grant.Block, MinRisk = Risk.Medium, AppliesToAgents = true, AppliesToUsers = false },
    };

    /// <summary>Plants 11 known problems of 9 kinds. Returned list is what the analyzer should find.</summary>
    public static List<Policy> Planted(List<Policy> baseline, List<App> apps)
    {
        var sensitive = apps.Where(a => a.Sensitive).Select(a => a.Id).ToList();
        var p = baseline.Where(x => x.Id is not ("p-legacy" or "p-agents")).ToList();                  // gaps 1 and 9
        p = p.Select(x => x.Id switch
        {
            "p-sensitive-mfa" => x with { IncludeApps = sensitive.Skip(3).ToHashSet(),                     // gap 2 (3 apps)
                                          ExcludeUsers = S("group:break-glass", "group:contractors") },    // gap 6
            "p-admin-mfa" => x with { ExcludeUsers = S("group:break-glass", "group:it-ops") },            // gap 3
            "p-high-risk" => x with { State = PolicyState.ReportOnly },                                    // gap 4
            _ => x,
        }).ToList();
        p.Add(new() { Id = "p-geo", Name = "Block sign-ins outside the US", Grant = Grant.Block, ExcludeCountries = S("US") }); // gap 5
        var admin = p.First(x => x.Id == "p-admin-mfa");
        p.Add(admin with { Id = "p-admin-mfa-copy", Name = "Admins must use MFA (old)" });               // gap 7
        p.Add(new() { Id = "p-pilot", Name = "Pilot: compliant device for app119", State = PolicyState.ReportOnly,
                      Grant = Grant.RequireCompliantDevice, IncludeApps = S("app119"), IncludeUsers = S("u99999"),
                      Created = Now.AddDays(-120) });                                                       // gap 8
        return p;
    }

    public static readonly string[] PlantedKinds =
        { "LegacyAuthNotBlocked", "SensitiveAppWithoutMfa:app000", "SensitiveAppWithoutMfa:app006", "SensitiveAppWithoutMfa:app012",
          "AdminsWithoutMfa", "HighRiskNotEnforced", "BreakGlassNotExcluded:p-geo", "BroadExclusion:p-sensitive-mfa",
          "DuplicatePolicy:p-admin-mfa-copy", "StaleReportOnly:p-pilot", "AgentsUncovered" };
}
