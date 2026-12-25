using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace AccessPilot;

public sealed record Impact(int SignInsNewlyBlocked, int SignInsNewlyMfa, int UsersNewlyBlocked, int BreakGlassBlocked, int AgentSignInsNewlyBlocked, int DecisionsChanged);
public sealed record Proposal(string Id, Finding Finding, string Change, IReadOnlyList<Policy> After, Impact Impact, string Verdict, bool HighImpact = false)
{
    public IReadOnlyList<Policy> Before { get; init; } = After;
}

/// <summary>
/// Turns findings into concrete policy changes and replays the month of sign-ins under each
/// change before anything is applied. Verdicts: AutoApply (changes no sign-in decision), ReportOnlyFirst
/// (changes decisions; the agent may stage it in report-only, which enforces nothing, and an admin must
/// enable it), NeedsReview (would lock out an emergency account, or the fix needs a person's judgment).
/// HighImpact flags changes that would newly block more than 1% of active users.
/// </summary>
public static class Optimizer
{
    public const double MaxUsersBlockedShare = 0.01;

    public static Impact WhatIf(Tenant t, IReadOnlyList<Policy> before, IReadOnlyList<Policy> after)
    {
        Engine a = new(before, t.Users), b = new(after, t.Users);
        int blocked = 0, mfa = 0, glass = 0, agents = 0, changed = 0;
        var users = new HashSet<string>();
        foreach (var s in t.SignIns)
        {
            Decision x = a.Evaluate(s), y = b.Evaluate(s);
            if (x.Blocked != y.Blocked || x.MfaRequired != y.MfaRequired || x.CompliantDeviceRequired != y.CompliantDeviceRequired) changed++;
            if (!x.Blocked && y.Blocked)
            {
                blocked++;
                if (s.IsAgent) agents++; else users.Add(s.Principal);
                if (t.Users.TryGetValue(s.Principal, out var u) && u.IsBreakGlass) glass++;
            }
            if (!x.MfaRequired && y.MfaRequired && !y.Blocked) mfa++;
        }
        // Emergency accounts rarely sign in, so the log can't prove they are safe; probe them directly
        // and count any probe the change would newly block.
        foreach (var g in t.Users.Values.Where(u => u.IsBreakGlass))
            foreach (var c in new[] { "US", "GB" })
                foreach (var client in new[] { ClientApp.Browser, ClientApp.LegacyAuth })
                foreach (var app in t.Apps)
                {
                    var probe = new SignIn(g.Id, false, app.Id, c, true, client, Risk.None, Tenant.Now);
                    if (b.Evaluate(probe).Blocked && !a.Evaluate(probe).Blocked) glass++;
                }
        return new(blocked, mfa, users.Count, glass, agents, changed);
    }

    static readonly HashSet<string> Glass = new() { "group:break-glass" };

    public static List<Proposal> Propose(Tenant t, IReadOnlyList<Policy> current)
    {
        var activeUsers = t.SignIns.Where(s => !s.IsAgent).Select(s => s.Principal).Distinct().Count();
        var list = new List<Proposal>();
        foreach (var f in Analyzer.Run(t, current))
        {
            List<Policy>? after = null;
            string change;
            var p = current.ToList();
            switch (f.Kind)
            {
                case "LegacyAuthNotBlocked":
                    change = "Add policy: block legacy authentication for all users, excluding emergency accounts.";
                    after = p.Append(new Policy { Id = "ap-legacy", Name = "Block legacy authentication", Grant = Grant.Block,
                        ClientApps = new HashSet<ClientApp> { ClientApp.LegacyAuth }, ExcludeUsers = Glass, State = PolicyState.Enabled }).ToList();
                    break;
                case "SensitiveAppWithoutMfa":
                    change = $"Add {f.Target} to an MFA policy for all users.";
                    after = p.Append(new Policy { Id = $"ap-mfa-{f.Target}", Name = $"MFA for {f.Target}", Grant = Grant.RequireMfa,
                        IncludeApps = new HashSet<string> { f.Target }, ExcludeUsers = Glass }).ToList();
                    break;
                case "AdminsWithoutMfa":
                    change = "Add policy: MFA for all admins on all apps, excluding emergency accounts.";
                    after = p.Append(new Policy { Id = "ap-admin-mfa", Name = "MFA for all admins", Grant = Grant.RequireMfa,
                        IncludeUsers = new HashSet<string> { "group:admins" }, ExcludeUsers = Glass }).ToList();
                    break;
                case "HighRiskNotEnforced":
                    var ro = p.FirstOrDefault(x => x.Grant == Grant.Block && x.MinRisk == Risk.High && x.State == PolicyState.ReportOnly && x.AppliesToUsers);
                    change = ro is null ? "Add policy: block high-risk sign-ins." : $"Turn on report-only policy {ro.Id}.";
                    after = ro is null
                        ? p.Append(new Policy { Id = "ap-high-risk", Name = "Block high-risk sign-ins", Grant = Grant.Block, MinRisk = Risk.High, ExcludeUsers = Glass }).ToList()
                        : p.Select(x => x.Id == ro.Id ? x with { State = PolicyState.Enabled } : x).ToList();
                    break;
                case "BreakGlassNotExcluded":
                    change = $"Exclude emergency accounts from {f.Target}.";
                    after = p.Select(x => x.Id == f.Target ? x with { ExcludeUsers = x.ExcludeUsers.Concat(Glass).ToHashSet() } : x).ToList();
                    break;
                case "DuplicatePolicy":
                case "StaleReportOnly":
                    change = $"Turn off {f.Target}.";
                    after = p.Select(x => x.Id == f.Target ? x with { State = PolicyState.Disabled } : x).ToList();
                    break;
                case "AgentsUncovered":
                    change = "Add policy: block medium- and high-risk sign-ins by AI agent identities.";
                    after = p.Append(new Policy { Id = "ap-agents", Name = "Block risky agent sign-ins", Grant = Grant.Block, MinRisk = Risk.Medium,
                        AppliesToAgents = true, AppliesToUsers = false }).ToList();
                    break;
                default:
                    change = "Needs a person: the right fix depends on why the exclusion exists.";
                    break;
            }
            if (after is null) { list.Add(new($"pr-{list.Count + 1}", f, change, current, new(0, 0, 0, 0, 0, 0), "NeedsReview") { Before = current }); continue; }
            var impact = WhatIf(t, current, after);
            string verdict = impact.BreakGlassBlocked > 0 ? "NeedsReview" : impact.DecisionsChanged == 0 ? "AutoApply" : "ReportOnlyFirst";
            list.Add(new($"pr-{list.Count + 1}", f, change, after, impact, verdict, impact.UsersNewlyBlocked > MaxUsersBlockedShare * activeUsers) { Before = current });
        }
        return list;
    }
}

/// <summary>
/// Versioned policy store with a hash-chained audit log. Callers are identities with scopes; the
/// optimization agent can stage changes in report-only or apply changes that alter no decision, but
/// enabling anything that changes sign-in decisions needs an admin's signed approval.
/// </summary>
public sealed class PolicyStore
{
    public sealed record Caller(string Id, bool IsAgent, IReadOnlySet<string> Scopes);
    readonly List<List<Policy>> versions = new();
    readonly List<(string Entry, string Hash)> audit = new();
    readonly byte[] approvalKey;

    public PolicyStore(IEnumerable<Policy> initial, byte[] approvalKey) { versions.Add(initial.ToList()); this.approvalKey = approvalKey; Log("init", "system", $"{versions[0].Count} policies"); }

    public IReadOnlyList<Policy> Current => versions[^1];
    public int Version => versions.Count - 1;
    public IReadOnlyList<(string Entry, string Hash)> Audit => audit;

    public string Approve(string proposalId, string admin) =>
        Convert.ToHexString(HMACSHA256.HashData(approvalKey, Encoding.UTF8.GetBytes(proposalId + "|" + admin))) + ":" + admin;

    bool ValidApproval(string proposalId, string? token)
    {
        if (token is null || !token.Contains(':')) return false;
        var admin = token[(token.IndexOf(':') + 1)..];
        return CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(Approve(proposalId, admin)), Encoding.UTF8.GetBytes(token));
    }

    /// <summary>
    /// Applies only what the proposal changed (added, edited or removed policies) on top of the
    /// current set, so applying several proposals made from the same snapshot never undoes another.
    /// </summary>
    public static List<Policy> Merge(IReadOnlyList<Policy> current, IReadOnlyList<Policy> before, IReadOnlyList<Policy> after)
    {
        var old = before.ToDictionary(p => p.Id);
        var now = after.ToDictionary(p => p.Id);
        var result = current.Where(p => !(old.ContainsKey(p.Id) && !now.ContainsKey(p.Id))).ToList();
        foreach (var p in after)
        {
            if (old.TryGetValue(p.Id, out var o) && Fingerprint(new[] { o }) == Fingerprint(new[] { p })) continue;
            int i = result.FindIndex(x => x.Id == p.Id);
            if (i >= 0) result[i] = p; else result.Add(p);
        }
        return result;
    }

    public static IReadOnlyList<Policy> AsReportOnly(IReadOnlyList<Policy> before, IReadOnlyList<Policy> after)
    {
        var old = before.ToDictionary(p => p.Id);
        return after.Select(p => !old.TryGetValue(p.Id, out var o) ? p with { State = PolicyState.ReportOnly }
                                : o.State != PolicyState.Enabled && p.State == PolicyState.Enabled ? p with { State = o.State }
                                : p).ToList();
    }

    public string Apply(Caller who, Proposal pr, Tenant t, string? approval = null)
    {
        if (!who.Scopes.Contains("Policy.Read")) return Deny(who, pr, "missing Policy.Read");
        bool approved = ValidApproval(pr.Id, approval);
        if (pr.Verdict == "AutoApply" || approved)
        {
            if (!approved && !who.Scopes.Contains("Policy.ApplyNoImpact")) return Deny(who, pr, "missing Policy.ApplyNoImpact");
            var next = Merge(Current, pr.Before, pr.After);
            if (!approved && Optimizer.WhatIf(t, Current, next).DecisionsChanged != 0) return Deny(who, pr, "change is no longer impact-free");
            versions.Add(next);
            Log("applied", who.Id, $"{pr.Id} {pr.Change}" + (approved ? $" approved by {approval![(approval.IndexOf(':') + 1)..]}" : ""));
            return "applied";
        }
        if (pr.Verdict == "ReportOnlyFirst" && who.Scopes.Contains("Policy.StageReportOnly"))
        {
            versions.Add(Merge(Current, pr.Before, AsReportOnly(pr.Before, pr.After)));
            Log("staged", who.Id, $"{pr.Id} staged in report-only; enabling needs approval");
            return "staged";
        }
        return Deny(who, pr, $"{pr.Verdict} needs an admin's approval");
    }

    public string RecordRefusal(Caller who, Proposal pr, string why) => Deny(who, pr, why);

    string Deny(Caller who, Proposal pr, string why) { Log("denied", who.Id, $"{pr.Id}: {why}"); return "denied: " + why; }

    public void Rollback(int version, Caller who)
    {
        versions.Add(versions[version].ToList());
        Log("rollback", who.Id, $"to version {version}");
    }

    public static string Fingerprint(IEnumerable<Policy> ps) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(string.Join("\n", ps.OrderBy(p => p.Id, StringComparer.Ordinal).Select(p => p.Id + "|" + p.State + "|" + p.Shape())))));

    void Log(string action, string who, string detail)
    {
        var prev = audit.Count == 0 ? "" : audit[^1].Hash;
        var entry = JsonSerializer.Serialize(new { action, who, detail, version = Version });
        audit.Add((entry, Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(prev + entry)))));
    }

    public static bool AuditIntact(IReadOnlyList<(string Entry, string Hash)> log)
    {
        var prev = "";
        foreach (var (e, h) in log)
        {
            if (Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(prev + e))) != h) return false;
            prev = h;
        }
        return true;
    }
}
