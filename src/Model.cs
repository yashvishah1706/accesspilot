namespace AccessPilot;

public enum ClientApp { Browser, MobileApp, LegacyAuth }
public enum Risk { None, Low, Medium, High }
public enum PolicyState { Enabled, ReportOnly, Disabled }
public enum Grant { Block, RequireMfa, RequireCompliantDevice }

public sealed record User(string Id, string Department, bool IsAdmin, bool IsBreakGlass, IReadOnlySet<string> Groups);
public sealed record App(string Id, bool Sensitive);

/// <summary>One sign-in attempt. Principal is a user id, or an agent id when IsAgent is set.</summary>
public sealed record SignIn(string Principal, bool IsAgent, string AppId, string Country, bool DeviceCompliant,
                            ClientApp Client, Risk Risk, DateTime Time, string Device = "");

/// <summary>
/// A Conditional Access style policy: every condition must match, then its grant applies.
/// Empty include sets mean "all"; exclusions always win over inclusions.
/// </summary>
public sealed record Policy
{
    public required string Id { get; init; }
    public required string Name { get; init; }
    public PolicyState State { get; init; } = PolicyState.Enabled;
    public IReadOnlySet<string> IncludeUsers { get; init; } = new HashSet<string>();   // user ids or "group:x"; empty = all users
    public IReadOnlySet<string> ExcludeUsers { get; init; } = new HashSet<string>();
    public IReadOnlySet<string> IncludeApps { get; init; } = new HashSet<string>();    // empty = all apps
    public IReadOnlySet<string> ExcludeApps { get; init; } = new HashSet<string>();
    public IReadOnlySet<ClientApp> ClientApps { get; init; } = new HashSet<ClientApp>(); // empty = any
    public IReadOnlySet<string> ExcludeCountries { get; init; } = new HashSet<string>();
    public Risk MinRisk { get; init; } = Risk.None;
    public bool AppliesToAgents { get; init; }
    public bool AppliesToUsers { get; init; } = true;
    public required Grant Grant { get; init; }
    public DateTime Created { get; init; } = DateTime.UnixEpoch;

    /// <summary>Same conditions and grant, ignoring id, name and state.</summary>
    public string Shape() => string.Join("|", Grant, MinRisk, AppliesToAgents, AppliesToUsers,
        Key(IncludeUsers), Key(ExcludeUsers), Key(IncludeApps), Key(ExcludeApps),
        Key(ClientApps.Select(c => c.ToString())), Key(ExcludeCountries));
    static string Key(IEnumerable<string> s) => string.Join(",", s.OrderBy(x => x, StringComparer.Ordinal));
}

public sealed record Decision(bool Blocked, bool MfaRequired, bool CompliantDeviceRequired,
                              IReadOnlyList<string> Applied, IReadOnlyList<string> ReportOnlyHits)
{
    public bool Allowed(bool mfaDone) => !Blocked && (!MfaRequired || mfaDone);
}
