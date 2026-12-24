namespace AccessPilot;

/// <summary>
/// The optimization agent acts through its own identity, and that identity's sign-in goes through
/// the same Conditional Access engine as everyone else's: if its sign-in is risky and policy blocks
/// it, it cannot change anything.
/// </summary>
public static class AgentRunner
{
    public static readonly PolicyStore.Caller Identity = new("agent-ca-optimizer", true,
        new HashSet<string> { "Policy.Read", "Policy.StageReportOnly", "Policy.ApplyNoImpact" });

    public static string Act(PolicyStore store, Tenant t, Proposal pr, SignIn agentSignIn)
    {
        var d = new Engine(store.Current, t.Users).Evaluate(agentSignIn);
        if (d.Blocked) return store.RecordRefusal(Identity, pr, "agent sign-in blocked by policy");
        return store.Apply(Identity, pr, t);
    }

    public static SignIn SignIn(Risk risk) => new(Identity.Id, true, "graph-api", "US", true, ClientApp.Browser, risk, Tenant.Now);
}
