using System.Text.Json.Serialization;
using AccessPilot;

// HTTP API over a generated tenant. Admin approvals come from a separate key the agent never holds.
var builder = WebApplication.CreateBuilder(args);
builder.Services.ConfigureHttpJsonOptions(o => o.SerializerOptions.Converters.Add(new JsonStringEnumConverter()));
var app = builder.Build();
Api.Map(app, Tenant.Generate(int.Parse(Environment.GetEnvironmentVariable("USERS") ?? "5000"),
                             int.Parse(Environment.GetEnvironmentVariable("SIGNINS") ?? "200000"), 7, plantGaps: true),
        System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));
app.Run();

public static class Api
{
    public static PolicyStore Map(WebApplication app, Tenant t, byte[] approvalKey)
    {
        var store = new PolicyStore(t.Policies, approvalKey);
        List<Proposal> proposals = new();
        app.MapPost("/evaluate", (SignIn s) => new Engine(store.Current, t.Users).Evaluate(s));
        app.MapGet("/findings", () => Analyzer.Run(t, store.Current));
        app.MapPost("/proposals", () => proposals = Optimizer.Propose(t, store.Current));
        app.MapPost("/proposals/{id}/apply", (string id, HttpRequest req) =>
        {
            var pr = proposals.FirstOrDefault(p => p.Id == id);
            if (pr is null) return Results.NotFound();
            var result = req.Headers.TryGetValue("X-Approval", out var token)
                ? store.Apply(new PolicyStore.Caller(req.Headers["X-Caller"].ToString(), false, new HashSet<string> { "Policy.Read" }), pr, t, token.ToString())
                : AgentRunner.Act(store, t, pr, AgentRunner.SignIn(Risk.None));
            return result.StartsWith("denied") ? Results.Json(new { result }, statusCode: 403) : Results.Ok(new { result, version = store.Version });
        });
        app.MapGet("/audit", () => new { intact = PolicyStore.AuditIntact(store.Audit), entries = store.Audit.Select(a => a.Entry) });
        return store;
    }
}
