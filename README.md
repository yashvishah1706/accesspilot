# AccessPilot

A Conditional Access style policy engine and an AI optimization agent that finds gaps in an organization's sign-in policies and applies fixes safely, written in C# (.NET 8, ASP.NET Core).

- **Engine** (`src/Engine.cs`): on every sign-in decides block, require MFA, or require a compliant device, from users and groups, apps, client type (including legacy authentication), country, sign-in risk, and whether the caller is a person or an AI agent identity. Block wins, other grants add up, exclusions beat inclusions, report-only policies are recorded but not enforced.
- **Optimization agent** (`src/Analyzer.cs`, `src/Optimizer.cs`): finds 9 kinds of gap by asking the engine what would happen to probe sign-ins (never by reading policy names, so a misleading name or text aimed at an AI changes nothing): legacy authentication not blocked, sensitive apps without MFA, admins without MFA, high risk not enforced, emergency (break-glass) accounts not excluded from a block, broad exclusions, duplicate policies, stale report-only policies, AI agent identities with no policy. For each it writes a concrete change and replays the last 30 days of sign-ins to measure who it would newly block or prompt.
- **Safe apply** (`PolicyStore`): changes that alter no decision apply automatically; anything that changes decisions is staged in report-only by the agent and enabled only with an admin's signed approval; anything that would lock out an emergency account goes to a person. Each proposal applies only its own change, impact is checked again at apply time, every version can be rolled back exactly, and a hash-chained audit log records every action and refusal.
- **Securing the agent itself** (`AgentRunner`): the agent acts through its own identity with least-privilege scopes, and its own sign-in goes through the same engine, so a risky agent sign-in is blocked from changing anything.
- **HTTP API** (`src/Program.cs`): evaluate, findings, proposals, apply (agent or approved admin), audit.

## Results (generated test tenant, one machine)
Tenant: 5,000 users (182 admins, 2 emergency accounts), 120 apps, 30 AI agent identities, 1,000,000 sign-ins over 30 days.
- Engine: about 1.04 million decisions per second on one core; 0.47 µs median, 1.92 µs p99 per decision.
- Analysis: 11 of 11 planted gaps found (9 kinds), 0 false alarms; 0 findings on the clean version of the tenant; 0.2 s.
- Agent alone: 3 zero-impact fixes applied, 7 staged in report-only, 1 sent to a person; live sign-in decisions it changed on its own: 0.
- After an admin approved the staged fixes: high-risk sign-ins blocked rose from 505 to 4,937 of 4,937; legacy-authentication sign-ins blocked from 2,841 to 28,607 of 28,607; 33,521 sign-ins now prompted for MFA; 0 emergency-account sign-ins blocked; the only finding left is the one meant for a person (a broad exclusion); audit log intact.
- Tests: 16 (`dotnet run --project tests`), including the HTTP API; 15 of 15 planted bugs caught (`python3 tests/mutants.py`). The tests found real bugs while building: applying several proposals made from one snapshot undid each other (fixed by applying only each proposal's own change), and emergency-account checks counted lockouts that already existed instead of new ones.

## Limits
Generated tenant and sign-ins, not Microsoft Entra or real customer data. The agent's reasoning is rule-based, not a large language model. No device platforms, named locations beyond country, session controls or authentication strengths. Policies are held in memory. Rules and test tenant were written by the same person, so the 11 of 11 result shows the rules work as designed, not real-world coverage.

## Run
```
dotnet run --project tests            # 16 tests
dotnet run -c Release --project tests -- eval   # writes tests/results.json
dotnet run --project src              # API on http://localhost:5000
```
