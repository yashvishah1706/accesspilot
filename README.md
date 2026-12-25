# AccessPilot

A Conditional Access style policy engine and an AI optimization agent that finds gaps in an organization's sign-in policies and applies fixes safely, written in C# (.NET 8, ASP.NET Core).

- **Engine** (`src/Engine.cs`): on every sign-in decides block, require MFA, or require a compliant device, from users and groups, apps, client type (including legacy authentication), country, sign-in risk, and whether the caller is a person or an AI agent identity. Block wins, other grants add up, exclusions beat inclusions, report-only policies are recorded but not enforced.
- **Optimization agent** (`src/Analyzer.cs`, `src/Optimizer.cs`): finds 9 kinds of gap by asking the engine what would happen to probe sign-ins (never by reading policy names, so a misleading name or text aimed at an AI changes nothing): legacy authentication not blocked, sensitive apps without MFA, admins without MFA, high risk not enforced, emergency (break-glass) accounts not excluded from a block, broad exclusions, duplicate policies, stale report-only policies, AI agent identities with no policy. For each it writes a concrete change and replays the last 30 days of sign-ins to measure who it would newly block or prompt.
- **Safe apply** (`PolicyStore`): changes that alter no decision apply automatically; anything that changes decisions is staged in report-only by the agent and enabled only with an admin's signed approval; anything that would lock out an emergency account goes to a person. Each proposal applies only its own change, impact is checked again at apply time, every version can be rolled back exactly, and a hash-chained audit log records every action and refusal.
- **Securing the agent itself** (`AgentRunner`): the agent acts through its own identity with least-privilege scopes, and its own sign-in goes through the same engine, so a risky agent sign-in is blocked from changing anything.
- **Sign-in risk** (`src/RiskScorer.cs`): scores every sign-in, in time order, from what is unusual for that person: impossible travel since their last sign-in (faster than 900 km/h), a country or device they have never used, and legacy authentication. It learns each person's countries and devices, but never from a high-risk sign-in, so an attacker cannot teach it their location. The score feeds the policies (block at high, MFA at low and above).
- **Language model layer** (`src/Advisor.cs`): asks a model (Claude through the Anthropic API, or any `ILanguageModel`) to explain a finding in plain English and suggest a policy change. Policy names go in as marked data, and nothing the model says is trusted: a suggestion must be valid, must remove the finding, must not loosen any sign-in decision for anyone but an emergency account (checked on the real sign-ins and on probes), and no new or edited block policy may cover an emergency account. Explanations with numbers that were not in the facts are replaced with a plain template. Accepted suggestions become normal proposals, so they are still staged in report-only and need an admin to enable.
- **HTTP API** (`src/Program.cs`): evaluate, findings, proposals, apply (agent or approved admin), audit.

## Results (generated test tenant, one machine)
Tenant: 5,000 users (182 admins, 2 emergency accounts), 120 apps, 30 AI agent identities, 1,000,000 sign-ins over 30 days.
- Engine: about 1.04 million decisions per second on one core; 0.47 µs median, 1.92 µs p99 per decision.
- Analysis: 11 of 11 planted gaps found (9 kinds), 0 false alarms; 0 findings on the clean version of the tenant; 0.2 s.
- Agent alone: 3 zero-impact fixes applied, 7 staged in report-only, 1 sent to a person; live sign-in decisions it changed on its own: 0.
- After an admin approved the staged fixes: high-risk sign-ins blocked rose from 505 to 4,937 of 4,937; legacy-authentication sign-ins blocked from 2,841 to 28,607 of 28,607; 33,521 sign-ins now prompted for MFA; 0 emergency-account sign-ins blocked; the only finding left is the one meant for a person (a broad exclusion); audit log intact.
- Sign-in risk (thresholds chosen on one generated month, results from a different one; 5,000 people, 197,000 sign-ins): 598 of 598 takeover sign-ins (from far away, hours after the owner) scored high and all were blocked; 100 of 100 "nearby" takeovers (a neighboring country, enough time to have flown, new device) were blocked or asked for MFA; 0 of 855 real travelers' sign-ins blocked or asked for extra MFA; 20 of 195,906 normal sign-ins asked for extra MFA, 0 blocked. Missed: 38 of 50 "quiet" takeovers from the owner's own country on a new device got no check (only one weak signal). About 2.2 million scores per second.
- Language model checks: for each of the 11 findings, one safe suggestion and three unsafe ones (loosening protection, locking out emergency accounts, not fixing the gap) from a test model: 11 of 11 safe accepted, 33 of 33 unsafe rejected. A live Claude call was not run here (no API key in this environment).
- Tests: 27 (`dotnet run --project tests`), including the HTTP API, risk scoring and the model checks; 22 of 22 planted bugs caught (`python3 tests/mutants.py`). The tests found real bugs while building: applying several proposals made from one snapshot undid each other (fixed by applying only each proposal's own change), and emergency-account checks counted lockouts that already existed instead of new ones.

## Limits
Generated tenant and sign-ins, not Microsoft Entra or real customer data. Gap finding is rule-based; the language model only explains and suggests, and its suggestions were tested with a scripted test model, not live Claude. Risk uses country-level locations and device ids, not IP reputation, leaked-credential feeds or a trained model, and the attacks in the test data were designed by the same person who wrote the scorer. No device platforms, named locations beyond country, session controls or authentication strengths. Policies are held in memory. Rules and test tenant were written by the same person, so the 11 of 11 result shows the rules work as designed, not real-world coverage.

## Run
```
dotnet run --project tests            # 27 tests
dotnet run -c Release --project tests -- eval2  # risk and model checks, writes tests/risk-results.json
dotnet run -c Release --project tests -- eval   # writes tests/results.json
dotnet run --project src              # API on http://localhost:5000
export ANTHROPIC_API_KEY=...          # your own key, kept in your terminal only
dotnet run -c Release --project tests -- advise   # asks real Claude about each finding; every suggestion is still checked
```
