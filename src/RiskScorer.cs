namespace AccessPilot;

public sealed record RiskResult(Risk Level, int Points, IReadOnlyList<string> Reasons);

/// <summary>
/// Scores each sign-in from what is unusual for that person, in time order, the way sign-in risk
/// is computed before Conditional Access runs: impossible travel since their last sign-in, a
/// country or device they have never used, and legacy authentication. It learns each person's
/// usual countries and devices as it goes.
/// </summary>
public sealed class RiskScorer
{
    public static readonly Dictionary<string, (double Lat, double Lon)> Places = new()
    {
        ["US"] = (39.8, -98.6), ["CA"] = (56.1, -106.3), ["GB"] = (54.0, -2.0), ["DE"] = (51.2, 10.4), ["IN"] = (21.0, 78.0),
        ["BR"] = (-14.2, -51.9), ["NG"] = (9.1, 8.7), ["RU"] = (61.5, 105.3), ["VN"] = (14.1, 108.3), ["MX"] = (23.6, -102.5),
    };
    public const double MaxKmPerHour = 900;          // faster than a commercial flight is impossible travel

    public int ImpossibleTravelPoints { get; init; } = 3;
    public int NewCountryPoints { get; init; } = 1;
    public int NewDevicePoints { get; init; } = 1;
    public int LegacyPoints { get; init; } = 1;
    public int HighAt { get; init; } = 4;
    public int MediumAt { get; init; } = 3;
    public int LowAt { get; init; } = 2;

    sealed class History { public string? Country; public DateTime Time; public HashSet<string> Countries = new(); public HashSet<string> Devices = new(); }
    readonly Dictionary<string, History> people = new();

    public static double Km(string a, string b)
    {
        if (a == b) return 0;
        var (la1, lo1) = Places[a]; var (la2, lo2) = Places[b];
        double r = Math.PI / 180, dLat = (la2 - la1) * r, dLon = (lo2 - lo1) * r;
        double h = Math.Sin(dLat / 2) * Math.Sin(dLat / 2) + Math.Cos(la1 * r) * Math.Cos(la2 * r) * Math.Sin(dLon / 2) * Math.Sin(dLon / 2);
        return 6371 * 2 * Math.Asin(Math.Sqrt(h));
    }

    /// <summary>Scores and then learns from the sign-in. Sign-ins must arrive in time order.</summary>
    public RiskResult Score(SignIn s)
    {
        if (!people.TryGetValue(s.Principal, out var h)) people[s.Principal] = h = new History();
        int points = 0;
        var why = new List<string>();
        bool known = h.Country is not null;
        if (known)
        {
            double hours = Math.Max((s.Time - h.Time).TotalHours, 1.0 / 60);
            if (Km(h.Country!, s.Country) / hours > MaxKmPerHour) { points += ImpossibleTravelPoints; why.Add($"impossible travel {h.Country}->{s.Country}"); }
            if (!h.Countries.Contains(s.Country)) { points += NewCountryPoints; why.Add($"new country {s.Country}"); }
            if (s.Device != "" && !h.Devices.Contains(s.Device)) { points += NewDevicePoints; why.Add("new device"); }
        }
        if (s.Client == ClientApp.LegacyAuth) { points += LegacyPoints; why.Add("legacy authentication"); }
        var level = points >= HighAt ? Risk.High : points >= MediumAt ? Risk.Medium : points >= LowAt ? Risk.Low : Risk.None;
        // Learn only from sign-ins that were not high risk, so an attacker cannot teach the model their country.
        if (level != Risk.High)
        {
            h.Country = s.Country; h.Time = s.Time; h.Countries.Add(s.Country);
            if (s.Device != "") h.Devices.Add(s.Device);
        }
        return new(level, points, why);
    }
}

/// <summary>Test stream for the scorer: normal use, honest travelers, and planted account takeovers.</summary>
public static class RiskData
{
    public sealed record Labeled(SignIn SignIn, string Kind);   // normal, traveler, takeover, nearby-takeover, quiet-takeover

    public static List<Labeled> Generate(int users, int seed)
    {
        var r = new Random(seed);
        var start = Tenant.Now.AddDays(-30);
        var list = new List<Labeled>();
        string[] abroad = { "CA", "GB", "DE", "IN", "MX" }, attack = { "NG", "RU", "VN", "BR" };
        for (int i = 0; i < users; i++)
        {
            string id = $"u{i:D5}", home = r.NextDouble() < 0.9 ? "US" : abroad[r.Next(abroad.Length)];
            var devices = Enumerable.Range(0, 1 + r.Next(2)).Select(k => $"{id}-d{k}").ToList();
            int n = 20 + r.Next(40);
            var times = Enumerable.Range(0, n).Select(_ => start.AddMinutes(r.Next(30 * 24 * 60))).OrderBy(t => t).ToList();
            bool travels = r.NextDouble() < 0.04;
            DateTime tripStart = start.AddDays(12 + r.Next(10));
            string dest = abroad.Concat(new[] { "US" }).Where(c => c != home).ElementAt(r.Next(abroad.Length));
            foreach (var t in times)
            {
                // A traveler arrives no sooner than a flight allows and stays a few days, on their own laptop.
                bool away = travels && t >= tripStart.AddHours(RiskScorer.Km(home, dest) / 800 + 3) && t < tripStart.AddDays(4);
                if (travels && t >= tripStart && !away && t < tripStart.AddDays(4)) continue;   // in the air
                list.Add(new(new SignIn(id, false, $"app{r.Next(120):D3}", away ? dest : home, true,
                    r.NextDouble() < 0.02 ? ClientApp.LegacyAuth : ClientApp.Browser, Risk.None, t, devices[r.Next(devices.Count)]), away ? "traveler" : "normal"));
            }
        }
        // Takeovers: an attacker signs in to a real account hours after its owner, from far away, on a new device.
        var byUser = list.GroupBy(x => x.SignIn.Principal).ToList();
        foreach (var g in byUser.OrderBy(_ => r.Next()).Take(users / 20))
        {
            var after = g.ElementAt(5 + r.Next(10)).SignIn;
            var t = after.Time.AddHours(0.5 + r.NextDouble() * 5);
            int burst = 1 + r.Next(4);
            for (int k = 0; k < burst; k++)
                list.Add(new(new SignIn(after.Principal, false, $"app{r.Next(120):D3}", attack[r.Next(attack.Length)], false,
                    r.NextDouble() < 0.3 ? ClientApp.LegacyAuth : ClientApp.Browser, Risk.None, t.AddMinutes(k * 7), $"x-{r.Next()}"), "takeover"));
        }
        // Nearby takeovers: from a neighboring country, after enough time to have flown, on a new device.
        // Travel is possible, so only "new country" and "new device" fire.
        foreach (var g in byUser.OrderBy(_ => r.Next()).Take(users / 50))
        {
            var after = g.ElementAt(5 + r.Next(10)).SignIn;
            string near = after.Country == "US" ? (r.Next(2) == 0 ? "CA" : "MX") : "US";
            list.Add(new(after with { Time = after.Time.AddHours(12), Country = near, Device = $"n-{r.Next()}", DeviceCompliant = false }, "nearby-takeover"));
        }
        // Quiet takeovers: same country, new device, no other signal. Expected to be hard to catch.
        foreach (var g in byUser.OrderBy(_ => r.Next()).Take(users / 100))
        {
            var after = g.ElementAt(5 + r.Next(10)).SignIn;
            list.Add(new(after with { Time = after.Time.AddHours(2), Device = $"q-{r.Next()}" }, "quiet-takeover"));
        }
        return list.OrderBy(x => x.SignIn.Time).ToList();
    }
}
