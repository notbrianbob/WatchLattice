using System.Text;
using System.Text.Json;
using WatchLattice.Common.Alerts;
using Xunit;

namespace WatchLattice.Common.Tests;

public sealed class AlertArchiveTests : IDisposable
{
    private static readonly DateTimeOffset Day = new(2026, 12, 14, 21, 10, 8, TimeSpan.Zero);
    private readonly string _folder = Directory.CreateTempSubdirectory("watchlattice-archive-").FullName;

    public void Dispose() => Directory.Delete(_folder, recursive: true);

    private static ProtectionAlert Alert(DateTimeOffset at, string code = "ENTRY_CHANGED", AlertSeverity severity = AlertSeverity.Warning,
        string? resource = @"ScheduledTasks/S-1-5-18/\Microsoft\Windows\Windows Defender\Windows Defender Verification", string? correlation = null,
        string message = "details") =>
        new(Guid.NewGuid(), at, "Persistence", code, severity, "Autostart entry changed", message, resource, Correlation: correlation);

    [Fact]
    public void AppendedAlerts_ReadBackInOrder_AcrossDays_WithEveryField()
    {
        var first = Alert(Day.AddDays(-1), correlation: "update:X|1|2");
        var second = Alert(Day, severity: AlertSeverity.Critical);
        AlertArchive.Append(_folder, new[] { second, first });

        var read = AlertArchive.Read(_folder, null, null, out var skipped);

        Assert.Equal(0, skipped);
        Assert.Equal(new[] { first, second }, read);
        Assert.Equal(2, Directory.GetFiles(_folder, "alerts-*.jsonl").Length);
        Assert.True(File.Exists(Path.Join(_folder, "alerts-2026-12-14.jsonl")));
    }

    [Fact]
    public void Read_FiltersByTime_AndDropsDuplicates()
    {
        var old = Alert(Day.AddDays(-10));
        var recent = Alert(Day);
        AlertArchive.Append(_folder, new[] { old, recent });
        AlertArchive.Append(_folder, new[] { recent });

        Assert.Equal(new[] { recent }, AlertArchive.Read(_folder, Day.AddDays(-1), null, out _));
        Assert.Equal(new[] { old }, AlertArchive.Read(_folder, null, Day.AddDays(-5), out _));
        Assert.Equal(2, AlertArchive.Read(_folder, null, null, out _).Count);
    }

    [Fact]
    public void DamagedOrHostileLines_AreSkippedAndCounted_NeverTrusted()
    {
        var good = Alert(Day);
        AlertArchive.Append(_folder, new[] { good });
        var tooLong = AlertArchive.Line(Alert(Day, message: "x")).Replace("\"x\"", "\"" + new string('y', AlertArchive.MaxLineChars) + "\"",
            StringComparison.Ordinal);
        File.AppendAllText(Path.Join(_folder, "alerts-2026-12-14.jsonl"), string.Join("\n",
            "not json",
            "{\"id\":\"00000000-0000-0000-0000-000000000000\",\"module\":\"m\",\"code\":\"c\",\"title\":\"t\",\"message\":\"m\"}",
            "{\"id\":\"" + Guid.NewGuid() + "\",\"module\":\"m\"}",
            "{\"id\":\"" + Guid.NewGuid() + "\",\"module\":\"m\",\"code\":\"c\",\"title\":\"t\",\"message\":\"m\",\"severity\":99}",
            tooLong,
            "\"\\ud800\"",
            "") + "\n");
        File.WriteAllText(Path.Join(_folder, "alerts-not-a-date.jsonl"), AlertArchive.Line(Alert(Day)) + "\n");

        var read = AlertArchive.Read(_folder, null, null, out var skipped);

        Assert.Equal(new[] { good }, read);
        Assert.Equal(6, skipped);
    }

    [Fact]
    public void Prune_RemovesDaysPastRetention_ThenOldestOverTheCap_ButKeepsToday()
    {
        for (var d = 0; d < 10; d++) AlertArchive.Append(_folder, new[] { Alert(Day.AddDays(-d)) });

        Assert.Equal(5, AlertArchive.Prune(_folder, new AlertArchiveOptions { RetentionDays = 5 }, Day));
        Assert.Equal(5, Directory.GetFiles(_folder).Length);
        Assert.False(File.Exists(AlertArchive.FileFor(_folder, Day.AddDays(-5))));
        Assert.True(File.Exists(AlertArchive.FileFor(_folder, Day.AddDays(-4))));

        var big = new string('z', 1_000);
        File.AppendAllText(AlertArchive.FileFor(_folder, Day), string.Concat(Enumerable.Repeat(big + "\n", 1_100)));
        AlertArchive.Prune(_folder, new AlertArchiveOptions { RetentionDays = 5, MaxTotalMegabytes = 1 }, Day);
        Assert.Equal(new[] { AlertArchive.FileFor(_folder, Day) }, Directory.GetFiles(_folder));
    }

    [Fact]
    public void Prune_OfAMissingFolder_DoesNothing() =>
        Assert.Equal(0, AlertArchive.Prune(Path.Join(_folder, "missing"), new AlertArchiveOptions(), Day));

    [Fact]
    public void FolderFor_IsNextToTheFeed() =>
        Assert.Equal(Path.Join(_folder, AlertArchive.FolderName), AlertArchive.FolderFor(Path.Join(_folder, "alerts.json")));

    [Fact]
    public void Service_FlushesQueuedAlerts_AndKeepsThemWhenTheFolderIsUnwritable()
    {
        var service = new AlertArchiveService(Microsoft.Extensions.Options.Options.Create(new AlertArchiveOptions()),
            Microsoft.Extensions.Options.Options.Create(new AlertDeliveryOptions { FeedPath = Path.Join(_folder, "alerts.json") }),
            Microsoft.Extensions.Logging.Abstractions.NullLogger<AlertArchiveService>.Instance);
        var pending = new List<ProtectionAlert> { Alert(Day) };
        var lastPrune = DateTimeOffset.MinValue;

        var blocked = Path.Join(_folder, "file-not-folder");
        File.WriteAllText(blocked, "");
        service.Flush(blocked, pending, ref lastPrune);
        Assert.Single(pending);

        var archive = Path.Join(_folder, AlertArchive.FolderName);
        service.Flush(archive, pending, ref lastPrune);
        Assert.Empty(pending);
        Assert.Single(AlertArchive.Read(archive, null, null, out _));
    }

    [Fact]
    public void Query_MatchesEveryFilter()
    {
        var verified = Guid.NewGuid();
        var alerts = new[]
        {
            Alert(Day, correlation: "update:C:\\PROGRAMDATA|1|2") with { Id = verified },
            Alert(Day.AddMinutes(10), code: "VERIFY_SUSPICIOUS", severity: AlertSeverity.Critical, message: $"Verifies alert {verified}."),
            Alert(Day.AddDays(-3), resource: "hosts", message: "tailscale"),
        };

        Assert.Equal(2, new AlertQuery { Since = Day }.Apply(alerts).Count);
        Assert.Single(new AlertQuery { Code = "verify_suspicious" }.Apply(alerts));
        Assert.Single(new AlertQuery { MinimumSeverity = AlertSeverity.Critical }.Apply(alerts));
        Assert.Single(new AlertQuery { Resource = "HOSTS" }.Apply(alerts));
        Assert.Single(new AlertQuery { Correlation = "update:" }.Apply(alerts));
        Assert.Single(new AlertQuery { Text = "Tailscale" }.Apply(alerts));
        Assert.Equal(2, new AlertQuery { AlertId = verified }.Apply(alerts).Count);
        Assert.Empty(new AlertQuery { Module = "Decoy" }.Apply(alerts));
        Assert.Equal(3, new AlertQuery().Apply(alerts.Concat(alerts)).Count);
        Assert.True(new AlertQuery().IsEmpty);
    }

    [Fact]
    public void ArchiveLine_IsTheSameJsonTheParserReads()
    {
        var alert = Alert(Day, correlation: "c");
        var line = AlertArchive.Line(alert);
        Assert.DoesNotContain('\n', line);
        Assert.Equal(alert, AlertArchive.Parse(line));
        using var document = JsonDocument.Parse(Encoding.UTF8.GetBytes(line));
        Assert.Equal("c", document.RootElement.GetProperty("correlation").GetString());
    }
}
