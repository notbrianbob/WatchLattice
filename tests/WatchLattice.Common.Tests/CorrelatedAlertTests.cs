using System.Text.Json;
using Microsoft.Extensions.Options;
using WatchLattice.Common.Alerts;
using Xunit;

namespace WatchLattice.Common.Tests;

/// <summary>
/// One Defender platform update raised, in the 2026-12-14 export, two service
/// alerts and four task alerts plus a verification alert for each. Correlated
/// alerts share one row; every raw observation stays reachable.
/// </summary>
public sealed class CorrelatedAlertTests
{
    private const string Key = @"update:C:\PROGRAMDATA\MICROSOFT\WINDOWS DEFENDER\PLATFORM|4.18.26100.4-0|4.18.26110.10-0";
    private static readonly DateTimeOffset At = new(2026, 12, 14, 21, 10, 8, TimeSpan.Zero);

    private static ProtectionAlert Alert(int minute, string code, AlertSeverity severity, string resource, string? correlation = Key) =>
        new(Guid.NewGuid(), At.AddMinutes(minute), "Persistence", code, severity, code, "message for " + resource, resource, Correlation: correlation);

    private static ProtectionAlert[] TheUpdate() => new[]
    {
        Alert(0, "ENTRY_CHANGED", AlertSeverity.Info, "Services/WinDefend"),
        Alert(0, "VERIFY_PASSED", AlertSeverity.Info, "Services/WinDefend"),
        Alert(10, "ENTRY_CHANGED", AlertSeverity.Info, @"ScheduledTasks/S-1-5-18/\Microsoft\Windows\Windows Defender\Windows Defender Verification"),
        Alert(10, "VERIFY_PASSED", AlertSeverity.Info, @"ScheduledTasks/S-1-5-18/\Microsoft\Windows\Windows Defender\Windows Defender Verification"),
    };

    [Fact]
    public void AnUpdatesAlerts_ShareOneRow_WithEveryOccurrence()
    {
        var rows = AlertGrouping.Build(TheUpdate(), AlertReviewSet.Empty);

        var row = Assert.Single(rows);
        Assert.Equal(4, row.Count);
        Assert.Equal(Key, row.Correlation);
        Assert.Equal(At, row.FirstSeen);
        Assert.Equal(At.AddMinutes(10), row.LastSeen);
    }

    [Fact]
    public void AFailingCheck_IsNeverHiddenByPassingOnes()
    {
        var alerts = TheUpdate().Append(Alert(5, "VERIFY_SUSPICIOUS", AlertSeverity.Critical, "Services/MDCoreSvc")).ToArray();

        var row = Assert.Single(AlertGrouping.Build(alerts, AlertReviewSet.Empty));

        Assert.Equal(AlertSeverity.Critical, row.Severity);
        Assert.Equal("VERIFY_SUSPICIOUS", row.Latest.Code);
    }

    [Fact]
    public void DifferentUpdates_AndUncorrelatedAlerts_StaySeparate()
    {
        var other = Alert(20, "ENTRY_CHANGED", AlertSeverity.Info, "Services/WinDefend", Key.Replace("4.18.26110.10-0", "4.18.26120.1-0", StringComparison.Ordinal));
        var plain = Alert(30, "ENTRY_CHANGED", AlertSeverity.Warning, "Services/WinDefend", correlation: null);

        Assert.Equal(3, AlertGrouping.Build(TheUpdate().Append(other).Append(plain), AlertReviewSet.Empty).Count);
        Assert.Equal(6, AlertGrouping.Build(TheUpdate().Append(other).Append(plain), AlertReviewSet.Empty, group: false).Count);
    }

    [Fact]
    public void Csv_HasTheCorrelation_RelatedIds_AndEvidenceColumns_Untruncated()
    {
        var alerts = TheUpdate();
        var before = "{\"Actions\":[{\"Execute\":\"" + new string('a', 5_000) + "\"}]}";
        var evidence = new Evidence(alert => alert.Code == "VERIFY_PASSED"
            ? new Dictionary<string, string> { ["VerificationOutcome"] = "ChecksPassed", ["Before"] = before, ["Component"] = "Microsoft Defender platform" }
            : null);
        var rows = AlertGrouping.Build(alerts, AlertReviewSet.Empty, group: false);

        using var text = new StringWriter();
        AlertExport.Write(text, rows, AlertExportFormat.Csv, grouped: false, At, evidence);
        var lines = text.ToString().Split("\r\n", StringSplitOptions.RemoveEmptyEntries);

        Assert.Equal(string.Join(',', AlertExport.CsvColumns), lines[0]);
        Assert.Contains("Correlation", AlertExport.CsvColumns);
        Assert.All(AlertExport.EvidenceColumns, c => Assert.Contains(c, AlertExport.CsvColumns));
        Assert.Equal(5, lines.Length);
        Assert.Contains(lines, l => l.Contains(new string('a', 5_000), StringComparison.Ordinal) && l.Contains("ChecksPassed", StringComparison.Ordinal));
        Assert.All(lines.Skip(1), l => Assert.Contains(Key, l, StringComparison.Ordinal));
    }

    [Fact]
    public void GroupedCsv_ListsTheRelatedAlertIds()
    {
        var alerts = TheUpdate();
        using var text = new StringWriter();
        AlertExport.Write(text, AlertGrouping.Build(alerts, AlertReviewSet.Empty), AlertExportFormat.Csv, grouped: true, At);
        var row = text.ToString().Split("\r\n")[1];

        var latest = AlertGrouping.Build(alerts, AlertReviewSet.Empty)[0].Latest;
        Assert.All(alerts.Where(a => a.Id != latest.Id), a => Assert.Contains(a.Id.ToString(), row, StringComparison.Ordinal));
    }

    [Fact]
    public void Json_CarriesEvidencePerOccurrence()
    {
        var evidence = new Evidence(alert => new Dictionary<string, string> { ["Checks"] = "check for " + alert.Id });
        using var text = new StringWriter();
        AlertExport.Write(text, AlertGrouping.Build(TheUpdate(), AlertReviewSet.Empty), AlertExportFormat.Json, grouped: true, At, evidence);

        using var document = JsonDocument.Parse(text.ToString());
        var row = Assert.Single(document.RootElement.GetProperty("rows").EnumerateArray());
        Assert.Equal(Key, row.GetProperty("correlation").GetString());
        var occurrences = row.GetProperty("occurrences").EnumerateArray().ToArray();
        Assert.Equal(4, occurrences.Length);
        Assert.All(occurrences, o => Assert.Equal("check for " + o.GetProperty("id").GetString(),
            o.GetProperty("evidence").GetProperty("Checks").GetString()));
        Assert.All(occurrences, o => Assert.False(string.IsNullOrEmpty(o.GetProperty("resource").GetString())));
    }

    [Fact]
    public void AFailingEvidenceSource_DoesNotStopTheExport()
    {
        var evidence = new Evidence(_ => throw new IOException("locked"));
        using var text = new StringWriter();
        AlertExport.Write(text, AlertGrouping.Build(TheUpdate(), AlertReviewSet.Empty), AlertExportFormat.Csv, grouped: true, At, evidence);
        Assert.Contains("Evidence could not be read: locked", text.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void TheHub_KeepsCorrelation_AndDoesNotMergeDifferentEvents()
    {
        var hub = new AlertHub(Options.Create(new AlertDeliveryOptions()), Array.Empty<IAlertSink>());
        hub.Publish("Persistence", "ENTRY_CHANGED", AlertSeverity.Info, "t", "m", "Services/WinDefend", Key);
        hub.Publish("Persistence", "ENTRY_CHANGED", AlertSeverity.Info, "t", "m", "Services/WinDefend", Key + "x");

        var alerts = hub.Snapshot().Alerts;
        Assert.Equal(2, alerts.Count);
        Assert.Contains(alerts, a => a.Correlation == Key);
    }

    [Fact]
    public void HistoryLimit_DefaultsTo500() => Assert.Equal(500, new AlertDeliveryOptions().HistoryLimit);

    private sealed class Evidence(Func<ProtectionAlert, IReadOnlyDictionary<string, string>?> source) : IAlertEvidenceSource
    {
        public IReadOnlyDictionary<string, string>? For(ProtectionAlert alert) => source(alert);
    }
}
