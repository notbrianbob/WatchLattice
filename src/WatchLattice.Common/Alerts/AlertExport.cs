using System.Globalization;
using System.Text;
using System.Text.Json;

namespace WatchLattice.Common.Alerts;

public enum AlertExportFormat { Csv, Json }

/// <summary>
/// Supplies the full evidence behind an alert for exports: for persistence
/// alerts, the complete logged definitions and every verification check, so
/// an export carries more than the alert's 2,048-character message.
/// Values are display text, never something to execute.
/// </summary>
public interface IAlertEvidenceSource
{
    /// <summary>Values keyed by <see cref="AlertExport.EvidenceColumns"/> names, or null when the alert has no stored evidence.</summary>
    IReadOnlyDictionary<string, string>? For(ProtectionAlert alert);
}

/// <summary>
/// Writes alert rows (grouped or one per alert, as <see cref="AlertGrouping"/>
/// built them) to CSV or JSON for spreadsheets, tickets and scripts. Alert text
/// can carry attacker-chosen file names, so CSV cells that a spreadsheet would
/// read as a formula are prefixed with an apostrophe. Times are UTC, ISO 8601.
/// </summary>
public static class AlertExport
{
    public const int CurrentVersion = 1;

    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web) { WriteIndented = true };

    /// <summary>
    /// Evidence columns, filled from an <see cref="IAlertEvidenceSource"/> when one is given.
    /// Before, After and CurrentDefinition are the complete definitions as stored, not the
    /// alert message's excerpts. Spreadsheets may show at most 32,767 characters of a cell,
    /// but the file holds everything.
    /// </summary>
    public static readonly string[] EvidenceColumns =
    {
        "VerificationOutcome", "VerificationSummary", "VerifiedAtUtc", "VerifiedAs", "Component", "Checks", "LoggedChanges",
        "ChangesSinceAlert", "Before", "After", "Targets", "CurrentDefinition", "VerificationErrors", "VerificationRuns",
    };

    /// <summary>The CSV header. New columns are only ever added at the end, so scripts that read by position keep working.</summary>
    public static readonly string[] CsvColumns = new[]
    {
        "LastSeenUtc", "FirstSeenUtc", "Count", "Severity", "Module", "Code", "Title", "Message", "Resource",
        "Status", "NewCount", "AlertId", "EventId", "AttackTechniques", "Correlation", "RelatedAlertIds",
    }.Concat(EvidenceColumns).ToArray();

    /// <summary>The format a file name asks for: .json is JSON, anything else CSV.</summary>
    public static AlertExportFormat FormatFor(string path) =>
        string.Equals(Path.GetExtension(path), ".json", StringComparison.OrdinalIgnoreCase) ? AlertExportFormat.Json : AlertExportFormat.Csv;

    /// <summary>"csv" or "json", in any case; null for anything else.</summary>
    public static AlertExportFormat? ParseFormat(string? text) => text?.Trim().ToLowerInvariant() switch
    {
        "csv" => AlertExportFormat.Csv,
        "json" => AlertExportFormat.Json,
        _ => null,
    };

    /// <summary>Writes the rows to a file, replacing it. CSV gets a UTF-8 byte order mark so Excel reads it as UTF-8.</summary>
    public static void WriteFile(string path, IReadOnlyList<AlertGroup> rows, AlertExportFormat format, bool grouped, DateTimeOffset exportedAt,
        IAlertEvidenceSource? evidence = null)
    {
        using var stream = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.None);
        using var writer = new StreamWriter(stream, new UTF8Encoding(encoderShouldEmitUTF8Identifier: format == AlertExportFormat.Csv));
        Write(writer, rows, format, grouped, exportedAt, evidence);
    }

    public static void Write(TextWriter writer, IReadOnlyList<AlertGroup> rows, AlertExportFormat format, bool grouped, DateTimeOffset exportedAt,
        IAlertEvidenceSource? evidence = null)
    {
        if (format == AlertExportFormat.Json) WriteJson(writer, rows, grouped, exportedAt, evidence);
        else WriteCsv(writer, rows, evidence);
    }

    /// <summary>The evidence for a row's alert; a source that fails gives no evidence rather than stopping the export.</summary>
    private static IReadOnlyDictionary<string, string>? EvidenceFor(IAlertEvidenceSource? source, ProtectionAlert alert)
    {
        if (source is null) return null;
        try { return source.For(alert); }
        catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException or System.Text.Json.JsonException)
        {
            return new Dictionary<string, string> { ["VerificationErrors"] = "Evidence could not be read: " + ex.Message };
        }
    }

    /// <summary>What a row's Status column says: New, "2 new", Acknowledged or Dismissed.</summary>
    public static string StatusText(AlertGroup row) => row.State switch
    {
        AlertReviewState.New when row.NewCount < row.Count => $"{row.NewCount} new",
        AlertReviewState.New => "New",
        AlertReviewState.Acknowledged => "Acknowledged",
        _ => "Dismissed",
    };

    private static void WriteCsv(TextWriter writer, IReadOnlyList<AlertGroup> rows, IAlertEvidenceSource? source)
    {
        // RFC 4180 line endings, whatever the platform.
        writer.Write(string.Join(',', CsvColumns));
        writer.Write("\r\n");
        foreach (var row in rows)
        {
            var alert = row.Latest;
            var cells = new[]
            {
                Time(row.LastSeen), Time(row.FirstSeen), Number(row.Count), row.Severity.ToString(), alert.Module, alert.Code,
                alert.Title, alert.Message, alert.Resource ?? "", StatusText(row), Number(row.NewCount), alert.Id.ToString(),
                Number(AlertEventIds.For(alert.Module, alert.Code, alert.Severity)),
                AttackMapping.Ids(AttackMapping.For(alert.Module, alert.Code, alert.Resource)),
                alert.Correlation ?? "", Related(row),
            };
            var evidence = EvidenceFor(source, alert);
            cells = cells.Concat(EvidenceColumns.Select(c => evidence is not null && evidence.TryGetValue(c, out var v) ? v : "")).ToArray();
            writer.Write(string.Join(',', cells.Select(CsvCell)));
            writer.Write("\r\n");
        }
    }

    /// <summary>
    /// One CSV cell: quoted when it holds a comma, quote or line break, and
    /// prefixed with an apostrophe when a spreadsheet would otherwise run it as
    /// a formula (it starts with =, +, -, @, a tab or a carriage return, after
    /// any leading spaces).
    /// </summary>
    public static string CsvCell(string value)
    {
        var first = value.TrimStart(' ');
        if (first.Length > 0 && first[0] is '=' or '+' or '-' or '@' or '\t' or '\r' or '\n') value = "'" + value;
        return value.IndexOfAny(new[] { ',', '"', '\r', '\n' }) < 0 ? value : "\"" + value.Replace("\"", "\"\"") + "\"";
    }

    private static void WriteJson(TextWriter writer, IReadOnlyList<AlertGroup> rows, bool grouped, DateTimeOffset exportedAt, IAlertEvidenceSource? source)
    {
        var document = new ExportFile(CurrentVersion, exportedAt.ToUniversalTime(), grouped, rows.Count, rows.Sum(r => r.Count),
            rows.Select(r => new ExportRow(r.LastSeen.ToUniversalTime(), r.FirstSeen.ToUniversalTime(), r.Count, r.Severity.ToString(),
                r.Latest.Module, r.Latest.Code, r.Latest.Title, r.Latest.Message, r.Latest.Resource, StatusText(r), r.NewCount,
                r.Latest.Id, AlertEventIds.For(r.Latest.Module, r.Latest.Code, r.Latest.Severity),
                AttackMapping.For(r.Latest.Module, r.Latest.Code, r.Latest.Resource).Select(t => t.Technique.Id).ToArray(),
                r.Alerts.Select(a => new ExportOccurrence(a.Id, a.At.ToUniversalTime(), a.Severity.ToString(), a.Title, a.Module, a.Code,
                    a.Resource, a.Message, EvidenceFor(source, a))).ToArray(),
                r.Latest.Correlation, EvidenceFor(source, r.Latest)))
            .ToArray());
        writer.Write(JsonSerializer.Serialize(document, JsonOptions));
        writer.Write('\n');
    }

    /// <summary>For a correlated group, the other alerts of the same event, so a row can be traced to every raw observation.</summary>
    private static string Related(AlertGroup row) => row.Correlation is null || row.Count < 2 ? ""
        : string.Join(' ', row.Alerts.Skip(1).Select(a => a.Id.ToString()));

    private static string Time(DateTimeOffset at) => at.UtcDateTime.ToString("o", CultureInfo.InvariantCulture);

    private static string Number(int value) => value.ToString(CultureInfo.InvariantCulture);

    private sealed record ExportFile(int Version, DateTimeOffset ExportedAt, bool Grouped, int RowCount, int AlertCount,
        IReadOnlyList<ExportRow> Rows);

    private sealed record ExportRow(DateTimeOffset LastSeen, DateTimeOffset FirstSeen, int Count, string Severity, string Module,
        string Code, string Title, string Message, string? Resource, string Status, int NewCount, Guid AlertId, int EventId,
        IReadOnlyList<string> AttackTechniques, IReadOnlyList<ExportOccurrence> Occurrences, string? Correlation,
        IReadOnlyDictionary<string, string>? Evidence);

    private sealed record ExportOccurrence(Guid Id, DateTimeOffset At, string Severity, string Title, string Module, string Code,
        string? Resource, string Message, IReadOnlyDictionary<string, string>? Evidence);
}
