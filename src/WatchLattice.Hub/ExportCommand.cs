using System.Globalization;
using System.Text.Json;
using Microsoft.Extensions.Configuration;
using WatchLattice.Common.Alerts;
using WatchLattice.Persistence.Verification;

namespace WatchLattice.Hub;

/// <summary>
/// <c>--export-alerts &lt;path&gt; [--format csv|json] [--group] [--archive] [filters]</c>
/// writes the alert history from the shared feed to a file, or to standard
/// output when the path is <c>-</c>. With <c>--archive</c>, alerts older than
/// the feed's limit come from the alert archive too. Filters (each optional,
/// all must match): <c>--since</c> and <c>--until</c> (an ISO 8601 time, or
/// a number of days such as <c>7d</c>), <c>--module</c>, <c>--code</c>,
/// <c>--severity info|warning|critical</c> (that level or higher),
/// <c>--resource</c>, <c>--correlation</c>, <c>--text</c> (substrings) and
/// <c>--alert-id</c> (an alert and the VERIFY_* alerts that name it).
/// One row per alert unless <c>--group</c> is given. Each persistence alert
/// carries its full stored evidence (complete definitions, every verification
/// check, file and folder evidence). The Status column is the running
/// account's own acknowledged and dismissed state from the dashboard.
/// Read-only, and needs no administrator rights, but only the account the
/// installer gave the feed to (and SYSTEM) can read it.
/// Exit codes: 0 written, 1 the feed could not be read, 2 bad arguments or the
/// file could not be written.
/// </summary>
internal static class ExportCommand
{
    public const string Switch = "--export-alerts";
    private const string FormatSwitch = "--format";
    private const string GroupSwitch = "--group";
    private const string ArchiveSwitch = "--archive";

    private static readonly string[] FilterSwitches =
        { "--since", "--until", "--module", "--code", "--severity", "--resource", "--correlation", "--text", "--alert-id" };

    public sealed record Request(string? Path, string? Format, bool Group, bool Archive = false,
        IReadOnlyDictionary<string, string>? Filters = null);

    /// <summary>
    /// Finds the export switch and its values, and returns the other arguments
    /// for the host, so a path such as /tmp/a.csv is never read as a setting.
    /// </summary>
    public static Request? Parse(string[] args, out string[] remaining)
    {
        var index = Array.FindIndex(args, a => string.Equals(a, Switch, StringComparison.OrdinalIgnoreCase));
        if (index < 0)
        {
            remaining = args;
            return null;
        }
        var rest = new List<string>();
        var filters = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        string? path = null, format = null;
        bool group = false, archive = false;
        for (var i = 0; i < args.Length; i++)
        {
            if (i == index)
            {
                if (i + 1 < args.Length && !IsSwitch(args[i + 1])) path = args[++i];
            }
            else if (string.Equals(args[i], FormatSwitch, StringComparison.OrdinalIgnoreCase))
            {
                format = i + 1 < args.Length ? args[++i] : "";
            }
            else if (string.Equals(args[i], GroupSwitch, StringComparison.OrdinalIgnoreCase)) group = true;
            else if (string.Equals(args[i], ArchiveSwitch, StringComparison.OrdinalIgnoreCase)) archive = true;
            else if (FilterSwitches.FirstOrDefault(f => string.Equals(f, args[i], StringComparison.OrdinalIgnoreCase)) is { } filter)
            {
                filters[filter] = i + 1 < args.Length ? args[++i] : "";
            }
            else rest.Add(args[i]);
        }
        remaining = rest.ToArray();
        return new Request(path, format, group, archive, filters);
    }

    /// <summary>The filters as a query, or an error message for a value that is not understood.</summary>
    public static AlertQuery? BuildQuery(IReadOnlyDictionary<string, string>? filters, DateTimeOffset now, out string? error)
    {
        error = null;
        var query = new AlertQuery();
        foreach (var (name, raw) in filters ?? new Dictionary<string, string>())
        {
            var value = raw.Trim();
            if (value.Length == 0)
            {
                error = $"{name} needs a value.";
                return null;
            }
            switch (name.ToLowerInvariant())
            {
                case "--since" or "--until":
                    if (ParseTime(value, now) is not { } time)
                    {
                        error = $"{name} must be an ISO 8601 time (2026-12-14T13:00:00-08:00) or a number of days (7d).";
                        return null;
                    }
                    query = name.Equals("--since", StringComparison.OrdinalIgnoreCase) ? query with { Since = time } : query with { Until = time };
                    break;
                case "--severity":
                    if (!Enum.TryParse<AlertSeverity>(value, ignoreCase: true, out var severity) || !Enum.IsDefined(severity))
                    {
                        error = "--severity must be info, warning or critical.";
                        return null;
                    }
                    query = query with { MinimumSeverity = severity };
                    break;
                case "--alert-id":
                    if (!Guid.TryParse(value, out var id))
                    {
                        error = "--alert-id must be an alert ID.";
                        return null;
                    }
                    query = query with { AlertId = id };
                    break;
                case "--module": query = query with { Module = value }; break;
                case "--code": query = query with { Code = value }; break;
                case "--resource": query = query with { Resource = value }; break;
                case "--correlation": query = query with { Correlation = value }; break;
                case "--text": query = query with { Text = value }; break;
            }
        }
        return query;
    }

    private static DateTimeOffset? ParseTime(string value, DateTimeOffset now)
    {
        if (value.EndsWith('d') && int.TryParse(value[..^1], NumberStyles.None, CultureInfo.InvariantCulture, out var days) && days is > 0 and <= 3650)
            return now.AddDays(-days);
        return DateTimeOffset.TryParse(value, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var time) ? time : null;
    }

    public static int Run(Request request, IConfiguration configuration)
    {
        if (string.IsNullOrWhiteSpace(request.Path))
        {
            Console.Error.WriteLine($"Usage: {Switch} <path or -> [{FormatSwitch} csv|json] [{GroupSwitch}] [{ArchiveSwitch}] " +
                "[--since <time|Nd>] [--until <time|Nd>] [--module <id>] [--code <code>] [--severity info|warning|critical] " +
                "[--resource <text>] [--correlation <text>] [--text <text>] [--alert-id <id>]");
            return 2;
        }
        var toConsole = request.Path == "-";
        AlertExportFormat format;
        if (request.Format is not null)
        {
            if (AlertExport.ParseFormat(request.Format) is not { } parsed)
            {
                Console.Error.WriteLine($"{FormatSwitch} must be csv or json.");
                return 2;
            }
            format = parsed;
        }
        else format = toConsole ? AlertExportFormat.Csv : AlertExport.FormatFor(request.Path);
        if (BuildQuery(request.Filters, DateTimeOffset.UtcNow, out var queryError) is not { } query)
        {
            Console.Error.WriteLine(queryError);
            return 2;
        }

        var options = new AlertDeliveryOptions();
        configuration.GetSection("Alerts").Bind(options);
        AlertSnapshot snapshot;
        string feed;
        try
        {
            feed = options.ResolveFeedPath();
            snapshot = AlertSnapshot.Read(feed, includeHeartbeat: false);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException or JsonException
            or ArgumentException or NotSupportedException)
        {
            Console.Error.WriteLine("The alert feed could not be read: " + ex.Message);
            return 1;
        }

        IEnumerable<ProtectionAlert> alerts = snapshot.Alerts;
        if (request.Archive)
        {
            try
            {
                var archived = AlertArchive.Read(AlertArchive.FolderFor(feed), query.Since, query.Until, out var skipped);
                if (skipped > 0) Console.Error.WriteLine($"{skipped} archive line(s) were not valid alerts and were skipped.");
                alerts = archived.Concat(alerts);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                Console.Error.WriteLine("The alert archive could not be read, so only the feed is exported: " + ex.Message);
            }
        }
        var selected = query.Apply(alerts);

        var review = new AlertReviewStore();
        var rows = AlertGrouping.Build(selected, review.Refresh(), request.Group);
        if (review.Problem is not null) Console.Error.WriteLine(review.Problem);
        var findings = new VerificationFindings(VerificationStore.PathForFeed(feed));
        var evidence = VerificationExportEvidence.From(findings);
        if (findings.Problem is not null) Console.Error.WriteLine(findings.Problem);
        try
        {
            if (toConsole)
            {
                AlertExport.Write(Console.Out, rows, format, request.Group, DateTimeOffset.UtcNow, evidence);
                return 0;
            }
            var path = Path.GetFullPath(request.Path);
            AlertExport.WriteFile(path, rows, format, request.Group, DateTimeOffset.UtcNow, evidence);
            Console.WriteLine($"Wrote {rows.Count} row(s) for {selected.Count} alert(s) from {feed}{(request.Archive ? " and its archive" : "")} to {path}.");
            return 0;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            Console.Error.WriteLine("The export could not be written: " + ex.Message);
            return 2;
        }
    }

    private static bool IsSwitch(string arg) => arg.StartsWith("--", StringComparison.Ordinal);
}
