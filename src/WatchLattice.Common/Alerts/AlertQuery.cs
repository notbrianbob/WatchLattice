namespace WatchLattice.Common.Alerts;

/// <summary>
/// Filters for investigating alert history (the feed and the archive). Every
/// set filter must match. Text filters are plain, case-insensitive substrings;
/// nothing is interpreted as a pattern or a command.
/// </summary>
public sealed record AlertQuery
{
    public DateTimeOffset? Since { get; init; }
    public DateTimeOffset? Until { get; init; }
    public string? Module { get; init; }
    public string? Code { get; init; }
    public AlertSeverity? MinimumSeverity { get; init; }

    /// <summary>A substring of the resource, e.g. a task path or "WinDefend".</summary>
    public string? Resource { get; init; }

    /// <summary>A substring of the correlation key, e.g. a version folder.</summary>
    public string? Correlation { get; init; }

    /// <summary>A substring of the title or message.</summary>
    public string? Text { get; init; }

    /// <summary>One alert by its ID, or every alert a VERIFY_* message says it verifies.</summary>
    public Guid? AlertId { get; init; }

    public bool IsEmpty => this == new AlertQuery();

    public bool Matches(ProtectionAlert alert) =>
        (Since is null || alert.At >= Since) && (Until is null || alert.At <= Until)
        && (Module is null || string.Equals(alert.Module, Module, StringComparison.OrdinalIgnoreCase))
        && (Code is null || string.Equals(alert.Code, Code, StringComparison.OrdinalIgnoreCase))
        && (MinimumSeverity is null || alert.Severity >= MinimumSeverity)
        && Contains(alert.Resource, Resource) && Contains(alert.Correlation, Correlation)
        && (Text is null || Contains(alert.Title, Text) || Contains(alert.Message, Text))
        && (AlertId is null || alert.Id == AlertId || alert.Message.Contains(AlertId.Value.ToString(), StringComparison.OrdinalIgnoreCase));

    /// <summary>The alerts in the feed and the archive that match, oldest first, each once.</summary>
    public IReadOnlyList<ProtectionAlert> Apply(IEnumerable<ProtectionAlert> alerts) =>
        alerts.Where(Matches).DistinctBy(a => a.Id).OrderBy(a => a.At).ToArray();

    private static bool Contains(string? value, string? part) =>
        part is null || (value is not null && value.Contains(part, StringComparison.OrdinalIgnoreCase));
}
