using System.IO.Enumeration;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using WatchLattice.Common;
using WatchLattice.Common.Alerts;
using WatchLattice.Persistence.Verification;

namespace WatchLattice.Persistence;

/// <summary>Read-only inventory, durable baseline, and change-only alerts. Never repairs autostarts.</summary>
public sealed class PersistenceAuditor
{
    private readonly IPersistenceProvider _provider;
    private readonly PersistenceOptions _options;
    private readonly ILogger<PersistenceAuditor> _logger;
    private readonly IAlertPublisher? _alerts;
    private readonly IChangeEvidenceSink? _evidence;
    private readonly SystemPaths _paths;
    private readonly Dictionary<string, string> _problems = new(StringComparer.OrdinalIgnoreCase);
    private readonly IReadOnlyList<ApprovedEntry> _approved;
    private PersistenceBaseline? _baseline;

    public PersistenceAuditor(IPersistenceProvider provider, IOptions<PersistenceOptions> options,
        ILogger<PersistenceAuditor> logger, IAlertPublisher? alerts = null, IChangeEvidenceSink? evidence = null, SystemPaths? paths = null)
    {
        _paths = paths ?? SystemPaths.FromEnvironment();
        _provider = provider;
        _options = options.Value;
        _logger = logger;
        _alerts = alerts;
        _evidence = evidence;
        _approved = ParseApprovals();
    }

    public async Task RunAsync(CancellationToken cancellationToken)
    {
        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                await CheckOnceAsync(cancellationToken);
                await Task.Delay(TimeSpan.FromSeconds(Math.Max(30, _options.CheckIntervalSeconds)), cancellationToken);
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { }
    }

    public async Task CheckOnceAsync(CancellationToken cancellationToken)
    {
        if (!LoadBaseline()) return;
        IReadOnlyList<PersistenceSource> sources;
        try { sources = await _provider.ReadAsync(cancellationToken); }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            Problem("inventory", ex.Message);
            return;
        }
        Recovered("inventory");
        if (sources.Count == 0) Problem("coverage", "No persistence sources are configured or available.");
        else Recovered("coverage");

        var changed = false;
        foreach (var source in sources)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (source.Error is not null)
            {
                Problem(source.Id, source.Error);
                continue;
            }
            if (source.Entries.Any(e => e is null || string.IsNullOrEmpty(e.Id) || e.Command is null)
                || source.Entries.Select(e => e.Id).Distinct(StringComparer.OrdinalIgnoreCase).Count() != source.Entries.Count)
            {
                Problem(source.Id, "Inventory contains invalid or duplicate entries.");
                continue;
            }
            Recovered(source.Id);
            if (!_baseline!.Sources.TryGetValue(source.Id, out var previous))
            {
                Emit("BASELINE_CREATED", AlertSeverity.Info, "Autostart baseline recorded",
                    $"Recorded {source.Entries.Count} existing entries in {source.Id}. This is an inventory, not a safety verdict.", source.Id);
                changed = true;
            }
            else
            {
                foreach (var difference in PersistenceDiff.Compare(previous, source.Entries))
                {
                    changed = true;
                    var resource = source.Id + "/" + difference.Id;
                    if (_options.IgnoredEntries.Any(pattern => FileSystemName.MatchesSimpleExpression(pattern, resource, ignoreCase: true))) continue;
                    if (difference.After is { } current && _approved.Any(a => a.Matches(resource, current)))
                    {
                        _logger.LogInformation("Persistence: {Resource} was {Kind} and matches an approved entry, so it raised no alert.",
                            resource, difference.Kind.ToString().ToLowerInvariant());
                        continue;
                    }
                    // Hand over the complete before/after first; the alert message only carries excerpts.
                    // Every entry alert's evidence is kept (removals too); only added or changed entries are verified.
                    var verified = _evidence?.Stage(resource, new PersistenceObservation(source.Id, difference.Id, difference.Kind,
                            difference.Before, difference.After, DateTimeOffset.UtcNow)) == true
                        && difference.Kind != PersistenceChangeKind.Removed;
                    var correlation = ChangeCorrelation.KeyFor(source.Id, difference.Kind, difference.Before, difference.After, _paths);
                    var (severity, qualifier, note) = Grade(source.Id, difference, verified);
                    var message = $"{Excerpt(resource, 350)}\nPrevious: {Excerpt(difference.Before, 700)}\nCurrent: {Excerpt(difference.After, 700)}"
                        + (note is null ? "" : "\n" + note);
                    // The fingerprint is always the last line, after any text taken from the entry, so the dashboard can approve it.
                    if (difference.After is not null) message = Fit(message, "\n" + BaselineApprovals.FingerprintLine(difference.After));
                    Emit("ENTRY_" + difference.Kind.ToString().ToUpperInvariant(), severity,
                        $"Autostart entry {difference.Kind.ToString().ToLowerInvariant()}" + qualifier, message, resource, correlation);
                }
            }
            _baseline.Sources[source.Id] = source.Entries.ToList();
        }

        if (changed || _problems.ContainsKey("baseline-save"))
        {
            try
            {
                AtomicJsonFile.Write(_options.ResolveBaselinePath(), _baseline);
                Recovered("baseline-save");
            }
            catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException)
            {
                Problem("baseline-save", "Changes are tracked in memory, but cannot survive a restart: " + ex.Message);
            }
        }
    }

    private bool LoadBaseline()
    {
        if (_baseline is not null) return true;
        try
        {
            var loaded = AtomicJsonFile.Read<PersistenceBaseline>(_options.ResolveBaselinePath());
            if (loaded.Version != 1 || loaded.Sources is null || loaded.Sources.Any(s => s.Value is null
                || s.Value.Any(e => e is null || string.IsNullOrEmpty(e.Id) || e.Command is null)
                || s.Value.Select(e => e.Id).Distinct(StringComparer.OrdinalIgnoreCase).Count() != s.Value.Count)
                || loaded.Sources.Keys.Distinct(StringComparer.OrdinalIgnoreCase).Count() != loaded.Sources.Count)
                throw new InvalidDataException("Invalid or unsupported persistence baseline.");
            loaded.Sources = new(loaded.Sources, StringComparer.OrdinalIgnoreCase);
            _baseline = loaded;
            Recovered("baseline-load");
            return true;
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            _baseline = new();
            Recovered("baseline-load");
            return true;
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException or JsonException)
        {
            Problem("baseline-load", "Auditing paused; the existing baseline will not be replaced: " + ex.Message);
            return false;
        }
    }

    private void Problem(string source, string message)
    {
        if (_problems.TryGetValue(source, out var previous) && previous == message) return;
        _problems[source] = message;
        Emit("SOURCE_UNAVAILABLE", AlertSeverity.Warning, "Persistence coverage needs attention", message, source);
    }

    private void Recovered(string source)
    {
        if (_problems.Remove(source)) Emit("SOURCE_RECOVERED", AlertSeverity.Info, "Persistence coverage recovered", source + " is readable again.", source);
    }

    private void Emit(string code, AlertSeverity severity, string title, string message, string resource, string? correlation = null)
    {
        _alerts?.PublishCorrelated("Persistence", code, severity, title, message, resource, correlation);
        _logger.Log(severity >= AlertSeverity.Warning ? LogLevel.Warning : LogLevel.Information,
            "Persistence {Code}: {Message}", code, message);
    }

    /// <summary>
    /// How serious an entry alert is, from what changed. Removals are
    /// informational. New or changed WMI subscriptions, and services that run
    /// from a user-writable folder, are critical: legitimate software rarely
    /// does either. Routine changes (a task's trigger timing, a service's or
    /// task's program moving to a newer version folder inside a protected
    /// folder with nothing else changed, a Windows feature task with a trusted
    /// definition being re-created) are informational, but only when
    /// verification follows, so an entry that fails its checks still raises a
    /// warning or critical alert. A move to an older version folder is never routine.
    /// </summary>
    private (AlertSeverity Severity, string Qualifier, string? Note) Grade(string sourceId, PersistenceChange difference, bool verified)
    {
        if (difference.Kind == PersistenceChangeKind.Removed) return (AlertSeverity.Info, "", null);
        if (sourceId.StartsWith(WindowsPersistenceProvider.WmiSourcePrefix, StringComparison.OrdinalIgnoreCase))
            return (AlertSeverity.Critical, ": WMI event subscription",
                "Permanent WMI event subscriptions run a command or script when a system event happens, with no file in any autostart folder. " +
                "Few legitimate programs create them, and malware uses them to persist. Review the filter, consumer and binding together.");
        if (string.Equals(sourceId, ServiceVerifier.SourceId, StringComparison.OrdinalIgnoreCase))
        {
            if (ServiceAnalysis.LocationOf(difference.After, _paths) == ServiceLocation.UserWritable)
                return (AlertSeverity.Critical, ": service runs from a user-writable folder",
                    "The service's program or DLL is in a folder that standard users or other programs can write to. " +
                    "Services normally run from the Windows or Program Files folders.");
            if (verified && difference.Kind == PersistenceChangeKind.Changed
                && ServiceDefinition.TryParse(difference.Before) is { } before && ServiceDefinition.TryParse(difference.After) is { } after
                && ServiceAnalysis.IsRoutineUpdate(before, after, _paths))
                return (AlertSeverity.Info, ": service updated in place",
                    "Only the folder of the same program or DLL changed, inside protected folders, as updaters do when they install a new version. " +
                    "The verification alert that follows reports anything that needs attention.");
            return (AlertSeverity.Warning, "", null);
        }
        var isTask = sourceId.StartsWith(ScheduledTaskVerifier.SourcePrefix, StringComparison.OrdinalIgnoreCase);
        if (verified && difference.Kind == PersistenceChangeKind.Changed && isTask
            && TaskComparison.IsTimingOnlyChange(difference.Before, difference.After))
            return (AlertSeverity.Info, ": schedule timing only",
                "Only when the task runs changed, so this is informational. The verification alert that follows reports anything that needs attention.");
        if (isTask && difference.Kind == PersistenceChangeKind.Changed
            && TaskComparison.VersionedUpdate(difference.Before, difference.After, _paths) is { } moves)
        {
            if (moves.Any(m => m.Direction != VersionDirection.Upgrade))
                return (AlertSeverity.Warning, ": program moved to an older version",
                    "The task's program moved back to an older (or same-numbered) version folder. Updates install newer versions; " +
                    "a rollback can bring back weaknesses updates fixed. The verification alert that follows has the details.");
            if (verified && moves.All(m => ServiceAnalysis.Classify(new ResolvedPath(PathResolution.Resolved, m.AfterPath, ""), _paths) == ServiceLocation.Protected))
                return (AlertSeverity.Info, ": program updated in place",
                    "Only the version folder of the same program changed, inside protected folders, as updaters do when they install a new version: " +
                    string.Join("; ", moves.Select(m => $"{m.From} → {m.To}")) + ". The verification alert that follows reports anything that needs attention.");
        }
        if (verified && isTask && difference.Kind == PersistenceChangeKind.Added && IsTrustedPackagedTaskShape(difference.Id, difference.After))
            return (AlertSeverity.Info, ": Windows feature task",
                "Windows creates and removes these per-user tasks itself; this one has the shape of a trusted definition. " +
                "The verification alert that follows checks its handler's package, file, signature and folder, and reports anything that needs attention.");
        return (AlertSeverity.Warning, "", null);
    }

    /// <summary>
    /// The logged definition fits a trusted packaged-COM task definition: the
    /// right folder, a single COM handler from its known classes, limited
    /// rights. Only grades the alert; verification decides the outcome.
    /// </summary>
    private static bool IsTrustedPackagedTaskShape(string taskPath, string? projection)
    {
        var trusted = TrustedBaseline.FindPackagedCom(taskPath);
        if (trusted is null || projection is null) return false;
        try
        {
            var facts = TaskFacts.FromProjection(projection);
            return facts.Actions.Count == 1 && facts.Actions[0].Kind == TaskActionKinds.ComHandler
                && WindowsPath.TryNormalizeClsid(facts.Actions[0].ClassId, out var clsid)
                && trusted.ClassIds.Contains(clsid, StringComparer.OrdinalIgnoreCase)
                && string.Equals(facts.RunLevel, "Limited", StringComparison.OrdinalIgnoreCase) && string.IsNullOrEmpty(facts.GroupId);
        }
        catch (Exception ex) when (ex is JsonException or InvalidDataException) { return false; }
    }

    /// <summary>The approvals in the settings; lines that are not an approval are logged and ignored.</summary>
    private IReadOnlyList<ApprovedEntry> ParseApprovals()
    {
        var approved = new List<ApprovedEntry>();
        foreach (var line in _options.ApprovedEntries ?? Array.Empty<string>())
        {
            if (ApprovedEntry.TryParse(line?.Trim(), out var entry)) approved.Add(entry);
            else _logger.LogWarning("Persistence:ApprovedEntries has a line that is not \"sha256:<64 hex digits> <source>/<entry>\"; it is ignored: {Line}",
                Excerpt(line, 200));
        }
        return approved;
    }

    /// <summary>Keeps the message within the alert hub's 2,048-character limit with the tail intact.</summary>
    private static string Fit(string message, string tail)
    {
        const int Limit = 2048;
        return message.Length + tail.Length <= Limit ? message + tail : message[..(Limit - tail.Length - 1)] + "…" + tail;
    }

    private static string Excerpt(string? value, int limit) => value is null ? "(absent)"
        : value.Length <= limit ? value : value[..limit] + "… (truncated)";
}
