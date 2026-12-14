using System.Text.Json;

namespace WatchLattice.Persistence.Verification;

/// <summary>
/// Links persistence changes that are parts of one event. Today that is a
/// product update: every service and task whose program moved between the
/// same two version folders under the same root (for example Microsoft
/// Defender's services and its four tasks moving from Platform\4.18.26100.4-0
/// to Platform\4.18.26110.10-0) gets the same key, whichever check found it.
/// The key is built only from canonical paths in the logged definitions, so an
/// entry cannot pick its own group. It groups alerts for display; it never
/// lowers a severity or replaces a check.
/// </summary>
public static class ChangeCorrelation
{
    public static VersionedMove? MoveOf(string sourceId, PersistenceChangeKind kind, string? before, string? after, SystemPaths paths)
    {
        if (kind != PersistenceChangeKind.Changed || before is null || after is null) return null;
        if (string.Equals(sourceId, ServiceVerifier.SourceId, StringComparison.OrdinalIgnoreCase))
        {
            return ServiceDefinition.TryParse(before) is { } b && ServiceDefinition.TryParse(after) is { } a
                ? ServiceAnalysis.VersionedMoveOf(b, a, paths) : null;
        }
        if (sourceId.StartsWith(ScheduledTaskVerifier.SourcePrefix, StringComparison.OrdinalIgnoreCase))
        {
            var moves = TaskComparison.VersionedUpdate(before, after, paths);
            return moves is { Count: > 0 } && moves.All(m => m.CorrelationKey == moves[0].CorrelationKey) ? moves[0] : null;
        }
        return null;
    }

    public static string? KeyFor(string sourceId, PersistenceChangeKind kind, string? before, string? after, SystemPaths paths)
    {
        try { return MoveOf(sourceId, kind, before, after, paths)?.CorrelationKey; }
        catch (Exception ex) when (ex is JsonException or InvalidDataException) { return null; }
    }

    public static string? KeyFor(PersistenceObservation observation, SystemPaths paths) =>
        KeyFor(observation.SourceId, observation.Kind, observation.Before, observation.After, paths);
}
