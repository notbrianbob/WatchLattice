using System.Text;
using System.Text.Json;
using System.Threading.Channels;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace WatchLattice.Common.Alerts;

public sealed class AlertArchiveOptions
{
    public const string SectionName = "Alerts:Archive";

    /// <summary>Keep every alert in daily files next to the feed, beyond the feed's own limit, for later investigation.</summary>
    public bool Enabled { get; set; } = true;

    /// <summary>Days of alerts to keep (1 to 3,650). Older daily files are deleted.</summary>
    public int RetentionDays { get; set; } = 180;

    /// <summary>The most disk space the archive may use, in megabytes (1 to 4,096). The oldest days are deleted first.</summary>
    public int MaxTotalMegabytes { get; set; } = 128;
}

/// <summary>
/// An append-only record of every alert the hub raises, one JSON object per
/// line, in one file per UTC day (<c>alerts-archive\alerts-2026-12-14.jsonl</c>
/// next to the feed, so it shares the feed folder's permissions: the hub
/// writes, the tray's user reads). The feed keeps only the newest alerts; the
/// archive keeps them all for <see cref="AlertArchiveOptions.RetentionDays"/>,
/// within a size cap, so an investigation can reach further back. Reading
/// tolerates a damaged or hand-edited file: lines that are not a valid alert
/// are counted and skipped, never trusted.
/// </summary>
public static class AlertArchive
{
    public const string FolderName = "alerts-archive";
    public const string FilePrefix = "alerts-";
    public const string FileExtension = ".jsonl";

    /// <summary>The longest line read back; a real alert is under 4 KB.</summary>
    public const int MaxLineChars = 16 * 1024;

    /// <summary>At most this many alerts are returned by one read, newest kept.</summary>
    public const int MaxAlertsRead = 200_000;

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    public static string FolderFor(string feedPath) => Path.Join(Path.GetDirectoryName(Path.GetFullPath(feedPath)), FolderName);

    public static string FileFor(string folder, DateTimeOffset at) =>
        Path.Join(folder, FilePrefix + at.UtcDateTime.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture) + FileExtension);

    /// <summary>One line of the archive for an alert.</summary>
    public static string Line(ProtectionAlert alert) => JsonSerializer.Serialize(alert, Json);

    /// <summary>Appends alerts to their day's files. Throws IOException or UnauthorizedAccessException when it cannot.</summary>
    public static void Append(string folder, IEnumerable<ProtectionAlert> alerts)
    {
        Directory.CreateDirectory(folder);
        foreach (var day in alerts.GroupBy(a => FileFor(folder, a.At)))
        {
            using var stream = new FileStream(day.Key, FileMode.Append, FileAccess.Write, FileShare.Read);
            using var writer = new StreamWriter(stream, new UTF8Encoding(false));
            foreach (var alert in day) writer.Write(Line(alert) + "\n");
        }
    }

    /// <summary>
    /// Deletes daily files older than the retention period, then the oldest
    /// remaining days while the archive is over its size cap (today's file is
    /// always kept). Returns how many files were deleted.
    /// </summary>
    public static int Prune(string folder, AlertArchiveOptions options, DateTimeOffset now)
    {
        if (!Directory.Exists(folder)) return 0;
        var files = Days(folder).OrderBy(d => d.Day).ToList();
        var oldest = now.UtcDateTime.Date.AddDays(-(Math.Clamp(options.RetentionDays, 1, 3650) - 1));
        var deleted = 0;
        foreach (var file in files.Where(f => f.Day < oldest).ToArray())
        {
            File.Delete(file.Path);
            files.Remove(file);
            deleted++;
        }
        var cap = (long)Math.Clamp(options.MaxTotalMegabytes, 1, 4096) * 1024 * 1024;
        var total = files.Sum(f => new FileInfo(f.Path).Length);
        while (total > cap && files.Count > 1)
        {
            total -= new FileInfo(files[0].Path).Length;
            File.Delete(files[0].Path);
            files.RemoveAt(0);
            deleted++;
        }
        return deleted;
    }

    /// <summary>
    /// Reads the alerts at or after <paramref name="since"/> (all when null)
    /// and before or at <paramref name="until"/>, oldest first, without
    /// duplicates. <paramref name="skipped"/> counts lines that were not a
    /// valid alert.
    /// </summary>
    public static IReadOnlyList<ProtectionAlert> Read(string folder, DateTimeOffset? since, DateTimeOffset? until, out int skipped)
    {
        skipped = 0;
        var result = new List<ProtectionAlert>();
        if (!Directory.Exists(folder)) return result;
        foreach (var (path, day) in Days(folder).OrderBy(d => d.Day))
        {
            if (since is { } from && day < from.UtcDateTime.Date) continue;
            if (until is { } to && day > to.UtcDateTime.Date) continue;
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var reader = new StreamReader(stream, Encoding.UTF8);
            while (ReadLine(reader) is { } line)
            {
                if (line.Length == 0) continue;
                var alert = Parse(line);
                if (alert is null)
                {
                    skipped++;
                    continue;
                }
                if (since is { } s && alert.At < s) continue;
                if (until is { } u && alert.At > u) continue;
                result.Add(alert);
            }
        }
        var distinct = result.DistinctBy(a => a.Id).OrderBy(a => a.At).ToList();
        return distinct.Count <= MaxAlertsRead ? distinct : distinct.GetRange(distinct.Count - MaxAlertsRead, MaxAlertsRead);
    }

    /// <summary>One archived alert, or null when the line is not a complete, valid one.</summary>
    public static ProtectionAlert? Parse(string line)
    {
        if (line.Length > MaxLineChars) return null;
        try
        {
            var alert = JsonSerializer.Deserialize<ProtectionAlert>(Encoding.UTF8.GetBytes(line), Json);
            return alert is null || alert.Id == Guid.Empty || alert.Module is null || alert.Code is null || alert.Title is null
                || alert.Message is null || !Enum.IsDefined(alert.Severity) || alert.Module.Length > 101 || alert.Code.Length > 101
                || alert.Title.Length > 161 || alert.Message.Length > 2049 || alert.Resource?.Length > 513 || alert.Correlation?.Length > 513
                ? null : alert;
        }
        catch (Exception ex) when (ex is JsonException or ArgumentException or InvalidOperationException or NotSupportedException)
        {
            return null;
        }
    }

    /// <summary>Reads one line without ever holding more than <see cref="MaxLineChars"/> + 1 characters of it.</summary>
    private static string? ReadLine(StreamReader reader)
    {
        var line = new StringBuilder();
        var any = false;
        int c;
        while ((c = reader.Read()) >= 0)
        {
            any = true;
            if (c == '\n') break;
            if (line.Length <= MaxLineChars) line.Append((char)c);
        }
        return any ? line.ToString().TrimEnd('\r') : null;
    }

    private static IEnumerable<(string Path, DateTime Day)> Days(string folder) =>
        Directory.EnumerateFiles(folder, FilePrefix + "*" + FileExtension, SearchOption.TopDirectoryOnly)
            .Select(path => (Path: path, Name: Path.GetFileNameWithoutExtension(path)[FilePrefix.Length..]))
            .Where(f => DateTime.TryParseExact(f.Name, "yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture,
                System.Globalization.DateTimeStyles.AssumeUniversal | System.Globalization.DateTimeStyles.AdjustToUniversal, out _))
            .Select(f => (f.Path, DateTime.ParseExact(f.Name, "yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture,
                System.Globalization.DateTimeStyles.AssumeUniversal | System.Globalization.DateTimeStyles.AdjustToUniversal).Date));
}

/// <summary>
/// Receives every new alert from the hub and appends it to the archive in the
/// background, so a slow disk never delays a module. If the archive cannot be
/// written, alerts are kept in memory (bounded) and retried; one warning is
/// logged, and monitoring is never affected.
/// </summary>
public sealed class AlertArchiveService : BackgroundService, IAlertSink
{
    public const int QueueCapacity = 4096;

    private readonly Channel<ProtectionAlert> _queue = Channel.CreateBounded<ProtectionAlert>(
        new BoundedChannelOptions(QueueCapacity) { FullMode = BoundedChannelFullMode.DropOldest, SingleReader = true });
    private readonly AlertArchiveOptions _options;
    private readonly AlertDeliveryOptions _delivery;
    private readonly ILogger<AlertArchiveService> _logger;
    private readonly TimeProvider _time;
    private bool _failing;

    public AlertArchiveService(IOptions<AlertArchiveOptions> options, IOptions<AlertDeliveryOptions> delivery,
        ILogger<AlertArchiveService> logger, TimeProvider? time = null)
    {
        _options = options.Value;
        _delivery = delivery.Value;
        _logger = logger;
        _time = time ?? TimeProvider.System;
    }

    public void Accept(ProtectionAlert alert)
    {
        if (_options.Enabled) _queue.Writer.TryWrite(alert);
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!_options.Enabled) return;
        string folder;
        try { folder = AlertArchive.FolderFor(_delivery.ResolveFeedPath()); }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or IOException)
        {
            _logger.LogWarning("The alert archive has an invalid path and is off: {Error}", ex.Message);
            return;
        }
        var pending = new List<ProtectionAlert>();
        var lastPrune = DateTimeOffset.MinValue;
        try
        {
            while (await _queue.Reader.WaitToReadAsync(stoppingToken).ConfigureAwait(false))
            {
                while (_queue.Reader.TryRead(out var alert)) pending.Add(alert);
                Flush(folder, pending, ref lastPrune);
                if (pending.Count > 0) await Task.Delay(TimeSpan.FromSeconds(30), _time, stoppingToken).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            while (_queue.Reader.TryRead(out var alert)) pending.Add(alert);
            Flush(folder, pending, ref lastPrune);
        }
    }

    /// <summary>Writes what is pending. Public for tests.</summary>
    public void Flush(string folder, List<ProtectionAlert> pending, ref DateTimeOffset lastPrune)
    {
        if (pending.Count == 0) return;
        try
        {
            AlertArchive.Append(folder, pending);
            pending.Clear();
            var now = _time.GetUtcNow();
            if (now - lastPrune > TimeSpan.FromHours(6))
            {
                AlertArchive.Prune(folder, _options, now);
                lastPrune = now;
            }
            if (_failing) _logger.LogInformation("The alert archive can be written again.");
            _failing = false;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            if (!_failing) _logger.LogWarning("Alerts cannot be written to the archive in {Folder}; retrying: {Error}", folder, ex.Message);
            _failing = true;
            if (pending.Count > QueueCapacity) pending.RemoveRange(0, pending.Count - QueueCapacity);
        }
    }
}
