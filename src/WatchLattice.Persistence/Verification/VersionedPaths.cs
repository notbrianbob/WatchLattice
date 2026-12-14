using System.Globalization;
using System.Text.RegularExpressions;

namespace WatchLattice.Persistence.Verification;

/// <summary>
/// A version folder name such as <c>4.18.26110.10-0</c> (Defender's platform
/// folders) or <c>131.0.2903.70</c> (Edge): two to four dot-separated numbers,
/// optionally followed by <c>-</c> and a revision number.
/// </summary>
public sealed record FolderVersion(Version Number, int Revision, string Text) : IComparable<FolderVersion>
{
    private static readonly Regex Pattern = new(@"\A(?<v>\d{1,9}(\.\d{1,9}){1,3})(-(?<r>\d{1,9}))?\z",
        RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));

    public static bool TryParse(string? segment, out FolderVersion version)
    {
        version = null!;
        if (string.IsNullOrEmpty(segment) || segment.Length > 64) return false;
        var match = Pattern.Match(segment);
        if (!match.Success || !Version.TryParse(match.Groups["v"].Value, out var number)) return false;
        var revision = 0;
        if (match.Groups["r"].Success && !int.TryParse(match.Groups["r"].Value, NumberStyles.None, CultureInfo.InvariantCulture, out revision)) return false;
        version = new FolderVersion(number, revision, segment);
        return true;
    }

    public int CompareTo(FolderVersion? other)
    {
        if (other is null) return 1;
        var byNumber = Normalize(Number).CompareTo(Normalize(other.Number));
        return byNumber != 0 ? byNumber : Revision.CompareTo(other.Revision);
    }

    /// <summary>
    /// True when a file's version resource names this folder's version. Only the
    /// leading number is compared, so "4.18.26110.10 (WinBuild.160101.0800)"
    /// matches the folder 4.18.26110.10-0.
    /// </summary>
    public bool MatchesFileVersion(string? fileVersion)
    {
        if (string.IsNullOrWhiteSpace(fileVersion)) return false;
        var leading = fileVersion.Trim().Split(' ', '(')[0].Trim();
        return Version.TryParse(leading, out var parsed) && Normalize(parsed) == Normalize(Number);
    }

    /// <summary>Missing parts count as 0, so 1.2 and 1.2.0.0 compare equal.</summary>
    private static Version Normalize(Version v) => new(v.Major, v.Minor, Math.Max(v.Build, 0), Math.Max(v.Revision, 0));

    public override string ToString() => Text;
}

public enum VersionDirection { Upgrade, Downgrade, Same }

/// <summary>
/// A program that moved from one version folder to a sibling version folder:
/// <c>Root\FromVersion\Rest</c> → <c>Root\ToVersion\Rest</c>, with everything
/// else in the path identical.
/// </summary>
public sealed record VersionedMove(string Root, FolderVersion From, FolderVersion To, string RelativePath, string BeforePath, string AfterPath)
{
    public VersionDirection Direction => To.CompareTo(From) switch
    {
        > 0 => VersionDirection.Upgrade,
        < 0 => VersionDirection.Downgrade,
        _ => VersionDirection.Same,
    };

    /// <summary>
    /// The key shared by every entry that moved between the same two version
    /// folders under the same root, so a service and the tasks of one product
    /// update can be shown together. Built only from canonical paths.
    /// </summary>
    public string CorrelationKey => $"update:{Root.ToUpperInvariant()}|{From.Text}|{To.Text}";

    public string Describe() => $"{RelativePath} moved from {Root}\\{From} to {Root}\\{To}";
}

/// <summary>Pure analysis of version-folder moves; behaves the same on every platform and never touches the file system.</summary>
public static class VersionedPaths
{
    /// <summary>
    /// Recognizes a move between version folders. Both paths must resolve
    /// (no per-account variables, no search order), must not have been
    /// rewritten while resolving (<c>..</c>, trailing dots), and must differ in
    /// exactly one folder, whose old and new names both parse as versions.
    /// Anything else, including two folders changing, is not a versioned move.
    /// </summary>
    public static VersionedMove? Analyze(string? before, string? after, SystemPaths paths, string defaultExtension = ".exe")
    {
        if (string.IsNullOrWhiteSpace(before) || string.IsNullOrWhiteSpace(after)) return null;
        var a = Strict(before, paths, defaultExtension);
        var b = Strict(after, paths, defaultExtension);
        if (a is null || b is null) return null;
        var left = a.Split('\\');
        var right = b.Split('\\');
        if (left.Length != right.Length || left.Length < 3) return null;
        var differing = Enumerable.Range(0, left.Length).Where(i => !string.Equals(left[i], right[i], StringComparison.OrdinalIgnoreCase)).ToArray();
        // The file name itself (the last part) must not be the part that changed.
        if (differing.Length != 1 || differing[0] == left.Length - 1 || differing[0] == 0) return null;
        var index = differing[0];
        if (!FolderVersion.TryParse(left[index], out var from) || !FolderVersion.TryParse(right[index], out var to)) return null;
        var root = string.Join('\\', left.Take(index));
        var rest = string.Join('\\', left.Skip(index + 1));
        return new VersionedMove(root, from, to, rest, a, b);
    }

    /// <summary>The version folder of a path directly under <paramref name="root"/> (<c>root\version\file</c>), or null.</summary>
    public static FolderVersion? VersionUnder(string? path, string root, out string? fileName)
    {
        fileName = null;
        if (path is null || !WindowsPath.IsUnder(path, root) || WindowsPath.SamePath(path, root)) return null;
        var rest = path[(root.TrimEnd('\\').Length + 1)..].Split('\\');
        if (rest.Length != 2 || !FolderVersion.TryParse(rest[0], out var version)) return null;
        fileName = rest[1];
        return version;
    }

    /// <summary>Resolves a path, refusing anything the resolver had to rewrite or guess.</summary>
    public static string? Strict(string raw, SystemPaths paths, string defaultExtension = ".exe")
    {
        var unquoted = WindowsPath.Unquote(raw);
        if (unquoted.Split('\\', '/').Any(part => part is "." or ".." || (part.Length > 0 && part.TrimEnd('.', ' ').Length != part.Length)))
            return null;
        // 8.3 short names (PLATFO~1) are another way to spell a folder; they are not compared.
        if (unquoted.Contains('~')) return null;
        var resolved = WindowsPath.Resolve(unquoted, paths, null, _ => false, defaultExtension: defaultExtension);
        return resolved is { Kind: PathResolution.Resolved, Path: not null } && resolved.Note.Length == 0 ? resolved.Path : null;
    }
}
