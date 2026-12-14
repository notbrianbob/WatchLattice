using System.Net;
using System.Net.Sockets;
using System.Runtime.Versioning;
using WatchLattice.Persistence.Verification;
using WatchLattice.Persistence.Verification.Windows;

namespace WatchLattice.HostsProxyWatchdog;

/// <summary>
/// The block Tailscale writes into the Windows hosts file for MagicDNS, as
/// read from the file: one <c># TailscaleHostsSectionStart</c> line, one
/// <c># TailscaleHostsSectionEnd</c> line after it, and between them only
/// comments and entries. <see cref="WellFormed"/> is true only when every
/// entry in the block looks exactly like a MagicDNS entry (see
/// <see cref="TailscaleHosts.Parse"/>); <see cref="Problems"/> says why not.
/// </summary>
public sealed record TailscaleSection(bool WellFormed, IReadOnlyDictionary<string, IReadOnlyList<string>> Entries, string? Tailnet,
    IReadOnlyList<string> Problems);

/// <summary>Whether Tailscale itself is installed as Windows installs it, and what was checked.</summary>
public sealed record TailscaleInstall(bool Verified, string Detail);

/// <summary>Checks Tailscale's installation, read-only. Only called when the hosts file has a Tailscale block.</summary>
public interface ITailscaleInstallProbe
{
    TailscaleInstall Inspect(IReadOnlyList<string> expectedPublishers);
}

/// <summary>
/// Evidence-based recognition of the hosts entries Tailscale's MagicDNS writes
/// on Windows. No address range, name suffix or marker is enough on its own:
/// an entry is explained only when it is inside a single, well-formed
/// Tailscale block, maps a <c>*.ts.net</c> name of one tailnet (or the short
/// name of a device in that same line) to an address in Tailscale's own
/// ranges (100.64.0.0/10, fd7a:115c:a1e0::/48), is not also defined outside the
/// block, and Tailscale's signed service is installed in its protected
/// folder. Anything else is reported as before.
/// </summary>
public static class TailscaleHosts
{
    public const string Header = "# TailscaleHostsSectionStart";
    public const string Footer = "# TailscaleHostsSectionEnd";
    public const string MagicDnsSuffix = "ts.net";

    private static readonly IPNetwork TailscaleV4 = IPNetwork.Parse("100.64.0.0/10");
    private static readonly IPNetwork TailscaleV6 = IPNetwork.Parse("fd7a:115c:a1e0::/48");

    /// <summary>Tailscale's block in the hosts file text, or null when there is none.</summary>
    public static TailscaleSection? Parse(string text)
    {
        var lines = text.Split('\n').Select(l => l.TrimEnd('\r').Trim()).ToArray();
        var headers = Enumerable.Range(0, lines.Length).Where(i => lines[i] == Header).ToArray();
        var footers = Enumerable.Range(0, lines.Length).Where(i => lines[i] == Footer).ToArray();
        if (headers.Length == 0 && footers.Length == 0) return null;
        var problems = new List<string>();
        var entries = new Dictionary<string, SortedSet<string>>(StringComparer.Ordinal);
        string? tailnet = null;
        if (headers.Length != 1 || footers.Length != 1 || footers[0] < headers[0])
        {
            problems.Add($"the file has {headers.Length} start and {footers.Length} end marker(s) for the Tailscale block, not one of each in order");
            return new(false, new Dictionary<string, IReadOnlyList<string>>(), null, problems);
        }
        for (var i = headers[0] + 1; i < footers[0]; i++)
        {
            var line = lines[i];
            var hash = line.IndexOf('#');
            var content = (hash >= 0 ? line[..hash] : line).Trim();
            if (content.Length == 0) continue;
            var words = content.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (words.Length < 2 || !IPAddress.TryParse(words[0], out var address))
            {
                problems.Add($"line {i + 1} is not an address and host names");
                continue;
            }
            if (!InTailscaleRange(address))
                problems.Add($"line {i + 1} uses {address}, outside Tailscale's address ranges");
            var names = words.Skip(1).Select(HostsFileParser.NormalizeHost).ToArray();
            if (names.Any(n => n is null))
            {
                problems.Add($"line {i + 1} has a name that is not a host name");
                continue;
            }
            var fqdns = names.Where(n => n!.Contains('.')).ToArray();
            var shortNames = names.Where(n => !n!.Contains('.')).ToArray();
            if (fqdns.Length == 0) problems.Add($"line {i + 1} has no MagicDNS name (name.tailnet.ts.net)");
            foreach (var fqdn in fqdns)
            {
                var labels = fqdn!.Split('.');
                if (labels.Length != 4 || !HostsFileParser.IsWithin(fqdn, MagicDnsSuffix))
                {
                    problems.Add($"line {i + 1} maps {fqdn}, which is not a MagicDNS name (name.tailnet.ts.net)");
                    continue;
                }
                var net = string.Join('.', labels.Skip(1));
                tailnet ??= net;
                if (net != tailnet) problems.Add($"line {i + 1} names a second tailnet, {net}");
            }
            foreach (var name in shortNames)
            {
                if (!fqdns.Any(f => f!.Split('.')[0] == name))
                    problems.Add($"line {i + 1} maps the short name {name} without its MagicDNS name");
            }
            foreach (var name in names)
            {
                if (!entries.TryGetValue(name!, out var set)) entries[name!] = set = new SortedSet<string>(StringComparer.Ordinal);
                set.Add(address.ToString());
            }
        }
        return new(problems.Count == 0, entries.ToDictionary(e => e.Key, e => (IReadOnlyList<string>)e.Value.ToList(), StringComparer.Ordinal),
            tailnet, problems);
    }

    public static bool InTailscaleRange(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        return address.AddressFamily switch
        {
            AddressFamily.InterNetwork => TailscaleV4.Contains(address),
            AddressFamily.InterNetworkV6 => TailscaleV6.Contains(address),
            _ => false,
        };
    }

    /// <summary>
    /// True when a host's current entry in the whole file is exactly its entry
    /// in a well-formed Tailscale block and Tailscale's install is verified.
    /// </summary>
    public static bool Explains(string host, IReadOnlyList<string>? current, TailscaleSection? section, TailscaleInstall? install) =>
        section is { WellFormed: true } && install is { Verified: true } && current is not null
        && section.Entries.TryGetValue(host, out var inSection) && inSection.SequenceEqual(current, StringComparer.Ordinal);
}

/// <summary>
/// Checks the Tailscale service, read-only: the service named Tailscale
/// exists, runs <c>%ProgramFiles%\Tailscale\tailscaled.exe</c>, that file has a
/// valid Authenticode signature from an expected publisher, and only
/// SYSTEM, Administrators, TrustedInstaller or service accounts can change it
/// or its folders, none of which is a link.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsTailscaleInstallProbe : ITailscaleInstallProbe
{
    public const string ServiceName = "Tailscale";

    public TailscaleInstall Inspect(IReadOnlyList<string> expectedPublishers)
    {
        var paths = SystemPaths.FromEnvironment();
        var read = new WindowsServiceRegistry().Read(ServiceName);
        if (read.Status != ServiceReadStatus.Found)
            return new(false, $"The {ServiceName} service could not be read ({read.Status}{(read.Error is null ? "" : ": " + read.Error)}).");
        var target = ServiceAnalysis.Target(read.Definition!, paths, File.Exists);
        var expected = WindowsPath.Resolve(@"%ProgramFiles%\Tailscale\tailscaled.exe", paths, null, _ => false);
        if (target is null || target.Resolved.Kind != PathResolution.Resolved || !WindowsPath.SamePath(target.Resolved.Path, expected.Path))
            return new(false, $"The {ServiceName} service runs {read.Definition!.ImagePath}, not {expected.Path}.");
        var file = new FileInspector(new WindowsAuthenticodeInspector()).InspectAsync(expected.Path!, CancellationToken.None).GetAwaiter().GetResult();
        if (!file.Exists || file.Signature is not { State: SignatureState.Valid } signature)
            return new(false, $"{expected.Path} is missing or has no valid signature ({file.Signature?.State.ToString() ?? file.Error ?? "not found"}).");
        var signer = CertificateNames.CommonName(signature.Subject);
        var organization = CertificateNames.Organization(signature.Subject);
        if (!expectedPublishers.Any(p => string.Equals(p, signer, StringComparison.OrdinalIgnoreCase) || string.Equals(p, organization, StringComparison.OrdinalIgnoreCase)))
            return new(false, $"{expected.Path} is signed by {signature.Subject}, not by {string.Join(" or ", expectedPublishers)}.");
        var security = FileChecks.InspectSecurity(new WindowsPathSecurityInspector(), expected.Path!);
        if (security.State != PathSecurityState.Protected || security.ReparsePoints.Count > 0)
            return new(false, $"Other accounts can change {expected.Path} or a folder on its path, or the path goes through a link: " +
                string.Join("; ", security.Writers.Concat(security.ReparsePoints).DefaultIfEmpty(security.Problem ?? "unknown")));
        return new(true, $"The {ServiceName} service runs {expected.Path}, signed by {signer}, in a folder only administrators can change.");
    }
}
