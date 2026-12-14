using System.Runtime.Versioning;
using System.Security;
using Microsoft.Win32;

namespace WatchLattice.Persistence.Verification.Windows;

/// <summary>
/// Reads Packaged COM registrations, read-only, from the machine-wide index
/// Windows keeps for installed packages:
/// <c>HKLM\SOFTWARE\Classes\PackagedCom\ClassIndex\{CLSID}\&lt;package full name&gt;</c> lists
/// the packages that register a class, and
/// <c>HKLM\SOFTWARE\Classes\PackagedCom\Package\&lt;package&gt;\Class\{CLSID}</c> names its
/// server: <c>DllPath</c> for an in-process class, or <c>ServerId</c> pointing at
/// <c>…\Package\&lt;package&gt;\Server\&lt;id&gt;</c> whose <c>Executable</c> is the program.
/// Both are relative to the package's install folder, which is read from the
/// package repository (<c>HKLM\SOFTWARE\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\PackageRepository\Packages\&lt;package&gt;</c>,
/// value <c>Path</c>) and never guessed. Key paths are built only from a
/// validated CLSID and from package names that pass <see cref="IsPackageFullName"/>.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsPackagedComRegistry : IPackagedComRegistry
{
    private const string Root = @"SOFTWARE\Classes\PackagedCom";
    private const string Repository = @"SOFTWARE\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\PackageRepository\Packages";
    private const int MaxPackages = 16;

    public IReadOnlyList<PackagedComRegistration> Read(string clsid)
    {
        if (!WindowsPath.TryNormalizeClsid(clsid, out var canonical) || canonical != clsid)
            return new[] { new PackagedComRegistration($"PackagedCom {clsid}", clsid, "", null, false, null, null, "Not a canonical CLSID.") };
        var indexPath = $@"{Root}\ClassIndex\{clsid}";
        try
        {
            using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Default);
            using var index = machine.OpenSubKey(indexPath, writable: false);
            if (index is null) return Array.Empty<PackagedComRegistration>();
            var names = index.GetSubKeyNames();
            if (names.Length > MaxPackages)
                return new[] { new PackagedComRegistration(@"HKLM\" + indexPath, clsid, "", null, false, null, null, $"More than {MaxPackages} packages register this class.") };
            return names.Select(name => ReadPackage(machine, clsid, name)).ToArray();
        }
        catch (Exception ex) when (ex is SecurityException or UnauthorizedAccessException or IOException)
        {
            return new[] { new PackagedComRegistration(@"HKLM\" + indexPath, clsid, "", null, false, null, null, ex.Message) };
        }
    }

    /// <summary>Name_Version_Architecture_ResourceId_PublisherId, with no path separators or control characters.</summary>
    public static bool IsPackageFullName(string? name) =>
        name is { Length: > 0 and <= 127 } && name.Split('_').Length == 5 && name.IndexOfAny(new[] { '\\', '/', ':' }) < 0
        && !name.Any(char.IsControl) && name.Split('_')[0].Length > 0 && name.Split('_')[4].Length > 0;

    private static PackagedComRegistration ReadPackage(RegistryKey machine, string clsid, string package)
    {
        var classPath = $@"{Root}\Package\{package}\Class\{clsid}";
        var location = @"HKLM\" + classPath;
        if (!IsPackageFullName(package))
            return new(location, clsid, package, null, false, null, null, "The package name is not a valid package full name.");
        using var classKey = machine.OpenSubKey(classPath, writable: false);
        if (classKey is null) return new(location, clsid, package, null, false, null, null, "The class index names this package, but the package has no such class.");
        var display = classKey.GetValue("DisplayName") as string;
        var install = InstallLocation(machine, package);
        if (classKey.GetValue("DllPath", null, RegistryValueOptions.DoNotExpandEnvironmentNames) is string dll && !string.IsNullOrWhiteSpace(dll))
            return new(location, clsid, package, dll.Trim(), true, display, install);
        if (classKey.GetValue("ServerId") is int serverId and >= 0)
        {
            using var server = machine.OpenSubKey($@"{Root}\Package\{package}\Server\{serverId}", writable: false);
            var executable = server?.GetValue("Executable", null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
            return new(location, clsid, package, string.IsNullOrWhiteSpace(executable) ? null : executable.Trim(), false,
                display ?? server?.GetValue("DisplayName") as string, install);
        }
        return new(location, clsid, package, null, false, display, install);
    }

    private static string? InstallLocation(RegistryKey machine, string package)
    {
        using var key = machine.OpenSubKey($@"{Repository}\{package}", writable: false);
        var path = key?.GetValue("Path", null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
        return string.IsNullOrWhiteSpace(path) || path.Any(char.IsControl) ? null : path.Trim().TrimEnd('\\');
    }
}
