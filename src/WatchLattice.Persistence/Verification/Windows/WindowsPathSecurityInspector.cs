using System.Runtime.Versioning;
using System.Security;
using System.Security.AccessControl;
using System.Security.Principal;

namespace WatchLattice.Persistence.Verification.Windows;

/// <summary>
/// Reads the owner and access rules of a file and of every folder above it,
/// and their link attributes, read-only. Rights are judged by what lets
/// another account change what runs:
/// <list type="bullet">
/// <item>the file itself: write, append, delete, change permissions or take ownership;</item>
/// <item>its own folder: those, plus creating files (planting a DLL beside the program) and deleting children;</item>
/// <item>every folder above: deleting or renaming children, changing permissions or taking ownership,
/// any of which lets the folder that holds the program be swapped. Creating new folders there
/// (which standard users may do at the root of C:) is not enough to replace an existing one.</item>
/// </list>
/// SYSTEM, Administrators, TrustedInstaller and per-service accounts (S-1-5-80-…) are trusted.
/// An owner who is none of those can always change the permissions, so it counts as a writer.
/// Rules that apply only to child objects (inherit-only) are ignored for the object itself.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsPathSecurityInspector : IPathSecurityInspector
{
    private const string TrustedInstaller = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

    private const FileSystemRights ChangeObject = FileSystemRights.WriteData | FileSystemRights.AppendData | FileSystemRights.Delete
        | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;

    private const FileSystemRights ChangeOwnFolder = FileSystemRights.CreateFiles | FileSystemRights.DeleteSubdirectoriesAndFiles
        | FileSystemRights.Delete | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;

    private const FileSystemRights ChangeAncestor = FileSystemRights.DeleteSubdirectoriesAndFiles | FileSystemRights.ChangePermissions
        | FileSystemRights.TakeOwnership;

    public PathSecurityEvidence Inspect(string filePath)
    {
        var writers = new List<string>();
        var writerSids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var links = new List<string>();
        var checkedPaths = new List<string>();
        try
        {
            var file = new FileInfo(filePath);
            if (!file.Exists) return PathSecurityEvidence.Unavailable(filePath, "The file does not exist.");
            if (file.Attributes.HasFlag(FileAttributes.ReparsePoint)) links.Add(file.FullName);
            Judge(file.FullName, file.GetAccessControl(AccessControlSections.Access | AccessControlSections.Owner), ChangeObject, "change the file",
                writers, writerSids);
            checkedPaths.Add(file.FullName);

            var folder = file.Directory;
            var own = true;
            while (folder is not null)
            {
                if (folder.Parent is not null && folder.Attributes.HasFlag(FileAttributes.ReparsePoint)) links.Add(folder.FullName);
                Judge(folder.FullName, folder.GetAccessControl(AccessControlSections.Access | AccessControlSections.Owner),
                    own ? ChangeOwnFolder : ChangeAncestor, own ? "add or replace files in" : "replace or re-permission folders in", writers, writerSids);
                checkedPaths.Add(folder.FullName);
                own = false;
                folder = folder.Parent;
            }
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or SecurityException or PrivilegeNotHeldException
            or InvalidOperationException or SystemException)
        {
            return new(filePath, PathSecurityState.Unknown, writers, links, checkedPaths, $"{ex.GetType().Name}: {ex.Message}", writerSids.ToArray());
        }
        return new(filePath, writers.Count > 0 ? PathSecurityState.WritableByOthers : PathSecurityState.Protected,
            writers, links, checkedPaths, null, writerSids.ToArray());
    }

    private static void Judge(string path, FileSystemSecurity security, FileSystemRights dangerous, string what,
        List<string> writers, HashSet<string> writerSids)
    {
        if (security.GetOwner(typeof(SecurityIdentifier)) is SecurityIdentifier owner && !IsTrusted(owner))
        {
            writers.Add($"{Name(owner)}: owns {path}, so it can change its permissions");
            writerSids.Add(owner.Value);
        }
        var denied = new Dictionary<string, FileSystemRights>(StringComparer.OrdinalIgnoreCase);
        var rules = security.GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>()
            .Where(r => !r.PropagationFlags.HasFlag(PropagationFlags.InheritOnly)).ToArray();
        foreach (var rule in rules.Where(r => r.AccessControlType == AccessControlType.Deny))
        {
            var sid = ((SecurityIdentifier)rule.IdentityReference).Value;
            denied[sid] = denied.GetValueOrDefault(sid) | rule.FileSystemRights;
        }
        foreach (var rule in rules.Where(r => r.AccessControlType == AccessControlType.Allow))
        {
            var sid = (SecurityIdentifier)rule.IdentityReference;
            if (IsTrusted(sid)) continue;
            // A deny for the same account cancels those rights; denies for groups are not reasoned about.
            var granted = rule.FileSystemRights & dangerous & ~denied.GetValueOrDefault(sid.Value);
            if (granted == 0) continue;
            writers.Add($"{Name(sid)}: can {what} {path} ({granted})");
            writerSids.Add(sid.Value);
        }
    }

    private static bool IsTrusted(SecurityIdentifier sid) =>
        sid.IsWellKnown(WellKnownSidType.LocalSystemSid) || sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid)
        || sid.Value == TrustedInstaller || sid.Value.StartsWith("S-1-5-80-", StringComparison.Ordinal);

    private static string Name(SecurityIdentifier sid)
    {
        try
        {
            return $"{sid.Translate(typeof(NTAccount)).Value} ({sid.Value})";
        }
        catch (Exception ex) when (ex is IdentityNotMappedException or SystemException)
        {
            return sid.Value;
        }
    }
}
