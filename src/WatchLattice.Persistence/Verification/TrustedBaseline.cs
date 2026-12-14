namespace WatchLattice.Persistence.Verification;

/// <summary>What one action of a known Windows task is expected to be.</summary>
/// <param name="Target">For Exec, the program; for ComHandler, the registered server. May use machine-wide %VARIABLES%.</param>
public sealed record TrustedAction(string Kind, string Target, string? ClassId = null);

/// <summary>A Windows component whose configuration is known.</summary>
/// <param name="Publisher">The signer certificate's common name the target files must have.</param>
/// <param name="Reference">Where the expected values come from, for whoever maintains this list.</param>
public sealed record TrustedTask(string TaskPath, IReadOnlyList<TrustedAction> Actions, string Publisher, string Reference);

/// <summary>
/// Known Windows scheduled tasks and what they should point at.
///
/// Maintenance rules: add an entry only after checking it on a clean, current
/// Windows 11 install (and ideally Windows Server, which CI runs on), record
/// where the values came from, and keep entries to things Windows itself
/// ships. Only stable facts belong here (task path, action kind, CLSID,
/// file location, signer), never hashes or versions, which change with every
/// cumulative update. A mismatch with this list is reported as suspicious,
/// so a wrong entry causes false alarms; when unsure, leave a task out and it
/// is treated as unknown (needs review) instead. The Windows CI job checks
/// every entry against the runner's own configuration.
/// </summary>
public static class TrustedBaseline
{
    public const string MicrosoftWindowsPublisher = "Microsoft Windows";

    public static IReadOnlyList<TrustedTask> Tasks { get; } = new[]
    {
        new TrustedTask(@"\Microsoft\Windows\SoftwareProtectionPlatform\SvcRestartTask",
            new[] { new TrustedAction(TaskActionKinds.ComHandler, @"%SystemRoot%\System32\sppcext.dll", "{B1AEBB5D-EAD9-4476-B375-9C3ED9F32AFC}") },
            MicrosoftWindowsPublisher,
            "Software Protection Platform restart task; COM handler served by sppcext.dll. Reference scenario from the feature request."),
    };

    public static TrustedTask? Find(string taskPath) =>
        Tasks.FirstOrDefault(t => string.Equals(t.TaskPath, taskPath, StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// Microsoft Defender's platform folder. Every platform update installs into a new
    /// <c>Platform\&lt;version&gt;</c> folder and moves the services and tasks there.
    /// </summary>
    public const string DefenderPlatformRoot = @"%ProgramData%\Microsoft\Windows Defender\Platform";

    /// <summary>The certificate Defender's platform programs are signed with (embedded signature).</summary>
    public const string MicrosoftWindowsPublisherCertificate = "Microsoft Windows Publisher";

    private const string DefenderReference =
        "Microsoft Defender platform tasks. Paths, arguments and principal from a Windows 11 machine's alert export " +
        "(2026-12-14, platform 4.18.26100.4-0 → 4.18.26110.10-0) and from the AutoRuns issue p0w3rsh3ll/AutoRuns#22 " +
        "(platform 4.12.17007.18022-0); signer and file metadata of MpCmdRun.exe from its published signature details.";

    private static readonly IReadOnlyList<TrustedAnchorService> DefenderServices = new[]
    {
        new TrustedAnchorService("WinDefend", "MsMpEng.exe", Required: true),
        new TrustedAnchorService("MDCoreSvc", "MpDefenderCoreService.exe", Required: false),
    };

    /// <summary>
    /// Windows components whose program lives in a version folder that changes
    /// with every update. Only the folder's version may differ from the entry;
    /// everything else (program name, arguments, account, privileges) is fixed.
    /// A matching update is accepted only with the full evidence the verifier
    /// collects: a later version, a protected folder that is not a link, a valid
    /// signature from <see cref="TrustedVersionedTask.Publishers"/>, a file
    /// whose version resource names the same version, and the component's own
    /// service running from the same version folder.
    /// </summary>
    public static IReadOnlyList<TrustedVersionedTask> VersionedTasks { get; } = new[]
    {
        Defender("Windows Defender Cache Maintenance", "-IdleTask -TaskName WdCacheMaintenance"),
        Defender("Windows Defender Cleanup", "-IdleTask -TaskName WdCleanup"),
        Defender("Windows Defender Scheduled Scan", "Scan -ScheduleJob -ScanTrigger 55 -IdleScheduledJob", "Scan -ScheduleJob -ScanTrigger 55"),
        Defender("Windows Defender Verification", "-IdleTask -TaskName WdVerification"),
    };

    public static TrustedVersionedTask? FindVersioned(string taskPath) =>
        VersionedTasks.FirstOrDefault(t => string.Equals(t.TaskPath, taskPath, StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// Windows' SoftLanding tasks (tips and notifications), which Windows creates
    /// and deletes per signed-in user under <c>\SoftLanding\&lt;user SID&gt;\</c>.
    /// Their COM handlers are registered through Packaged COM by the in-box
    /// package MicrosoftWindows.Client.CBS, not under HKLM\SOFTWARE\Classes\CLSID.
    /// </summary>
    public static IReadOnlyList<TrustedPackagedComTask> PackagedComTasks { get; } = new[]
    {
        new TrustedPackagedComTask(@"\SoftLanding\",
            new[] { "{F576B2F9-7850-4226-ADB0-E5993FED4F02}", "{AF28889E-B0FD-494C-9FB0-D3B058A96B34}", "{F47D8C53-0B74-4A66-959D-367710AB1F84}" },
            "MicrosoftWindows.Client.CBS", "cw5n1h2txyewy", @"SoftLandingTask\SoftLandingTask.exe", MicrosoftWindowsPublisher,
            "Windows SoftLanding tasks. Task layout, account and CLSIDs from a Windows 11 machine's alert export (2026-12-14); " +
            "package and handler (SystemApps\\MicrosoftWindows.Client.CBS_cw5n1h2txyewy\\SoftLandingTask\\SoftLandingTask.exe, " +
            "registered under HKCR\\PackagedCom) from two independent public investigations of these tasks."),
    };

    /// <summary>The packaged-COM definition that covers a task path, if any. The task must also pass every check in it.</summary>
    public static TrustedPackagedComTask? FindPackagedCom(string taskPath) =>
        PackagedComTasks.FirstOrDefault(t => t.Covers(taskPath, out _));

    private static TrustedVersionedTask Defender(string name, params string[] arguments) =>
        new(@"\Microsoft\Windows\Windows Defender\" + name, DefenderPlatformRoot, "MpCmdRun.exe", arguments,
            Accounts.LocalSystem, "Highest", new[] { MicrosoftWindowsPublisherCertificate }, DefenderServices, "Microsoft Defender platform",
            DefenderReference);
}

/// <summary>A service that moves with a versioned component, so its current folder corroborates the component's update.</summary>
/// <param name="Program">The file name the service's ImagePath must run from the version folder.</param>
/// <param name="Required">Whether the service must exist. Optional services are checked when present.</param>
public sealed record TrustedAnchorService(string Name, string Program, bool Required);

/// <summary>A Windows task whose program lives in a version folder under <see cref="VersionRoot"/>.</summary>
/// <param name="VersionRoot">The folder that holds one folder per version. May use machine-wide %VARIABLES%.</param>
/// <param name="Program">The program's file name inside the version folder.</param>
/// <param name="Arguments">Argument strings Windows is known to use, compared exactly (ignoring case).</param>
/// <param name="PrincipalSid">The account the task must run as.</param>
/// <param name="RunLevel">"Highest" or "Limited", as normalized by <see cref="TaskFacts"/>.</param>
/// <param name="Publishers">Signer certificate common names the program may have. A signature alone never passes an entry.</param>
public sealed record TrustedVersionedTask(string TaskPath, string VersionRoot, string Program, IReadOnlyList<string> Arguments,
    string PrincipalSid, string RunLevel, IReadOnlyList<string> Publishers, IReadOnlyList<TrustedAnchorService> AnchorServices,
    string Component, string Reference);

/// <summary>
/// Tasks Windows creates per user whose single COM handler is served by an
/// in-box package. A task is covered only when it sits directly in
/// <c>FolderPrefix&lt;SID&gt;\</c>, runs as that same user with limited
/// rights, and uses one of <see cref="ClassIds"/>; the verifier then checks
/// that the class is registered by <see cref="PackageName"/> from
/// <see cref="PublisherId"/>, served by <see cref="Server"/> inside the
/// package's protected install folder, and signed by <see cref="Publisher"/>.
/// </summary>
public sealed record TrustedPackagedComTask(string FolderPrefix, IReadOnlyList<string> ClassIds, string PackageName, string PublisherId,
    string Server, string Publisher, string Reference)
{
    /// <summary>True when the task path is <c>FolderPrefix&lt;SID&gt;\&lt;name&gt;</c>, with the SID in <paramref name="userSid"/>.</summary>
    public bool Covers(string taskPath, out string? userSid)
    {
        userSid = null;
        if (!taskPath.StartsWith(FolderPrefix, StringComparison.OrdinalIgnoreCase)) return false;
        var rest = taskPath[FolderPrefix.Length..].Split('\\');
        if (rest.Length != 2 || rest[1].Length == 0 || !Accounts.IsSid(rest[0]) || !rest[0].StartsWith("S-1-5-21-", StringComparison.Ordinal)) return false;
        userSid = rest[0];
        return true;
    }

    /// <summary>The package family this definition expects, e.g. MicrosoftWindows.Client.CBS_cw5n1h2txyewy.</summary>
    public string PackageFamilyName => PackageName + "_" + PublisherId;

    /// <summary>
    /// True when a package full name (Name_Version_Arch_ResourceId_PublisherId) belongs to this package family.
    /// </summary>
    public bool IsExpectedPackage(string? packageFullName)
    {
        if (string.IsNullOrEmpty(packageFullName)) return false;
        var parts = packageFullName.Split('_');
        return parts.Length == 5 && string.Equals(parts[0], PackageName, StringComparison.OrdinalIgnoreCase)
            && string.Equals(parts[4], PublisherId, StringComparison.OrdinalIgnoreCase);
    }
}
