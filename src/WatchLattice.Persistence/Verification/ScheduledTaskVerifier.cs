using System.Text.Json;
using System.Xml;

namespace WatchLattice.Persistence.Verification;

/// <summary>
/// Verifies a scheduled task named in a persistence alert: reads its current
/// definition from the Task Scheduler, resolves every action (COM handlers
/// through the registry, programs through their paths), inspects each target
/// file's signature and metadata, and compares the task with the definition
/// logged with the alert and with the trusted baseline. Read-only throughout.
/// </summary>
public sealed class ScheduledTaskVerifier : IEntryVerifier
{
    public const string SourcePrefix = "ScheduledTasks/";
    private const int MaxDefinitionChars = 65536;

    /// <summary>
    /// Microsoft-signed programs that run whatever their arguments tell them
    /// to. Their signature says nothing about what a task makes them do.
    /// </summary>
    public static IReadOnlySet<string> HostPrograms { get; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "cmd.exe", "powershell.exe", "pwsh.exe", "powershell_ise.exe", "wscript.exe", "cscript.exe", "mshta.exe",
        "rundll32.exe", "regsvr32.exe", "msbuild.exe", "installutil.exe", "regasm.exe", "regsvcs.exe", "certutil.exe",
        "bitsadmin.exe", "forfiles.exe", "conhost.exe", "hh.exe", "wmic.exe", "msiexec.exe", "msxsl.exe", "odbcconf.exe",
        "cmstp.exe", "bash.exe", "wsl.exe", "curl.exe", "explorer.exe",
    };

    private readonly IScheduledTaskSource _tasks;
    private readonly IComRegistry _registry;
    private readonly IAccountResolver _accounts;
    private readonly IFileInspector _files;
    private readonly SystemPaths _paths;
    private readonly IReadOnlyList<string> _familiarPublishers;
    private readonly IServiceSource? _services;
    private readonly IPathSecurityInspector? _pathSecurity;
    private readonly IPackagedComRegistry? _packagedCom;

    /// <param name="services">Reads the services of versioned components, to corroborate their tasks' updates. Without it, those updates stay inconclusive.</param>
    /// <param name="pathSecurity">Reads target folders' permissions. Without it, trusted versioned and packaged definitions stay inconclusive.</param>
    /// <param name="packagedCom">Reads Packaged COM registrations, for handlers Windows' in-box packages serve.</param>
    public ScheduledTaskVerifier(IScheduledTaskSource tasks, IComRegistry registry, IAccountResolver accounts,
        IFileInspector files, SystemPaths paths, IEnumerable<string>? familiarPublishers = null,
        IServiceSource? services = null, IPathSecurityInspector? pathSecurity = null, IPackagedComRegistry? packagedCom = null)
    {
        _services = services;
        _pathSecurity = pathSecurity;
        _packagedCom = packagedCom;
        _tasks = tasks;
        _registry = registry;
        _accounts = accounts;
        _files = files;
        _paths = paths;
        _familiarPublishers = (familiarPublishers ?? Array.Empty<string>()).Where(p => !string.IsNullOrWhiteSpace(p)).Select(p => p.Trim()).ToArray();
    }

    public string Mechanism => "Scheduled task";

    public bool AppliesTo(PersistenceObservation observation) =>
        observation.SourceId.StartsWith(SourcePrefix, StringComparison.OrdinalIgnoreCase)
        && observation.Kind is PersistenceChangeKind.Added or PersistenceChangeKind.Changed;

    public async Task<VerifierResult> VerifyAsync(PersistenceObservation observation, CancellationToken cancellationToken)
    {
        var checks = new List<VerificationCheck>();
        var errors = new List<string>();
        var evidence = new List<ActionEvidence>();
        IReadOnlyList<FieldChange> logged = Array.Empty<FieldChange>();
        IReadOnlyList<FieldChange> since = Array.Empty<FieldChange>();
        var path = observation.EntryId;
        var versioned = TrustedBaseline.FindVersioned(path);
        var packaged = TrustedBaseline.FindPackagedCom(path);
        IReadOnlyList<VersionedMove>? moves = null;
        string? component = null;

        // 1. What the alert itself recorded: historical state, independent of what the task looks like now.
        TaskFacts? loggedAfter = null;
        try
        {
            loggedAfter = observation.After is null ? null : TaskFacts.FromProjection(observation.After);
            if (observation.Kind == PersistenceChangeKind.Changed)
            {
                if (observation.Before is not null) TaskFacts.FromProjection(observation.Before);
                logged = TaskComparison.CompareLogged(observation.Before, observation.After);
                moves = TaskComparison.VersionedUpdate(observation.Before, observation.After, _paths);
            }
            checks.Add(LoggedChangeCheck(observation, logged, moves, versioned));
        }
        catch (Exception ex) when (ex is JsonException or InvalidDataException)
        {
            errors.Add("The definition logged with the alert could not be read: " + ex.Message);
            checks.Add(new("logged-change", "Change in the alert", CheckStatus.Unknown,
                "The definition logged with the alert could not be read, so the change could not be broken down: " + ex.Message));
        }
        if (versioned is not null && moves is [var first, ..] && moves.All(m => m.Direction == VersionDirection.Upgrade))
            component = $"{versioned.Component} {first.From} → {first.To}";

        // 2. The task as it is now.
        if (!WindowsPath.IsValidTaskPath(path))
        {
            checks.Add(new("task", "Current task", CheckStatus.Unknown, "The alert does not name a valid task path, so nothing was looked up."));
            return new(checks, logged, since, evidence, null, errors);
        }
        cancellationToken.ThrowIfCancellationRequested();
        var read = _tasks.Read(path);
        switch (read.Status)
        {
            case TaskReadStatus.NotFound:
                checks.Add(new("task", "Current task", CheckStatus.Warning,
                    "The task no longer exists. It may have been removed or renamed after the alert, so its current state cannot be verified."));
                return new(checks, logged, since, evidence, null, errors);
            case TaskReadStatus.AccessDenied:
                checks.Add(new("task", "Current task", CheckStatus.Unknown,
                    $"The task could not be read as {_accounts.CurrentAccount}: access denied. Its current state is unverified."));
                return new(checks, logged, since, evidence, null, errors);
            case TaskReadStatus.Error:
                errors.Add("Task Scheduler: " + read.Error);
                checks.Add(new("task", "Current task", CheckStatus.Unknown, "The task could not be read: " + read.Error));
                return new(checks, logged, since, evidence, null, errors);
        }

        TaskFacts current;
        // The full definition is kept (the store trims evidence to its own limit and says so).
        var definition = read.Xml!.Length <= MaxDefinitionChars ? read.Xml : read.Xml[..MaxDefinitionChars] + "… (truncated)";
        try { current = TaskFacts.FromXml(read.Xml!); }
        catch (Exception ex) when (ex is XmlException or InvalidDataException)
        {
            errors.Add("The current task definition could not be parsed: " + ex.Message);
            checks.Add(new("task", "Current task", CheckStatus.Unknown, "The current definition could not be parsed: " + ex.Message));
            return new(checks, logged, since, evidence, definition, errors);
        }
        checks.Add(new("task", "Current task", CheckStatus.Pass,
            $"Read from the Task Scheduler. {(current.Enabled == false ? "Disabled" : "Enabled")}, runs as {DescribePrincipal(current)}, {current.Actions.Count} action(s)."));

        // 3. Has it changed again since the alert?
        if (loggedAfter is not null)
        {
            since = TaskComparison.CompareCurrent(loggedAfter, current, _accounts, out var unresolved);
            checks.Add(SinceAlertCheck(since, unresolved));
        }

        // 4. Known configuration: the trusted baseline, a trusted versioned or packaged definition,
        //    or unchanged from what was recorded before the alert.
        var trusted = TrustedBaseline.Find(path);
        string? packagedUser = null;
        if (versioned is not null) checks.Add(VersionedConfigurationCheck(current, versioned));
        else if (packaged is not null && packaged.Covers(path, out packagedUser)) checks.Add(PackagedConfigurationCheck(current, packaged, packagedUser!));
        else checks.Add(KnownConfigurationCheck(observation, logged, current, trusted));

        // 5. Every action.
        var runAs = RunAsSids(current, out var principalNote);
        var privileged = RunsPrivileged(current);
        if (current.Actions.Count == 0)
            checks.Add(new("actions", "Actions", CheckStatus.Warning, "The task has no actions."));
        for (var i = 0; i < current.Actions.Count; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var expected = trusted is not null && i < trusted.Actions.Count ? trusted.Actions[i] : null;
            var context = new ActionContext(path, trusted, expected, i == 0 ? versioned : null, i == 0 && packagedUser is not null ? packaged : null, privileged);
            evidence.Add(await VerifyActionAsync(i, current.Actions[i], current, runAs, principalNote, context, checks, cancellationToken)
                .ConfigureAwait(false));
        }

        // 6. A versioned component moves as a whole: its own service must run from the same version folder.
        if (versioned is not null)
            checks.Add(ComponentCheck(versioned, evidence.FirstOrDefault()?.ResolvedPath));
        return new(checks, logged, since, evidence, definition, errors, component);
    }

    /// <summary>What a single action is checked against.</summary>
    private sealed record ActionContext(string TaskPath, TrustedTask? Trusted, TrustedAction? Expected, TrustedVersionedTask? Versioned,
        TrustedPackagedComTask? Packaged, bool Privileged);

    private async Task<ActionEvidence> VerifyActionAsync(int index, TaskAction action, TaskFacts task,
        IReadOnlyList<string> runAs, string? principalNote, ActionContext context,
        List<VerificationCheck> checks, CancellationToken cancellationToken)
    {
        var n = index + 1;
        var prefix = $"action{n}.";
        var label = $"(action {n})";
        var notes = new List<string>();
        if (principalNote is not null) notes.Add(principalNote);

        string? rawTarget;
        string? clsid = null;
        string? location = null;
        PackagedComRegistration? package = null;
        ResolvedPath resolved;
        var accountVariables = AccountVariables(runAs);

        switch (action.Kind)
        {
            case TaskActionKinds.ComHandler:
                var com = ComResolver.Resolve(_registry, action.ClassId, runAs, _paths.Is64BitOperatingSystem, _packagedCom);
                clsid = com.Clsid;
                location = com.Effective?.Location;
                package = com.Package;
                notes.AddRange(com.Notes);
                checks.Add(new(prefix + "registration", $"COM registration {label}", com.Status, com.Detail));
                if (context.Packaged is not null) checks.Add(PackageCheck(prefix, label, context.Packaged, com));
                rawTarget = com.Server;
                if (rawTarget is null) return new(index, action.Kind, action.Describe(), clsid, location, null, null, null, notes, Package: package?.PackageFullName);
                resolved = WindowsPath.Resolve(rawTarget, _paths, accountVariables, _files.Exists,
                    defaultExtension: com.Effective?.InprocServer32 is not null ? ".dll" : ".exe");
                break;
            case TaskActionKinds.Exec:
                rawTarget = action.Execute;
                if (rawTarget is null)
                {
                    checks.Add(new(prefix + "target", $"Program {label}", CheckStatus.Warning, "The action has no program."));
                    return new(index, action.Kind, action.Describe(), Notes: notes);
                }
                resolved = WindowsPath.Resolve(rawTarget, _paths, accountVariables, _files.Exists, action.WorkingDirectory);
                break;
            default:
                checks.Add(new(prefix + "kind", $"Action type {label}", CheckStatus.Unknown,
                    $"{action.Kind} actions cannot be verified. Windows no longer runs e-mail and message actions; their presence is unusual."));
                return new(index, action.Kind, action.Describe(), Notes: notes);
        }

        if (resolved.Note.Length > 0) notes.Add(resolved.Note);
        var what = action.Kind == TaskActionKinds.ComHandler ? "Handler file" : "Program";

        FolderVersion? folderVersion = null;
        if (context.Versioned is not null)
            checks.Add(VersionedTargetCheck(prefix, label, action, rawTarget, resolved, context.Versioned, out folderVersion));
        else if (context.Packaged is not null && package is not null)
            checks.Add(PackagedTargetCheck(prefix, label, resolved, context.Packaged, package));
        else if (context.Expected is not null)
            checks.Add(BaselineTargetCheck(prefix, label, action, clsid, resolved, context.Expected));
        else if (context.Trusted is null && context.TaskPath.StartsWith(@"\Microsoft\Windows\", StringComparison.OrdinalIgnoreCase) && resolved.Path is not null)
            checks.Add(WindowsLocationCheck(prefix, label, resolved.Path));

        // Trusted versioned and packaged definitions are accepted only with complete evidence.
        var strict = context.Versioned is not null || context.Packaged is not null;
        IReadOnlyList<string>? expectedPublishers = context.Versioned?.Publishers
            ?? (context.Packaged is not null ? new[] { context.Packaged.Publisher } : context.Trusted is not null ? new[] { context.Trusted.Publisher } : null);

        FileEvidence? file = null;
        PathSecurityEvidence? security = null;
        switch (resolved.Kind)
        {
            case PathResolution.Invalid:
                checks.Add(new(prefix + "target", $"{what} {label}", CheckStatus.Fail, $"{rawTarget}: {resolved.Note} It was not opened."));
                break;
            case PathResolution.Network:
                checks.Add(new(prefix + "target", $"{what} {label}", CheckStatus.Warning, $"{resolved.Path}: {resolved.Note}"));
                break;
            case PathResolution.Unresolved:
                checks.Add(new(prefix + "target", $"{what} {label}", CheckStatus.Unknown, $"{rawTarget}: {resolved.Note}"));
                break;
            default:
                file = await _files.InspectAsync(resolved.Path!, cancellationToken).ConfigureAwait(false);
                checks.Add(FileChecks.TargetCheck(prefix, $"{what} {label}", resolved, file));
                if (file.Exists && file.Error is null)
                {
                    var signature = file.Signature ?? new SignatureEvidence(SignatureState.Unknown, SignatureKind.None, Problem: "not checked");
                    checks.Add(FileChecks.SignatureCheck(prefix, label, signature));
                    if (signature.State == SignatureState.Valid)
                        checks.Add(expectedPublishers is not null && strict
                            ? FileChecks.ExpectedPublisherCheck(prefix, label, signature, expectedPublishers)
                            : FileChecks.PublisherCheck(prefix, label, signature, context.Trusted?.Publisher, _familiarPublishers));
                    else if (strict)
                        checks.Add(new(prefix + "publisher", $"Publisher {label}", CheckStatus.Unknown,
                            "Without a valid signature the publisher cannot be confirmed, so the trusted definition does not apply."));
                    // folderVersion is only set for a trusted versioned definition.
                    if (folderVersion is not null)
                        checks.Add(FileChecks.IdentityCheck(prefix, label, file, context.Versioned!.Program, folderVersion));
                }
                if (file.Exists)
                {
                    if (_pathSecurity is not null)
                    {
                        security = FileChecks.InspectSecurity(_pathSecurity, resolved.Path!);
                        checks.Add(FileChecks.FolderSecurityCheck(prefix, label, security, context.Privileged, runAs.Count == 1 ? runAs : null));
                    }
                    else if (strict)
                    {
                        checks.Add(new(prefix + "folder", $"Folder permissions {label}", CheckStatus.Unknown,
                            "Folder permissions could not be checked here, so the trusted definition cannot be confirmed."));
                    }
                }
                break;
        }

        var program = WindowsPath.FileName(resolved.Path ?? WindowsPath.Unquote(rawTarget));
        if (!program.Contains('.')) program += ".exe";
        if (action.Kind == TaskActionKinds.Exec && HostPrograms.Contains(program))
        {
            checks.Add(new(prefix + "host", $"Host program {label}", CheckStatus.Warning,
                $"{program} runs whatever its arguments tell it to, so its signature says nothing about what this task does. " +
                $"Arguments: {(string.IsNullOrEmpty(action.Arguments) ? "(none)" : action.Arguments)}"));
        }

        return new(index, action.Kind, action.Describe(), clsid, location, rawTarget, resolved.Path, file, notes, security, package?.PackageFullName);
    }

    private VerificationCheck LoggedChangeCheck(PersistenceObservation observation, IReadOnlyList<FieldChange> changes,
        IReadOnlyList<VersionedMove>? moves, TrustedVersionedTask? versioned)
    {
        const string id = "logged-change";
        const string title = "Change in the alert";
        if (observation.Kind == PersistenceChangeKind.Added)
            return new(id, title, CheckStatus.Pass, "A new task. There is no earlier definition to compare with.");
        if (changes.Count == 0)
            return new(id, title, CheckStatus.Pass, "No field differs between the logged definitions.");

        var targets = changes.Where(TaskComparison.IsTargetChange).ToArray();
        if (targets.Length > 0 && moves is not null)
        {
            // Only the version folder of the same program changed; arguments, account, privileges,
            // enabled state and triggers are identical (VersionedUpdate returns null otherwise).
            var described = string.Join("; ", moves.Select(m => m.Describe()));
            var backwards = moves.Where(m => m.Direction != VersionDirection.Upgrade).ToArray();
            if (backwards.Length > 0)
                return new(id, title, CheckStatus.Fail,
                    $"The alert moved the task's program to an older or same-numbered version folder: {string.Join("; ", backwards.Select(m => $"{m.From} → {m.To}"))}. " +
                    "Updates install newer versions; rolling a program back can bring back weaknesses its updates fixed, and is used to weaken security software.");
            var unprotected = moves.Where(m => ServiceAnalysis.Classify(new ResolvedPath(PathResolution.Resolved, m.AfterPath, ""), _paths)
                != ServiceLocation.Protected).ToArray();
            if (unprotected.Length > 0)
                return new(id, title, CheckStatus.Fail,
                    $"The alert changed what the task runs, to a new version folder outside the Windows and Program Files folders: " +
                    $"{string.Join("; ", unprotected.Select(m => m.AfterPath))}. Anyone who can write there can choose what this task runs.");
            if (versioned is not null)
                return new(id, title, CheckStatus.Pass,
                    $"Only the version folder changed, to a newer version of {versioned.Component}: {described}. " +
                    "Arguments, account, privileges, enabled state and triggers are unchanged. The checks below verify the new folder and file.");
            return new(id, title, CheckStatus.Warning,
                $"Only the version folder of the same program changed, to a newer version: {described}. Arguments, account, privileges, " +
                "enabled state and triggers are unchanged. This task is not a trusted versioned component, so the new program needs review.");
        }
        if (targets.Length > 0)
            return new(id, title, CheckStatus.Fail, "The alert changed what the task runs: " + Describe(targets) + OtherChanges(changes, targets));
        var gains = changes.Where(c => TaskComparison.IsPrivilegeGain(c, _accounts)).ToArray();
        if (gains.Length > 0)
            return new(id, title, CheckStatus.Fail, "The alert gave the task more privileges (highest privileges, SYSTEM or Administrators): "
                + Describe(gains) + OtherChanges(changes, gains));
        var actions = changes.Where(c => c.Area == ChangeArea.Action).ToArray();
        if (actions.Length > 0)
            return new(id, title, CheckStatus.Warning, "The alert changed an action's arguments or data: " + Describe(actions) + OtherChanges(changes, actions));
        var principal = changes.Where(c => c.Area == ChangeArea.Principal).ToArray();
        if (principal.Length > 0)
            return new(id, title, CheckStatus.Warning, "The alert changed the account or privileges it runs with: " + Describe(principal) + OtherChanges(changes, principal));
        var enabled = changes.FirstOrDefault(c => c.Area == ChangeArea.Enabled && c.After == "true");
        if (enabled is not null)
            return new(id, title, CheckStatus.Warning, "The alert re-enabled a disabled task." + OtherChanges(changes, new[] { enabled }));
        var other = changes.Where(c => c.Area == ChangeArea.Other).ToArray();
        if (other.Length > 0)
            return new(id, title, CheckStatus.Warning, "The alert changed fields this check does not classify: " + Describe(other));
        var triggers = changes.Where(c => c.Area == ChangeArea.Schedule && !TaskComparison.IsTimingChange(c)).ToArray();
        if (triggers.Length > 0)
            return new(id, title, CheckStatus.Warning, "The alert changed what starts the task, not only when (a trigger added, removed, " +
                "or changed in type, event, user or enabled state): " + Describe(triggers) + OtherChanges(changes, triggers));
        return new(id, title, CheckStatus.Pass, "Only the schedule's timing or the enabled setting changed: " + Describe(changes)
            + ". What the task runs, what starts it and the account it runs as did not change.");
    }

    private static VerificationCheck SinceAlertCheck(IReadOnlyList<FieldChange> since, IReadOnlyList<string> unresolved)
    {
        const string id = "since-alert";
        const string title = "Current task vs. alert";
        var targets = since.Where(TaskComparison.IsTargetChange).ToArray();
        if (targets.Length > 0)
            return new(id, title, CheckStatus.Fail, "What the task runs has changed again since the alert: " + Describe(targets));
        var important = since.Where(c => c.Area is ChangeArea.Action or ChangeArea.Principal or ChangeArea.Enabled or ChangeArea.Other).ToArray();
        if (important.Length > 0)
            return new(id, title, CheckStatus.Warning, "The task has changed again since the alert: " + Describe(important));
        if (unresolved.Count > 0)
            return new(id, title, CheckStatus.Unknown, string.Join(" ", unresolved));
        if (since.Count > 0)
            return new(id, title, CheckStatus.Pass, "Unchanged since the alert apart from its schedule: " + Describe(since) + ".");
        return new(id, title, CheckStatus.Pass, "The current task matches the definition logged with the alert.");
    }

    private static VerificationCheck KnownConfigurationCheck(PersistenceObservation observation, IReadOnlyList<FieldChange> logged,
        TaskFacts current, TrustedTask? trusted)
    {
        const string id = "known-configuration";
        const string title = "Known configuration";
        if (trusted is not null)
        {
            var problems = new List<string>();
            if (current.Actions.Count != trusted.Actions.Count)
                problems.Add($"expected {trusted.Actions.Count} action(s), found {current.Actions.Count}");
            for (var i = 0; i < Math.Min(current.Actions.Count, trusted.Actions.Count); i++)
            {
                var expected = trusted.Actions[i];
                var actual = current.Actions[i];
                if (!string.Equals(expected.Kind, actual.Kind, StringComparison.Ordinal))
                    problems.Add($"action {i + 1} is {actual.Kind}, expected {expected.Kind}");
                else if (expected.ClassId is not null && !(WindowsPath.TryNormalizeClsid(actual.ClassId, out var c)
                    && string.Equals(c, expected.ClassId, StringComparison.OrdinalIgnoreCase)))
                    problems.Add($"action {i + 1} uses {actual.ClassId}, expected {expected.ClassId}");
            }
            return problems.Count == 0
                ? new(id, title, CheckStatus.Pass, $"A Windows component in the trusted baseline ({trusted.Reference}). Its actions have the expected type and class.")
                : new(id, title, CheckStatus.Fail, "Differs from the trusted baseline for this Windows component: " + string.Join("; ", problems) + ".");
        }
        if (observation.Kind == PersistenceChangeKind.Changed && observation.Before is not null
            && !logged.Any(c => c.Area is ChangeArea.Action or ChangeArea.Principal or ChangeArea.Other))
            return new(id, title, CheckStatus.Pass,
                "Not in the trusted baseline, but what it runs and its account are unchanged from the definition recorded before this alert. " +
                "That earlier recording was an inventory, not a safety verdict.");
        return new(id, title, CheckStatus.Warning,
            "Not in the trusted baseline and not recorded before in this form, so there is no known configuration to compare with.");
    }

    /// <summary>
    /// A trusted versioned component: one Exec action running its program with
    /// known arguments, as the expected account with the expected privileges.
    /// Arguments Windows is not known to use need review; they are not failed,
    /// because a change to them is already judged by the logged-change check.
    /// </summary>
    private VerificationCheck VersionedConfigurationCheck(TaskFacts current, TrustedVersionedTask versioned)
    {
        const string id = "known-configuration";
        const string title = "Known configuration";
        var problems = new List<(CheckStatus Status, string Text)>();
        if (current.Actions.Count != 1)
            problems.Add((CheckStatus.Fail, $"expected one action, found {current.Actions.Count}"));
        else if (current.Actions[0].Kind != TaskActionKinds.Exec)
            problems.Add((CheckStatus.Fail, $"action 1 is {current.Actions[0].Kind}, expected Exec"));
        else
        {
            var action = current.Actions[0];
            if (!versioned.Arguments.Any(a => string.Equals(a, action.Arguments?.Trim(), StringComparison.OrdinalIgnoreCase)))
                problems.Add((CheckStatus.Warning, $"its arguments \"{action.Arguments}\" are not ones Windows is known to use ({string.Join(" | ", versioned.Arguments)})"));
            if (!string.IsNullOrEmpty(action.WorkingDirectory))
                problems.Add((CheckStatus.Warning, $"it sets a working folder ({action.WorkingDirectory}), which Windows does not"));
        }
        var user = Accounts.Normalize(current.UserId ?? current.GroupId, _accounts);
        if (user is null)
            problems.Add((CheckStatus.Unknown, $"its account \"{current.UserId ?? current.GroupId}\" could not be resolved"));
        else if (!string.Equals(user, versioned.PrincipalSid, StringComparison.OrdinalIgnoreCase))
            problems.Add((CheckStatus.Fail, $"it runs as {Accounts.Describe(user)}, expected {Accounts.Describe(versioned.PrincipalSid)}"));
        if (!string.Equals(current.RunLevel, versioned.RunLevel, StringComparison.OrdinalIgnoreCase))
            problems.Add((CheckStatus.Warning, $"its run level is {current.RunLevel ?? "(not set)"}, expected {versioned.RunLevel}"));
        if (problems.Count == 0)
            return new(id, title, CheckStatus.Pass,
                $"A trusted versioned Windows component ({versioned.Component}; {versioned.Reference}). One action running {versioned.Program} " +
                $"with known arguments as {Accounts.Describe(versioned.PrincipalSid)}.");
        var worst = problems.MaxBy(p => ComResolver.Rank(p.Status)).Status;
        return new(id, title, worst, $"Differs from the trusted definition of {versioned.Component}: {string.Join("; ", problems.Select(p => p.Text))}.");
    }

    /// <summary>
    /// The program sits directly in a version folder under the component's root
    /// (<c>Root\&lt;version&gt;\Program</c>), spelled without anything the
    /// resolver had to rewrite. Anything else fails: the trusted definition
    /// names exactly one place.
    /// </summary>
    private VerificationCheck VersionedTargetCheck(string prefix, string label, TaskAction action, string rawTarget, ResolvedPath resolved,
        TrustedVersionedTask versioned, out FolderVersion? version)
    {
        version = null;
        var id = prefix + "baseline";
        var title = $"Expected file {label}";
        var root = WindowsPath.Resolve(versioned.VersionRoot, _paths, null, _ => false);
        if (root is not { Kind: PathResolution.Resolved, Path: not null })
            return new(id, title, CheckStatus.Unknown, $"{versioned.VersionRoot} could not be resolved on this machine, so the program's folder could not be checked.");
        // Anything inside the version root that is not root\<version>\program, and anything outside the Windows and
        // Program Files folders, fails. A program in another protected folder (an in-box copy that a platform update
        // has not replaced yet, for example) is not covered by the versioned definition, so it needs review.
        VerificationCheck OutsideVersionFolders(string detail) =>
            resolved.Path is not null && !WindowsPath.IsUnder(resolved.Path, root.Path!)
            && resolved.Kind == PathResolution.Resolved && ServiceAnalysis.Classify(resolved, _paths) == ServiceLocation.Protected
            && VersionedPaths.Strict(rawTarget, _paths) is { } plain && WindowsPath.SamePath(plain, resolved.Path)
                ? new(id, title, CheckStatus.Warning, detail + " It is in a protected folder, but the trusted versioned definition does not cover it.")
                : new(id, title, CheckStatus.Fail, detail);
        if (action.Kind != TaskActionKinds.Exec || resolved.Kind != PathResolution.Resolved || VersionedPaths.Strict(rawTarget, _paths) is not { } strict
            || !WindowsPath.SamePath(strict, resolved.Path))
            return OutsideVersionFolders($"The task runs {rawTarget}, which is not a plain path to {versioned.Program} in a version folder of {root.Path}.");
        var found = VersionedPaths.VersionUnder(resolved.Path, root.Path, out var fileName);
        if (found is null || !string.Equals(fileName, versioned.Program, StringComparison.OrdinalIgnoreCase))
            return OutsideVersionFolders($"The task runs {resolved.Path}, but the trusted definition expects {root.Path}\\<version>\\{versioned.Program}.");
        version = found;
        return new(id, title, CheckStatus.Pass, $"Runs {versioned.Program} from the version folder {found} of {root.Path}, as the trusted definition expects.");
    }

    /// <summary>
    /// The component's own services run from the same version folder as the
    /// task. A real platform update moves them together; a task pointed at a
    /// different version than the services is not what the updater does.
    /// The services' current configuration is read, not taken from alerts.
    /// </summary>
    private VerificationCheck ComponentCheck(TrustedVersionedTask versioned, string? taskProgram)
    {
        const string id = "component";
        const string title = "Component services";
        var root = WindowsPath.Resolve(versioned.VersionRoot, _paths, null, _ => false);
        var taskVersion = root.Path is null ? null : VersionedPaths.VersionUnder(taskProgram, root.Path, out _);
        if (taskVersion is null)
            return new(id, title, CheckStatus.Unknown, "The task's program is not in a version folder, so it could not be matched with the component's services.");
        if (_services is null)
            return new(id, title, CheckStatus.Unknown, $"The services of {versioned.Component} could not be read here, so the update is not corroborated.");
        var findings = new List<(CheckStatus Status, string Text)>();
        var matched = new List<string>();
        foreach (var anchor in versioned.AnchorServices)
        {
            ServiceReadResult read;
            try { read = _services.Read(anchor.Name); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
            {
                read = new(ServiceReadStatus.Error, Error: ex.Message);
            }
            switch (read.Status)
            {
                case ServiceReadStatus.NotFound:
                    if (anchor.Required) findings.Add((CheckStatus.Warning, $"{anchor.Name} is not installed, so nothing corroborates the update"));
                    continue;
                case ServiceReadStatus.AccessDenied or ServiceReadStatus.Error:
                    findings.Add((CheckStatus.Unknown, $"{anchor.Name} could not be read: {read.Error ?? "access denied"}"));
                    continue;
            }
            var (program, _) = ServiceAnalysis.SplitCommand(read.Definition!.ImagePath);
            var strict = VersionedPaths.Strict(program, _paths);
            var serviceVersion = VersionedPaths.VersionUnder(strict, root.Path!, out var serviceFile);
            if (serviceVersion is null || !string.Equals(serviceFile, anchor.Program, StringComparison.OrdinalIgnoreCase))
                findings.Add((CheckStatus.Warning, $"{anchor.Name} runs {program}, not {anchor.Program} from a version folder of {root.Path}"));
            else if (serviceVersion.CompareTo(taskVersion) != 0)
                findings.Add((CheckStatus.Warning, $"{anchor.Name} runs version {serviceVersion}, but the task runs version {taskVersion}"));
            else
                matched.Add($"{anchor.Name} ({anchor.Program})");
        }
        if (findings.Count == 0 && matched.Count > 0)
            return new(id, title, CheckStatus.Pass,
                $"{string.Join(" and ", matched)} run from the same version folder, {taskVersion}, so the services and the task were updated together.");
        if (findings.Count == 0)
            return new(id, title, CheckStatus.Warning, $"None of the services of {versioned.Component} is installed, so nothing corroborates the update.");
        var worst = findings.MaxBy(f => ComResolver.Rank(f.Status)).Status;
        return new(id, title, worst, string.Join("; ", findings.Select(f => f.Text)) + ".");
    }

    /// <summary>
    /// A per-user packaged-COM task: one COM handler from the definition's set,
    /// running as the user whose folder it is in, with limited rights.
    /// </summary>
    private VerificationCheck PackagedConfigurationCheck(TaskFacts current, TrustedPackagedComTask packaged, string folderSid)
    {
        const string id = "known-configuration";
        const string title = "Known configuration";
        var problems = new List<(CheckStatus Status, string Text)>();
        if (current.Actions.Count != 1)
            problems.Add((CheckStatus.Fail, $"expected one action, found {current.Actions.Count}"));
        else if (current.Actions[0].Kind != TaskActionKinds.ComHandler)
            problems.Add((CheckStatus.Fail, $"action 1 is {current.Actions[0].Kind}, expected a COM handler"));
        else if (!WindowsPath.TryNormalizeClsid(current.Actions[0].ClassId, out var clsid)
            || !packaged.ClassIds.Contains(clsid, StringComparer.OrdinalIgnoreCase))
            problems.Add((CheckStatus.Warning, $"its handler {current.Actions[0].ClassId} is not one of the classes this Windows feature uses"));
        var user = Accounts.Normalize(current.UserId, _accounts);
        if (user is null)
            problems.Add((CheckStatus.Unknown, $"its account \"{current.UserId}\" could not be resolved, so it could not be matched with the folder's user {folderSid}"));
        else if (!string.Equals(user, folderSid, StringComparison.OrdinalIgnoreCase))
            problems.Add((CheckStatus.Fail, $"it runs as {Accounts.Describe(user)}, but sits in the folder of {folderSid}"));
        if (!string.IsNullOrEmpty(current.GroupId))
            problems.Add((CheckStatus.Warning, $"it also names the group {current.GroupId}"));
        if (!string.Equals(current.RunLevel, "Limited", StringComparison.OrdinalIgnoreCase))
            problems.Add((CheckStatus.Fail, $"it runs with {current.RunLevel ?? "(unknown)"} privileges; these tasks run with limited rights"));
        if (problems.Count == 0)
            return new(id, title, CheckStatus.Pass,
                $"Matches the trusted definition of a Windows feature task ({packaged.Reference}): one COM handler from its known classes, " +
                "running as the folder's own user with limited rights. The checks below verify the handler's package, file and signature.");
        var worst = problems.MaxBy(p => ComResolver.Rank(p.Status)).Status;
        return new(id, title, worst, "Differs from the trusted definition of this Windows feature: " + string.Join("; ", problems.Select(p => p.Text)) + ".");
    }

    /// <summary>The class must be registered by the expected in-box package and nothing else.</summary>
    private static VerificationCheck PackageCheck(string prefix, string label, TrustedPackagedComTask packaged, ComResolution com)
    {
        var id = prefix + "package";
        var title = $"Handler package {label}";
        if (com.Package is null)
            return new(id, title, com.Status == CheckStatus.Pass ? CheckStatus.Fail : CheckStatus.Unknown, com.Status == CheckStatus.Pass
                ? $"The class is registered under CLSID ({com.Effective?.Location}), not by {packaged.PackageFamilyName}. Windows registers this feature's handlers through its package."
                : $"The class's registration by {packaged.PackageFamilyName} could not be confirmed (see COM registration).");
        return packaged.IsExpectedPackage(com.Package.PackageFullName)
            ? new(id, title, CheckStatus.Pass, $"Registered by {com.Package.PackageFullName}, Windows' in-box package {packaged.PackageFamilyName}.")
            : new(id, title, CheckStatus.Fail, $"Registered by {com.Package.PackageFullName}, not by Windows' in-box package {packaged.PackageFamilyName}.");
    }

    /// <summary>
    /// The handler is the package's own server, in the package's folder under
    /// the Windows SystemApps folder, which only Windows servicing writes.
    /// </summary>
    private VerificationCheck PackagedTargetCheck(string prefix, string label, ResolvedPath resolved, TrustedPackagedComTask packaged,
        PackagedComRegistration package)
    {
        var id = prefix + "baseline";
        var title = $"Expected file {label}";
        var expectedFolder = _paths.SystemRoot.TrimEnd('\\') + @"\SystemApps\" + packaged.PackageFamilyName;
        var expectedFile = expectedFolder + "\\" + packaged.Server;
        if (package.InstallLocation is null || !WindowsPath.SamePath(package.InstallLocation.Trim(), expectedFolder))
            return new(id, title, CheckStatus.Fail,
                $"Package {package.PackageFullName} is installed in {package.InstallLocation ?? "(unknown)"}, but Windows installs {packaged.PackageFamilyName} in {expectedFolder}.");
        if (resolved.Kind != PathResolution.Resolved || !WindowsPath.SamePath(resolved.Path, expectedFile))
            return new(id, title, CheckStatus.Warning,
                $"The package serves the class with {resolved.Path ?? package.Server}, not {expectedFile}, the server this feature is known to use.");
        return new(id, title, CheckStatus.Pass, $"Served by {expectedFile}, inside the package's folder in SystemApps.");
    }

    /// <summary>SYSTEM, Administrators, or highest privileges: someone who can replace what it runs gains those rights.</summary>
    private bool RunsPrivileged(TaskFacts task)
    {
        if (string.Equals(task.RunLevel, "Highest", StringComparison.OrdinalIgnoreCase)) return true;
        var account = Accounts.Normalize(task.UserId ?? task.GroupId, _accounts);
        return account is null || account is Accounts.LocalSystem or Accounts.Administrators;
    }

    private VerificationCheck BaselineTargetCheck(string prefix, string label, TaskAction action, string? clsid, ResolvedPath resolved, TrustedAction expected)
    {
        var want = WindowsPath.Resolve(expected.Target, _paths, null, _ => false);
        if (resolved.Kind is PathResolution.Resolved or PathResolution.SearchOrder && WindowsPath.SamePath(resolved.Path, want.Path))
            return new(prefix + "baseline", $"Expected file {label}", CheckStatus.Pass, $"Points at {resolved.Path}, as the trusted baseline expects.");
        var subject = action.Kind == TaskActionKinds.ComHandler ? $"{clsid ?? action.ClassId} is registered to" : "The task runs";
        return new(prefix + "baseline", $"Expected file {label}", CheckStatus.Fail,
            $"{subject} {resolved.Path ?? "(unresolved)"}, but the trusted baseline expects {want.Path ?? expected.Target}.");
    }

    private VerificationCheck WindowsLocationCheck(string prefix, string label, string path)
    {
        var allowed = new[] { _paths.SystemRoot }
            .Concat(new[] { "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432" }.Select(v => _paths.Variables.TryGetValue(v, out var p) ? p : null))
            .Concat(new[] { _paths.Variables.TryGetValue("ProgramData", out var data) ? data + @"\Microsoft\Windows Defender\Platform" : null })
            .Where(p => !string.IsNullOrEmpty(p)).Select(p => p!);
        return allowed.Any(root => WindowsPath.IsUnder(path, root))
            ? new(prefix + "location", $"Location {label}", CheckStatus.Pass, "A task in the \\Microsoft\\Windows folder that runs a file from a Windows or program folder.")
            : new(prefix + "location", $"Location {label}", CheckStatus.Warning,
                $"A task in the \\Microsoft\\Windows folder normally runs Windows' own files, but this one runs {path}. Malware often hides tasks there.");
    }

    /// <summary>
    /// The accounts whose per-user registrations apply: the task's own user,
    /// or every signed-in user for tasks that run as whoever is signed in.
    /// </summary>
    private IReadOnlyList<string> RunAsSids(TaskFacts task, out string? note)
    {
        note = null;
        var user = Accounts.Normalize(task.UserId, _accounts);
        if (user is not null && Accounts.IsUserSid(user)) return new[] { user };
        IReadOnlyList<string> loaded;
        try { loaded = _registry.LoadedUserSids(); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            loaded = Array.Empty<string>();
            note = "Signed-in users could not be listed: " + ex.Message;
        }
        if (task.UserId is not null && user is null)
            note = $"The task's account \"{task.UserId}\" could not be resolved, so per-user registrations of every signed-in user were checked.";
        return loaded.Where(Accounts.IsSid).ToArray();
    }

    private Func<string, string?>? AccountVariables(IReadOnlyList<string> runAs)
    {
        if (runAs.Count != 1) return null;
        var profile = _accounts.ProfilePath(runAs[0]);
        if (string.IsNullOrWhiteSpace(profile)) return null;
        profile = profile.TrimEnd('\\');
        return name => name.ToUpperInvariant() switch
        {
            "USERPROFILE" => profile,
            "LOCALAPPDATA" => profile + @"\AppData\Local",
            "APPDATA" => profile + @"\AppData\Roaming",
            _ => null,
        };
    }

    private string DescribePrincipal(TaskFacts task)
    {
        var account = task.UserId ?? task.GroupId ?? "(not set)";
        var sid = Accounts.Normalize(account, _accounts);
        var name = sid is null ? account : Accounts.Describe(sid);
        return task.RunLevel == "Highest" ? $"{name} with highest privileges" : name;
    }

    private static string Describe(IEnumerable<FieldChange> changes) =>
        string.Join("; ", changes.Take(8).Select(c => $"{c.Field}: {Show(c.Before)} → {Show(c.After)}"));

    private static string OtherChanges(IReadOnlyList<FieldChange> all, IReadOnlyCollection<FieldChange> shown)
    {
        var rest = all.Except(shown).ToArray();
        return rest.Length == 0 ? "." : ". Also changed: " + Describe(rest) + ".";
    }

    private static string Show(string? value) => value is null ? "(none)" : value.Length <= 200 ? $"\"{value}\"" : $"\"{value[..200]}…\"";
}

/// <summary>Reads fields from a certificate subject such as <c>CN=Microsoft Windows, O=Microsoft Corporation, …</c>.</summary>
public static class CertificateNames
{
    public static string? CommonName(string? subject) => Field(subject, "CN");

    public static string? Organization(string? subject) => Field(subject, "O");

    public static string? Field(string? subject, string key)
    {
        if (string.IsNullOrEmpty(subject)) return null;
        var parts = new List<string>();
        var current = new System.Text.StringBuilder();
        var quoted = false;
        foreach (var c in subject)
        {
            if (c == '"') quoted = !quoted;
            if ((c == ',' || c == ';') && !quoted)
            {
                parts.Add(current.ToString());
                current.Clear();
                continue;
            }
            current.Append(c);
        }
        parts.Add(current.ToString());
        foreach (var part in parts)
        {
            var equals = part.IndexOf('=');
            if (equals <= 0 || !string.Equals(part[..equals].Trim(), key, StringComparison.OrdinalIgnoreCase)) continue;
            return WindowsPath.Unquote(part[(equals + 1)..].Trim());
        }
        return null;
    }
}
