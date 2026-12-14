using WatchLattice.Persistence.Verification;
using Xunit;
using static WatchLattice.Persistence.Tests.Verification.TaskScenarios;

namespace WatchLattice.Persistence.Tests.Verification;

/// <summary>
/// The Defender platform update from the 2026-12-14 alert export
/// (4.18.26100.4-0 → 4.18.26110.10-0): only the version folder of
/// MpCmdRun.exe changed in four Defender tasks, and WinDefend / MDCoreSvc
/// moved to the same version. The legitimate update must pass; every
/// variation an attacker could use must not.
/// </summary>
public sealed class DefenderUpdateVerificationTests
{
    private const string Platform = @"C:\ProgramData\Microsoft\Windows Defender\Platform";
    private const string OldVersion = "4.18.26100.4-0";
    private const string NewVersion = "4.18.26110.10-0";
    private const string TaskPath = @"\Microsoft\Windows\Windows Defender\Windows Defender Verification";
    private const string Arguments = "-IdleTask -TaskName WdVerification";
    private const string PublisherSubject = "CN=Microsoft Windows Publisher, O=Microsoft Corporation, L=Redmond, S=Washington, C=US";

    private static string Program(string version) => $@"{Platform}\{version}\MpCmdRun.exe";

    private static SignatureEvidence WindowsPublisher => new(SignatureState.Valid, SignatureKind.Embedded, PublisherSubject,
        "CN=Microsoft Windows Production PCA 2011, O=Microsoft Corporation, L=Redmond, S=Washington, C=US", "C0FFEE", true);

    private readonly FakeTaskSource _tasks = new();
    private readonly FakeComRegistry _registry = new();
    private readonly FakeAccounts _accounts = new();
    private readonly FakeFiles _files = new();
    private readonly FakeServiceSource _services = new();
    private readonly FakePathSecurity _security = new();
    private bool _withServices = true;
    private bool _withSecurity = true;

    public DefenderUpdateVerificationTests()
    {
        _tasks.Tasks[TaskPath] = new(TaskReadStatus.Found, ExecXml(Program(NewVersion), Arguments));
        AddProgram(NewVersion);
        Service("WinDefend", $"\"{Platform}\\{NewVersion}\\MsMpEng.exe\"");
        Service("MDCoreSvc", $"\"{Platform}\\{NewVersion}\\MpDefenderCoreService.exe\"");
    }

    private void AddProgram(string version, SignatureEvidence? signature = null, string original = "MpCmdRun.exe", string? fileVersion = null) =>
        _files.Files[Program(version)] = new FileEvidence(Program(version), true, 1_234_567, "AA11", fileVersion ?? version.Split('-')[0] + " (WinBuild.160101.0800)",
            OriginalFilename: original, Signature: signature ?? WindowsPublisher);

    private void Service(string name, string imagePath) =>
        _services.Services[name] = new(ServiceReadStatus.Found, new ServiceDefinition(0x10, 2, imagePath, null, "LocalSystem", null));

    private Task<VerificationRun> VerifyAsync(PersistenceObservation observation, string taskPath = TaskPath)
    {
        var verifier = new ScheduledTaskVerifier(_tasks, _registry, _accounts, _files, Paths, null,
            _withServices ? _services : null, _withSecurity ? _security : null);
        return new PersistenceVerificationEngine(new IEntryVerifier[] { verifier }, _accounts)
            .VerifyAsync(observation, VerificationTrigger.Automatic, CancellationToken.None);
    }

    private static PersistenceObservation Update(string from = OldVersion, string to = NewVersion, string? afterArguments = null,
        string afterUser = "SYSTEM", string taskPath = TaskPath, string? afterProgram = null) =>
        Changed(taskPath, ExecProjection(Program(from), Arguments), ExecProjection(afterProgram ?? Program(to), afterArguments ?? Arguments, user: afterUser));

    // ---------- the legitimate update ----------

    [Fact]
    public async Task TheExportedPlatformUpdate_PassesWithEveryCheckAndNamesTheComponent()
    {
        var run = await VerifyAsync(Update());

        Assert.True(run.Outcome == VerificationOutcome.ChecksPassed, run.Describe());
        Assert.Equal(CheckStatus.Pass, run.Check("logged-change").Status);
        Assert.Equal(CheckStatus.Pass, run.Check("known-configuration").Status);
        Assert.Equal(CheckStatus.Pass, run.Check("action1.baseline").Status);
        Assert.Equal(CheckStatus.Pass, run.Check("action1.publisher").Status);
        Assert.Equal(CheckStatus.Pass, run.Check("action1.identity").Status);
        Assert.Equal(CheckStatus.Pass, run.Check("action1.folder").Status);
        Assert.Equal(CheckStatus.Pass, run.Check("component").Status);
        Assert.Equal($"Microsoft Defender platform {OldVersion} → {NewVersion}", run.Component);
        Assert.Contains(Program(NewVersion), _security.Inspected);
    }

    [Theory]
    [InlineData(@"\Microsoft\Windows\Windows Defender\Windows Defender Cache Maintenance", "-IdleTask -TaskName WdCacheMaintenance")]
    [InlineData(@"\Microsoft\Windows\Windows Defender\Windows Defender Cleanup", "-IdleTask -TaskName WdCleanup")]
    [InlineData(@"\Microsoft\Windows\Windows Defender\Windows Defender Scheduled Scan", "Scan -ScheduleJob -ScanTrigger 55 -IdleScheduledJob")]
    [InlineData(@"\Microsoft\Windows\Windows Defender\Windows Defender Scheduled Scan", "Scan -ScheduleJob -ScanTrigger 55")]
    public async Task AllFourDefenderTasks_PassTheSameUpdate(string taskPath, string arguments)
    {
        _tasks.Tasks[taskPath] = new(TaskReadStatus.Found, ExecXml(Program(NewVersion), arguments));
        var observation = Changed(taskPath, ExecProjection(Program(OldVersion), arguments), ExecProjection(Program(NewVersion), arguments));

        var run = await VerifyAsync(observation, taskPath);

        Assert.True(run.Outcome == VerificationOutcome.ChecksPassed, run.Describe());
    }

    [Fact]
    public async Task OptionalCoreService_MayBeMissing()
    {
        _services.Services.Remove("MDCoreSvc");

        var run = await VerifyAsync(Update());

        Assert.True(run.Outcome == VerificationOutcome.ChecksPassed, run.Describe());
    }

    // ---------- changed arguments, principals, privileges ----------

    [Fact]
    public async Task ChangedArgumentsAlongsideTheMove_AreNotAnUpdate()
    {
        _tasks.Tasks[TaskPath] = new(TaskReadStatus.Found, ExecXml(Program(NewVersion), "-RemoveDefinitions -All"));

        var run = await VerifyAsync(Update(afterArguments: "-RemoveDefinitions -All"));

        Assert.Equal(VerificationOutcome.Suspicious, run.Outcome);
        Assert.Equal(CheckStatus.Fail, run.Check("logged-change").Status);
        Assert.Null(run.Component);
    }

    [Fact]
    public async Task UnknownArgumentsNow_NeedReviewEvenWithoutALoggedChange()
    {
        _tasks.Tasks[TaskPath] = new(TaskReadStatus.Found, ExecXml(Program(NewVersion), "-IdleTask -TaskName WdVerification -Extra"));

        var run = await VerifyAsync(Update());

        Assert.NotEqual(VerificationOutcome.ChecksPassed, run.Outcome);
        Assert.Equal(CheckStatus.Warning, run.Check("known-configuration").Status);
    }

    [Fact]
    public async Task WorkingFolderAdded_NeedsReview()
    {
        _tasks.Tasks[TaskPath] = new(TaskReadStatus.Found, ExecXml(Program(NewVersion), Arguments, workingDirectory: @"C:\Users\Public"));

        var run = await VerifyAsync(Update());

        Assert.NotEqual(VerificationOutcome.ChecksPassed, run.Outcome);
    }

    [Fact]
    public async Task AccountChangedWithTheMove_IsNotAnUpdate()
    {
        var run = await VerifyAsync(Update(afterUser: "Administrators"));

        Assert.Equal(VerificationOutcome.Suspicious, run.Outcome);
        Assert.Null(run.Component);
    }

    [Fact]
    public async Task TaskNowRunsAsAnotherAccount_Fails()
    {
        _tasks.Tasks[TaskPath] = new(TaskReadStatus.Found, ExecXml(Program(NewVersion), Arguments, userId: User));

        var run = await VerifyAsync(Update());

        Assert.Equal(VerificationOutcome.Suspicious, run.Outcome);
        Assert.Equal(CheckStatus.Fail, run.Check("known-configuration").Status);
    }

    // ---------- signatures, publishers, identity ----------

    [Fact]
    public async Task InvalidSignature_Fails()
    {
        AddProgram(NewVersion, new SignatureEvidence(SignatureState.Invalid, SignatureKind.Embedded, PublisherSubject, Problem: "hash mismatch"));

        var run = await VerifyAsync(Update());

        Assert.Equal(VerificationOutcome.Suspicious, run.Outcome);
        Assert.Equal(CheckStatus.Fail, run.Check("action1.signature").Status);
        Assert.Equal(CheckStatus.Unknown, run.Check("action1.publisher").Status);
    }

    [Fact]
    public async Task UnsignedProgram_IsNotTrusted()
    {
        AddProgram(NewVersion, SignatureEvidence.NotSigned);

        var run = await VerifyAsync(Update());

        Assert.NotEqual(VerificationOutcome.ChecksPassed, run.Outcome);
    }

    [Theory]
    [InlineData("CN=Contoso Ltd, O=Contoso Ltd, C=US")]
    [InlineData("CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US")]
    [InlineData("CN=Microsoft Windows Publisher Evil, O=Microsoft Corporation, C=US")]
    public async Task AnyOtherPublisher_EvenAnotherMicrosoftCertificate_Fails(string subject)
    {
        AddProgram(NewVersion, WindowsPublisher with { Subject = subject });

        var run = await VerifyAsync(Update());

        Assert.Equal(VerificationOutcome.Suspicious, run.Outcome);
        Assert.Equal(CheckStatus.Fail, run.Check("action1.publisher").Status);
    }

    [Fact]
    public async Task RenamedMicrosoftProgram_FailsTheIdentityCheck()
    {
        // A genuinely signed Microsoft binary dropped in as MpCmdRun.exe: the signature alone proves nothing.
        AddProgram(NewVersion, original: "PowerShell.EXE.MUI");

        var run = await VerifyAsync(Update());

        Assert.Equal(VerificationOutcome.Suspicious, run.Outcome);
        Assert.Equal(CheckStatus.Fail, run.Check("action1.identity").Status);
    }

    [Fact]
    public async Task FileVersionThatDoesNotMatchItsFolder_Fails()
    {
        AddProgram(NewVersion, fileVersion: "4.18.2008.9 (WinBuild.160101.0800)");

        var run = await VerifyAsync(Update());

        Assert.Equal(VerificationOutcome.Suspicious, run.Outcome);
        Assert.Equal(CheckStatus.Fail, run.Check("action1.identity").Status);
    }

    [Fact]
    public async Task MissingVersionResource_IsInconclusiveNotAPass()
    {
        _files.Files[Program(NewVersion)] = new FileEvidence(Program(NewVersion), true, 1, "AA11", Signature: WindowsPublisher);

        var run = await VerifyAsync(Update());

        Assert.Equal(VerificationOutcome.NeedsReview, run.Outcome);
        Assert.Equal(CheckStatus.Unknown, run.Check("action1.identity").Status);
    }

    // ---------- writable folders and redirected paths ----------

    [Fact]
    public async Task VersionFolderWritableByUsers_Fails()
    {
        _security.Paths[Program(NewVersion)] = new(Program(NewVersion), PathSecurityState.WritableByOthers,
            new[] { @"BUILTIN\Users: write data" }, Array.Empty<string>(), new[] { Program(NewVersion) }, WriterSids: new[] { "S-1-5-32-545" });

        var run = await VerifyAsync(Update());

        Assert.Equal(VerificationOutcome.Suspicious, run.Outcome);
        Assert.Equal(CheckStatus.Fail, run.Check("action1.folder").Status);
    }

    [Fact]
    public async Task VersionFolderThatIsAJunction_Fails()
    {
        _security.Paths[Program(NewVersion)] = new(Program(NewVersion), PathSecurityState.Protected, Array.Empty<string>(),
            new[] { $@"{Platform}\{NewVersion} → C:\Users\Public\x" }, new[] { Program(NewVersion) });

        var run = await VerifyAsync(Update());

        Assert.Equal(VerificationOutcome.Suspicious, run.Outcome);
        Assert.Equal(CheckStatus.Fail, run.Check("action1.folder").Status);
    }

    [Fact]
    public async Task PermissionsThatCannotBeRead_AreInconclusive()
    {
        _security.Override = path => throw new UnauthorizedAccessException("denied");

        var run = await VerifyAsync(Update());

        Assert.Equal(VerificationOutcome.NeedsReview, run.Outcome);
        Assert.Equal(CheckStatus.Unknown, run.Check("action1.folder").Status);
    }

    [Theory]
    [InlineData(@"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26110.10-0\..\..\..\..\Users\Public\MpCmdRun.exe")]
    [InlineData(@"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26110.10-0\sub\MpCmdRun.exe")]
    [InlineData(@"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26110.10-0.\MpCmdRun.exe")]
    [InlineData(@"C:\PROGRA~3\Microsoft\Windows Defender\Platform\4.18.26110.10-0\MpCmdRun.exe")]
    [InlineData(@"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26110.10-0\MpCmdRun.exe:stream")]
    public async Task RedirectedOrDisguisedPaths_AreNotTheTrustedProgram(string target)
    {
        _tasks.Tasks[TaskPath] = new(TaskReadStatus.Found, ExecXml(target, Arguments));
        _files.Files[target] = _files.Files[Program(NewVersion)] with { Path = target };

        var run = await VerifyAsync(Update(afterProgram: target));

        Assert.True(run.Outcome != VerificationOutcome.ChecksPassed, run.Describe());
        Assert.Null(run.Component);
    }

    [Fact]
    public async Task AnInBoxCopyInProgramFiles_NeedsReviewButIsNotSuspicious()
    {
        // Machines whose Defender platform was never updated run the in-box copy; the versioned definition does not cover it.
        const string inBox = @"C:\Program Files\Windows Defender\MpCmdRun.exe";
        _tasks.Tasks[TaskPath] = new(TaskReadStatus.Found, ExecXml(inBox, Arguments));
        _files.Files[inBox] = _files.Files[Program(NewVersion)] with { Path = inBox };

        var run = await VerifyAsync(Added(TaskPath, ExecProjection(inBox, Arguments)));

        Assert.Equal(VerificationOutcome.NeedsReview, run.Outcome);
        Assert.Equal(CheckStatus.Warning, run.Check("action1.baseline").Status);
    }

    [Fact]
    public async Task ANewTaskRunningFromAUserFolder_Fails()
    {
        const string planted = @"C:\Users\Public\MpCmdRun.exe";
        _tasks.Tasks[TaskPath] = new(TaskReadStatus.Found, ExecXml(planted, Arguments));
        _files.Files[planted] = _files.Files[Program(NewVersion)] with { Path = planted };

        var run = await VerifyAsync(Added(TaskPath, ExecProjection(planted, Arguments)));

        Assert.Equal(VerificationOutcome.Suspicious, run.Outcome);
        Assert.Equal(CheckStatus.Fail, run.Check("action1.baseline").Status);
    }

    [Fact]
    public async Task MoveOutOfThePlatformFolder_Fails()
    {
        const string elsewhere = @"C:\ProgramData\Contoso\4.18.26110.10-0\MpCmdRun.exe";
        var observation = Changed(TaskPath, ExecProjection(@"C:\ProgramData\Contoso\4.18.26100.4-0\MpCmdRun.exe", Arguments),
            ExecProjection(elsewhere, Arguments));
        _tasks.Tasks[TaskPath] = new(TaskReadStatus.Found, ExecXml(elsewhere, Arguments));

        var run = await VerifyAsync(observation);

        Assert.Equal(VerificationOutcome.Suspicious, run.Outcome);
        Assert.Equal(CheckStatus.Fail, run.Check("logged-change").Status);
    }

    // ---------- rollbacks ----------

    private void MoveEverythingTo(string version)
    {
        AddProgram(version);
        _tasks.Tasks[TaskPath] = new(TaskReadStatus.Found, ExecXml(Program(version), Arguments));
        Service("WinDefend", $"\"{Platform}\\{version}\\MsMpEng.exe\"");
        Service("MDCoreSvc", $"\"{Platform}\\{version}\\MpDefenderCoreService.exe\"");
    }

    [Fact]
    public async Task ADifferentlySpelledFolderOfTheSameVersion_IsNotAnUpdate()
    {
        // 4.18.26100.4-00 is the same version as 4.18.26100.4-0 in another folder: no updater does that.
        MoveEverythingTo("4.18.26100.4-00");

        var run = await VerifyAsync(Update(OldVersion, "4.18.26100.4-00"));

        Assert.Equal(VerificationOutcome.Suspicious, run.Outcome);
        Assert.Equal(CheckStatus.Fail, run.Check("logged-change").Status);
    }

    [Fact]
    public async Task ANewerReleaseSuffix_IsAnUpgrade()
    {
        MoveEverythingTo("4.18.26100.4-1");

        var run = await VerifyAsync(Update(OldVersion, "4.18.26100.4-1"));

        Assert.True(run.Outcome == VerificationOutcome.ChecksPassed, run.Describe());
    }

    [Fact]
    public async Task Rollback_FailsTheLoggedChange()
    {
        AddProgram(OldVersion);
        _tasks.Tasks[TaskPath] = new(TaskReadStatus.Found, ExecXml(Program(OldVersion), Arguments));
        Service("WinDefend", $"\"{Platform}\\{OldVersion}\\MsMpEng.exe\"");

        var run = await VerifyAsync(Update(NewVersion, OldVersion));

        Assert.Equal(VerificationOutcome.Suspicious, run.Outcome);
        Assert.Equal(CheckStatus.Fail, run.Check("logged-change").Status);
        Assert.Contains("older", run.Check("logged-change").Detail, StringComparison.Ordinal);
        Assert.Null(run.Component);
    }

    // ---------- correlation with the services ----------

    [Fact]
    public async Task ServiceStillOnTheOldVersion_NeedsReview()
    {
        Service("WinDefend", $"\"{Platform}\\{OldVersion}\\MsMpEng.exe\"");

        var run = await VerifyAsync(Update());

        Assert.Equal(VerificationOutcome.NeedsReview, run.Outcome);
        Assert.Equal(CheckStatus.Warning, run.Check("component").Status);
    }

    [Fact]
    public async Task ServiceRunningSomethingElse_NeedsReview()
    {
        Service("WinDefend", @"C:\Users\Public\MsMpEng.exe");

        var run = await VerifyAsync(Update());

        Assert.Equal(CheckStatus.Warning, run.Check("component").Status);
        Assert.NotEqual(VerificationOutcome.ChecksPassed, run.Outcome);
    }

    [Fact]
    public async Task RequiredServiceMissing_NeedsReview()
    {
        _services.Services.Clear();

        var run = await VerifyAsync(Update());

        Assert.Equal(CheckStatus.Warning, run.Check("component").Status);
        Assert.NotEqual(VerificationOutcome.ChecksPassed, run.Outcome);
    }

    [Fact]
    public async Task UnreadableService_IsInconclusive()
    {
        _services.Services["WinDefend"] = new(ServiceReadStatus.AccessDenied, Error: "access denied");

        var run = await VerifyAsync(Update());

        Assert.Equal(CheckStatus.Unknown, run.Check("component").Status);
        Assert.Equal(VerificationOutcome.NeedsReview, run.Outcome);
    }

    // ---------- incomplete evidence ----------

    [Fact]
    public async Task WithoutServiceEvidence_TheUpdateStaysInconclusive()
    {
        _withServices = false;

        var run = await VerifyAsync(Update());

        Assert.Equal(VerificationOutcome.NeedsReview, run.Outcome);
        Assert.Equal(CheckStatus.Unknown, run.Check("component").Status);
    }

    [Fact]
    public async Task WithoutPermissionEvidence_TheUpdateStaysInconclusive()
    {
        _withSecurity = false;

        var run = await VerifyAsync(Update());

        Assert.Equal(VerificationOutcome.NeedsReview, run.Outcome);
        Assert.Equal(CheckStatus.Unknown, run.Check("action1.folder").Status);
    }

    [Fact]
    public async Task ProgramMissing_IsNotAPass()
    {
        _files.Files.Remove(Program(NewVersion));

        var run = await VerifyAsync(Update());

        Assert.NotEqual(VerificationOutcome.ChecksPassed, run.Outcome);
    }

    [Fact]
    public async Task UnreadableTask_IsInconclusive()
    {
        _tasks.Tasks[TaskPath] = new(TaskReadStatus.AccessDenied);

        var run = await VerifyAsync(Update());

        Assert.Equal(VerificationOutcome.NeedsReview, run.Outcome);
    }

    // ---------- tasks that are not trusted versioned components ----------

    [Fact]
    public async Task AVersionMoveInAnUntrustedTask_NeedsReviewInsteadOfPassing()
    {
        const string task = @"\Contoso\Updater";
        const string root = @"C:\Program Files\Contoso";
        var after = $@"{root}\2.1.0\updater.exe";
        _tasks.Tasks[task] = new(TaskReadStatus.Found, ExecXml(after, "/silent"));
        _files.Add(after, WindowsPublisher with { Subject = "CN=Contoso Ltd, O=Contoso Ltd, C=US" });
        var observation = Changed(task, ExecProjection($@"{root}\2.0.0\updater.exe", "/silent"), ExecProjection(after, "/silent"));

        var run = await VerifyAsync(observation, task);

        Assert.Equal(CheckStatus.Warning, run.Check("logged-change").Status);
        Assert.NotEqual(VerificationOutcome.ChecksPassed, run.Outcome);
        Assert.Null(run.Component);
    }

    [Fact]
    public async Task ATaskNamedLikeDefenderInAnotherFolder_GetsNoTrust()
    {
        const string task = @"\Windows Defender Verification";
        _tasks.Tasks[task] = new(TaskReadStatus.Found, ExecXml(Program(NewVersion), Arguments));

        var run = await VerifyAsync(Update(taskPath: task), task);

        Assert.Null(run.Component);
        Assert.Equal(CheckStatus.Warning, run.Check("logged-change").Status);
    }
}
