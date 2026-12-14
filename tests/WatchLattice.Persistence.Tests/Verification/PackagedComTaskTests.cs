using WatchLattice.Persistence.Verification;
using Xunit;
using static WatchLattice.Persistence.Tests.Verification.TaskScenarios;

namespace WatchLattice.Persistence.Tests.Verification;

/// <summary>
/// Windows' SoftLanding tasks (\SoftLanding\&lt;user SID&gt;\…) run COM handlers
/// that the in-box package MicrosoftWindows.Client.CBS registers through
/// Packaged COM, not under HKLM\…\CLSID. Before, they were reported as "not
/// registered" and needed review on every daily re-creation.
/// </summary>
public sealed class PackagedComTaskTests
{
    private const string Clsid = "{F576B2F9-7850-4226-ADB0-E5993FED4F02}";
    private const string FullName = "MicrosoftWindows.Client.CBS_1000.26100.84.0_x64__cw5n1h2txyewy";
    private const string Install = @"C:\Windows\SystemApps\MicrosoftWindows.Client.CBS_cw5n1h2txyewy";
    private const string Server = Install + @"\SoftLandingTask\SoftLandingTask.exe";
    private static readonly string TaskPath = $@"\SoftLanding\{User}\SoftLandingCreativeManagementTask";

    private readonly FakeTaskSource _tasks = new();
    private readonly FakeComRegistry _registry = new();
    private readonly FakeAccounts _accounts = new();
    private readonly FakeFiles _files = new();
    private readonly FakePathSecurity _security = new();
    private readonly FakePackagedCom _packaged = new();
    private bool _withSecurity = true;

    public PackagedComTaskTests()
    {
        _accounts.Sids["Owner"] = User;
        Task(Clsid);
        _packaged.Add(Registration());
        _files.Add(Server, MicrosoftCatalog);
    }

    private static PackagedComRegistration Registration(string fullName = FullName, string? server = @"SoftLandingTask\SoftLandingTask.exe",
        string? install = Install, string clsid = Clsid) =>
        new($@"HKLM\SOFTWARE\Classes\PackagedCom\Package\{fullName}\Class\{clsid}", clsid, fullName, server, false, "SoftLanding", install);

    private void Task(string clsid, string userId = User, string runLevel = "LeastPrivilege", string? path = null) =>
        _tasks.Tasks[path ?? TaskPath] = new(TaskReadStatus.Found, ComHandlerXml(clsid, "2026-12-14T09:00:00", userId, runLevel));

    private static PersistenceObservation Created(string clsid = Clsid, string user = "Owner", string runLevel = "Limited", string? path = null) =>
        Added(path ?? TaskPath, ComHandlerProjection(clsid, "2026-12-14T09:00:00", user, runLevel));

    private Task<VerificationRun> VerifyAsync(PersistenceObservation observation)
    {
        var verifier = new ScheduledTaskVerifier(_tasks, _registry, _accounts, _files, Paths, null, null,
            _withSecurity ? _security : null, _packaged);
        return new PersistenceVerificationEngine(new IEntryVerifier[] { verifier }, _accounts)
            .VerifyAsync(observation, VerificationTrigger.Automatic, CancellationToken.None);
    }

    [Fact]
    public async Task TheWindowsSoftLandingTask_Passes()
    {
        var run = await VerifyAsync(Created());

        Assert.True(run.Outcome == VerificationOutcome.ChecksPassed, run.Describe());
        Assert.Equal(CheckStatus.Pass, run.Check("action1.registration").Status);
        Assert.Equal(CheckStatus.Pass, run.Check("action1.package").Status);
        Assert.Equal(CheckStatus.Pass, run.Check("action1.baseline").Status);
        Assert.Equal(CheckStatus.Pass, run.Check("known-configuration").Status);
        Assert.Equal(FullName, run.Actions.Single().Package);
        Assert.Equal(Server, run.Actions.Single().ResolvedPath);
    }

    [Theory]
    [InlineData("{AF28889E-B0FD-494C-9FB0-D3B058A96B34}")]
    [InlineData("{F47D8C53-0B74-4A66-959D-367710AB1F84}")]
    public async Task TheOtherKnownClasses_AlsoPass(string clsid)
    {
        Task(clsid);
        _packaged.Add(Registration(clsid: clsid));

        var run = await VerifyAsync(Created(clsid));

        Assert.True(run.Outcome == VerificationOutcome.ChecksPassed, run.Describe());
    }

    [Fact]
    public async Task AnUnrecognizedClass_IsNotTrustedEvenInTheSoftLandingFolder()
    {
        const string other = "{11111111-2222-3333-4444-555555555555}";
        Task(other);
        _packaged.Add(Registration(clsid: other));

        var run = await VerifyAsync(Created(other));

        Assert.NotEqual(VerificationOutcome.ChecksPassed, run.Outcome);
        Assert.Equal(CheckStatus.Warning, run.Check("known-configuration").Status);
    }

    [Fact]
    public async Task AClassRegisteredByNoOne_IsUnrecognized()
    {
        _packaged.Classes.Clear();

        var run = await VerifyAsync(Created());

        Assert.NotEqual(VerificationOutcome.ChecksPassed, run.Outcome);
        Assert.NotEqual(CheckStatus.Pass, run.Check("action1.registration").Status);
    }

    [Fact]
    public async Task AnotherPackageServingTheClass_Fails()
    {
        _packaged.Classes.Clear();
        _packaged.Add(Registration("Contoso.Tips_1.0.0.0_x64__abcdefghijklm", install: @"C:\Program Files\WindowsApps\Contoso.Tips_1.0.0.0_x64__abcdefghijklm"));
        _files.Add(@"C:\Program Files\WindowsApps\Contoso.Tips_1.0.0.0_x64__abcdefghijklm\SoftLandingTask\SoftLandingTask.exe", MicrosoftCatalog);

        var run = await VerifyAsync(Created());

        Assert.Equal(VerificationOutcome.Suspicious, run.Outcome);
        Assert.Equal(CheckStatus.Fail, run.Check("action1.package").Status);
    }

    [Fact]
    public async Task TwoPackagesClaimingTheClass_NeedReview()
    {
        _packaged.Add(Registration("MicrosoftWindows.Client.CBS_1000.26100.99.0_x64__cw5n1h2txyewy"));

        var run = await VerifyAsync(Created());

        Assert.NotEqual(VerificationOutcome.ChecksPassed, run.Outcome);
    }

    [Fact]
    public async Task ThePackageInstalledOutsideSystemApps_Fails()
    {
        const string moved = @"C:\Users\Public\CBS";
        _packaged.Classes.Clear();
        _packaged.Add(Registration(install: moved));
        _files.Add(moved + @"\SoftLandingTask\SoftLandingTask.exe", MicrosoftCatalog);

        var run = await VerifyAsync(Created());

        Assert.Equal(VerificationOutcome.Suspicious, run.Outcome);
        Assert.Equal(CheckStatus.Fail, run.Check("action1.baseline").Status);
    }

    [Fact]
    public async Task AnUnknownInstallLocation_IsInconclusive()
    {
        _packaged.Classes.Clear();
        _packaged.Add(Registration(install: null));

        var run = await VerifyAsync(Created());

        Assert.NotEqual(VerificationOutcome.ChecksPassed, run.Outcome);
        Assert.Equal(CheckStatus.Unknown, run.Check("action1.registration").Status);
    }

    [Theory]
    [InlineData(@"..\..\..\Users\Public\evil.exe")]
    [InlineData(@"C:\Users\Public\evil.exe")]
    [InlineData(@"\\server\share\evil.exe")]
    public async Task AServerThatEscapesThePackage_Fails(string server)
    {
        _packaged.Classes.Clear();
        _packaged.Add(Registration(server: server));

        var run = await VerifyAsync(Created());

        Assert.Equal(VerificationOutcome.Suspicious, run.Outcome);
        Assert.Equal(CheckStatus.Fail, run.Check("action1.registration").Status);
    }

    [Fact]
    public async Task AnotherServerInsideThePackage_NeedsReview()
    {
        _packaged.Classes.Clear();
        _packaged.Add(Registration(server: @"Other\Other.exe"));
        _files.Add(Install + @"\Other\Other.exe", MicrosoftCatalog);

        var run = await VerifyAsync(Created());

        Assert.NotEqual(VerificationOutcome.ChecksPassed, run.Outcome);
        Assert.Equal(CheckStatus.Warning, run.Check("action1.baseline").Status);
    }

    [Fact]
    public async Task APerUserRegistrationOverridingThePackagedClass_IsAHijack()
    {
        _registry.User(User, Clsid, @"C:\Users\Owner\AppData\Local\Temp\evil.dll");
        _files.Add(@"C:\Users\Owner\AppData\Local\Temp\evil.dll", SignatureEvidence.NotSigned);

        var run = await VerifyAsync(Created());

        Assert.Equal(VerificationOutcome.Suspicious, run.Outcome);
    }

    [Fact]
    public async Task AClassicRegistrationInsteadOfThePackage_Fails()
    {
        _packaged.Classes.Clear();
        _registry.Machine(Clsid, @"C:\Windows\System32\sppcext.dll");
        _files.Add(Dll, MicrosoftCatalog);

        var run = await VerifyAsync(Created());

        Assert.Equal(VerificationOutcome.Suspicious, run.Outcome);
        Assert.Equal(CheckStatus.Fail, run.Check("action1.package").Status);
    }

    [Theory]
    [InlineData("HighestAvailable")]
    public async Task ElevatedRunLevel_IsPrivilegeEscalation(string runLevel)
    {
        Task(Clsid, runLevel: runLevel);

        var run = await VerifyAsync(Created(runLevel: "Highest"));

        Assert.Equal(VerificationOutcome.Suspicious, run.Outcome);
        Assert.Equal(CheckStatus.Fail, run.Check("known-configuration").Status);
    }

    [Fact]
    public async Task RunningAsSystemInAUsersFolder_Fails()
    {
        Task(Clsid, userId: "S-1-5-18");

        var run = await VerifyAsync(Created(user: "SYSTEM"));

        Assert.Equal(VerificationOutcome.Suspicious, run.Outcome);
        Assert.Equal(CheckStatus.Fail, run.Check("known-configuration").Status);
    }

    [Fact]
    public async Task RunningAsAnotherUser_Fails()
    {
        Task(Clsid, userId: "S-1-5-21-1111111111-2222222222-3333333333-1002");

        var run = await VerifyAsync(Created(user: "S-1-5-21-1111111111-2222222222-3333333333-1002"));

        Assert.Equal(VerificationOutcome.Suspicious, run.Outcome);
    }

    [Fact]
    public async Task AnUnresolvableAccount_IsInconclusive()
    {
        Task(Clsid, userId: "Somebody");

        var run = await VerifyAsync(Created(user: "Somebody"));

        Assert.NotEqual(VerificationOutcome.ChecksPassed, run.Outcome);
        Assert.Equal(CheckStatus.Unknown, run.Check("known-configuration").Status);
    }

    [Theory]
    [InlineData(@"\SoftLanding\Evil")]
    [InlineData(@"\SoftLanding\S-1-5-18\Task")]
    [InlineData(@"\SoftLanding\S-1-5-21-1111111111-2222222222-3333333333-1001\Sub\Task")]
    [InlineData(@"\Other\S-1-5-21-1111111111-2222222222-3333333333-1001\Task")]
    public async Task TasksOutsideTheExactFolderLayout_GetNoTrust(string path)
    {
        Task(Clsid, path: path);

        var run = await VerifyAsync(Created(path: path));

        Assert.NotEqual(VerificationOutcome.ChecksPassed, run.Outcome);
        Assert.DoesNotContain(run.Checks, c => c.Id == "action1.package");
    }

    [Fact]
    public async Task InvalidSignature_Fails()
    {
        _files.Add(Server, MicrosoftCatalog with { State = SignatureState.Invalid, Problem = "hash mismatch" });

        var run = await VerifyAsync(Created());

        Assert.Equal(VerificationOutcome.Suspicious, run.Outcome);
    }

    [Fact]
    public async Task UnexpectedPublisher_Fails()
    {
        _files.Add(Server, MicrosoftCatalog with { Subject = "CN=Contoso Ltd, O=Contoso Ltd, C=US" });

        var run = await VerifyAsync(Created());

        Assert.Equal(VerificationOutcome.Suspicious, run.Outcome);
        Assert.Equal(CheckStatus.Fail, run.Check("action1.publisher").Status);
    }

    [Fact]
    public async Task WithoutPermissionEvidence_ItStaysInconclusive()
    {
        _withSecurity = false;

        var run = await VerifyAsync(Created());

        Assert.Equal(VerificationOutcome.NeedsReview, run.Outcome);
    }

    [Fact]
    public async Task AServerFolderOthersCanWrite_NeedsReview()
    {
        _security.Paths[Server] = new(Server, PathSecurityState.WritableByOthers, new[] { "Everyone: write" }, Array.Empty<string>(),
            new[] { Server }, WriterSids: new[] { "S-1-1-0" });

        var run = await VerifyAsync(Created());

        Assert.NotEqual(VerificationOutcome.ChecksPassed, run.Outcome);
        Assert.NotEqual(CheckStatus.Pass, run.Check("action1.folder").Status);
    }
}
