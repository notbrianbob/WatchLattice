using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using WatchLattice.Common.Alerts;
using WatchLattice.Persistence.Tests.Verification;
using WatchLattice.Persistence.Verification;
using Xunit;

namespace WatchLattice.Persistence.Tests;

/// <summary>How the auditor grades service and WMI subscription changes.</summary>
public sealed class ServiceAndWmiAuditTests : IDisposable
{
    private const string Wmi = WindowsPersistenceProvider.WmiSourcePrefix + "root/subscription";
    private const string Platform = @"C:\ProgramData\Microsoft\Windows Defender\Platform";
    private readonly string _directory = Directory.CreateTempSubdirectory("watchlattice-svc-").FullName;
    private readonly Provider _provider = new();
    private readonly Alerts _alerts = new();
    private readonly Evidence _evidence = new();

    private PersistenceAuditor Auditor(bool verified = true)
    {
        _evidence.Verifies = verified;
        return new(_provider, Options.Create(new PersistenceOptions { BaselinePath = Path.Join(_directory, "baseline.json") }),
            NullLogger<PersistenceAuditor>.Instance, _alerts, _evidence, TaskScenarios.Paths);
    }

    private async Task<ProtectionAlert> ChangeAsync(string source, PersistenceEntry? before, PersistenceEntry? after, bool verified = true)
    {
        var auditor = Auditor(verified);
        _provider.Sources = new[] { new PersistenceSource(source, before is null ? Array.Empty<PersistenceEntry>() : new[] { before }) };
        await auditor.CheckOnceAsync(default);
        _alerts.Items.Clear();
        _provider.Sources = new[] { new PersistenceSource(source, after is null ? Array.Empty<PersistenceEntry>() : new[] { after }) };
        await auditor.CheckOnceAsync(default);
        return Assert.Single(_alerts.Items);
    }

    private static PersistenceEntry Service(string imagePath, string? dll = null) =>
        new("Svc", new ServiceDefinition(0x10, 2, imagePath, dll, null, null).ToProjection());

    [Fact]
    public async Task NewWmiSubscription_IsCritical_AndRemovalIsInfo()
    {
        var consumer = new PersistenceEntry("Consumer/CommandLineEventConsumer/Updater", "{\"CommandLineTemplate\":\"powershell -enc AAAA\"}");
        var added = await ChangeAsync(Wmi, null, consumer);
        Assert.Equal("ENTRY_ADDED", added.Code);
        Assert.Equal(AlertSeverity.Critical, added.Severity);
        Assert.Contains("WMI event subscription", added.Title);
        Assert.Contains("filter, consumer and binding", added.Message);

        var removed = await ChangeAsync(Wmi + "2", consumer, null);
        Assert.Equal(AlertSeverity.Info, removed.Severity);
    }

    [Fact]
    public async Task NewServiceFromAUserWritableFolder_IsCritical_WithOrWithoutVerification()
    {
        var alert = await ChangeAsync(ServiceVerifier.SourceId, null, Service(@"""C:\Users\Bob\AppData\Roaming\svc.exe"""), verified: false);
        Assert.Equal(AlertSeverity.Critical, alert.Severity);
        Assert.Contains("user-writable", alert.Title);
    }

    [Fact]
    public async Task NewServiceFromProgramFiles_IsAWarning()
    {
        var alert = await ChangeAsync(ServiceVerifier.SourceId, null, Service(@"""C:\Program Files\Vendor\svc.exe"""));
        Assert.Equal(AlertSeverity.Warning, alert.Severity);
        Assert.Equal("Autostart entry added", alert.Title);
    }

    [Fact]
    public async Task VersionFolderUpdate_IsInfo_OnlyWhenVerificationFollows()
    {
        var before = Service($@"""{Platform}\4.18.1-0\MsMpEng.exe""");
        var after = Service($@"""{Platform}\4.18.2-0\MsMpEng.exe""");

        var verified = await ChangeAsync(ServiceVerifier.SourceId, before, after);
        Assert.Equal(AlertSeverity.Info, verified.Severity);
        Assert.Contains("updated in place", verified.Title);

        Directory.Delete(_directory, recursive: true);
        Directory.CreateDirectory(_directory);
        var unverified = await ChangeAsync(ServiceVerifier.SourceId, before, after, verified: false);
        Assert.Equal(AlertSeverity.Warning, unverified.Severity);
    }

    [Fact]
    public async Task ServiceDllSwap_StaysAWarning()
    {
        var alert = await ChangeAsync(ServiceVerifier.SourceId,
            Service(@"%SystemRoot%\System32\svchost.exe -k netsvcs", @"%SystemRoot%\System32\good.dll"),
            Service(@"%SystemRoot%\System32\svchost.exe -k netsvcs", @"%SystemRoot%\System32\evil.dll"));
        Assert.Equal(AlertSeverity.Warning, alert.Severity);
    }

    [Fact]
    public async Task ServiceRollback_IsNeverRoutine()
    {
        var alert = await ChangeAsync(ServiceVerifier.SourceId,
            Service($@"""{Platform}\4.18.2-0\MsMpEng.exe"""), Service($@"""{Platform}\4.18.1-0\MsMpEng.exe"""));
        Assert.Equal(AlertSeverity.Warning, alert.Severity);
        Assert.DoesNotContain("updated in place", alert.Title, StringComparison.Ordinal);
    }

    private const string DefenderTask = @"\Microsoft\Windows\Windows Defender\Windows Defender Verification";
    private const string TaskSource = "ScheduledTasks/S-1-5-18";

    private static PersistenceEntry DefenderEntry(string version, string arguments = "-IdleTask -TaskName WdVerification") =>
        new(DefenderTask, TaskScenarios.ExecProjection($@"{Platform}\{version}\MpCmdRun.exe", arguments));

    [Fact]
    public async Task TaskVersionUpdate_IsInfo_AndCorrelatesWithTheServices()
    {
        var alert = await ChangeAsync(TaskSource, DefenderEntry("4.18.26100.4-0"), DefenderEntry("4.18.26110.10-0"));
        Assert.Equal(AlertSeverity.Info, alert.Severity);
        Assert.Contains("updated in place", alert.Title, StringComparison.Ordinal);

        Directory.Delete(_directory, recursive: true);
        Directory.CreateDirectory(_directory);
        var service = await ChangeAsync(ServiceVerifier.SourceId,
            Service($@"""{Platform}\4.18.26100.4-0\MsMpEng.exe"""), Service($@"""{Platform}\4.18.26110.10-0\MsMpEng.exe"""));

        Assert.NotNull(alert.Correlation);
        Assert.Equal(alert.Correlation, service.Correlation);
        Assert.Contains("4.18.26110.10-0", alert.Correlation, StringComparison.Ordinal);
    }

    [Fact]
    public async Task TaskVersionUpdate_StaysAWarning_WithoutVerification()
    {
        var alert = await ChangeAsync(TaskSource, DefenderEntry("4.18.26100.4-0"), DefenderEntry("4.18.26110.10-0"), verified: false);
        Assert.Equal(AlertSeverity.Warning, alert.Severity);
    }

    [Fact]
    public async Task TaskRollback_IsAWarningWithItsOwnTitle()
    {
        var alert = await ChangeAsync(TaskSource, DefenderEntry("4.18.26110.10-0"), DefenderEntry("4.18.26100.4-0"));
        Assert.Equal(AlertSeverity.Warning, alert.Severity);
        Assert.Contains("older version", alert.Title, StringComparison.Ordinal);
    }

    [Fact]
    public async Task TaskMoveWithChangedArguments_IsNotAnUpdateAndHasNoCorrelation()
    {
        var alert = await ChangeAsync(TaskSource, DefenderEntry("4.18.26100.4-0"), DefenderEntry("4.18.26110.10-0", "-RemoveDefinitions -All"));
        Assert.Equal(AlertSeverity.Warning, alert.Severity);
        Assert.Null(alert.Correlation);
    }

    [Fact]
    public async Task TaskMovedIntoAWritableFolder_StaysAWarning()
    {
        var alert = await ChangeAsync(TaskSource,
            new PersistenceEntry(DefenderTask, TaskScenarios.ExecProjection(@"C:\Users\Public\1.0.0\MpCmdRun.exe", "x")),
            new PersistenceEntry(DefenderTask, TaskScenarios.ExecProjection(@"C:\Users\Public\1.0.1\MpCmdRun.exe", "x")));
        Assert.Equal(AlertSeverity.Warning, alert.Severity);
    }

    private static string SoftLanding(string clsid = "{F576B2F9-7850-4226-ADB0-E5993FED4F02}", string runLevel = "Limited") =>
        TaskScenarios.ComHandlerProjection(clsid, "2026-12-14T09:00:00", "Owner", runLevel);

    [Fact]
    public async Task SoftLandingTaskWithTheTrustedShape_IsInfo_WhenVerified()
    {
        var path = $@"\SoftLanding\{TaskScenarios.User}\SoftLandingCreativeManagementTask";
        var alert = await ChangeAsync(TaskSource, null, new PersistenceEntry(path, SoftLanding()));
        Assert.Equal(AlertSeverity.Info, alert.Severity);
        Assert.Contains("Windows feature task", alert.Title, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("{11111111-2222-3333-4444-555555555555}", "Limited", true)]
    [InlineData("{F576B2F9-7850-4226-ADB0-E5993FED4F02}", "Highest", true)]
    [InlineData("{F576B2F9-7850-4226-ADB0-E5993FED4F02}", "Limited", false)]
    public async Task SoftLandingTasksOfAnotherShape_OrUnverified_StayWarnings(string clsid, string runLevel, bool verified)
    {
        var path = $@"\SoftLanding\{TaskScenarios.User}\Task";
        var alert = await ChangeAsync(TaskSource, null, new PersistenceEntry(path, SoftLanding(clsid, runLevel)), verified);
        Assert.Equal(AlertSeverity.Warning, alert.Severity);
    }

    [Fact]
    public void WmiInventory_ParsesLikeTasks()
    {
        var entries = WindowsPersistenceProvider.ParseWmiSubscriptions(
            "[{\"Id\":\"Filter/SCM Event Log Filter\",\"Command\":\"{}\"},{\"Id\":\"Binding/__EventFilter/A -> CommandLineEventConsumer/B\",\"Command\":\"{}\"}]");
        Assert.Equal(2, entries.Count);
        Assert.Throws<InvalidDataException>(() => WindowsPersistenceProvider.ParseWmiSubscriptions("[{\"Id\":\"A\",\"Command\":\"x\"},{\"Id\":\"a\",\"Command\":\"y\"}]"));
        Assert.Empty(WindowsPersistenceProvider.ParseWmiSubscriptions("[]"));
    }

    public void Dispose()
    {
        if (Directory.Exists(_directory)) Directory.Delete(_directory, recursive: true);
    }

    private sealed class Provider : IPersistenceProvider
    {
        public IReadOnlyList<PersistenceSource> Sources { get; set; } = Array.Empty<PersistenceSource>();
        public Task<IReadOnlyList<PersistenceSource>> ReadAsync(CancellationToken cancellationToken) => Task.FromResult(Sources);
    }

    private sealed class Evidence : IChangeEvidenceSink
    {
        public bool Verifies { get; set; }
        public bool Stage(string resource, PersistenceObservation observation) => Verifies;
    }

    private sealed class Alerts : ICorrelatedAlertPublisher
    {
        public List<ProtectionAlert> Items { get; } = new();
        public void Publish(string module, string code, AlertSeverity severity, string title, string message, string? resource = null) =>
            Items.Add(new(Guid.NewGuid(), DateTimeOffset.UtcNow, module, code, severity, title, message, resource));
        public void Publish(string module, string code, AlertSeverity severity, string title, string message, string? resource, string? correlation) =>
            Items.Add(new(Guid.NewGuid(), DateTimeOffset.UtcNow, module, code, severity, title, message, resource, Correlation: correlation));
    }
}
