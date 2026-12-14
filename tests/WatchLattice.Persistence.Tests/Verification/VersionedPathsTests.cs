using WatchLattice.Persistence.Verification;
using Xunit;
using static WatchLattice.Persistence.Tests.Verification.TaskScenarios;

namespace WatchLattice.Persistence.Tests.Verification;

public sealed class VersionedPathsTests
{
    private const string Platform = @"C:\ProgramData\Microsoft\Windows Defender\Platform";

    [Theory]
    [InlineData("4.18.26100.4-0", "4.18.26110.10-0", VersionDirection.Upgrade)]
    [InlineData("4.18.26110.10-0", "4.18.26100.4-0", VersionDirection.Downgrade)]
    [InlineData("4.18.26100.4-0", "4.18.26100.4-1", VersionDirection.Upgrade)]
    [InlineData("4.18.26100.4-0", "4.18.26100.4-00", VersionDirection.Same)]
    [InlineData("1.9", "1.10", VersionDirection.Upgrade)]
    [InlineData("2.0.0", "10.0.0", VersionDirection.Upgrade)]
    public void Direction_ComparesNumbersNotText(string from, string to, VersionDirection expected)
    {
        var move = VersionedPaths.Analyze($@"{Platform}\{from}\MpCmdRun.exe", $@"{Platform}\{to}\MpCmdRun.exe", Paths);
        Assert.NotNull(move);
        Assert.Equal(expected, move!.Direction);
        Assert.Equal(Platform, move.Root, ignoreCase: true);
        Assert.Equal("MpCmdRun.exe", move.RelativePath, ignoreCase: true);
    }

    [Theory]
    [InlineData(@"C:\A\1.0\x.exe", @"C:\A\1.1\y.exe")]                 // the file changed too
    [InlineData(@"C:\A\1.0\B\x.exe", @"C:\A\1.1\C\x.exe")]             // two folders changed
    [InlineData(@"C:\A\old\x.exe", @"C:\A\new\x.exe")]                 // not versions
    [InlineData(@"C:\A\1.0\x.exe", @"C:\A\1.0\x.exe")]                 // nothing changed
    [InlineData(@"C:\A\1.0\x.exe", @"C:\A\1.1\..\1.0\x.exe")]          // rewritten by the resolver
    [InlineData(@"C:\A\1.0\x.exe", @"C:\A\1.1.\x.exe")]                // trailing dot
    [InlineData(@"C:\A\1.0\x.exe", @"C:\PROGRA~1\1.1\x.exe")]          // short name
    [InlineData(@"C:\A\1.0\x.exe", @"%APPDATA%\1.1\x.exe")]            // per-account variable
    [InlineData(@"C:\A\1.0\x.exe", @"x.exe")]                          // search order
    [InlineData(@"C:\A\1.0\x.exe", "")]
    [InlineData(@"C:\A\1.0\x.exe", @"C:\A\1.1.1.1.1\x.exe")]           // too many parts
    [InlineData(@"C:\A\1.0\x.exe", @"C:\A\１.1\x.exe")]                // non-ASCII digit
    public void NonVersionMoves_AreNotRecognized(string before, string after) =>
        Assert.Null(VersionedPaths.Analyze(before, after, Paths));

    [Fact]
    public void CorrelationKey_IsTheSameForAServiceAndATaskOfOneUpdate()
    {
        var task = VersionedPaths.Analyze($@"{Platform}\4.18.1-0\MpCmdRun.exe", $@"{Platform}\4.18.2-0\MpCmdRun.exe", Paths)!;
        var service = VersionedPaths.Analyze($@"""{Platform}\4.18.1-0\MsMpEng.exe""", $@"""{Platform}\4.18.2-0\MsMpEng.exe""", Paths)!;
        Assert.Equal(task.CorrelationKey, service.CorrelationKey);
        var other = VersionedPaths.Analyze($@"{Platform}\4.18.1-0\MpCmdRun.exe", $@"{Platform}\4.18.3-0\MpCmdRun.exe", Paths)!;
        Assert.NotEqual(task.CorrelationKey, other.CorrelationKey);
    }

    [Theory]
    [InlineData("4.18.26110.10 (WinBuild.160101.0800)", true)]
    [InlineData("4.18.26110.10", true)]
    [InlineData("4.18.26110.1", false)]
    [InlineData("4.18.26110.100", false)]
    [InlineData("4.18.2008.9 (WinBuild.160101.0800)", false)]
    [InlineData("", false)]
    public void FileVersion_MustMatchTheFolder(string fileVersion, bool matches)
    {
        Assert.True(FolderVersion.TryParse("4.18.26110.10-0", out var folder));
        Assert.Equal(matches, folder.MatchesFileVersion(fileVersion));
    }

    [Theory]
    [InlineData(Platform + @"\4.18.1-0\MpCmdRun.exe", "4.18.1-0")]
    [InlineData(Platform + @"\4.18.1-0\sub\MpCmdRun.exe", null)]
    [InlineData(Platform + @"\MpCmdRun.exe", null)]
    [InlineData(@"C:\ProgramData\Microsoft\Windows Defender\PlatformX\4.18.1-0\MpCmdRun.exe", null)]
    public void VersionUnder_OnlyAcceptsRootVersionFile(string path, string? expected) =>
        Assert.Equal(expected, VersionedPaths.VersionUnder(path, Platform, out _)?.Text);
}
