using WatchLattice.Common.Alerts;
using Xunit;
using static WatchLattice.HostsProxyWatchdog.HostsProxyEvaluator;

namespace WatchLattice.HostsProxyWatchdog.Tests;

/// <summary>
/// Tailscale's MagicDNS block, as it appeared in the 2026-12-14 alert export
/// (device names changed). Recognition needs every piece of evidence; any
/// missing or contradicting piece leaves the alert as it was.
/// </summary>
public sealed class TailscaleHostsTests
{
    private const string Block = """
        # TailscaleHostsSectionStart
        # This section contains MagicDNS entries for Tailscale.
        # Do not edit this section manually.

        100.86.83.55 desktop-a desktop-a.tail760411.ts.net
        100.103.104.119 laptop-b laptop-b.tail760411.ts.net

        # TailscaleHostsSectionEnd
        """;

    private const string Base = "127.0.0.1 localhost\n";
    private static readonly HostsProxyWatchdogOptions Defaults = new();
    private static readonly TailscaleInstall Verified = new(true, "Tailscale's service runs its signed tailscaled.exe from a protected folder.");

    private static HostsFileSnapshot Snapshot(string text, TailscaleInstall? install = null) => new()
    {
        Path = @"C:\Windows\System32\drivers\etc\hosts",
        Entries = TestData.Entries(text),
        Tailscale = TailscaleHosts.Parse(text),
        TailscaleInstall = install ?? Verified,
    };

    private static HostsProxyChange? Compare(string before, string after, TailscaleInstall? install = null, HostsProxyWatchdogOptions? options = null) =>
        CompareHosts(TestData.Baseline(before), TestData.Entries(after), "hosts", options ?? Defaults, Snapshot(after, install));

    [Fact]
    public void TheExportedBlock_IsWellFormed()
    {
        var section = TailscaleHosts.Parse(Base + Block)!;
        Assert.True(section.WellFormed, string.Join("; ", section.Problems));
        Assert.Equal("tail760411.ts.net", section.Tailnet);
        Assert.Equal(new[] { "100.86.83.55" }, section.Entries["desktop-a.tail760411.ts.net"]);
        Assert.Equal(4, section.Entries.Count);
    }

    [Fact]
    public void NoBlock_IsNull() => Assert.Null(TailscaleHosts.Parse(Base));

    [Fact]
    public void AddedMagicDnsEntries_AreInfo_AndSayWhatWasChecked()
    {
        var change = Compare(Base, Base + Block)!;

        Assert.Equal(AlertSeverity.Info, change.Severity);
        Assert.Equal("Hosts file changed: Tailscale MagicDNS entries", change.Title);
        Assert.Contains("tail760411.ts.net", change.Message, StringComparison.Ordinal);
        Assert.Contains(Verified.Detail, change.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void ADeviceLeavingTheTailnet_IsInfo()
    {
        // Line by line, so the test holds whether the file was checked out with LF or CRLF.
        var after = Base + string.Join("\n", Block.Split('\n').Where(l => !l.Contains("laptop-b", StringComparison.Ordinal)));

        var change = Compare(Base + Block, after)!;

        Assert.Equal(AlertSeverity.Info, change.Severity);
        Assert.Contains("Tailscale MagicDNS", change.Title, StringComparison.Ordinal);
    }

    [Fact]
    public void WithoutAVerifiedInstall_ItStaysAWarning()
    {
        var change = Compare(Base, Base + Block, new TailscaleInstall(false, "tailscaled.exe is not signed by an expected publisher."))!;

        Assert.Equal(AlertSeverity.Warning, change.Severity);
        Assert.Contains("not recognized", change.Message, StringComparison.Ordinal);
        Assert.Contains("not signed", change.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void WithRecognitionTurnedOff_ItStaysAWarning()
    {
        var change = Compare(Base, Base + Block, options: new HostsProxyWatchdogOptions { RecognizeTailscale = false })!;
        Assert.Equal(AlertSeverity.Warning, change.Severity);
    }

    [Theory]
    [InlineData("100.86.83.55 desktop-a desktop-a.tail760411.ts.net", "203.0.113.9 desktop-a desktop-a.tail760411.ts.net")]   // outside 100.64.0.0/10
    [InlineData("100.86.83.55 desktop-a desktop-a.tail760411.ts.net", "100.128.0.1 desktop-a desktop-a.tail760411.ts.net")]   // just past the range
    [InlineData("100.86.83.55 desktop-a desktop-a.tail760411.ts.net", "100.86.83.55 desktop-a desktop-a.example.com")]        // not ts.net
    [InlineData("100.86.83.55 desktop-a desktop-a.tail760411.ts.net", "100.86.83.55 desktop-a desktop-a.evil.ts.net.example.com")]
    [InlineData("100.86.83.55 desktop-a desktop-a.tail760411.ts.net", "100.86.83.55 desktop-a desktop-a.other.ts.net")]       // a second tailnet
    [InlineData("100.86.83.55 desktop-a desktop-a.tail760411.ts.net", "100.86.83.55 router desktop-a.tail760411.ts.net")]     // short name of another device
    [InlineData("100.86.83.55 desktop-a desktop-a.tail760411.ts.net", "100.86.83.55 login.example")]                          // no MagicDNS name
    [InlineData("100.86.83.55 desktop-a desktop-a.tail760411.ts.net", "100.86.83.55 a.b.tail760411.ts.net")]                  // wrong shape
    public void ABlockWithAnyNonMagicDnsEntry_IsNotRecognized(string original, string replacement)
    {
        var after = Base + Block.Replace(original, replacement, StringComparison.Ordinal);

        Assert.False(TailscaleHosts.Parse(after)!.WellFormed);
        Assert.NotEqual(AlertSeverity.Info, Compare(Base, after)!.Severity);
    }

    [Fact]
    public void AProtectedHostInsideTheBlock_IsStillCritical()
    {
        var after = Base + Block.Replace("100.86.83.55 desktop-a desktop-a.tail760411.ts.net",
            "100.86.83.55 desktop-a desktop-a.tail760411.ts.net\n100.86.83.56 download.windowsupdate.com", StringComparison.Ordinal);

        Assert.Equal(AlertSeverity.Critical, Compare(Base, after)!.Severity);
    }

    [Fact]
    public void AnEntryOutsideTheBlock_KeepsTheWarning_AndIsListedFirst()
    {
        var after = Base + "203.0.113.7 bank.test\n" + Block;

        var change = Compare(Base, after)!;

        Assert.Equal(AlertSeverity.Warning, change.Severity);
        Assert.Contains("[Tailscale MagicDNS]", change.Message, StringComparison.Ordinal);
        Assert.True(change.Message.IndexOf("bank.test", StringComparison.Ordinal) < change.Message.IndexOf("[Tailscale MagicDNS]", StringComparison.Ordinal));
    }

    [Fact]
    public void AMagicDnsNameAlsoMappedOutsideTheBlock_IsNotExplained()
    {
        var after = Base + "100.86.83.99 desktop-a.tail760411.ts.net\n" + Block;

        var change = Compare(Base, after)!;

        Assert.Equal(AlertSeverity.Warning, change.Severity);
    }

    [Theory]
    [InlineData("# TailscaleHostsSectionStart\n100.86.83.55 a a.t.ts.net\n")]                                                  // no end marker
    [InlineData("# TailscaleHostsSectionEnd\n100.86.83.55 a a.t.ts.net\n# TailscaleHostsSectionStart\n")]                     // out of order
    [InlineData("# TailscaleHostsSectionStart\n# TailscaleHostsSectionStart\n100.86.83.55 a a.t.ts.net\n# TailscaleHostsSectionEnd\n")]
    public void MalformedMarkers_AreNotRecognized(string block)
    {
        var section = TailscaleHosts.Parse(Base + block)!;
        Assert.False(section.WellFormed);
        Assert.NotEqual(AlertSeverity.Info, Compare(Base, Base + block)!.Severity);
    }

    [Theory]
    [InlineData("100.64.0.0", true)]
    [InlineData("100.127.255.255", true)]
    [InlineData("100.63.255.255", false)]
    [InlineData("100.128.0.0", false)]
    [InlineData("fd7a:115c:a1e0::1", true)]
    [InlineData("fd7a:115c:a1e1::1", false)]
    [InlineData("::ffff:100.86.83.55", true)]
    [InlineData("10.0.0.1", false)]
    public void TailscaleRanges_AreExact(string address, bool inRange) =>
        Assert.Equal(inRange, TailscaleHosts.InTailscaleRange(System.Net.IPAddress.Parse(address)));
}
