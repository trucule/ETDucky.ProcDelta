using ETDucky.ProcDelta.Models;
using ETDucky.ProcDelta.Services;
using Xunit;
using static ETDucky.ProcDelta.Tests.TestData;

namespace ETDucky.ProcDelta.Tests;

/// <summary>
/// Boundary cases for the small text helpers: stream suffixes, the DNS
/// cache, URL scrubbing and the pre-save scrub check. Each case pins a
/// decision that the broader tests pass through without distinguishing.
/// </summary>
public class SmallServicesEdgeTests
{
    [Fact]
    public void FileOfStream_looks_for_the_stream_colon_only_after_the_last_separator()
        => Assert.Equal(@"C:\a:\f", StorageArtifacts.FileOfStream(@"C:\a:\f:s"));

    [Fact]
    public void Dns_cache_ignores_a_missing_blank_or_dot_only_query_name()
    {
        var cache = new DnsCache();
        cache.Record(null!, "203.0.113.10");
        cache.Record("   ", "203.0.113.10");
        cache.Record(".", "203.0.113.10");
        Assert.Equal(0, cache.Count);
        Assert.Null(cache.HostFor("203.0.113.10"));
    }

    [Fact]
    public void RewriteEndpoint_splits_an_ipv6_endpoint_at_the_last_colon()
    {
        var cache = new DnsCache();
        cache.Record("v6.example.com", "2001:db8::1");
        Assert.Equal("v6.example.com:443", cache.RewriteEndpoint("2001:db8::1:443"));
    }

    [Theory]
    [InlineData("0x7f.0.0.1")]
    [InlineData("a.b.c.d")]
    [InlineData("1.2.3.x")]
    public void ParseAddresses_takes_only_all_digit_dotted_quads_as_ipv4(string token)
        => Assert.Empty(DnsCache.ParseAddresses(token));

    [Theory]
    [InlineData("?q=1", "")]
    [InlineData("#frag", "")]
    [InlineData("a@b@c", "b@c")]
    [InlineData("@host", "host")]
    [InlineData("user@host/p", "host/p")]
    [InlineData("a/b@c/d", "a/b@c/d")]
    [InlineData("/x@y", "/x@y")]
    public void ScrubUrl_on_text_that_is_not_an_absolute_url(string input, string expected)
        => Assert.Equal(expected, TargetScrubber.ScrubUrl(input));

    private static List<BaselineScrubber.Finding> Findings(AccessKind kind, string target)
        => BaselineScrubber.FindSensitive(BaselineWith(Entry(kind, target, "Create", "", 0)));

    [Fact]
    public void An_entry_with_an_at_sign_is_reported_once_even_when_it_is_also_a_drive_path()
    {
        var finding = Assert.Single(Findings(AccessKind.File, @"C:\Users\a@b\x.txt"));
        Assert.Equal(BaselineScrubber.ReasonEmail, finding.Reason);
    }

    [Theory]
    [InlineData(@"\\.\pipe\name")]
    [InlineData(@"\\?\C:\x")]
    [InlineData("C:")]
    [InlineData(@"1:\x")]
    [InlineData(@"ab\cd")]
    [InlineData("")]
    public void Device_paths_and_near_miss_drive_paths_are_not_flagged(string target)
    {
        Assert.Empty(Findings(AccessKind.File, target));
        Assert.Empty(Findings(AccessKind.Process, target));
    }

    [Theory]
    [InlineData(@"C:\")]
    [InlineData(@"z:\data\file.txt")]
    public void A_drive_root_or_deeper_is_an_untokenised_path(string target)
        => Assert.Equal(BaselineScrubber.ReasonUntokenisedPath, Assert.Single(Findings(AccessKind.Process, target)).Reason);

    [Fact]
    public void Dns_cache_trims_space_around_the_query_name_before_the_trailing_dot()
    {
        var cache = new DnsCache();
        cache.Record("  CDN.Example.com.  ", "type: 1 93.184.216.34;");
        Assert.Equal("cdn.example.com", cache.HostFor("93.184.216.34"));
    }

    [Fact]
    public void Dns_addresses_are_read_through_a_trailing_line_break()
        => Assert.Equal(["93.184.216.34"], DnsCache.ParseAddresses("type: 1 93.184.216.34\r\n"));
}
