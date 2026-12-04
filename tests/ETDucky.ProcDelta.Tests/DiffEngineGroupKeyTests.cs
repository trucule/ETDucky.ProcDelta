using ETDucky.ProcDelta.Models;
using ETDucky.ProcDelta.Services;
using Xunit;

namespace ETDucky.ProcDelta.Tests;

public class DiffEngineGroupKeyTests
{
    private static string KeyOf(AccessKind kind, string target, string detail = "")
        => DiffEngine.GroupKey(new DiagnosisReport.Candidate { Kind = kind, Target = target, Detail = detail });

    [Theory]
    [InlineData(AccessKind.Registry, @"HKLM\SOFTWARE\Vendor\Sub", "", @"HKLM\SOFTWARE\Vendor")]
    [InlineData(AccessKind.Registry, @"HKLM\SOFTWARE\Vendor", "Value", @"HKLM\SOFTWARE\Vendor")]
    [InlineData(AccessKind.File, @"<WINDOWS>\a\b.dll", "", @"<WINDOWS>\a")]
    [InlineData(AccessKind.File, @"<WINDOWS>\a\b.dll", "ignored", @"<WINDOWS>\a")]
    [InlineData(AccessKind.Process, @"<SYSTEM32>\cmd.exe", "", "<SYSTEM32>")]
    [InlineData(AccessKind.File, "bare.dll", "", "bare.dll")]
    [InlineData(AccessKind.File, @"\rooted", "", @"\rooted")]
    [InlineData(AccessKind.Network, "login.example.com:443", "", "login.example.com")]
    [InlineData(AccessKind.Network, "2001:db8::1:443", "", "2001:db8::1")]
    [InlineData(AccessKind.Network, "no-port", "", "no-port")]
    [InlineData(AccessKind.Network, ":443", "", ":443")]
    [InlineData(AccessKind.Network, "https://api.example.com/v1/x", "", "api.example.com")]
    [InlineData(AccessKind.Network, "://not-a-url", "", "://not-a-url")]
    [InlineData(AccessKind.Unknown, @"a\b:c", "", @"a\b:c")]
    public void Group_key_is_the_registry_key_the_directory_or_the_host(AccessKind kind, string target, string detail, string expected)
        => Assert.Equal(expected, KeyOf(kind, target, detail));

    private static DiagnosisReport.Candidate C(DiagnosisReport.Classification cls, AccessKind kind, string target, string detail = "")
        => new() { Classification = cls, Kind = kind, Target = target, Detail = detail };

    [Fact]
    public void Candidates_group_by_classification_kind_and_key_ignoring_case_in_first_seen_order()
    {
        var reg = DiagnosisReport.Classification.Regression;
        var groups = DiffEngine.GroupCandidates(
        [
            C(reg, AccessKind.File, @"D:\dir\a.txt"),
            C(reg, AccessKind.Process, @"D:\dir\tool.exe"),
            C(reg, AccessKind.File, @"d:\DIR\b.txt"),
            C(DiagnosisReport.Classification.NovelFailure, AccessKind.File, @"D:\dir\c.txt"),
            C(reg, AccessKind.File, @"D:\other\d.txt"),
            C(reg, AccessKind.File, @"D:\dir\e.txt"),
        ]);
        Assert.Equal([3, 1, 1, 1], groups.Select(g => g.Count));
        Assert.Equal([@"D:\dir\a.txt", @"d:\DIR\b.txt", @"D:\dir\e.txt"], groups[0].Select(c => c.Target));
        Assert.Equal(AccessKind.Process, groups[1][0].Kind);
        Assert.Equal(DiagnosisReport.Classification.NovelFailure, groups[2][0].Classification);
        Assert.Equal(@"D:\other\d.txt", groups[3][0].Target);
    }
}
