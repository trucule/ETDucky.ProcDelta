using ETDucky.ProcDelta.Models;
using ETDucky.ProcDelta.Services;
using Xunit;
using Sev = ETDucky.ProcDelta.Models.DiagnosisReport.Severity;
using Cls = ETDucky.ProcDelta.Models.DiagnosisReport.Classification;

namespace ETDucky.ProcDelta.Tests;

/// <summary>
/// The rendered report, pinned whole for a report that uses every section
/// and one that uses none, in both formats, plus the header lines whose
/// wording depends on a threshold or on which fields are present.
/// </summary>
public class DiffEngineRenderTests
{
    private static readonly DateTime Generated = new(2026, 10, 9, 12, 34, 56, DateTimeKind.Utc);

    private static DiagnosisReport.Candidate C(
        Sev severity, Cls cls, AccessKind kind, string target, string operation = "Create", string detail = "",
        bool nearExit = false, long firstSeenMs = -1, string baseline = "SUCCESS", string capture = "ACCESS_DENIED",
        string live = "present", params string[] images)
        => new()
        {
            Severity = severity, Classification = cls, Kind = kind, Target = target, Operation = operation, Detail = detail,
            NearExit = nearExit, BaselineFirstSeenMs = firstSeenMs, BaselineResult = baseline, CaptureResult = capture,
            LiveState = live, Images = images.ToList(),
        };

    private static DiagnosisReport Full()
    {
        const string key = @"HKEY_LOCAL_MACHINE\SOFTWARE\Vendor";
        var exactly80 = @"D:\" + new string('a', 77);
        var over80 = @"D:\" + new string('b', 78);
        return new DiagnosisReport
        {
            BaselineSource = @"C:\baselines\app.json",
            AppName = "Contoso App",
            ProcessPattern = "app.exe",
            ActionDescription = "opened a document",
            GeneratedAtUtc = Generated,
            CaptureHost = "BAD-PC",
            BaselineHost = "GOOD-PC",
            BaselineAppImage = @"<PROGRAMFILES>\Contoso\app.exe",
            BaselineAppVersion = "1.0.0",
            CaptureAppVersion = "1.1.0",
            BaselineOsBuild = "26100.1",
            BaselineDuration = TimeSpan.FromSeconds(60.04),
            CaptureDuration = TimeSpan.FromSeconds(12.26),
            BaselineActivity = TimeSpan.FromSeconds(50),
            CaptureActivity = TimeSpan.FromSeconds(9.5),
            BaselineEntryCount = 1234,
            MatchedEntryCount = 300,
            SkippedAfterReach = 1500,
            ServicesAlreadyRunning = ["Spooler", "BITS"],
            RootExitObserved = true,
            NetworkProbed = true,
            RegistryValuesShown = true,
            LiveStateInspected = false,
            Candidates =
            [
                C(Sev.High, Cls.Regression, AccessKind.File, @"<WINDOWS>\single.dll", nearExit: true, firstSeenMs: 1500, images: ["app.exe", "helper.exe"]),
                C(Sev.High, Cls.Regression, AccessKind.Registry, key + @"\One", "QueryValue", "InstallPath", firstSeenMs: 0),
                C(Sev.High, Cls.Regression, AccessKind.Registry, key, "QueryValue", "Zeta", live: "absent"),
                C(Sev.High, Cls.Regression, AccessKind.Registry, key, "QueryValue", "alpha", nearExit: true),
                C(Sev.High, Cls.Regression, AccessKind.Registry, key, "QueryValue", "Mid" + new string('m', 58)),
                C(Sev.High, Cls.Regression, AccessKind.Registry, key, "QueryValue", new string('n', 60)),
                C(Sev.High, Cls.Regression, AccessKind.File, exactly80),
                C(Sev.High, Cls.Regression, AccessKind.File, over80),
                C(Sev.Medium, Cls.MissingDependency, AccessKind.Network, "login.example.com:443", "Connect", capture: "(not observed in this run)"),
                C(Sev.Medium, Cls.MissingDependency, AccessKind.Network, "login.example.com:80", "Connect"),
                C(Sev.Medium, Cls.MissingDependency, AccessKind.Network, "login.example.com:8443", "Connect"),
                C(Sev.Medium, Cls.ValueDrift, AccessKind.Registry, key + @"\Two", "QueryValue", "Mode"),
                C(Sev.Low, Cls.NovelFailure, AccessKind.File, @"D:\dir\b.txt", baseline: "(not in baseline)"),
                C(Sev.Low, Cls.NovelFailure, AccessKind.File, @"D:\dir\A.txt"),
                C(Sev.Low, Cls.NovelFailure, AccessKind.File, @"D:\dir\c.txt"),
                C(Sev.Low, Cls.NovelFailure, AccessKind.Unknown, @"\leaf", "One"),
                C(Sev.Low, Cls.NovelFailure, AccessKind.Unknown, @"\leaf", "Two"),
                C(Sev.Low, Cls.NovelFailure, AccessKind.Unknown, @"\leaf", "Three"),
                C(Sev.Low, Cls.NovelFailure, AccessKind.Unknown, @"dir\", "One"),
                C(Sev.Low, Cls.NovelFailure, AccessKind.Unknown, @"dir\", "Two"),
                C(Sev.Low, Cls.NovelFailure, AccessKind.Unknown, @"dir\", "Three"),
                C(Sev.Info, Cls.MissingDependency, AccessKind.Process, "service:Spooler", "ServiceStart"),
                C(Sev.Info, Cls.MissingDependency, AccessKind.Process, @"<SYSTEM32>\tool.exe", "Start"),
                C(Sev.Info, (Cls)99, AccessKind.File, "odd"),
            ],
        };
    }

    private static DiagnosisReport Minimal() => new()
    {
        BaselineSource = "ref.json",
        AppName = "A",
        ProcessPattern = "a.exe",
        ActionDescription = "   ",
        GeneratedAtUtc = Generated,
        CaptureHost = "H1",
        BaselineHost = "H2",
        CaptureOsBuild = "26200.5",
        BaselineDuration = TimeSpan.FromSeconds(1),
        CaptureDuration = TimeSpan.FromSeconds(2),
    };

    [Fact]
    public void A_report_using_every_section_matches_the_snapshot_as_markdown()
        => Snapshot.Match("report-full-markdown", DiffEngine.RenderMarkdown(Full()));

    [Fact]
    public void A_report_using_every_section_matches_the_snapshot_as_plain_text()
        => Snapshot.Match("report-full-plain", DiffEngine.RenderPlainText(Full()));

    [Fact]
    public void A_report_with_nothing_to_say_matches_the_snapshot_as_markdown()
        => Snapshot.Match("report-minimal-markdown", DiffEngine.RenderMarkdown(Minimal()));

    [Fact]
    public void A_report_with_nothing_to_say_matches_the_snapshot_as_plain_text()
        => Snapshot.Match("report-minimal-plain", DiffEngine.RenderPlainText(Minimal()));

    [Fact]
    public void Title_rules_stop_at_72_characters()
    {
        var longName = new string('x', 100);
        var text = DiffEngine.RenderPlainText(new DiagnosisReport
        {
            AppName = longName,
            Candidates = [C(Sev.High, Cls.Regression, AccessKind.File, "f")],
        });
        var lines = text.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');
        Assert.Equal("Diagnosis Report: " + longName, lines[0]);
        Assert.Equal(new string('=', 72), lines[1]);
        Assert.Contains(new string('-', "High severity (1)".Length), lines);
        Assert.DoesNotContain(new string('-', "High severity (1)".Length + 1), lines);
    }

    private static string Header(DiagnosisReport report) => DiffEngine.RenderPlainText(report);

    [Theory]
    [InlineData(0, 0, false)]
    [InlineData(1, 2, false)]
    [InlineData(49, 100, true)]
    [InlineData(0, 3, true)]
    public void Low_coverage_is_flagged_only_under_half_of_a_non_empty_baseline(int matched, int total, bool flagged)
    {
        var text = Header(new DiagnosisReport { MatchedEntryCount = matched, BaselineEntryCount = total });
        Assert.Equal(flagged, text.Contains("Low coverage:", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("", "", null)]
    [InlineData("1.0", "", "App version: baseline 1.0; this run (unknown)")]
    [InlineData("", "2.0", "App version: baseline (unknown); this run 2.0")]
    [InlineData("1.0-RC", "1.0-rc", "App version: baseline 1.0-RC; this run 1.0-rc")]
    [InlineData("1.0", "2.0", "App version: baseline 1.0; this run 2.0; DIFFERS")]
    public void The_version_line_appears_when_either_side_has_one_and_flags_a_difference(string baseline, string capture, string? expected)
    {
        var lines = Header(new DiagnosisReport { BaselineAppVersion = baseline, CaptureAppVersion = capture })
            .Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');
        var line = lines.SingleOrDefault(l => l.StartsWith("- App version:", StringComparison.Ordinal));
        Assert.Equal(expected is null ? null : "- " + expected, line);
    }

    [Theory]
    [InlineData("cap.exe", "base.exe", "- App image: cap.exe")]
    [InlineData("", "base.exe", "- App image: base.exe")]
    [InlineData("", "", null)]
    public void The_image_line_prefers_this_run_and_is_left_out_when_neither_side_has_one(string capture, string baseline, string? expected)
    {
        var lines = Header(new DiagnosisReport { CaptureAppImage = capture, BaselineAppImage = baseline })
            .Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');
        Assert.Equal(expected, lines.SingleOrDefault(l => l.StartsWith("- App image:", StringComparison.Ordinal)));
    }

    [Fact]
    public void A_group_is_marked_only_when_one_of_its_members_was_near_exit()
    {
        DiagnosisReport Report(bool near) => new()
        {
            Candidates =
            [
                C(Sev.High, Cls.Regression, AccessKind.File, @"D:\dir\a", nearExit: near),
                C(Sev.High, Cls.Regression, AccessKind.File, @"D:\dir\b"),
                C(Sev.High, Cls.Regression, AccessKind.File, @"D:\dir\c"),
            ],
        };
        const string note = "Includes accesses within 2 seconds of a tracked root process exiting.";
        Assert.Contains(note, Header(Report(true)), StringComparison.Ordinal);
        Assert.DoesNotContain(note, Header(Report(false)), StringComparison.Ordinal);
        Assert.DoesNotContain("[near exit]", Header(Report(false)), StringComparison.Ordinal);
    }

    [Fact]
    public void Group_members_are_named_by_value_name_only_for_registry_values()
    {
        var files = Header(new DiagnosisReport
        {
            Candidates =
            [
                C(Sev.High, Cls.Regression, AccessKind.File, @"D:\dir\a.txt", detail: "detail-a"),
                C(Sev.High, Cls.Regression, AccessKind.File, @"D:\dir\b.txt", detail: "detail-b"),
                C(Sev.High, Cls.Regression, AccessKind.File, @"D:\dir\c.txt", detail: "detail-c"),
            ],
        });
        Assert.Contains("- a.txt Create;", files, StringComparison.Ordinal);
        Assert.Contains("(3 entries)", files, StringComparison.Ordinal);
        Assert.DoesNotContain("- detail-a", files, StringComparison.Ordinal);

        var keys = Header(new DiagnosisReport
        {
            Candidates =
            [
                C(Sev.High, Cls.Regression, AccessKind.Registry, @"HKLM\K\One", "OpenKey"),
                C(Sev.High, Cls.Regression, AccessKind.Registry, @"HKLM\K\Two", "OpenKey"),
                C(Sev.High, Cls.Regression, AccessKind.Registry, @"HKLM\K\Three", "OpenKey"),
            ],
        });
        Assert.Contains("- One OpenKey;", keys, StringComparison.Ordinal);
        Assert.Contains("(3 entries)", keys, StringComparison.Ordinal);
    }

    [Fact]
    public void Two_candidates_under_one_key_are_listed_separately_with_one_number()
    {
        var text = Header(new DiagnosisReport
        {
            Candidates =
            [
                C(Sev.High, Cls.Regression, AccessKind.File, @"D:\dir\a"),
                C(Sev.High, Cls.Regression, AccessKind.File, @"D:\dir\b"),
                C(Sev.High, Cls.Regression, AccessKind.File, @"D:\other\c"),
            ],
        });
        Assert.Contains(@"1. Regression vs baseline: File D:\dir\a", text, StringComparison.Ordinal);
        Assert.Contains(@"1. Regression vs baseline: File D:\dir\b", text, StringComparison.Ordinal);
        Assert.Contains(@"2. Regression vs baseline: File D:\other\c", text, StringComparison.Ordinal);
    }

    [Fact]
    public void The_service_note_is_only_for_informational_service_starts()
    {
        const string note = "Service starts are recorded system-wide";
        string Text(Sev severity, string target) => Header(new DiagnosisReport { Candidates = [C(severity, Cls.MissingDependency, AccessKind.Process, target)] });
        Assert.Contains(note, Text(Sev.Info, "service:BITS"), StringComparison.Ordinal);
        Assert.DoesNotContain(note, Text(Sev.Medium, "service:BITS"), StringComparison.Ordinal);
        Assert.DoesNotContain(note, Text(Sev.Info, "not-a-service"), StringComparison.Ordinal);
    }
}
