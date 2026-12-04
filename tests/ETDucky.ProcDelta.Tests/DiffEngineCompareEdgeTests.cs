using ETDucky.ProcDelta.Models;
using ETDucky.ProcDelta.Services;
using Xunit;

namespace ETDucky.ProcDelta.Tests;

/// <summary>
/// Compare decisions the broader tests pass through without pinning:
/// near-exit boundaries, candidate order, what a missing dependency
/// carries, and the registry value-drift check with an injected hash.
/// </summary>
public class DiffEngineCompareEdgeTests
{
    private static readonly DateTime T0 = new(2026, 10, 9, 12, 0, 0, DateTimeKind.Utc);
    private static readonly InspectOptions Offline = new(InspectLive: false);
    private const string Key = @"HKEY_LOCAL_MACHINE\SOFTWARE\Vendor";

    private static CaptureSession Session(params EnvironmentalAccess[] accesses)
    {
        var s = new CaptureSession { ProcessPattern = "app.exe", StartedAtUtc = T0 };
        foreach (var a in accesses) s.Append(a);
        s.StoppedAtUtc = T0.AddSeconds(60);
        return s;
    }

    private static EnvironmentalAccess File(string target, string result, double atSeconds)
        => TestData.Access(AccessKind.File, target, "Create", result, T0.AddSeconds(atSeconds));

    [Theory]
    [InlineData(10.0, 10.0, true)]
    [InlineData(10.0, 12.0, true)]
    [InlineData(10.0, 12.001, false)]
    [InlineData(10.0, 9.999, false)]
    public void Near_exit_means_within_two_seconds_before_the_root_exit_inclusive(double accessAt, double exitAt, bool expected)
    {
        var s = Session(File("x.dll", "ACCESS_DENIED", accessAt));
        s.NoteRootExit(T0.AddSeconds(exitAt));
        var report = DiffEngine.Compare(TestData.BaselineWith(TestData.File("x.dll")), s, "t", Offline);
        Assert.Equal(expected, Assert.Single(report.Candidates).NearExit);
    }

    [Fact]
    public void A_regression_carries_when_the_baseline_first_saw_the_access()
    {
        var report = DiffEngine.Compare(
            TestData.BaselineWith(TestData.File("x.dll", firstSeenMs: 1500)), Session(File("x.dll", "ACCESS_DENIED", 1)), "t", Offline);
        Assert.Equal(1500, Assert.Single(report.Candidates).BaselineFirstSeenMs);
    }

    [Fact]
    public void A_novel_failure_has_no_baseline_side()
    {
        var c = Assert.Single(DiffEngine.Compare(TestData.BaselineWith(), Session(File("new.dll", "ACCESS_DENIED", 1)), "t", Offline).Candidates);
        Assert.Equal(DiagnosisReport.Classification.NovelFailure, c.Classification);
        Assert.Equal(-1, c.BaselineFirstSeenMs);
        Assert.Equal("(not in baseline)", c.BaselineResult);
        Assert.Equal("ACCESS_DENIED", c.CaptureResult);
    }

    [Fact]
    public void A_missing_dependency_is_never_near_exit_and_says_it_was_not_observed()
    {
        var s = Session(File("other.dll", "SUCCESS", 5));
        s.NoteRootExit(T0.AddSeconds(5));
        var c = Assert.Single(DiffEngine.Compare(TestData.BaselineWith(TestData.File("gone.dll", firstSeenMs: 700)), s, "t", Offline).Candidates);
        Assert.Equal(DiagnosisReport.Classification.MissingDependency, c.Classification);
        Assert.False(c.NearExit);
        Assert.Equal("(not observed in this run)", c.CaptureResult);
        Assert.Equal("SUCCESS", c.BaselineResult);
        Assert.Equal(700, c.BaselineFirstSeenMs);
        Assert.Equal(DiffEngine.OfflineLiveState, c.LiveState);
    }

    [Fact]
    public void A_baseline_access_that_never_succeeded_is_not_a_missing_dependency()
    {
        var baseline = TestData.BaselineWith(TestData.Entry(AccessKind.File, "probe.dll", "Create", "", 0, ("OBJECT_NAME_NOT_FOUND", 2)));
        Assert.Empty(DiffEngine.Compare(baseline, Session(), "t", Offline).Candidates);
    }

    [Fact]
    public void Candidates_are_ordered_by_severity_then_near_exit_then_target_then_detail()
    {
        var baseline = TestData.BaselineWith(
            TestData.File("b.dll"), TestData.File("a.dll"), TestData.File("near.dll"),
            TestData.Entry(AccessKind.Registry, Key, "QueryValue", "Zeta", 0),
            TestData.Entry(AccessKind.Registry, Key, "QueryValue", "Alpha", 0),
            TestData.File("missing.dll"));
        var s = Session(
            File("b.dll", "ACCESS_DENIED", 1), File("a.dll", "ACCESS_DENIED", 1), File("near.dll", "ACCESS_DENIED", 29),
            TestData.Access(AccessKind.Registry, Key, "QueryValue", "ACCESS_DENIED", T0.AddSeconds(1), detail: "Zeta"),
            TestData.Access(AccessKind.Registry, Key, "QueryValue", "ACCESS_DENIED", T0.AddSeconds(1), detail: "Alpha"),
            File("novel.dll", "ACCESS_DENIED", 1));
        s.NoteRootExit(T0.AddSeconds(30));

        var report = DiffEngine.Compare(baseline, s, "t", Offline);
        Assert.Equal(
            ["near.dll|", "a.dll|", "b.dll|", Key + "|Alpha", Key + "|Zeta", "missing.dll|", "novel.dll|"],
            report.Candidates.Select(c => c.Target + "|" + c.Detail));
        Assert.Equal(
            [DiagnosisReport.Severity.High, DiagnosisReport.Severity.High, DiagnosisReport.Severity.High, DiagnosisReport.Severity.High,
             DiagnosisReport.Severity.High, DiagnosisReport.Severity.Medium, DiagnosisReport.Severity.Low],
            report.Candidates.Select(c => c.Severity));
    }

    [Fact]
    public void The_capture_os_build_is_read_only_when_the_live_host_is_inspected()
    {
        Assert.Equal(string.Empty, DiffEngine.Compare(TestData.BaselineWith(), Session(), "t", Offline).CaptureOsBuild);
        Assert.Equal(HostInfo.OsBuild(), DiffEngine.Compare(TestData.BaselineWith(), Session(), "t").CaptureOsBuild);
    }

    [Fact]
    public void An_offline_diff_of_two_baselines_never_claims_a_root_exit_or_shown_values()
    {
        var report = DiffEngine.CompareBaselines(TestData.BaselineWith(TestData.File("a.dll")), TestData.BaselineWith(), "ref.json");
        Assert.False(report.RootExitObserved);
        Assert.False(report.RegistryValuesShown);
        Assert.False(report.NetworkProbed);
        Assert.False(report.LiveStateInspected);
    }

    // ---- registry value drift, with the live hash injected ----

    private static Baseline.Entry ValueEntry(string operation, string detail, string? hash, AccessKind kind = AccessKind.Registry, string result = "SUCCESS")
        => new()
        {
            Kind = kind, Target = Key, Operation = operation, Detail = detail, Result = result, AccessCount = 1,
            Results = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase) { [result] = 1 },
            FirstSeenOffsetMs = 0, LastSeenOffsetMs = 0, ValueHash = hash, ValueType = "String",
        };

    private static DiagnosisReport Drift(Baseline.Entry entry, string liveResult, HashedValue? liveHash, List<string>? asked = null)
    {
        var s = Session(TestData.Access(entry.Kind, entry.Target, entry.Operation, liveResult, T0.AddSeconds(1), detail: entry.Detail));
        return DiffEngine.Compare(
            TestData.BaselineWith(entry), s, "t", Offline,
            _ => throw new InvalidOperationException("no service is involved"),
            (key, value) => { asked?.Add(key + "|" + value); return liveHash; });
    }

    [Theory]
    [InlineData("QueryValue")]
    [InlineData("SetValue")]
    public void A_value_read_on_both_sides_whose_hash_differs_is_value_drift(string operation)
    {
        var asked = new List<string>();
        var c = Assert.Single(Drift(ValueEntry(operation, "InstallPath", "sha256:aaa"), "SUCCESS", new HashedValue("sha256:bbb", "String"), asked).Candidates);
        Assert.Equal(DiagnosisReport.Classification.ValueDrift, c.Classification);
        Assert.Equal(DiagnosisReport.Severity.Medium, c.Severity);
        Assert.Equal([Key + "|InstallPath"], asked);
    }

    [Fact]
    public void The_same_hash_in_any_case_is_not_drift()
        => Assert.Empty(Drift(ValueEntry("QueryValue", "InstallPath", "sha256:AAA"), "SUCCESS", new HashedValue("SHA256:aaa", "String")).Candidates);

    [Fact]
    public void A_value_that_cannot_be_read_now_is_not_drift()
        => Assert.Empty(Drift(ValueEntry("QueryValue", "InstallPath", "sha256:aaa"), "SUCCESS", null).Candidates);

    [Theory]
    [InlineData("QueryValue", "InstallPath", null, AccessKind.Registry)]
    [InlineData("QueryValue", "InstallPath", "", AccessKind.Registry)]
    [InlineData("QueryValue", "", "sha256:aaa", AccessKind.Registry)]
    [InlineData("OpenKey", "InstallPath", "sha256:aaa", AccessKind.Registry)]
    [InlineData("QueryValue", "InstallPath", "sha256:aaa", AccessKind.File)]
    public void The_live_value_is_only_hashed_for_a_registry_value_the_baseline_hashed(string operation, string detail, string? hash, AccessKind kind)
    {
        var asked = new List<string>();
        Assert.Empty(Drift(ValueEntry(operation, detail, hash, kind), "SUCCESS", new HashedValue("sha256:bbb", "String"), asked).Candidates);
        Assert.Empty(asked);
    }

    [Fact]
    public void A_value_that_failed_on_both_sides_is_not_hashed_or_reported()
    {
        var asked = new List<string>();
        var report = Drift(ValueEntry("QueryValue", "InstallPath", "sha256:aaa", result: "ACCESS_DENIED"), "ACCESS_DENIED", new HashedValue("sha256:bbb", "String"), asked);
        Assert.Empty(report.Candidates);
        Assert.Empty(asked);
    }

    [Fact]
    public void A_value_that_now_fails_is_a_regression_not_drift()
    {
        var asked = new List<string>();
        var c = Assert.Single(Drift(ValueEntry("QueryValue", "InstallPath", "sha256:aaa"), "ACCESS_DENIED", new HashedValue("sha256:bbb", "String"), asked).Candidates);
        Assert.Equal(DiagnosisReport.Classification.Regression, c.Classification);
        Assert.Empty(asked);
    }

    [Fact]
    public void Without_an_injected_hasher_the_registry_is_asked_and_a_missing_value_is_not_drift()
    {
        var entry = ValueEntry("QueryValue", "InstallPath", "sha256:aaa");
        entry = new Baseline.Entry
        {
            Kind = entry.Kind, Target = @"HKEY_LOCAL_MACHINE\SOFTWARE\ETDucky.ProcDelta.Tests\Missing", Operation = entry.Operation,
            Detail = entry.Detail, Result = entry.Result, AccessCount = entry.AccessCount, Results = entry.Results,
            FirstSeenOffsetMs = 0, LastSeenOffsetMs = 0, ValueHash = entry.ValueHash, ValueType = entry.ValueType,
        };
        var s = Session(TestData.Access(entry.Kind, entry.Target, entry.Operation, "SUCCESS", T0.AddSeconds(1), detail: entry.Detail));
        Assert.Empty(DiffEngine.Compare(TestData.BaselineWith(entry), s, "t", Offline).Candidates);
    }
}
