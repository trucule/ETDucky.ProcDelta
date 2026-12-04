using ETDucky.ProcDelta.Models;
using Xunit;
using static ETDucky.ProcDelta.Tests.TestData;

namespace ETDucky.ProcDelta.Tests;

public class CaptureSessionEdgeTests
{
    private static readonly DateTime T0 = new(2026, 7, 1, 12, 0, 0, DateTimeKind.Utc);

    private static CaptureSession Session() => new() { ProcessPattern = "app.exe", StartedAtUtc = T0 };

    private static EnvironmentalAccess Net(string target, int second, string result = "SUCCESS", string image = "app.exe")
        => Access(AccessKind.Network, target, "Connect", result, T0.AddSeconds(second), image: image);

    [Fact]
    public void A_session_without_events_reports_its_start_time_and_no_activity()
    {
        var s = Session();
        Assert.Equal(T0, s.FirstEventUtc);
        Assert.Equal(T0, s.LastEventUtc);
        Assert.Equal(TimeSpan.Zero, s.TrackedActivity);
        Assert.Empty(s.SnapshotTail());
    }

    [Fact]
    public void A_stopped_session_has_a_fixed_duration()
    {
        var s = Session();
        s.StoppedAtUtc = T0.AddSeconds(42);
        Assert.Equal(TimeSpan.FromSeconds(42), s.Duration);
    }

    [Fact]
    public void The_tail_keeps_the_last_fifty_events_in_order()
    {
        var s = Session();
        for (int i = 0; i < 51; i++) s.Append(Access(AccessKind.File, $"f{i}", "Create", "SUCCESS", T0.AddSeconds(i)));
        var tail = s.SnapshotTail();
        Assert.Equal(50, tail.Count);
        Assert.Equal("f1", tail[0].Target);
        Assert.Equal("f50", tail[^1].Target);
        Assert.Equal(51, s.TotalEventCount);
    }

    [Fact]
    public void Only_network_targets_are_rewritten_by_dns()
    {
        var s = Session();
        s.Dns.Record("login.example.com", "203.0.113.10");
        s.Append(Access(AccessKind.File, "203.0.113.10:443", "Create", "SUCCESS", T0));
        Assert.Equal("203.0.113.10:443", Assert.Single(s.SnapshotAggregates()).Target);
    }

    [Fact]
    public void Merged_network_aggregates_take_the_earliest_first_the_latest_result_and_every_image_once()
    {
        var s = Session();
        s.Append(Net("203.0.113.10:443", 5, "SUCCESS", "app.exe"));
        s.Append(Net("203.0.113.11:443", 2, "TIMEOUT", "APP.EXE"));
        s.Append(Net("203.0.113.11:443", 9, "REFUSED", "helper.exe"));
        s.Dns.Record("login.example.com", "203.0.113.10 203.0.113.11");

        var merged = Assert.Single(s.SnapshotAggregates());
        Assert.Equal(T0.AddSeconds(2), merged.FirstTimestampUtc);
        Assert.Equal(T0.AddSeconds(9), merged.LastTimestampUtc);
        Assert.Equal("REFUSED", merged.LastResult);
        Assert.Equal(3, merged.Count);
        Assert.Equal(["app.exe", "helper.exe"], merged.Images);
    }

    [Fact]
    public void When_merged_aggregates_end_at_the_same_instant_the_later_one_supplies_the_result()
    {
        var s = Session();
        s.Append(Net("203.0.113.10:443", 5, "FIRST"));
        s.Append(Net("203.0.113.11:443", 5, "SECOND"));
        s.Dns.Record("login.example.com", "203.0.113.10 203.0.113.11");
        Assert.Equal("SECOND", Assert.Single(s.SnapshotAggregates()).LastResult);
    }

    [Fact]
    public void A_merge_that_ends_earlier_keeps_the_existing_result()
    {
        var s = Session();
        s.Append(Net("203.0.113.10:443", 9, "LATE"));
        s.Append(Net("203.0.113.11:443", 3, "EARLY"));
        s.Dns.Record("login.example.com", "203.0.113.10 203.0.113.11");
        var merged = Assert.Single(s.SnapshotAggregates());
        Assert.Equal("LATE", merged.LastResult);
        Assert.Equal(T0.AddSeconds(9), merged.LastTimestampUtc);
        Assert.Equal(T0.AddSeconds(3), merged.FirstTimestampUtc);
    }

    private static Baseline.Entry Imported(long firstMs, long lastMs, string result = "SUCCESS", int count = 2,
        Dictionary<string, int>? results = null, params string[] images) => new()
    {
        Kind = AccessKind.File,
        Target = "t",
        Operation = "Create",
        Result = result,
        AccessCount = count,
        Results = results ?? new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase),
        FirstSeenOffsetMs = firstMs,
        LastSeenOffsetMs = lastMs,
        Images = images.ToList(),
    };

    private static AggregatedAccess Import(Baseline.Entry entry)
    {
        var s = Session();
        s.ImportBaseline(BaselineWith(entry));
        return Assert.Single(s.SnapshotAggregates());
    }

    [Theory]
    [InlineData(100, 250, 100, 250)]
    [InlineData(-1, -1, 0, 0)]
    [InlineData(100, -1, 100, 100)]
    [InlineData(100, 0, 100, 0)]
    [InlineData(-1, 300, 0, 300)]
    public void Imported_offsets_become_timestamps_and_missing_ones_fall_back(long firstMs, long lastMs, int expectFirst, int expectLast)
    {
        var a = Import(Imported(firstMs, lastMs));
        Assert.Equal(T0.AddMilliseconds(expectFirst), a.FirstTimestampUtc);
        Assert.Equal(T0.AddMilliseconds(expectLast), a.LastTimestampUtc);
    }

    [Fact]
    public void An_imported_entry_keeps_its_result_counts_last_result_and_images()
    {
        var a = Import(Imported(0, 0, "ACCESS_DENIED", 9,
            new Dictionary<string, int> { ["SUCCESS"] = 2, ["ACCESS_DENIED"] = 1 }, "a.exe", "A.EXE", "b.exe"));
        Assert.Equal(2, a.Results["SUCCESS"]);
        Assert.Equal(1, a.Results["ACCESS_DENIED"]);
        Assert.Equal(2, a.Results.Count);
        Assert.Equal("ACCESS_DENIED", a.LastResult);
        Assert.Equal(9, a.Count);
        Assert.Equal(["a.exe", "b.exe"], a.Images);
    }

    [Theory]
    [InlineData(3, 3)]
    [InlineData(0, 1)]
    public void An_imported_entry_without_result_counts_gets_its_one_result(int accessCount, int expected)
    {
        var a = Import(Imported(0, 0, "NOT_FOUND", accessCount));
        Assert.Equal(expected, Assert.Single(a.Results).Value);
        Assert.Equal("NOT_FOUND", Assert.Single(a.Results).Key);
        Assert.Equal(expected, a.Count);
    }

    [Fact]
    public void An_imported_entry_with_neither_counts_nor_result_has_no_results()
        => Assert.Empty(Import(Imported(0, 0, "", 1)).Results);

    [Fact]
    public void Import_sets_the_session_window_the_application_image_and_the_stop_time()
    {
        var s = Session();
        var baseline = new Baseline
        {
            AppImagePath = @"<PROGRAMFILES>\App\app.exe",
            AppVersion = "1.2.3",
            Duration = TimeSpan.FromSeconds(30),
            Entries = [Imported(500, 900, count: 4), new Baseline.Entry { Kind = AccessKind.Registry, Target = "k", FirstSeenOffsetMs = 200, LastSeenOffsetMs = 300, AccessCount = 0 }],
        };
        s.ImportBaseline(baseline);
        Assert.Equal(T0.AddMilliseconds(200), s.FirstEventUtc);
        Assert.Equal(T0.AddMilliseconds(900), s.LastEventUtc);
        Assert.Equal(TimeSpan.FromMilliseconds(700), s.TrackedActivity);
        Assert.Equal(5, s.TotalEventCount);
        Assert.Equal(@"<PROGRAMFILES>\App\app.exe", s.AppImagePath);
        Assert.Equal("1.2.3", s.AppVersion);
        Assert.Equal(T0.AddSeconds(30), s.StoppedAtUtc);
    }

    [Fact]
    public void Import_does_not_replace_an_application_image_already_noted()
    {
        var s = Session();
        s.NoteRootImage("noted.exe", "9.9");
        s.ImportBaseline(new Baseline { AppImagePath = "other.exe", AppVersion = "1.0" });
        Assert.Equal("noted.exe", s.AppImagePath);
        Assert.Equal("9.9", s.AppVersion);
    }

    [Fact]
    public void A_new_session_has_empty_text_fields_and_no_matched_pids()
    {
        var s = new CaptureSession();
        Assert.Equal(string.Empty, s.ProcessPattern);
        Assert.Equal(string.Empty, s.ActionDescription);
        Assert.Equal(string.Empty, s.AppImagePath);
        Assert.Equal(string.Empty, s.AppVersion);
        Assert.Equal(0, s.MatchedPidCount);
    }

    [Fact]
    public void A_matched_pid_is_counted_once()
    {
        var s = Session();
        s.AddMatchedPid(100);
        s.AddMatchedPid(100);
        s.AddMatchedPid(200);
        Assert.Equal(2, s.MatchedPidCount);
    }

    [Fact]
    public void A_root_image_without_a_path_or_version_is_stored_as_empty_and_can_still_be_set()
    {
        var s = Session();
        s.NoteRootImage(null!, null!);
        Assert.Equal(string.Empty, s.AppImagePath);
        Assert.Equal(string.Empty, s.AppVersion);

        s.NoteRootImage("app.exe", "1.2");
        Assert.Equal("app.exe", s.AppImagePath);
        Assert.Equal("1.2", s.AppVersion);
    }

    [Fact]
    public void Events_that_arrive_out_of_order_still_give_the_first_and_last_time()
    {
        var s = Session();
        s.Append(Net("10.0.0.1:443", 5));
        s.Append(Net("10.0.0.2:443", 2));
        s.Append(Net("10.0.0.3:443", 9));
        s.Append(Net("10.0.0.4:443", 4));
        Assert.Equal(T0.AddSeconds(2), s.FirstEventUtc);
        Assert.Equal(T0.AddSeconds(9), s.LastEventUtc);
        Assert.Equal(TimeSpan.FromSeconds(7), s.TrackedActivity);
    }

    [Fact]
    public void An_earlier_root_exit_does_not_replace_a_later_one()
    {
        var s = Session();
        s.NoteRootExit(T0.AddSeconds(8));
        s.NoteRootExit(T0.AddSeconds(3));
        Assert.Equal(T0.AddSeconds(8), s.LastRootExitUtc);
        s.NoteRootExit(T0.AddSeconds(9));
        Assert.Equal(T0.AddSeconds(9), s.LastRootExitUtc);
    }

    [Fact]
    public void An_imported_entry_with_no_recorded_offsets_sits_at_the_session_start()
    {
        var s = Session();
        s.ImportBaseline(BaselineWith(Entry(AccessKind.File, "a.dll", "Create", "", -1), Entry(AccessKind.File, "b.dll", "Create", "", 1500)));
        var rows = s.SnapshotAggregates().OrderBy(r => r.Target, StringComparer.Ordinal).ToList();
        Assert.Equal(T0, rows[0].FirstTimestampUtc);
        Assert.Equal(T0, rows[0].LastTimestampUtc);
        Assert.Equal(T0.AddMilliseconds(1500), rows[1].FirstTimestampUtc);
        Assert.Equal(T0, s.FirstEventUtc);
        Assert.Equal(T0.AddMilliseconds(1500), s.LastEventUtc);
    }
}
