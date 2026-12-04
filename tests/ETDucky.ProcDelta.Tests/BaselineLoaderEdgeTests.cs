using ETDucky.ProcDelta.Models;
using ETDucky.ProcDelta.Services;
using Xunit;

namespace ETDucky.ProcDelta.Tests;

public sealed class BaselineLoaderEdgeTests : IDisposable
{
    private readonly string _path = Path.Combine(Path.GetTempPath(), "procdelta-test-" + Guid.NewGuid().ToString("N") + ".json");

    public void Dispose()
    {
        if (File.Exists(_path)) File.Delete(_path);
    }

    private static Baseline.Entry V1Entry(string entryJson)
    {
        var json = "{ \"SchemaVersion\": 1, \"Entries\": [ " + entryJson + " ] }";
        var baseline = BaselineLoader.TryParse(json, out var error);
        Assert.Equal(string.Empty, error);
        Assert.NotNull(baseline);
        Assert.Equal(Baseline.CurrentSchemaVersion, baseline.SchemaVersion);
        return Assert.Single(baseline.Entries);
    }

    [Fact]
    public void Saved_files_are_indented_json()
    {
        BaselineLoader.Save(TestData.BaselineWith(TestData.File(@"<WINDOWS>\x.dll")), _path);
        Assert.StartsWith("{" + Environment.NewLine + "  \"", File.ReadAllText(_path), StringComparison.Ordinal);
    }

    [Fact]
    public void A_missing_file_is_reported_by_path()
    {
        Assert.Null(BaselineLoader.TryLoad(_path, out var error));
        Assert.Equal("File not found: " + _path, error);
    }

    [Fact]
    public void A_file_that_cannot_be_read_is_reported_with_the_exception_type()
    {
        using (new FileStream(_path, FileMode.Create, FileAccess.ReadWrite, FileShare.None))
        {
            Assert.Null(BaselineLoader.TryLoad(_path, out var error));
            Assert.StartsWith("IOException: ", error, StringComparison.Ordinal);
            Assert.True(error.Length > "IOException: ".Length);
        }
    }

    [Fact]
    public void Json_null_is_reported_as_an_empty_file()
    {
        Assert.Null(BaselineLoader.TryParse("null", out var error));
        Assert.Equal("File parsed to null. Possibly empty or all-comments.", error);
    }

    [Fact]
    public void A_failure_that_is_not_a_json_error_is_reported_with_its_type()
    {
        Assert.Null(BaselineLoader.TryParse(null!, out var error));
        Assert.StartsWith("ArgumentNullException: ", error, StringComparison.Ordinal);
        Assert.True(error.Length > "ArgumentNullException: ".Length);
    }

    [Fact]
    public void A_v1_entry_that_already_has_result_counts_keeps_them()
    {
        var e = V1Entry("{ \"Kind\": \"File\", \"Target\": \"t\", \"Result\": \"SUCCESS\", \"AccessCount\": 9, \"Results\": { \"SUCCESS\": 2, \"ACCESS_DENIED\": 1 } }");
        Assert.Equal(2, e.Results["SUCCESS"]);
        Assert.Equal(1, e.Results["access_denied"]);
        Assert.Equal(2, e.Results.Count);
        Assert.Equal(9, e.AccessCount);
    }

    [Fact]
    public void A_v1_entry_with_one_result_gets_that_result_with_its_access_count()
    {
        var e = V1Entry("{ \"Kind\": \"File\", \"Target\": \"t\", \"Result\": \"SUCCESS\", \"AccessCount\": 3 }");
        Assert.Equal(3, Assert.Single(e.Results).Value);
        Assert.Equal(3, e.AccessCount);
    }

    [Fact]
    public void A_v1_entry_without_a_count_counts_as_one_access()
    {
        var e = V1Entry("{ \"Kind\": \"File\", \"Target\": \"t\", \"Result\": \"SUCCESS\", \"AccessCount\": 0 }");
        Assert.Equal(1, Assert.Single(e.Results).Value);
        Assert.Equal(1, e.AccessCount);
    }

    [Fact]
    public void A_v1_entry_without_a_result_gets_no_result_counts()
        => Assert.Empty(V1Entry("{ \"Kind\": \"File\", \"Target\": \"t\", \"AccessCount\": 2 }").Results);
}
