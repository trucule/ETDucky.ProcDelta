using ETDucky.ProcDelta.Services;
using Xunit;

namespace ETDucky.ProcDelta.Tests;

public class ResultSemanticsEdgeTests
{
    [Theory]
    [InlineData(0x00000000u, "SUCCESS")]
    [InlineData(0x00000103u, "PENDING")]
    [InlineData(0x00000104u, "REPARSE")]
    [InlineData(0x00000105u, "MORE_ENTRIES")]
    [InlineData(0x40000000u, "OBJECT_NAME_EXISTS")]
    [InlineData(0x80000005u, "BUFFER_OVERFLOW")]
    [InlineData(0x8000001Au, "NO_MORE_ENTRIES")]
    [InlineData(0xC000000Du, "INVALID_PARAMETER")]
    [InlineData(0xC000000Fu, "NO_SUCH_FILE")]
    [InlineData(0xC0000011u, "END_OF_FILE")]
    [InlineData(0xC0000017u, "NO_MEMORY")]
    [InlineData(0xC0000018u, "CONFLICTING_ADDRESSES")]
    [InlineData(0xC0000022u, "ACCESS_DENIED")]
    [InlineData(0xC0000023u, "BUFFER_TOO_SMALL")]
    [InlineData(0xC0000034u, "OBJECT_NAME_NOT_FOUND")]
    [InlineData(0xC0000035u, "OBJECT_NAME_COLLISION")]
    [InlineData(0xC000003Au, "OBJECT_PATH_NOT_FOUND")]
    [InlineData(0xC000003Bu, "OBJECT_PATH_SYNTAX_BAD")]
    [InlineData(0xC0000043u, "SHARING_VIOLATION")]
    [InlineData(0xC0000056u, "DELETE_PENDING")]
    [InlineData(0xC0000061u, "PRIVILEGE_NOT_HELD")]
    [InlineData(0xC000007Bu, "INVALID_IMAGE_FORMAT")]
    [InlineData(0xC000007Fu, "DISK_FULL")]
    [InlineData(0xC00000BAu, "FILE_IS_A_DIRECTORY")]
    [InlineData(0xC0000103u, "NOT_A_DIRECTORY")]
    [InlineData(0xC0000121u, "CANNOT_DELETE")]
    [InlineData(0xC000014Du, "REGISTRY_IO_FAILED")]
    [InlineData(0xC000017Cu, "KEY_DELETED")]
    [InlineData(0xC0000225u, "NOT_FOUND")]
    [InlineData(0xC0000999u, "0xC0000999")]
    [InlineData(0x00000007u, "0x00000007")]
    public void Every_named_status_has_its_name(uint status, string name)
        => Assert.Equal(name, ResultSemantics.NtStatusName(unchecked((int)status)));

    [Fact]
    public void Results_with_a_zero_count_never_happened()
    {
        var results = new Dictionary<string, int> { ["ACCESS_DENIED"] = 0, ["SUCCESS"] = 0 };
        Assert.False(ResultSemantics.EverFailed(results, "Create"));
        Assert.False(ResultSemantics.EverSucceeded(results, "Create"));
        Assert.Equal("(none)", ResultSemantics.Describe(results));
    }

    [Fact]
    public void Describe_puts_larger_counts_first_and_breaks_ties_by_name()
    {
        var results = new Dictionary<string, int> { ["ZED"] = 3, ["alpha"] = 1, ["BETA"] = 3, ["GONE"] = 0 };
        Assert.Equal("BETA x3, ZED x3, alpha", ResultSemantics.Describe(results));
    }

    [Theory]
    [InlineData("   ")]
    [InlineData(" success ")]
    [InlineData("\tSUCCESS\r\n")]
    public void Space_around_an_outcome_is_ignored(string raw)
        => Assert.Equal(ResultSemantics.Success, ResultSemantics.NormalizeOutcome(raw));
}
