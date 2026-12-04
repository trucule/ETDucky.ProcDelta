using Xunit;

namespace ETDucky.ProcDelta.Tests;

public class CliOptionsEdgeTests
{
    [Fact]
    public void An_argument_without_dashes_is_an_error_and_nothing_else()
    {
        var o = CliOptions.Parse(["record", "stray", "--flag"]);
        Assert.Equal(["Unexpected argument 'stray'."], o.Errors);
        Assert.Equal(["flag"], o.Flags);
        Assert.Empty(o.Values);
    }

    [Fact]
    public void A_name_value_pair_splits_at_the_first_equals_sign_and_stands_alone()
    {
        var o = CliOptions.Parse(["record", "--filter=a=b", "--flag"]);
        Assert.Equal("a=b", o.Get("filter"));
        Assert.Single(o.Values);
        Assert.Equal(["flag"], o.Flags);
        Assert.Empty(o.Errors);
    }

    [Fact]
    public void An_option_that_starts_with_an_equals_sign_is_a_flag_not_a_pair()
    {
        var o = CliOptions.Parse(["record", "--=x"]);
        Assert.Equal(["=x"], o.Flags);
        Assert.Empty(o.Values);
    }

    [Fact]
    public void Space_around_the_verb_is_ignored()
        => Assert.Equal("diff", CliOptions.Parse(["  Diff "]).Verb);
}
