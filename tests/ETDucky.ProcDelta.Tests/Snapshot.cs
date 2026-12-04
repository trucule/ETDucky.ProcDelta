using Xunit;

namespace ETDucky.ProcDelta.Tests;

/// <summary>
/// Compares text against a file under Snapshots\. The text-heavy outputs
/// (the rendered diagnosis report) are pinned whole, so a changed or
/// dropped sentence fails a test. To accept an intended change, set
/// UPDATE_SNAPSHOTS to the Snapshots folder of the source tree, run the
/// tests once, and review the diff.
/// </summary>
internal static class Snapshot
{
    public static void Match(string name, string actual)
    {
        actual = actual.Replace("\r\n", "\n", StringComparison.Ordinal);
        var update = Environment.GetEnvironmentVariable("UPDATE_SNAPSHOTS");
        if (!string.IsNullOrEmpty(update))
        {
            File.WriteAllText(Path.Combine(update, name + ".txt"), actual);
            return;
        }
        var path = Path.Combine(AppContext.BaseDirectory, "Snapshots", name + ".txt");
        var expected = File.ReadAllText(path).Replace("\r\n", "\n", StringComparison.Ordinal);
        Assert.Equal(expected, actual);
    }
}
