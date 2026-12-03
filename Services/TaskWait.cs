namespace ETDucky.ProcDelta.Services;

/// <summary>
/// Bounded wait on a background task, for the capture stop paths.
/// </summary>
internal static class TaskWait
{
    /// <summary>
    /// Waits up to <paramref name="timeout"/> for <paramref name="task"/> and
    /// returns true if it finished in time. Never throws: a faulted or
    /// cancelled task counts as finished, as it did with Task.WhenAny.
    /// Replaces Task.WhenAny(task, Task.Delay(timeout)), which left the
    /// delay's timer running for the full timeout after the task finished.
    /// </summary>
    public static async Task<bool> WaitAsync(Task task, TimeSpan timeout)
    {
        try
        {
            await task.WaitAsync(timeout).ConfigureAwait(false);
            return true;
        }
        catch (Exception) when (task.IsCompleted)
        {
            return true;
        }
        catch (TimeoutException)
        {
            return false;
        }
    }
}
