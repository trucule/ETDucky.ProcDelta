using System.Globalization;

namespace ETDucky.ProcDelta;

/// <summary>
/// Parsed command line: a verb, "--name value" options and "--flag" switches.
/// Pure, so it is testable without a console.
/// </summary>
public sealed class CliOptions
{
    public string Verb { get; private set; } = string.Empty;
    public Dictionary<string, string> Values { get; } = new(StringComparer.OrdinalIgnoreCase);
    public HashSet<string> Flags { get; } = new(StringComparer.OrdinalIgnoreCase);
    public List<string> Errors { get; } = new();

    public static CliOptions Parse(string[] args)
    {
        var o = new CliOptions();
        if (args.Length == 0) return o;
        o.Verb = args[0].Trim().ToLowerInvariant();

        for (var i = 1; i < args.Length; i++)
        {
            var a = args[i];
            if (!a.StartsWith("--", StringComparison.Ordinal))
            {
                o.Errors.Add($"Unexpected argument '{a}'.");
                continue;
            }
            var name = a.Substring(2);
            var eq = name.IndexOf('=');
            if (eq > 0)
            {
                o.Values[name.Substring(0, eq)] = name.Substring(eq + 1);
                continue;
            }
            if (i + 1 < args.Length && !args[i + 1].StartsWith("--", StringComparison.Ordinal))
            {
                o.Values[name] = args[++i];
            }
            else
            {
                o.Flags.Add(name);
            }
        }
        return o;
    }

    public string? Get(string name) => Values.TryGetValue(name, out var v) ? v : null;

    public bool Has(string flag) => Flags.Contains(flag) || Values.ContainsKey(flag);

    public int? GetInt(string name)
        => int.TryParse(Get(name), NumberStyles.Integer, CultureInfo.InvariantCulture, out var n) ? n : null;
}
