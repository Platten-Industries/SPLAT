using System.Diagnostics;
using System.Text;
using System.Text.RegularExpressions;
using Xunit;

namespace MissionController.Tests;

/// <summary>
/// AmberTheory was called SPLAT until 2026-11-29. The rename is finished only while no tracked file
/// outside the records still says the old name, in any case, in its path or its bytes.
///
/// The records keep it because they describe what ran under it: the evidence a claim is bound to by
/// hash, the dated audits and run reports, the live mission recordings bound to the template they
/// recorded, and the frozen canary whose evidence is bound to its exact bytes. A record that is
/// rewritten stops being one. The probe's replay fixtures are not records: they test the scorer, which
/// the probe itself says is never evidence, so they speak its current vocabulary.
/// References from current files to a record's own path may spell its real name, which is why the
/// names inside the records are allowed and nothing else is.
///
/// The rename script, private/staging/rebrand-ambertheory/rebrand.py, reads its exclusions from the
/// two lists below, so the script and this test cannot disagree about what a record is.
/// </summary>
public sealed class TheOldNameIsGoneTests
{
    private const string ThisFile = "tests/MissionController.Tests/TheOldNameIsGoneTests.cs";

    // Whole files whose bytes are records, as git lists their paths. One pattern per line: the script parses these.
    private static readonly string[] Records =
    [
        // records:begin
        @"(^|/)evidence/",
        @"^docs/audits/",
        @"^native/splat-canary/",
        @"^native/ambertheory-agent/(A2A_)?STRESS\.md$",
        @"^tests/MissionController\.Tests/Fixtures/Missions/[^/]+\.json$",
        // records:end
    ];

    // Single lines that are records inside a current file, as "path regex :: line regex". The handoff line says what
    // the live Field Guide says, and it keeps saying it until the guide is republished and the line rewritten.
    // NOTICE's account of earlier versions names their components as those versions called them. The table of
    // documents moved to the untracked private/docs names each file as it sits there, where the rename never reaches.
    private static readonly string[] RecordLines =
    [
        // record-lines:begin
        @"^docs/AmberTheory-Field-Guide\.published$ :: ^handoff\s",
        @"^NOTICE$ :: ^its own license \(splat-canary GPL-2\.0-only, splat-langgraph MIT\)",
        @"^docs/README\.md$ :: ^\| `\.\.\.SPLAT-Enterprise-Executive-Brief\.md` \|",
        // record-lines:end
    ];

    // The old-name path parts records may carry, and the only ones: a folder named for what ran, and the frozen
    // canary. Listed, not derived: a record merged in at a path the rename should have moved (a branch cut before
    // it) would otherwise make that part, say splat-agent, allowed in every current file.
    private static readonly string[] KeptNames =
    [
        // kept-names:begin
        @"2026-11-05-splat-guest",
        @"splat-canary",
        // kept-names:end
    ];

    // How a current file may still name the project's past, and the only way.
    private static readonly Regex Formerly = new(@"[Ff]ormerly SPLAT\b", RegexOptions.CultureInvariant);

    private static readonly Regex OldName = new("splat", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    [Fact]
    public void NoTrackedFileOutsideTheRecords_StillSaysTheOldName()
    {
        string root = RepositoryRoot();
        string[] tracked = TrackedFiles(root);
        Regex[] records = Records.Select(r => new Regex(r, RegexOptions.CultureInvariant)).ToArray();
        var recordLines = RecordLines.Select(entry => entry.Split(" :: "))
            .Select(pair => (Path: new Regex(pair[0], RegexOptions.CultureInvariant),
                             Line: new Regex(pair[1], RegexOptions.CultureInvariant))).ToArray();

        // A pattern that matches nothing is an exclusion waiting for a file to hide behind it.
        foreach (Regex record in records)
        {
            Assert.True(tracked.Any(record.IsMatch), $"Record pattern {record} matches no tracked file; remove it.");
        }

        // The names the records carry, which current files cite when they link to them: exactly KeptNames.
        var carried = new HashSet<string>(StringComparer.Ordinal);
        foreach (string path in tracked.Where(p => records.Any(r => r.IsMatch(p))))
        {
            foreach (string part in path.Split('/').Where(part => OldName.IsMatch(part)))
            {
                carried.Add(part);
            }
        }

        var kept = new HashSet<string>(KeptNames, StringComparer.Ordinal);
        string[] unlisted = carried.Except(kept).Order(StringComparer.Ordinal).ToArray();
        Assert.True(unlisted.Length == 0, $"Records sit under old-name path parts that KeptNames does not list: "
            + $"{string.Join(", ", unlisted)}. Move them to the new name (git mv), or - only if the folder is named for "
            + "what ran - add the part to KeptNames.");
        string[] stale = kept.Except(carried).Order(StringComparer.Ordinal).ToArray();
        Assert.True(stale.Length == 0, $"KeptNames lists {string.Join(", ", stale)}, which no record carries; remove it.");

        var offenders = new List<string>();
        foreach (string path in tracked.Where(p => p != ThisFile && !records.Any(r => r.IsMatch(p))))
        {
            if (path.Split('/').Any(part => OldName.IsMatch(part) && !kept.Contains(part)))
            {
                offenders.Add($"{path}: its path");
            }

            // Latin-1 maps every byte to one char, so a binary file is searched as faithfully as text.
            string text = Encoding.Latin1.GetString(File.ReadAllBytes(Path.Combine(root, path)));
            Regex[] linesKept = recordLines.Where(r => r.Path.IsMatch(path)).Select(r => r.Line).ToArray();
            foreach (Match match in OldName.Matches(text))
            {
                if (Allowed(text, match, kept, linesKept))
                {
                    continue;
                }

                int line = 1 + text.AsSpan(0, match.Index).Count('\n');
                int start = Math.Max(0, match.Index - 40);
                string excerpt = text.Substring(start, Math.Min(text.Length - start, match.Length + 80))
                    .Replace("\r", "").Replace("\n", " ");
                offenders.Add($"{path}:{line}: {excerpt}");
            }
        }

        Assert.True(offenders.Count == 0,
            $"{offenders.Count} place(s) outside the records still say the old name. Rename them, or - only if the file "
            + "is a record of what ran - add it to Records:\n" + string.Join("\n", offenders.Take(60)));
    }

    private static bool Allowed(string text, Match match, HashSet<string> kept, Regex[] linesKept)
    {
        // "OSPlatform", "WidgetsPlatform": a word ending in s or S before one that starts "Plat".
        if (match.Value is "sPlat" or "SPlat")
        {
            return true;
        }

        int lineStart = text.LastIndexOf('\n', Math.Max(0, match.Index - 1)) + 1;
        int lineEnd = text.IndexOf('\n', match.Index);
        string line = text[lineStart..(lineEnd < 0 ? text.Length : lineEnd)].TrimEnd('\r');
        if (linesKept.Any(r => r.IsMatch(line)))
        {
            return true;
        }

        int column = match.Index - lineStart;
        return Covers(Formerly.Matches(line).Select(m => (m.Index, m.Length)), column, match.Length)
            || kept.Any(name => Covers(Occurrences(line, name), column, match.Length));
    }

    private static IEnumerable<(int Index, int Length)> Occurrences(string line, string name)
    {
        for (int at = line.IndexOf(name, StringComparison.Ordinal); at >= 0; at = line.IndexOf(name, at + 1, StringComparison.Ordinal))
        {
            yield return (at, name.Length);
        }
    }

    private static bool Covers(IEnumerable<(int Index, int Length)> spans, int column, int length)
        => spans.Any(span => span.Index <= column && column + length <= span.Index + span.Length);

    private static string[] TrackedFiles(string root)
    {
        var start = new ProcessStartInfo("git") { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false };
        foreach (string argument in new[] { "-C", root, "ls-files", "-z" })
        {
            start.ArgumentList.Add(argument);
        }

        // Tracked, not on disk: the shared tree holds untracked notes and build output that are nobody's to rename.
        using Process git = Process.Start(start) ?? throw new InvalidOperationException("git did not start.");
        Task<string> stderr = git.StandardError.ReadToEndAsync();
        string listing = git.StandardOutput.ReadToEnd();
        git.WaitForExit();
        Assert.True(git.ExitCode == 0, $"git ls-files failed ({git.ExitCode}): {stderr.Result}");
        return listing.Split('\0', StringSplitOptions.RemoveEmptyEntries);
    }

    private static string RepositoryRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "MissionController.sln")))
        {
            dir = dir.Parent;
        }

        Assert.NotNull(dir);
        return dir!.FullName;
    }
}
