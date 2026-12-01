using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Data.Sqlite;
using MissionController.Core.Interfaces;
using MissionController.Core.Models;
using MissionController.Host;
using MissionController.Infrastructure.Data;
using MissionController.Infrastructure.Data.Audit;
using MissionController.Infrastructure.Data.Compliance;
using MissionController.Infrastructure.Linux;
using AmberTheoryMcp;
using Xunit;

namespace MissionController.Tests;

/// <summary>
/// Roadmap 3.1 at the hosts: the signing key is checked before the server starts, `doctor` says
/// whether bundles would be signed, and an MCP client can export one mission's record.
/// </summary>
public sealed class RunRecordHostTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "ambertheory-run-record-" + Guid.NewGuid().ToString("N"));

    public RunRecordHostTests() => Directory.CreateDirectory(_dir);

    private string NewKeyFile(string name = "signing.pem")
    {
        string path = Path.Combine(_dir, name);
        File.WriteAllText(path, RunRecordKeyFile.NewKeyPem(out _));
        return path;
    }

    [Fact]
    public void TheSigningKey_IsCheckedBeforeTheServerStarts()
    {
        string good = NewKeyFile();

        var serve = Assert.IsType<McpServerCommand.Serve>(McpServerCommand.Parse(new[] { "--run-record-key", good }));
        Assert.Equal(good, serve.RunRecordKeyPath);
        var doctor = Assert.IsType<McpServerCommand.Doctor>(McpServerCommand.Parse(new[] { "doctor", $"--run-record-key={good}" }));
        Assert.Equal(good, doctor.RunRecordKeyPath);

        Assert.Contains("does not exist", Assert.IsType<McpServerCommand.UsageError>(
            McpServerCommand.Parse(new[] { "--run-record-key", Path.Combine(_dir, "missing.pem") })).Message);
        Assert.Contains("folder", Assert.IsType<McpServerCommand.UsageError>(
            McpServerCommand.Parse(new[] { "--run-record-key", _dir })).Message);
        Assert.IsType<McpServerCommand.UsageError>(McpServerCommand.Parse(new[] { "provision", "--run-record-key", good }));
    }

    [Fact]
    public void TheEnvironment_SuppliesTheSigningKey_OnlyWhenTheCommandLineDoesNot()
    {
        string fromEnvironment = NewKeyFile("env.pem");
        string fromArgument = NewKeyFile("arg.pem");
        string? Environment(string name) => name == RunRecordKeyFile.EnvironmentVariable ? fromEnvironment : null;

        var filled = McpServerCommand.WithRunRecordKeyFromEnvironment(McpServerCommand.Parse(Array.Empty<string>()), Environment);
        Assert.Equal(fromEnvironment, Assert.IsType<McpServerCommand.Serve>(filled).RunRecordKeyPath);

        var kept = McpServerCommand.WithRunRecordKeyFromEnvironment(
            McpServerCommand.Parse(new[] { "--run-record-key", fromArgument }), Environment);
        Assert.Equal(fromArgument, Assert.IsType<McpServerCommand.Serve>(kept).RunRecordKeyPath);

        var refused = McpServerCommand.WithRunRecordKeyFromEnvironment(
            McpServerCommand.Parse(new[] { "doctor" }), _ => Path.Combine(_dir, "missing.pem"));
        Assert.Contains(RunRecordKeyFile.EnvironmentVariable, Assert.IsType<McpServerCommand.UsageError>(refused).Message);
    }

    [Fact]
    public void MakingAKey_IsItsOwnCommand_AndTakesOnePath()
    {
        var made = Assert.IsType<McpServerCommand.NewRunRecordKey>(McpServerCommand.Parse(new[] { "new-run-record-key", Path.Combine(_dir, "made.pem") }));
        Assert.Equal(Path.Combine(_dir, "made.pem"), made.Path);

        Assert.IsType<McpServerCommand.UsageError>(McpServerCommand.Parse(new[] { "new-run-record-key" }));
        Assert.IsType<McpServerCommand.UsageError>(McpServerCommand.Parse(new[] { "new-run-record-key", "a.pem", "b.pem" }));
    }

    [Fact]
    public async Task TheDoctor_SaysWhetherBundlesWouldBeSigned()
    {
        string key = NewKeyFile();
        using var signer = RunRecordKeyFile.Load(key);

        string signed = await DoctorReportAsync(key);
        Assert.Contains("run records", signed);
        Assert.Contains(signer.KeyId, signed);

        string unsigned = await DoctorReportAsync(null);
        Assert.Contains("UNSIGNED", unsigned);
    }

    private string Workspace => Path.Combine(_dir, "workspace");
    private string Records => Path.Combine(_dir, "records");

    /// <summary>A server with one ended mission in its ledger, a workspace and a run record folder, all under this test's directory.</summary>
    private async Task<(McpServerHandler Handler, SqliteChainedAuditLedger Ledger, string MissionId)> ServerWithOneMissionAsync()
    {
        var missionId = Guid.NewGuid();
        var ledger = new SqliteChainedAuditLedger(new SqliteStorageContext(Path.Combine(_dir, "ledger.db")));
        var facts = new MissionRunFacts
        {
            MissionId = missionId,
            TemplateId = "net-dns-audit",
            TemplateSha256 = "sha256:" + new string('b', 64),
            Principal = "windows:operator",
            StartedAtUtc = DateTimeOffset.UtcNow,
            ExecutablePath = "cmd.exe",
            ExecutionState = "Completed",
            ExitCode = 0
        };
        await ledger.AppendLogAsync(missionId, facts.TemplateId, MissionRunFacts.LedgerAction, JsonSerializer.Serialize(facts), facts.Principal);

        var merkle = new MerkleTreeEngine();
        var handler = new McpServerHandler(
            new StubLeasedExecutor(),
            new TemplatePolicyCompiler(),
            ledger,
            workspaceRoot: Workspace,
            runRecords: new MissionRunRecordAssembler(ledger, merkle, new ComplianceArchiveExporter(merkle)),
            recordVerifier: new RunRecordLedgerVerifier(ledger, merkle),
            runRecordRoot: Records);
        return (handler, ledger, missionId.ToString("D"));
    }

    private static async Task<string> CallAsync(McpServerHandler handler, string tool, object arguments)
    {
        var response = await handler.ProcessMessageAsync(new McpJsonRpcMessage
        {
            JsonRpc = "2.0",
            Id = JsonSerializer.SerializeToElement(1),
            Method = "tools/call",
            Params = JsonSerializer.SerializeToElement(new { name = tool, arguments })
        });
        return response.Result!.Value.GetRawText();
    }

    /// <summary>What the tool itself said, without the ledger anchor every response carries beside it.</summary>
    private static string TextOf(string result)
    {
        using var parsed = JsonDocument.Parse(result);
        return parsed.RootElement.GetProperty("content")[0].GetProperty("text").GetString()!;
    }

    [Fact]
    public async Task AnMcpClient_CanExportOneMissionsRunRecord()
    {
        var (handler, _, missionId) = await ServerWithOneMissionAsync();

        var listed = await handler.ProcessMessageAsync(new McpJsonRpcMessage
        {
            JsonRpc = "2.0",
            Id = JsonSerializer.SerializeToElement(1),
            Method = "tools/list"
        });
        Assert.Contains("export_run_record", listed.Result!.Value.GetRawText());

        // Into the host's own folder when the caller names none, and a copy into the workspace when
        // it names a folder there. This test used to name a folder outside both, which worked.
        string text = await CallAsync(handler, "export_run_record", new { missionId });
        Assert.Contains("RUN-RECORD-", text);
        Assert.Contains(missionId, text);
        Assert.Single(Directory.GetFiles(Records, "RUN-RECORD-*.zip"));

        await CallAsync(handler, "export_run_record", new { missionId, outputDirectory = "exports" });
        Assert.Single(Directory.GetFiles(Path.Combine(Workspace, "exports"), "RUN-RECORD-*.zip"));

        // A mission the ledger knows nothing about is refused, not described.
        Assert.Contains(MissionRunFacts.LedgerAction, await CallAsync(handler, "export_run_record", new { missionId = Guid.NewGuid().ToString("D") }));
    }

    /// <summary>
    /// The two tools that take a path took it as it came. export_run_record created any directory this
    /// account could write and put the bundle there - a UNC path sent a mission's ledger rows to
    /// another machine - and verify_run_record opened any file named. Each elsewhere below is refused
    /// before anything is assembled, created or opened, and the refusal is recorded. The controls are
    /// the two places that do work, in both directions.
    /// </summary>
    [Fact]
    public async Task TheRunRecordTools_WriteAndReadOnlyInTheRecordFolderAndTheWorkspace()
    {
        var (handler, ledger, missionId) = await ServerWithOneMissionAsync();
        string outside = Path.Combine(_dir, "outside");

        foreach (string elsewhere in new[] { outside, @"..\outside", @"\\127.0.0.1\ambertheory-no-such-share\out", @"\\?\" + outside })
        {
            Assert.Contains("[AMBERTHEORY POLICY]", await CallAsync(handler, "export_run_record", new { missionId, outputDirectory = elsewhere }));
        }

        Assert.False(Directory.Exists(outside), "a refused export created the directory it was refused");
        Assert.False(Directory.Exists(Records), "a refused export still assembled a bundle");

        // Controls: the copy in the workspace is the bundle the host kept, byte for byte.
        using var exported = JsonDocument.Parse(
            TextOf(await CallAsync(handler, "export_run_record", new { missionId, outputDirectory = "exports" })));
        string copy = exported.RootElement.GetProperty("bundle").GetString()!;
        string kept = exported.RootElement.GetProperty("recordFolderCopy").GetString()!;
        Assert.StartsWith(Path.Combine(Workspace, "exports"), copy, StringComparison.OrdinalIgnoreCase);
        Assert.StartsWith(Records, kept, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(File.ReadAllBytes(kept), File.ReadAllBytes(copy));

        // Both are read back. "bundle-holds-every-row" is a check that only runs on an opened bundle.
        Assert.Contains("bundle-holds-every-row", await CallAsync(handler, "verify_run_record", new { bundlePath = copy }));
        Assert.Contains("bundle-holds-every-row", await CallAsync(handler, "verify_run_record", new { bundlePath = kept }));

        // Elsewhere is not read, and the refusal is the same whether or not a file is there.
        Directory.CreateDirectory(outside);
        File.Copy(copy, Path.Combine(outside, "there.zip"));
        string there = TextOf(await CallAsync(handler, "verify_run_record", new { bundlePath = Path.Combine(outside, "there.zip") }));
        string absent = TextOf(await CallAsync(handler, "verify_run_record", new { bundlePath = Path.Combine(outside, "absent.zip") }));
        Assert.StartsWith("[AMBERTHEORY POLICY]", there);
        Assert.Equal(there.Replace("there.zip", "absent.zip"), absent);

        var refusals = (await ledger.GetAuditLogsAsync(null, 100)).Where(e => e.Action == "REFUSED_RUN_RECORD_PATH_OUT_OF_BOUNDS").ToList();
        Assert.Equal(6, refusals.Count);
    }

    /// <summary>
    /// What is under test here is one line of the report - whether bundles would be signed - which is
    /// a pure function of the key file. Left to their defaults the probes shell into the real WSL
    /// distro and dial the real daemon, each on its own timeout, and the whole test then turns on
    /// whether those answered while the rest of the suite had the CPU. It failed once in a full run
    /// and passed alone, which is the signature. Both seams already exist for exactly this; port 1 is
    /// reserved, so nothing listens there, and the token is supplied outright so no test reads the
    /// host's real secret.
    /// </summary>
    private async Task<string> DoctorReportAsync(string? keyPath)
    {
        var report = new StringWriter();
        await SubstrateDoctor.RunAsync(
            new DoctorOptions(null, McpEgressPolicy.None, null, keyPath),
            report,
            wsl: (_, _) => Task.FromResult((0, "6.6.0-stub\n---\nBOOT_IMAGE=/vmlinux lsm=bpf\n")),
            health: new WslSubstrateHealthChecker("127.0.0.1", 1, new WslAgentToken(authToken: "0123456789abcdef")),
            ledgerPath: Path.Combine(_dir, "doctor-ledger.db"));
        return report.ToString();
    }

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        GC.Collect();
        GC.WaitForPendingFinalizers();
        try { Directory.Delete(_dir, recursive: true); } catch (IOException) { }
    }

    private sealed class StubLeasedExecutor : ILeasedExecutor
    {
        public Task<ProcessExecutionResult> ExecuteLeasedAsync(
            LeaseSpec lease, string command, IReadOnlyList<string> argv,
            IProgress<string>? stdout = null, IProgress<string>? stderr = null,
            IProgress<LeaseViolationEvent>? violations = null, CancellationToken ct = default) =>
            Task.FromResult(new ProcessExecutionResult(0, string.Empty, string.Empty, false, JobResourceMetrics.Unavailable));
    }
}
