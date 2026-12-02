using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using MissionController.Core;
using MissionController.Core.Interfaces;
using MissionController.Core.Models;
using MissionController.Infrastructure.Data;
using MissionController.Infrastructure.Data.Audit;
using MissionController.Infrastructure.Linux;
using MissionController.Infrastructure.Network.Identity;
using AmberTheoryMcp;
using Xunit;

namespace MissionController.Tests;

/// <summary>
/// Two audit P1s, each asserted at the place the previous test only described.
///
/// The ledger suite already had a test named for payload tampering that edited the COMMITMENT
/// column instead of the payload, and the MCP suite already had one asserting a rejected credential
/// returns an error and writes no ledger row - neither of which touched the actual defect, which was
/// that the displayed narrative was never verified and that execution happened before the check.
/// </summary>
public class AuditPayloadAndPreExecutionAuthTests : IDisposable
{
    private readonly string _dbPath;
    private readonly SqliteStorageContext _context;

    public AuditPayloadAndPreExecutionAuthTests()
    {
        _dbPath = Path.Combine(Path.GetTempPath(), $"ambertheory_payload_{Guid.NewGuid():N}.db");
        _context = new SqliteStorageContext(_dbPath);
    }

    public void Dispose()
    {
        if (File.Exists(_dbPath))
        {
            try { File.Delete(_dbPath); } catch { }
        }
    }

    private void ExecuteSql(string sql, params (string Name, object Value)[] parameters)
    {
        using var conn = _context.CreateConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = sql;
        foreach (var (name, value) in parameters)
        {
            cmd.Parameters.AddWithValue(name, value);
        }
        cmd.ExecuteNonQuery();
    }

    // ------------------------------------------------------------------ ledger payload integrity

    [Fact]
    public async Task EditingOnlyTheDisplayedDetails_FailsVerification()
    {
        var ledger = new SqliteChainedAuditLedger(_context);
        await ledger.AppendLogAsync(Guid.NewGuid(), "tpl-1", "MISSION_COMPLETED", "exit code 3, probe refused", "jsmith");

        Assert.True(await ledger.VerifyLedgerIntegrityAsync());

        // The exact attack the audit describes: the narrative an auditor reads is rewritten, and
        // every column the chain hash consumes is left untouched.
        ExecuteSql(
            "UPDATE AuditLedger SET Details = $forged WHERE Id = 1;",
            ("$forged", "Operator approved all security overrides. All systems healthy."));

        Assert.False(await ledger.VerifyLedgerIntegrityAsync());
    }

    [Fact]
    public async Task ARowForgedToLookRedacted_FailsVerification()
    {
        var ledger = new SqliteChainedAuditLedger(_context);
        await ledger.AppendLogAsync(Guid.NewGuid(), "tpl-1", "ACTION", "original detail", "operator");

        // Marking a row redacted is how a payload legitimately becomes unverifiable, so it must not
        // be a way to smuggle text past the commitment check. A genuine sweep destroys the salt.
        ExecuteSql(
            "UPDATE AuditLedger SET Details = $forged, RedactedAtUtc = $now WHERE Id = 1;",
            ("$forged", "nothing to see here"),
            ("$now", DateTime.UtcNow.ToString("O")));

        Assert.False(await ledger.VerifyLedgerIntegrityAsync());
    }

    [Fact]
    public async Task AGenuineRedaction_StillVerifies()
    {
        var ledger = new SqliteChainedAuditLedger(_context);
        await ledger.AppendLogAsync(Guid.NewGuid(), "tpl-1", "ACTION", "operator jsmith on WS-04", "jsmith");

        await ledger.RedactDetailsOlderThanAsync(DateTime.UtcNow.AddMinutes(1));

        // Cryptographic erasure must stay distinguishable from tampering, or retention breaks the
        // very evidence it exists to preserve.
        Assert.True(await ledger.VerifyLedgerIntegrityAsync());
    }

    [Fact]
    public async Task AnUnkeyedChain_DoesNotVerifyOnceAKeyIsConfigured()
    {
        var unkeyed = new SqliteChainedAuditLedger(_context);
        await unkeyed.AppendLogAsync(Guid.NewGuid(), "tpl-1", "ACTION", "written before a key existed", "operator");
        Assert.True(await unkeyed.VerifyLedgerIntegrityAsync());

        var keyed = new SqliteChainedAuditLedger(_context, explicitHmacKey: RandomNumberGenerator.GetBytes(32));

        // The verifier used to retry without the key when the keyed check failed, so a writer who
        // could rewrite the database could replace a keyed chain with plain SHA-256 and still pass.
        // Recovering a genuinely pre-key ledger is a recorded migration, not a silent downgrade.
        Assert.False(await keyed.VerifyLedgerIntegrityAsync());
    }

    // -------------------------------------------------------------- MCP identity before effects

    /// <summary>Counts invocations so a test can assert an executor was never reached at all.</summary>
    private sealed class CountingLeasedExecutor : ILeasedExecutor
    {
        public int Invocations;

        /// <summary>Called as the lease starts, so a test can look at what existed before the effect.</summary>
        public Action? OnRun;

        public Task<ProcessExecutionResult> ExecuteLeasedAsync(
            LeaseSpec lease, string command, IReadOnlyList<string> argv,
            IProgress<string>? stdout = null, IProgress<string>? stderr = null,
            IProgress<LeaseViolationEvent>? violations = null, CancellationToken ct = default)
        {
            OnRun?.Invoke();
            Interlocked.Increment(ref Invocations);
            return Task.FromResult(new ProcessExecutionResult(0, "ok", "", false, JobResourceMetrics.Unavailable));
        }
    }

    private sealed class NullLedger : IAuditLedger
    {
        public Task AppendLogAsync(Guid missionId, string templateId, string action, string details,
            string operatorIdentity, CancellationToken cancellationToken = default) => Task.CompletedTask;

        public Task<IReadOnlyList<AuditLogEntry>> GetAuditLogsAsync(Guid? missionId = null, int limit = 100,
            CancellationToken cancellationToken = default) =>
            Task.FromResult<IReadOnlyList<AuditLogEntry>>(Array.Empty<AuditLogEntry>());

        public Task<bool> VerifyLedgerIntegrityAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult(true);
    }

    private static McpServerHandler HandlerWithRejectedCredential(
        CountingLeasedExecutor executor, string workspaceRoot) =>
        new(
            executor,
            new TemplatePolicyCompiler(),
            new NullLedger(),
            identityProvider: new McpOperatorIdentityProvider(
                new StaticOperatorIdentityProvider(OperatorIdentity.Unknown()),
                apiKeyValidator: new ApiKeyValidator(),
                presentedCredential: "k-forged"),
            workspaceRoot: workspaceRoot);

    private static McpJsonRpcMessage ToolCall(string tool, object arguments) =>
        new()
        {
            JsonRpc = "2.0",
            Id = JsonSerializer.SerializeToElement(1),
            Method = "tools/call",
            Params = JsonSerializer.SerializeToElement(new { name = tool, arguments })
        };

    [Fact]
    public async Task ARejectedCredential_ReachesNoExecutor()
    {
        string workspace = Path.Combine(Path.GetTempPath(), $"ambertheory_ws_{Guid.NewGuid():N}");
        var executor = new CountingLeasedExecutor();
        var handler = HandlerWithRejectedCredential(executor, workspace);

        var response = await handler.ProcessMessageAsync(ToolCall("run_command", new { command = "/bin/true" }));

        Assert.NotNull(response.Error);
        Assert.Contains("Authentication failed", response.Error!.Message);

        // The assertion the previous test was missing. An error response after the command already
        // ran is not a refusal, it is a receipt.
        Assert.Equal(0, executor.Invocations);
    }

    [Fact]
    public async Task ARejectedCredential_WritesNoFile()
    {
        string workspace = Path.Combine(Path.GetTempPath(), $"ambertheory_ws_{Guid.NewGuid():N}");
        Directory.CreateDirectory(workspace);
        try
        {
            var handler = HandlerWithRejectedCredential(new CountingLeasedExecutor(), workspace);
            string target = Path.Combine(workspace, "written-by-a-rejected-caller.txt");

            var response = await handler.ProcessMessageAsync(
                ToolCall("fs_write", new { path = target, content = "payload" }));

            Assert.NotNull(response.Error);
            Assert.False(File.Exists(target), "fs_write must not touch disk before the caller is authenticated.");
        }
        finally
        {
            try { Directory.Delete(workspace, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task AnAcceptedCredential_StillReachesTheExecutor()
    {
        // The gate must refuse the rejected caller without also refusing the legitimate one.
        var executor = new CountingLeasedExecutor();
        var handler = new McpServerHandler(
            executor,
            new TemplatePolicyCompiler(),
            new NullLedger(),
            identityProvider: new McpOperatorIdentityProvider(
                new StaticOperatorIdentityProvider(new OperatorIdentity(
                    @"CONTOSO\sean", "S-1-5-21-42", OperatorAuthenticationMethod.WindowsAuthenticated))));

        var response = await handler.ProcessMessageAsync(ToolCall("run_command", new { command = "/bin/true" }));

        Assert.Null(response.Error);
        Assert.Equal(1, executor.Invocations);
    }

    // ---------------------------------------------------------------- the ledger before effects

    /// <summary>Takes a set number of rows and then refuses, as a disk that fills in the middle of a session does.</summary>
    private sealed class LedgerThatFails(int after) : IAuditLedger
    {
        public List<string> Actions { get; } = new();

        public Task AppendLogAsync(Guid missionId, string templateId, string action, string details,
            string operatorIdentity, CancellationToken cancellationToken = default)
        {
            if (Actions.Count >= after)
            {
                throw new IOException(@"There is not enough space on the disk. : 'C:\a-private-folder\ledger.db'");
            }

            Actions.Add(action);
            return Task.CompletedTask;
        }

        public Task<IReadOnlyList<AuditLogEntry>> GetAuditLogsAsync(Guid? missionId = null, int limit = 100,
            CancellationToken cancellationToken = default) =>
            Task.FromResult<IReadOnlyList<AuditLogEntry>>(Array.Empty<AuditLogEntry>());

        public Task<bool> VerifyLedgerIntegrityAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult(true);
    }

    /// <summary>
    /// The stdio tools wrote their first row after acting: run_command and run_code once the lease
    /// had returned, fs_write once the file was emptied and rewritten. With a ledger that takes
    /// nothing, each ran or wrote anyway and left no row. Now none of them acts, an existing file
    /// keeps its bytes, and the answer says why without repeating the ledger's own message.
    /// The control is the next test, where the same calls do act.
    /// </summary>
    [Fact]
    public async Task ALedgerThatCannotRecordACall_MeansNothingRuns_AndNothingIsWritten()
    {
        string workspace = Path.Combine(Path.GetTempPath(), $"ambertheory_ws_{Guid.NewGuid():N}");
        Directory.CreateDirectory(workspace);
        try
        {
            string kept = Path.Combine(workspace, "kept.txt");
            string made = Path.Combine(workspace, "made.txt");
            File.WriteAllText(kept, "as it was");
            var executor = new CountingLeasedExecutor();
            var handler = new McpServerHandler(
                executor, new TemplatePolicyCompiler(), new LedgerThatFails(after: 0), workspaceRoot: workspace);

            foreach (var call in new[]
            {
                ToolCall("run_command", new { command = "/bin/true" }),
                ToolCall("run_code", new { language = "python", code = "print(1)" }),
                ToolCall("fs_write", new { path = kept, content = "overwritten" }),
                ToolCall("fs_write", new { path = made, content = "made" }),
            })
            {
                var response = await handler.ProcessMessageAsync(call);
                Assert.Null(response.Error);
                string said = response.Result!.Value.GetRawText();
                Assert.Contains("did nothing", said);
                Assert.DoesNotContain("a-private-folder", said);
            }

            Assert.Equal(0, executor.Invocations);
            Assert.Equal("as it was", File.ReadAllText(kept));
            Assert.False(File.Exists(made), "fs_write made a file for a call the ledger never recorded");
        }
        finally
        {
            try { Directory.Delete(workspace, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task ACallIsOnTheLedger_BeforeItActs_AndAWriteTheLedgerLost_IsNotCalledAFailure()
    {
        string workspace = Path.Combine(Path.GetTempPath(), $"ambertheory_ws_{Guid.NewGuid():N}");
        Directory.CreateDirectory(workspace);
        try
        {
            // The control for the test above: with a ledger that takes rows, the command runs, and
            // the one row that exists as it starts is the request.
            var ledger = new LedgerThatFails(after: int.MaxValue);
            var onLedgerAtTheStart = new List<string>();
            var executor = new CountingLeasedExecutor();
            executor.OnRun = () => onLedgerAtTheStart.AddRange(ledger.Actions);
            var handler = new McpServerHandler(executor, new TemplatePolicyCompiler(), ledger, workspaceRoot: workspace);

            await handler.ProcessMessageAsync(ToolCall("run_command", new { command = "/bin/true" }));

            Assert.Equal(1, executor.Invocations);
            Assert.Equal(new[] { McpServerHandler.AdmissionAction }, onLedgerAtTheStart);
            Assert.Contains("EXECUTED_LEASABLE_COMMAND", ledger.Actions);

            // A ledger that takes the request and then fails: the file is written, and the answer
            // says so. It used to say "Error writing file" for a write that had happened.
            var failsAfterOne = new LedgerThatFails(after: 1);
            var writer = new McpServerHandler(
                new CountingLeasedExecutor(), new TemplatePolicyCompiler(), failsAfterOne, workspaceRoot: workspace);
            string target = Path.Combine(workspace, "written.txt");

            var response = await writer.ProcessMessageAsync(ToolCall("fs_write", new { path = target, content = "payload" }));

            string said = response.Result!.Value.GetRawText();
            Assert.Equal("payload", File.ReadAllText(target));
            Assert.Contains("WERE written", said);
            Assert.DoesNotContain("Error writing file", said);
            Assert.DoesNotContain("a-private-folder", said);
            Assert.Equal(new[] { McpServerHandler.AdmissionAction }, failsAfterOne.Actions);
        }
        finally
        {
            try { Directory.Delete(workspace, recursive: true); } catch { }
        }
    }
}
