using System;
using System.IO;
using System.Threading.Tasks;
using MissionController.Core;
using Microsoft.Data.Sqlite;

namespace MissionController.Infrastructure.Data;

public sealed class SqliteStorageContext
{
    private readonly string _connectionString;
    private static readonly object Lock = new();

    /// <summary>
    /// The one place both hosts can be pointed at a single chain. An empty variable is treated as
    /// unset rather than as the empty path, which would otherwise open a database beside whatever
    /// the working directory happened to be.
    /// </summary>
    public static string GetDefaultDatabasePath() =>
        Environment.GetEnvironmentVariable("AMBERTHEORY_DB_PATH") is { Length: > 0 } configured
        && !string.IsNullOrWhiteSpace(configured)
            ? configured
            : AmberTheoryDataRoot.Layout.Database;

    public SqliteStorageContext(string? dbPath = null)
    {
        string path = dbPath ?? GetDefaultDatabasePath();

        string? dir = Path.GetDirectoryName(path);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        var builder = new SqliteConnectionStringBuilder
        {
            DataSource = path,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Cache = SqliteCacheMode.Shared
        };

        _connectionString = builder.ToString();
        DatabasePath = path;
        InitializeDatabase();
    }

    /// <summary>
    /// On-disk location of the database. Exposed so the retention sweep can checkpoint the WAL and
    /// VACUUM the file - purged bytes survive in the -wal sidecar and in free pages until both happen.
    /// </summary>
    public string DatabasePath { get; }

    public SqliteConnection CreateConnection()
    {
        var conn = new SqliteConnection(_connectionString);
        conn.Open();

        // Enable WAL mode and NORMAL synchronous for maximum concurrency and durability.
        //
        // secure_delete is a RETENTION prerequisite, not a performance setting: without it SQLite
        // leaves deleted row bytes intact in free pages, so purged mission telemetry (event log
        // dumps, local account enumerations, registry reads) stays recoverable from the .db file
        // with a hex editor long after the retention job claims to have erased it. It is set per
        // connection because a pragma applied only at init would not cover the pooled connections
        // the retention sweep actually deletes through.
        //
        // foreign_keys constrains nothing yet: no table declares a foreign key. It stays on so the
        // first REFERENCES anyone writes is enforced, where SQLite's default would ignore it. The
        // audit ledger must never gain one: it records tool calls and brain sessions that have no
        // Missions row, and a cascading delete would cut links out of the hash chain.
        using var cmd = conn.CreateCommand();
        cmd.CommandText =
            "PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA foreign_keys = ON; PRAGMA secure_delete = ON;";
        cmd.ExecuteNonQuery();

        return conn;
    }

    private void InitializeDatabase()
    {
        lock (Lock)
        {
            using var conn = CreateConnection();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = @"
                CREATE TABLE IF NOT EXISTS AuditLedger (
                    Id INTEGER PRIMARY KEY AUTOINCREMENT,
                    TimestampUtc TEXT NOT NULL,
                    MissionId TEXT NOT NULL,
                    TemplateId TEXT NOT NULL,
                    Action TEXT NOT NULL,
                    Details TEXT NOT NULL,
                    OperatorIdentity TEXT NOT NULL,
                    PreviousHash TEXT NOT NULL,
                    EntryHash TEXT NOT NULL,
                    DetailsSalt TEXT,
                    DetailsCommitment TEXT,
                    HashVersion INTEGER NOT NULL DEFAULT 1,
                    RedactedAtUtc TEXT
                );

                CREATE TABLE IF NOT EXISTS Templates (
                    TemplateId TEXT PRIMARY KEY,
                    Name TEXT NOT NULL,
                    Category TEXT NOT NULL,
                    TemplateJson TEXT NOT NULL DEFAULT '{}'
                );

                CREATE TABLE IF NOT EXISTS Missions (
                    MissionId TEXT PRIMARY KEY,
                    TemplateId TEXT NOT NULL,
                    Status TEXT NOT NULL,
                    CreatedAtUtc TEXT NOT NULL,
                    StartedAtUtc TEXT,
                    CompletedAtUtc TEXT,
                    JailDirectory TEXT NOT NULL,
                    JobId TEXT,
                    InitiatedBy TEXT NOT NULL,
                    InputParametersJson TEXT NOT NULL,
                    RawOutput TEXT NOT NULL,
                    AiAnalysis TEXT NOT NULL,
                    ExitCode INTEGER,
                    ErrorMessage TEXT
                );

                CREATE TABLE IF NOT EXISTS ProjectTemplates (
                    ProjectId TEXT PRIMARY KEY,
                    Name TEXT NOT NULL,
                    Category TEXT NOT NULL,
                    ProjectJson TEXT NOT NULL DEFAULT '{}'
                );

                CREATE TABLE IF NOT EXISTS AgentManifests (
                    AgentId TEXT PRIMARY KEY,
                    ContractSha256 TEXT NOT NULL,
                    ManifestJson TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS GovernedCrews (
                    CrewId TEXT PRIMARY KEY,
                    Name TEXT NOT NULL,
                    ProcessType TEXT NOT NULL,
                    CrewJson TEXT NOT NULL DEFAULT '{}'
                );

                CREATE TABLE IF NOT EXISTS Revocations (
                    Identifier TEXT PRIMARY KEY,
                    RevocationType TEXT NOT NULL,
                    Reason TEXT NOT NULL,
                    RevokedBy TEXT NOT NULL,
                    RevokedAtUtc TEXT NOT NULL
                );
            ";
            cmd.ExecuteNonQuery();

            // Migration check: ensure TemplateJson column exists
            try
            {
                using var alterCmd = conn.CreateCommand();
                alterCmd.CommandText = "ALTER TABLE Templates ADD COLUMN TemplateJson TEXT NOT NULL DEFAULT '{}';";
                alterCmd.ExecuteNonQuery();
            }
            catch
            {
                // Column already exists
            }

            // Migration: redaction columns on the audit ledger. Existing rows stay HashVersion 1
            // (their EntryHash covers plaintext Details, so erasing Details would break the chain);
            // new rows are written as version 2 and are redactable. See SqliteChainedAuditLedger.
            foreach (var columnDdl in new[]
            {
                "ALTER TABLE AuditLedger ADD COLUMN DetailsSalt TEXT;",
                "ALTER TABLE AuditLedger ADD COLUMN DetailsCommitment TEXT;",
                "ALTER TABLE AuditLedger ADD COLUMN HashVersion INTEGER NOT NULL DEFAULT 1;",
                "ALTER TABLE AuditLedger ADD COLUMN RedactedAtUtc TEXT;"
            })
            {
                try
                {
                    using var alterCmd = conn.CreateCommand();
                    alterCmd.CommandText = columnDdl;
                    alterCmd.ExecuteNonQuery();
                }
                catch
                {
                    // Column already exists
                }
            }

            // After the migrations: the partial index names RedactedAtUtc, which a database older
            // than that migration has only now. Each index serves statements StorageIndexTests plans.
            // - Mission: one mission's entries. The rowid ends every index entry, so ORDER BY Id
            //   in either direction is read off the index without a sort.
            // - Unredacted: the retention sweep's TimestampUtc range. A row leaves the index when it
            //   is redacted, so a sweep costs what is left to erase, not the whole history.
            // - Created: the retention sweep's CreatedAtUtc range over mission payloads.
            using var indexCmd = conn.CreateCommand();
            indexCmd.CommandText = @"
                CREATE INDEX IF NOT EXISTS IDX_AuditLedger_Mission ON AuditLedger(MissionId);
                CREATE INDEX IF NOT EXISTS IDX_AuditLedger_Unredacted ON AuditLedger(TimestampUtc) WHERE RedactedAtUtc IS NULL;
                CREATE INDEX IF NOT EXISTS IDX_Missions_Created ON Missions(CreatedAtUtc);
            ";
            indexCmd.ExecuteNonQuery();
        }
    }
}
