using System.Globalization;
using Microsoft.Data.Sqlite;
using NetNMS.Core;
using NetNMS.Security;

namespace NetNMS.Storage;

/// <summary>
/// SQLite WAL storage provider enforcing strictly parameterized queries and
/// database-level append-only triggers on the audit_events table.
/// </summary>
public sealed class SqliteStorageProvider : IStorageProvider
{
    private readonly SqliteConnection _connection;

    public SqliteStorageProvider(string connectionString)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(connectionString);
        _connection = new SqliteConnection(connectionString);
    }

    public async Task InitializeAsync(CancellationToken cancellationToken = default)
    {
        await _connection.OpenAsync(cancellationToken).ConfigureAwait(false);

        const string schemaSql = """
            PRAGMA journal_mode = WAL;
            PRAGMA foreign_keys = ON;
            PRAGMA busy_timeout = 5000;

            CREATE TABLE IF NOT EXISTS nodes (
                id TEXT PRIMARY KEY NOT NULL,
                hostname TEXT NOT NULL,
                address TEXT NOT NULL,
                status INTEGER NOT NULL,
                credential_secret_id TEXT NULL,
                in_maintenance INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS metrics_raw (
                sensor_id TEXT NOT NULL,
                ts_epoch_ms INTEGER NOT NULL,
                value REAL NOT NULL,
                status INTEGER NOT NULL,
                detail TEXT NULL,
                PRIMARY KEY (sensor_id, ts_epoch_ms)
            ) WITHOUT ROWID;

            CREATE TABLE IF NOT EXISTS audit_events (
                seq INTEGER PRIMARY KEY NOT NULL,
                created_utc TEXT NOT NULL,
                actor_id TEXT NOT NULL,
                actor_ip TEXT NOT NULL,
                session_id TEXT NOT NULL,
                action TEXT NOT NULL,
                target TEXT NOT NULL,
                outcome TEXT NOT NULL,
                payload_sha256 TEXT NOT NULL,
                prev_hmac TEXT NOT NULL,
                entry_hmac TEXT NOT NULL
            );

            CREATE TRIGGER IF NOT EXISTS trg_audit_no_update
            BEFORE UPDATE ON audit_events
            BEGIN
                SELECT RAISE(ABORT, 'Audit log is immutable');
            END;

            CREATE TRIGGER IF NOT EXISTS trg_audit_no_delete
            BEFORE DELETE ON audit_events
            BEGIN
                SELECT RAISE(ABORT, 'Audit log is immutable');
            END;
            """;

        await using var cmd = _connection.CreateCommand();
        cmd.CommandText = schemaSql;
        await cmd.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
    }

    public async Task UpsertNodeAsync(NetworkNode node, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(node);

        const string sql = """
            INSERT INTO nodes (id, hostname, address, status, credential_secret_id, in_maintenance)
            VALUES ($id, $hostname, $address, $status, $credential_secret_id, $in_maintenance)
            ON CONFLICT(id) DO UPDATE SET
                hostname = excluded.hostname,
                address = excluded.address,
                status = excluded.status,
                credential_secret_id = excluded.credential_secret_id,
                in_maintenance = excluded.in_maintenance;
            """;

        await using var cmd = _connection.CreateCommand();
        cmd.CommandText = sql;
        cmd.Parameters.AddWithValue("$id", node.Id.ToString("D"));
        cmd.Parameters.AddWithValue("$hostname", node.Hostname);
        cmd.Parameters.AddWithValue("$address", node.Address);
        cmd.Parameters.AddWithValue("$status", (int)node.Status);
        cmd.Parameters.AddWithValue("$credential_secret_id", (object?)node.CredentialSecretId?.ToString("D") ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$in_maintenance", node.InMaintenance ? 1 : 0);

        await cmd.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
    }

    public async Task<NetworkNode?> GetNodeAsync(Guid id, CancellationToken cancellationToken = default)
    {
        const string sql = """
            SELECT id, hostname, address, status, credential_secret_id, in_maintenance
            FROM nodes WHERE id = $id;
            """;

        await using var cmd = _connection.CreateCommand();
        cmd.CommandText = sql;
        cmd.Parameters.AddWithValue("$id", id.ToString("D"));

        await using var reader = await cmd.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        return await reader.ReadAsync(cancellationToken).ConfigureAwait(false) ? ReadNode(reader) : null;
    }

    public async Task<IReadOnlyList<NetworkNode>> ListNodesAsync(CancellationToken cancellationToken = default)
    {
        const string sql = """
            SELECT id, hostname, address, status, credential_secret_id, in_maintenance
            FROM nodes ORDER BY hostname ASC;
            """;

        await using var cmd = _connection.CreateCommand();
        cmd.CommandText = sql;

        var results = new List<NetworkNode>();
        await using var reader = await cmd.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
        {
            results.Add(ReadNode(reader));
        }

        return results;
    }

    public async Task AppendMetricAsync(MetricSample sample, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(sample);

        const string sql = """
            INSERT OR REPLACE INTO metrics_raw (sensor_id, ts_epoch_ms, value, status, detail)
            VALUES ($sensor_id, $ts_epoch_ms, $value, $status, $detail);
            """;

        await using var cmd = _connection.CreateCommand();
        cmd.CommandText = sql;
        cmd.Parameters.AddWithValue("$sensor_id", sample.SensorId.ToString("D"));
        cmd.Parameters.AddWithValue("$ts_epoch_ms", sample.TimestampUtc.ToUnixTimeMilliseconds());
        cmd.Parameters.AddWithValue("$value", sample.Value);
        cmd.Parameters.AddWithValue("$status", (int)sample.Status);
        cmd.Parameters.AddWithValue("$detail", (object?)sample.Detail ?? DBNull.Value);

        await cmd.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
    }

    public async Task<IReadOnlyList<MetricSample>> GetRecentMetricsAsync(
        Guid sensorId,
        int limit,
        CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(limit);

        const string sql = """
            SELECT sensor_id, ts_epoch_ms, value, status, detail
            FROM metrics_raw
            WHERE sensor_id = $sensor_id
            ORDER BY ts_epoch_ms DESC
            LIMIT $limit;
            """;

        await using var cmd = _connection.CreateCommand();
        cmd.CommandText = sql;
        cmd.Parameters.AddWithValue("$sensor_id", sensorId.ToString("D"));
        cmd.Parameters.AddWithValue("$limit", Math.Min(limit, 10_000));

        var results = new List<MetricSample>();
        await using var reader = await cmd.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
        {
            results.Add(new MetricSample(
                Guid.Parse(reader.GetString(0)),
                DateTimeOffset.FromUnixTimeMilliseconds(reader.GetInt64(1)),
                reader.GetDouble(2),
                (NodeStatus)reader.GetInt32(3),
                reader.IsDBNull(4) ? null : reader.GetString(4)));
        }

        return results;
    }

    public async Task AppendAuditRecordAsync(AuditRecord record, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(record);

        const string sql = """
            INSERT INTO audit_events
                (seq, created_utc, actor_id, actor_ip, session_id, action, target, outcome, payload_sha256, prev_hmac, entry_hmac)
            VALUES
                ($seq, $created_utc, $actor_id, $actor_ip, $session_id, $action, $target, $outcome, $payload_sha256, $prev_hmac, $entry_hmac);
            """;

        await using var cmd = _connection.CreateCommand();
        cmd.CommandText = sql;
        cmd.Parameters.AddWithValue("$seq", record.Sequence);
        cmd.Parameters.AddWithValue("$created_utc", record.CreatedUtc.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture));
        cmd.Parameters.AddWithValue("$actor_id", record.ActorId);
        cmd.Parameters.AddWithValue("$actor_ip", record.ActorIp);
        cmd.Parameters.AddWithValue("$session_id", record.SessionId);
        cmd.Parameters.AddWithValue("$action", record.Action);
        cmd.Parameters.AddWithValue("$target", record.Target);
        cmd.Parameters.AddWithValue("$outcome", record.Outcome);
        cmd.Parameters.AddWithValue("$payload_sha256", record.PayloadSha256);
        cmd.Parameters.AddWithValue("$prev_hmac", record.PreviousHmac);
        cmd.Parameters.AddWithValue("$entry_hmac", record.EntryHmac);

        await cmd.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
    }

    public async Task<IReadOnlyList<AuditRecord>> ListAuditRecordsAsync(CancellationToken cancellationToken = default)
    {
        const string sql = """
            SELECT seq, created_utc, actor_id, actor_ip, session_id, action, target, outcome, payload_sha256, prev_hmac, entry_hmac
            FROM audit_events ORDER BY seq ASC;
            """;

        await using var cmd = _connection.CreateCommand();
        cmd.CommandText = sql;

        var results = new List<AuditRecord>();
        await using var reader = await cmd.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
        {
            results.Add(new AuditRecord(
                reader.GetInt64(0),
                DateTimeOffset.Parse(reader.GetString(1), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind),
                reader.GetString(2),
                reader.GetString(3),
                reader.GetString(4),
                reader.GetString(5),
                reader.GetString(6),
                reader.GetString(7),
                reader.GetString(8),
                reader.GetString(9),
                reader.GetString(10)));
        }

        return results;
    }

    private static NetworkNode ReadNode(SqliteDataReader reader)
        => new(
            Guid.Parse(reader.GetString(0)),
            reader.GetString(1),
            reader.GetString(2),
            (NodeStatus)reader.GetInt32(3),
            reader.IsDBNull(4) ? null : Guid.Parse(reader.GetString(4)),
            reader.GetInt32(5) == 1);

    public ValueTask DisposeAsync() => _connection.DisposeAsync();
}
