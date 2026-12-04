using System.Text.Json;
using FamilyGuard.Core.Models;
using FamilyGuard.Core.Policy;
using Microsoft.Data.Sqlite;

namespace FamilyGuard.Core.Storage;

/// <summary>
/// Local-First SQLite repository storing rules, schedules, offline event queue, and audit logs.
/// All SQL commands are strictly parameterized. Works 100% autonomously without network access.
/// </summary>
public sealed class SqlitePolicyRepository : IDisposable
{
    private readonly string _connectionString;
    private readonly object _syncLock = new();
    private static readonly JsonSerializerOptions JsonOpts = new(JsonSerializerDefaults.Web);

    public string DatabasePath { get; }

    public SqlitePolicyRepository(string databasePath)
    {
        DatabasePath = databasePath;
        var dir = Path.GetDirectoryName(databasePath);
        if (!string.IsNullOrWhiteSpace(dir))
        {
            Directory.CreateDirectory(dir);
        }

        var builder = new SqliteConnectionStringBuilder
        {
            DataSource = databasePath,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Cache = SqliteCacheMode.Shared
        };
        _connectionString = builder.ToString();
        InitializeSchema();
    }

    private SqliteConnection OpenConnection()
    {
        var conn = new SqliteConnection(_connectionString);
        conn.Open();
        using var pragma = conn.CreateCommand();
        pragma.CommandText = "PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON; PRAGMA synchronous = FULL;";
        pragma.ExecuteNonQuery();
        return conn;
    }

    private void InitializeSchema()
    {
        lock (_syncLock)
        {
            using var conn = OpenConnection();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = """
                CREATE TABLE IF NOT EXISTS policy_config (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    restrictions_enabled INTEGER NOT NULL DEFAULT 1,
                    daily_gaming_quota_minutes INTEGER NOT NULL DEFAULT 120,
                    used_gaming_minutes_today INTEGER NOT NULL DEFAULT 0,
                    repeated_attempt_threshold INTEGER NOT NULL DEFAULT 3,
                    repeated_attempt_window_minutes INTEGER NOT NULL DEFAULT 15,
                    monitored_child_username TEXT NOT NULL DEFAULT '',
                    weekly_schedule_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    version INTEGER NOT NULL DEFAULT 1
                );

                CREATE TABLE IF NOT EXISTS app_rules (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    executable_name TEXT NOT NULL,
                    executable_path TEXT NOT NULL,
                    publisher TEXT NOT NULL,
                    sha256_hash TEXT NOT NULL,
                    category TEXT NOT NULL,
                    rule_mode TEXT NOT NULL,
                    daily_limit_minutes INTEGER NULL,
                    custom_schedule_json TEXT NULL,
                    temp_allow_until TEXT NULL,
                    used_minutes_today INTEGER NOT NULL DEFAULT 0,
                    detected_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS guard_events (
                    event_id TEXT PRIMARY KEY,
                    device_id TEXT NOT NULL,
                    category TEXT NOT NULL,
                    target_name TEXT NOT NULL,
                    target_path_or_domain TEXT NOT NULL,
                    process_id INTEGER NULL,
                    occurred_at TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    reason_code TEXT NOT NULL,
                    reason_detail TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    sync_state TEXT NOT NULL,
                    acked_at TEXT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_guard_events_occurred ON guard_events(occurred_at DESC);
                CREATE INDEX IF NOT EXISTS idx_guard_events_sync ON guard_events(sync_state, occurred_at DESC);
                """;
            cmd.ExecuteNonQuery();

            using var check = conn.CreateCommand();
            check.CommandText = "SELECT COUNT(*) FROM policy_config WHERE id = 1;";
            var exists = Convert.ToInt64(check.ExecuteScalar()) > 0;
            if (!exists)
            {
                var scheduleJson = JsonSerializer.Serialize(PolicyEngine.CreateDefaultWeeklySchedule(), JsonOpts);
                using var ins = conn.CreateCommand();
                ins.CommandText = """
                    INSERT INTO policy_config (
                        id, restrictions_enabled, daily_gaming_quota_minutes, used_gaming_minutes_today,
                        repeated_attempt_threshold, repeated_attempt_window_minutes, monitored_child_username,
                        weekly_schedule_json, updated_at, version
                    ) VALUES (1, 1, 120, 0, 3, 15, '', $sched, $now, 1);
                    """;
                ins.Parameters.AddWithValue("$sched", scheduleJson);
                ins.Parameters.AddWithValue("$now", DateTimeOffset.UtcNow.ToString("O"));
                ins.ExecuteNonQuery();
            }
        }
    }

    public bool CheckHealth()
    {
        try
        {
            lock (_syncLock)
            {
                using var conn = OpenConnection();
                using var cmd = conn.CreateCommand();
                cmd.CommandText = "PRAGMA quick_check;";
                var result = cmd.ExecuteScalar()?.ToString();
                return string.Equals(result, "ok", StringComparison.OrdinalIgnoreCase);
            }
        }
        catch
        {
            return false;
        }
    }

    public PolicyConfig GetPolicy()
    {
        lock (_syncLock)
        {
            using var conn = OpenConnection();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "SELECT * FROM policy_config WHERE id = 1;";
            using var reader = cmd.ExecuteReader();
            reader.Read();
            return new PolicyConfig
            {
                RestrictionsEnabled = reader.GetInt32(reader.GetOrdinal("restrictions_enabled")) == 1,
                DailyGamingQuotaMinutes = reader.GetInt32(reader.GetOrdinal("daily_gaming_quota_minutes")),
                UsedGamingMinutesToday = reader.GetInt32(reader.GetOrdinal("used_gaming_minutes_today")),
                RepeatedAttemptThreshold = reader.GetInt32(reader.GetOrdinal("repeated_attempt_threshold")),
                RepeatedAttemptWindowMinutes = reader.GetInt32(reader.GetOrdinal("repeated_attempt_window_minutes")),
                MonitoredChildUsername = reader.GetString(reader.GetOrdinal("monitored_child_username")),
                WeeklySchedule = JsonSerializer.Deserialize<List<DaySchedule>>(
                    reader.GetString(reader.GetOrdinal("weekly_schedule_json")), JsonOpts) ?? PolicyEngine.CreateDefaultWeeklySchedule(),
                UpdatedAt = DateTimeOffset.Parse(reader.GetString(reader.GetOrdinal("updated_at"))),
                Version = reader.GetInt32(reader.GetOrdinal("version"))
            };
        }
    }

    public PolicyConfig SavePolicy(PolicyConfig updated)
    {
        lock (_syncLock)
        {
            using var conn = OpenConnection();
            using var cmd = conn.CreateCommand();
            var now = DateTimeOffset.UtcNow;
            cmd.CommandText = """
                UPDATE policy_config SET
                    restrictions_enabled = $enabled,
                    daily_gaming_quota_minutes = $quota,
                    used_gaming_minutes_today = $used,
                    repeated_attempt_threshold = $thresh,
                    repeated_attempt_window_minutes = $win,
                    monitored_child_username = $child,
                    weekly_schedule_json = $sched,
                    updated_at = $now,
                    version = version + 1
                WHERE id = 1;
                """;
            cmd.Parameters.AddWithValue("$enabled", updated.RestrictionsEnabled ? 1 : 0);
            cmd.Parameters.AddWithValue("$quota", Math.Clamp(updated.DailyGamingQuotaMinutes, 15, 1440));
            cmd.Parameters.AddWithValue("$used", Math.Max(0, updated.UsedGamingMinutesToday));
            cmd.Parameters.AddWithValue("$thresh", Math.Clamp(updated.RepeatedAttemptThreshold, 2, 20));
            cmd.Parameters.AddWithValue("$win", Math.Clamp(updated.RepeatedAttemptWindowMinutes, 1, 120));
            cmd.Parameters.AddWithValue("$child", updated.MonitoredChildUsername.Trim());
            cmd.Parameters.AddWithValue("$sched", JsonSerializer.Serialize(updated.WeeklySchedule, JsonOpts));
            cmd.Parameters.AddWithValue("$now", now.ToString("O"));
            cmd.ExecuteNonQuery();
            return GetPolicy();
        }
    }

    public List<AppRule> GetAllAppRules()
    {
        lock (_syncLock)
        {
            var list = new List<AppRule>();
            using var conn = OpenConnection();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "SELECT * FROM app_rules ORDER BY name COLLATE NOCASE ASC;";
            using var r = cmd.ExecuteReader();
            while (r.Read())
            {
                var customSched = r.IsDBNull(r.GetOrdinal("custom_schedule_json"))
                    ? null
                    : JsonSerializer.Deserialize<List<DaySchedule>>(r.GetString(r.GetOrdinal("custom_schedule_json")), JsonOpts);
                var tempUntil = r.IsDBNull(r.GetOrdinal("temp_allow_until"))
                    ? (DateTimeOffset?)null
                    : DateTimeOffset.Parse(r.GetString(r.GetOrdinal("temp_allow_until")));

                list.Add(new AppRule
                {
                    Id = r.GetString(r.GetOrdinal("id")),
                    Name = r.GetString(r.GetOrdinal("name")),
                    ExecutableName = r.GetString(r.GetOrdinal("executable_name")),
                    ExecutablePath = r.GetString(r.GetOrdinal("executable_path")),
                    Publisher = r.GetString(r.GetOrdinal("publisher")),
                    Sha256Hash = r.GetString(r.GetOrdinal("sha256_hash")),
                    Category = r.GetString(r.GetOrdinal("category")),
                    RuleMode = Enum.TryParse<AppRuleMode>(r.GetString(r.GetOrdinal("rule_mode")), true, out var mode)
                        ? mode
                        : AppRuleMode.Schedule,
                    DailyLimitMinutes = r.IsDBNull(r.GetOrdinal("daily_limit_minutes"))
                        ? null
                        : r.GetInt32(r.GetOrdinal("daily_limit_minutes")),
                    CustomSchedule = customSched,
                    TempAllowUntil = tempUntil,
                    UsedMinutesToday = r.GetInt32(r.GetOrdinal("used_minutes_today")),
                    DetectedAt = DateTimeOffset.Parse(r.GetString(r.GetOrdinal("detected_at")))
                });
            }
            return list;
        }
    }

    public void UpsertAppRule(AppRule rule)
    {
        lock (_syncLock)
        {
            using var conn = OpenConnection();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = """
                INSERT INTO app_rules (
                    id, name, executable_name, executable_path, publisher, sha256_hash, category,
                    rule_mode, daily_limit_minutes, custom_schedule_json, temp_allow_until,
                    used_minutes_today, detected_at
                ) VALUES (
                    $id, $name, $exe, $path, $pub, $hash, $cat,
                    $mode, $limit, $sched, $temp, $used, $det
                )
                ON CONFLICT(id) DO UPDATE SET
                    name = excluded.name,
                    executable_name = excluded.executable_name,
                    executable_path = excluded.executable_path,
                    publisher = excluded.publisher,
                    sha256_hash = excluded.sha256_hash,
                    category = excluded.category,
                    rule_mode = excluded.rule_mode,
                    daily_limit_minutes = excluded.daily_limit_minutes,
                    custom_schedule_json = excluded.custom_schedule_json,
                    temp_allow_until = excluded.temp_allow_until,
                    used_minutes_today = excluded.used_minutes_today;
                """;
            cmd.Parameters.AddWithValue("$id", rule.Id);
            cmd.Parameters.AddWithValue("$name", rule.Name);
            cmd.Parameters.AddWithValue("$exe", rule.ExecutableName);
            cmd.Parameters.AddWithValue("$path", rule.ExecutablePath);
            cmd.Parameters.AddWithValue("$pub", rule.Publisher);
            cmd.Parameters.AddWithValue("$hash", rule.Sha256Hash);
            cmd.Parameters.AddWithValue("$cat", rule.Category);
            cmd.Parameters.AddWithValue("$mode", rule.RuleMode.ToString());
            cmd.Parameters.AddWithValue("$limit", (object?)rule.DailyLimitMinutes ?? DBNull.Value);
            cmd.Parameters.AddWithValue("$sched", rule.CustomSchedule is null ? DBNull.Value : JsonSerializer.Serialize(rule.CustomSchedule, JsonOpts));
            cmd.Parameters.AddWithValue("$temp", rule.TempAllowUntil?.ToString("O") ?? (object)DBNull.Value);
            cmd.Parameters.AddWithValue("$used", rule.UsedMinutesToday);
            cmd.Parameters.AddWithValue("$det", rule.DetectedAt.ToString("O"));
            cmd.ExecuteNonQuery();
        }
    }

    public void DeleteAppRule(string id)
    {
        lock (_syncLock)
        {
            using var conn = OpenConnection();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "DELETE FROM app_rules WHERE id = $id;";
            cmd.Parameters.AddWithValue("$id", id);
            cmd.ExecuteNonQuery();
        }
    }

    public void RecordEvent(GuardEvent ev)
    {
        lock (_syncLock)
        {
            using var conn = OpenConnection();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = """
                INSERT OR IGNORE INTO guard_events (
                    event_id, device_id, category, target_name, target_path_or_domain,
                    process_id, occurred_at, decision, reason_code, reason_detail,
                    severity, sync_state, acked_at
                ) VALUES (
                    $id, $dev, $cat, $name, $target,
                    $pid, $at, $dec, $code, $detail,
                    $sev, $sync, $ack
                );
                """;
            cmd.Parameters.AddWithValue("$id", ev.EventId);
            cmd.Parameters.AddWithValue("$dev", ev.DeviceId);
            cmd.Parameters.AddWithValue("$cat", ev.Category);
            cmd.Parameters.AddWithValue("$name", ev.TargetName);
            cmd.Parameters.AddWithValue("$target", ev.TargetPathOrDomain);
            cmd.Parameters.AddWithValue("$pid", (object?)ev.ProcessId ?? DBNull.Value);
            cmd.Parameters.AddWithValue("$at", ev.OccurredAt.ToString("O"));
            cmd.Parameters.AddWithValue("$dec", ev.Decision);
            cmd.Parameters.AddWithValue("$code", ev.ReasonCode);
            cmd.Parameters.AddWithValue("$detail", ev.ReasonDetail);
            cmd.Parameters.AddWithValue("$sev", ev.Severity);
            cmd.Parameters.AddWithValue("$sync", ev.SyncState);
            cmd.Parameters.AddWithValue("$ack", ev.AckedAt?.ToString("O") ?? (object)DBNull.Value);
            cmd.ExecuteNonQuery();
        }
    }

    public List<GuardEvent> GetRecentEvents(int limit = 200)
    {
        lock (_syncLock)
        {
            var list = new List<GuardEvent>();
            using var conn = OpenConnection();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "SELECT * FROM guard_events ORDER BY occurred_at DESC LIMIT $limit;";
            cmd.Parameters.AddWithValue("$limit", Math.Clamp(limit, 1, 1000));
            using var r = cmd.ExecuteReader();
            while (r.Read())
            {
                list.Add(ReadEventRow(r));
            }
            return list;
        }
    }

    public List<GuardEvent> GetPendingOfflineEvents(int limit = 200)
    {
        lock (_syncLock)
        {
            var list = new List<GuardEvent>();
            using var conn = OpenConnection();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "SELECT * FROM guard_events WHERE sync_state = 'queued_offline' ORDER BY occurred_at ASC LIMIT $limit;";
            cmd.Parameters.AddWithValue("$limit", Math.Clamp(limit, 1, 1000));
            using var r = cmd.ExecuteReader();
            while (r.Read())
            {
                list.Add(ReadEventRow(r));
            }
            return list;
        }
    }

    public int MarkEventsAcked(IEnumerable<string> eventIds, DateTimeOffset ackedAt)
    {
        lock (_syncLock)
        {
            using var conn = OpenConnection();
            using var tx = conn.BeginTransaction();
            var updated = 0;
            foreach (var eventId in eventIds)
            {
                using var cmd = conn.CreateCommand();
                cmd.Transaction = tx;
                cmd.CommandText = "UPDATE guard_events SET sync_state = 'synced_acked', acked_at = $ack WHERE event_id = $id;";
                cmd.Parameters.AddWithValue("$ack", ackedAt.ToString("O"));
                cmd.Parameters.AddWithValue("$id", eventId);
                updated += cmd.ExecuteNonQuery();
            }
            tx.Commit();
            return updated;
        }
    }

    public int CountQueuedOfflineEvents()
    {
        lock (_syncLock)
        {
            using var conn = OpenConnection();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "SELECT COUNT(*) FROM guard_events WHERE sync_state = 'queued_offline';";
            return Convert.ToInt32(cmd.ExecuteScalar());
        }
    }

    private static GuardEvent ReadEventRow(SqliteDataReader r) => new()
    {
        EventId = r.GetString(r.GetOrdinal("event_id")),
        DeviceId = r.GetString(r.GetOrdinal("device_id")),
        Category = r.GetString(r.GetOrdinal("category")),
        TargetName = r.GetString(r.GetOrdinal("target_name")),
        TargetPathOrDomain = r.GetString(r.GetOrdinal("target_path_or_domain")),
        ProcessId = r.IsDBNull(r.GetOrdinal("process_id")) ? null : r.GetInt32(r.GetOrdinal("process_id")),
        OccurredAt = DateTimeOffset.Parse(r.GetString(r.GetOrdinal("occurred_at"))),
        Decision = r.GetString(r.GetOrdinal("decision")),
        ReasonCode = r.GetString(r.GetOrdinal("reason_code")),
        ReasonDetail = r.GetString(r.GetOrdinal("reason_detail")),
        Severity = r.GetString(r.GetOrdinal("severity")),
        SyncState = r.GetString(r.GetOrdinal("sync_state")),
        AckedAt = r.IsDBNull(r.GetOrdinal("acked_at")) ? null : DateTimeOffset.Parse(r.GetString(r.GetOrdinal("acked_at")))
    };

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
    }
}
