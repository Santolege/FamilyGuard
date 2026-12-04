using System.Text.Json.Serialization;

namespace FamilyGuard.Core.Models;

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum AppRuleMode
{
    Whitelist,
    Blacklist,
    Schedule,
    AutomationMonitored
}

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum EnforcementLayerKind
{
    None,
    NtfsExecuteDenyAcl,
    IfeoDebuggerRedirect,
    AppLockerHashOrPath,
    EtwScheduleTermination
}

public sealed record TimeWindow(int StartMin, int EndMin);

public sealed record DaySchedule(int DayOfWeek, List<TimeWindow> AllowedWindows);

public sealed record PolicyConfig
{
    public bool RestrictionsEnabled { get; init; } = true;
    public int DailyGamingQuotaMinutes { get; init; } = 120;
    public int UsedGamingMinutesToday { get; init; } = 0;
    public int RepeatedAttemptThreshold { get; init; } = 3;
    public int RepeatedAttemptWindowMinutes { get; init; } = 15;
    public string MonitoredChildUsername { get; init; } = string.Empty;
    public List<DaySchedule> WeeklySchedule { get; init; } = [];
    public DateTimeOffset UpdatedAt { get; init; } = DateTimeOffset.UtcNow;
    public int Version { get; init; } = 1;
}

public sealed record AppRule
{
    public string Id { get; init; } = Guid.NewGuid().ToString("N")[..12];
    public string Name { get; init; } = string.Empty;
    public string ExecutableName { get; init; } = string.Empty;
    public string ExecutablePath { get; init; } = string.Empty;
    public string Publisher { get; init; } = "Unknown";
    public string Sha256Hash { get; init; } = string.Empty;
    public string Category { get; init; } = "game";
    public AppRuleMode RuleMode { get; init; } = AppRuleMode.Schedule;
    public int? DailyLimitMinutes { get; init; }
    public List<DaySchedule>? CustomSchedule { get; init; }
    public DateTimeOffset? TempAllowUntil { get; init; }
    public int UsedMinutesToday { get; init; }
    public DateTimeOffset DetectedAt { get; init; } = DateTimeOffset.UtcNow;
}

public sealed record GuardEvent
{
    public string EventId { get; init; } = Guid.NewGuid().ToString();
    public string DeviceId { get; init; } = Environment.MachineName;
    public string Category { get; init; } = "process"; // process | website | suspicious | security | admin
    public string TargetName { get; init; } = string.Empty;
    public string TargetPathOrDomain { get; init; } = string.Empty;
    public int? ProcessId { get; init; }
    public DateTimeOffset OccurredAt { get; init; } = DateTimeOffset.UtcNow;
    public string Decision { get; init; } = "allowed"; // allowed | blocked
    public string ReasonCode { get; init; } = string.Empty;
    public string ReasonDetail { get; init; } = string.Empty;
    public string Severity { get; init; } = "info"; // info | warning | critical
    public string SyncState { get; init; } = "queued_offline"; // queued_offline | synced_acked
    public DateTimeOffset? AckedAt { get; init; }
}

public sealed record ProcessEvaluationResult(
    bool Allowed,
    string DisplayName,
    string ReasonCode,
    string ReasonDetail,
    string Severity,
    bool ShouldEnforcePreExecution,
    string? SuspiciousFollowUpCode = null,
    string? SuspiciousFollowUpDetail = null);

public sealed record EnforcementAuditEntry(
    string AppId,
    string ExecutableName,
    string ExecutablePath,
    bool ExpectedBlocked,
    bool IfeoActive,
    bool NtfsDenyActive,
    bool AppLockerSupported,
    bool InSync,
    string Detail);

public sealed record SystemHealthSnapshot(
    string ClientVersion,
    string DotNetVersion,
    string OsEdition,
    bool ServiceRunning,
    bool RestrictionsEnabled,
    bool DatabaseHealthy,
    string DatabasePath,
    int QueuedOfflineEvents,
    bool IntegrityVerified,
    bool AuthenticodeSigned,
    bool AppLockerAvailable,
    string ActiveEnforcementSummary,
    DateTimeOffset CheckedAt);
