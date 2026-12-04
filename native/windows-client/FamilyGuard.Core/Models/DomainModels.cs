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

/// <summary>
/// Controls how Windows AppLocker (primary mechanism) applies FamilyGuard rules:
///   - AuditOnly (DEFAULT): Windows evaluates rules and logs Event ID 8003 without blocking execution.
///   - Enforced: Windows blocks disallowed executables BEFORE process start (Event ID 8004).
///   - Disabled: Restores pre-FamilyGuard baseline or clears FamilyGuard AppLocker rules.
/// </summary>
[JsonConverter(typeof(JsonStringEnumConverter))]
public enum EnforcementMode
{
    AuditOnly,
    Enforced,
    Disabled
}

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum EnforcementLayerKind
{
    None,
    WindowsAppLocker,
    NtfsExecuteDenySecondary,
    ExperimentalIfeoDebugger
}

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum DotNetOsSupportTier
{
    OfficiallySupported,
    SupportedLtscOrEnterprise,
    BestEffortUnsupportedWin10Consumer,
    UnsupportedLegacyOs
}

public sealed record TimeWindow(int StartMin, int EndMin);

public sealed record DaySchedule(int DayOfWeek, List<TimeWindow> AllowedWindows);

public sealed record PolicyConfig
{
    public bool RestrictionsEnabled { get; init; } = true;

    /// <summary>
    /// Defaults to AuditOnly so administrators verify rules safely on a test VM or PC before switching to Enforced.
    /// </summary>
    public EnforcementMode EnforcementMode { get; init; } = EnforcementMode.AuditOnly;

    /// <summary>
    /// Optional secondary NTFS ExecuteFile Deny ACL scoped strictly to the child's standard Windows user SID.
    /// Off by default because Windows AppLocker is the primary documented control mechanism.
    /// </summary>
    public bool EnableNtfsSecondaryLayer { get; init; } = false;

    /// <summary>
    /// Isolated experimental IFEO Debugger redirect (FamilyGuard.Blocker.exe).
    /// NEVER enabled automatically; kept strictly opt-in for isolated laboratory testing.
    /// </summary>
    public bool EnableExperimentalIfeo { get; init; } = false;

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
    public string Category { get; init; } = "process"; // process | website | suspicious | security | admin | applocker
    public string TargetName { get; init; } = string.Empty;
    public string TargetPathOrDomain { get; init; } = string.Empty;
    public int? ProcessId { get; init; }
    public DateTimeOffset OccurredAt { get; init; } = DateTimeOffset.UtcNow;
    public string Decision { get; init; } = "allowed"; // allowed | audited | blocked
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

public sealed record OsCompatibilityReport(
    string OsProductName,
    string EditionId,
    int BuildNumber,
    int UpdateBuildRevision,
    DotNetOsSupportTier DotNetSupportTier,
    bool AppLockerEditionSupported,
    bool Kb5024351RequirementMet,
    bool AppIdSvcRunning,
    string Summary,
    string Recommendation);

public sealed record EnforcementAuditEntry(
    string AppId,
    string ExecutableName,
    string ExecutablePath,
    bool ExpectedBlocked,
    EnforcementMode EffectiveAppLockerMode,
    bool AppLockerDenyRulePresent,
    bool AppIdSvcRunning,
    bool NtfsSecondaryActive,
    bool ExperimentalIfeoActive,
    bool InSync,
    string Detail);

public sealed record EnforcementHistoryEntry(
    string Id,
    DateTimeOffset AppliedAt,
    string Actor,
    string Action,
    EnforcementMode Mode,
    string PolicyHash,
    bool Succeeded,
    string Detail);

public sealed record SystemHealthSnapshot(
    string ClientVersion,
    string DotNetVersion,
    string OsEdition,
    bool ServiceRunning,
    bool RestrictionsEnabled,
    EnforcementMode EnforcementMode,
    bool DatabaseHealthy,
    string DatabasePath,
    int QueuedOfflineEvents,
    bool IntegrityVerified,
    string IntegrityStatusDetail,
    bool AuthenticodeSigned,
    bool AppLockerAvailable,
    bool AppIdSvcRunning,
    bool HasBaselineBackup,
    string LastAppliedPolicyHash,
    string ActiveEnforcementSummary,
    OsCompatibilityReport Compatibility,
    DateTimeOffset CheckedAt);
