using FamilyGuard.Core.Models;

namespace FamilyGuard.Core.Ipc;

public static class IpcConstants
{
    public const string PipeName = "FamilyGuard.Service.IPC.v2";
}

public sealed record IpcRequest(
    string Command,
    string? PayloadJson = null);

public sealed record IpcResponse(
    bool Success,
    string? ErrorMessage = null,
    string? DataJson = null);

public sealed record DashboardStateDto(
    PolicyConfig Policy,
    List<AppRule> Apps,
    List<GuardEvent> RecentEvents,
    SystemHealthSnapshot Health,
    List<EnforcementAuditEntry> EnforcementAudit,
    List<EnforcementHistoryEntry> EnforcementHistory);

public sealed record LogBlockedAttemptDto(
    string ExecutableName,
    string ExecutablePath,
    string Username);

public sealed record SetEnforcementModeDto(
    EnforcementMode Mode,
    bool EnableNtfsSecondaryLayer = false,
    bool EnableExperimentalIfeo = false);

public sealed record TestAppLockerPathDto(
    string ExecutablePath,
    string? Username = null);

public sealed record AppLockerTestResultDto(
    string ExecutablePath,
    string EvaluatedUser,
    string PolicyDecision,
    string RawOutput);
