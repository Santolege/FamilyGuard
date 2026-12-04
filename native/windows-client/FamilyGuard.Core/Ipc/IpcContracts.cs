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
    List<EnforcementAuditEntry> EnforcementAudit);

public sealed record LogBlockedAttemptDto(
    string ExecutableName,
    string ExecutablePath,
    string Username);
