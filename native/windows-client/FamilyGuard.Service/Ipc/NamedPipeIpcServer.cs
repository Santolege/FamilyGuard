using System.IO.Pipes;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using FamilyGuard.Core.Discovery;
using FamilyGuard.Core.Ipc;
using FamilyGuard.Core.Models;
using FamilyGuard.Core.Storage;
using FamilyGuard.Service.Enforcement;
using FamilyGuard.Service.Security;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace FamilyGuard.Service.Ipc;

/// <summary>
/// ACL-protected Named Pipe server bridging Session 0 (FamilyGuardService) and Session 1 (FamilyGuard.UI / FamilyGuard.Blocker).
/// Every write/policy mutation impersonates the pipe client token and verifies Administrator privileges.
/// Standard child accounts can only query status or report a pre-execution block notice — never alter rules.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class NamedPipeIpcServer : BackgroundService
{
    private readonly SqlitePolicyRepository _repo;
    private readonly WindowsAppEnforcementEngine _enforcement;
    private readonly IWindowsEnforcementAdapter _adapter;
    private readonly ServiceSecurityManager _security;
    private readonly ILogger<NamedPipeIpcServer> _logger;
    private static readonly JsonSerializerOptions JsonOpts = new(JsonSerializerDefaults.Web);

    public NamedPipeIpcServer(
        SqlitePolicyRepository repo,
        WindowsAppEnforcementEngine enforcement,
        IWindowsEnforcementAdapter adapter,
        ServiceSecurityManager security,
        ILogger<NamedPipeIpcServer> logger)
    {
        _repo = repo;
        _enforcement = enforcement;
        _adapter = adapter;
        _security = security;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _logger.LogInformation("NamedPipe IPC server listening on \\\\.\\pipe\\{Pipe}", IpcConstants.PipeName);

        while (!stoppingToken.IsCancellationRequested)
        {
            var pipeSecurity = new PipeSecurity();
            pipeSecurity.AddAccessRule(new PipeAccessRule(
                new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                PipeAccessRights.FullControl,
                AccessControlType.Allow));
            pipeSecurity.AddAccessRule(new PipeAccessRule(
                new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                PipeAccessRights.FullControl,
                AccessControlType.Allow));
            // Allow standard users to connect ONLY for read-only status & blocker telemetry;
            // write commands strictly check WindowsBuiltInRole.Administrator via RunAsClient().
            pipeSecurity.AddAccessRule(new PipeAccessRule(
                new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null),
                PipeAccessRights.ReadWrite,
                AccessControlType.Allow));

            var pipe = NamedPipeServerStreamAcl.Create(
                IpcConstants.PipeName,
                PipeDirection.InOut,
                NamedPipeServerStream.MaxAllowedServerInstances,
                PipeTransmissionMode.Byte,
                PipeOptions.Asynchronous,
                inBufferSize: 65536,
                outBufferSize: 65536,
                pipeSecurity);

            try
            {
                await pipe.WaitForConnectionAsync(stoppingToken);
                _ = Task.Run(() => HandleClientAsync(pipe, stoppingToken), stoppingToken);
            }
            catch (OperationCanceledException)
            {
                await pipe.DisposeAsync();
                break;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "IPC pipe accept error.");
                await pipe.DisposeAsync();
            }
        }
    }

    private async Task HandleClientAsync(NamedPipeServerStream pipe, CancellationToken ct)
    {
        await using (pipe)
        {
            try
            {
                using var reader = new StreamReader(pipe, Encoding.UTF8, leaveOpen: true);
                await using var writer = new StreamWriter(pipe, Encoding.UTF8, leaveOpen: true) { AutoFlush = true };

                var line = await reader.ReadLineAsync(ct);
                if (string.IsNullOrWhiteSpace(line)) return;

                var request = JsonSerializer.Deserialize<IpcRequest>(line, JsonOpts);
                if (request is null)
                {
                    await writer.WriteLineAsync(JsonSerializer.Serialize(new IpcResponse(false, "Invalid IPC JSON."), JsonOpts));
                    return;
                }

                var isAdmin = false;
                var clientUser = "Unknown";
                pipe.RunAsClient(() =>
                {
                    using var identity = WindowsIdentity.GetCurrent();
                    clientUser = identity.Name;
                    var principal = new WindowsPrincipal(identity);
                    isAdmin = principal.IsInRole(WindowsBuiltInRole.Administrator);
                });

                var response = DispatchCommand(request, isAdmin, clientUser);
                await writer.WriteLineAsync(JsonSerializer.Serialize(response, JsonOpts));
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "IPC client handling failed.");
            }
        }
    }

    private IpcResponse DispatchCommand(IpcRequest req, bool isAdmin, string clientUser)
    {
        if (req.Command == "GET_STATE")
        {
            return BuildDashboardState();
        }

        if (req.Command == "LOG_IFEO_BLOCK")
        {
            var payload = string.IsNullOrEmpty(req.PayloadJson)
                ? null
                : JsonSerializer.Deserialize<LogBlockedAttemptDto>(req.PayloadJson, JsonOpts);
            if (payload is not null)
            {
                _repo.RecordEvent(new GuardEvent
                {
                    Category = "process",
                    TargetName = payload.ExecutableName,
                    TargetPathOrDomain = payload.ExecutablePath,
                    Decision = "blocked",
                    ReasonCode = "PRE_EXECUTION_IFEO_BLOCKED",
                    ReasonDetail = $"Blocked pre-execution via IFEO for user {payload.Username}.",
                    Severity = "warning",
                    SyncState = "queued_offline"
                });
            }
            return new IpcResponse(true);
        }

        // All configuration mutations strictly require Administrator elevation
        if (!isAdmin)
        {
            _repo.RecordEvent(new GuardEvent
            {
                Category = "security",
                TargetName = $"Unauthorized IPC ({req.Command})",
                TargetPathOrDomain = clientUser,
                Decision = "blocked",
                ReasonCode = "UNAUTHORIZED_ADMIN_ATTEMPT",
                ReasonDetail = $"Non-administrator user \"{clientUser}\" attempted privileged command \"{req.Command}\".",
                Severity = "critical",
                SyncState = "queued_offline"
            });
            return new IpcResponse(false, "Administrator privileges required for this operation.");
        }

        switch (req.Command)
        {
            case "SAVE_POLICY":
            {
                var updated = JsonSerializer.Deserialize<PolicyConfig>(req.PayloadJson!, JsonOpts)!;
                var saved = _repo.SavePolicy(updated);
                _enforcement.ReconcileAllRules(saved, _repo.GetAllAppRules(), DateTimeOffset.Now);
                RecordAdminAudit(clientUser, "SAVE_POLICY", $"Restrictions={saved.RestrictionsEnabled}, Quota={saved.DailyGamingQuotaMinutes}m");
                return BuildDashboardState();
            }
            case "UPSERT_APP":
            {
                var rule = JsonSerializer.Deserialize<AppRule>(req.PayloadJson!, JsonOpts)!;
                _repo.UpsertAppRule(rule);
                _enforcement.ReconcileAllRules(_repo.GetPolicy(), _repo.GetAllAppRules(), DateTimeOffset.Now);
                RecordAdminAudit(clientUser, "UPSERT_APP", $"{rule.Name} ({rule.ExecutableName}) -> {rule.RuleMode}");
                return BuildDashboardState();
            }
            case "DELETE_APP":
            {
                var appId = req.PayloadJson?.Trim('"') ?? string.Empty;
                var existing = _repo.GetAllAppRules().FirstOrDefault(a => a.Id == appId);
                if (existing is not null)
                {
                    _repo.DeleteAppRule(appId);
                    var policy = _repo.GetPolicy();
                    _adapter.RemoveIfeoDebugger(existing.ExecutableName, "FamilyGuard.Blocker.exe");
                    if (!string.IsNullOrWhiteSpace(policy.MonitoredChildUsername))
                    {
                        _adapter.RemoveNtfsExecuteDeny(existing.ExecutablePath, policy.MonitoredChildUsername);
                    }
                    RecordAdminAudit(clientUser, "DELETE_APP", $"Removed rule and OS locks for {existing.Name}");
                }
                return BuildDashboardState();
            }
            case "RESCAN_APPS":
            {
                var scanner = new InstalledAppScanner();
                var found = scanner.ScanDirectories(InstalledAppScanner.GetDefaultWindowsGameRoots());
                var existingPaths = _repo.GetAllAppRules()
                    .Select(a => a.ExecutablePath)
                    .ToHashSet(StringComparer.OrdinalIgnoreCase);
                var addedCount = 0;
                foreach (var app in found)
                {
                    if (!existingPaths.Contains(app.ExecutablePath))
                    {
                        _repo.UpsertAppRule(app);
                        addedCount++;
                    }
                }
                _enforcement.ReconcileAllRules(_repo.GetPolicy(), _repo.GetAllAppRules(), DateTimeOffset.Now);
                RecordAdminAudit(clientUser, "RESCAN_APPS", $"Discovered {found.Count} executables ({addedCount} new).");
                return BuildDashboardState();
            }
            case "VERIFY_ENFORCEMENT":
            {
                _enforcement.ReconcileAllRules(_repo.GetPolicy(), _repo.GetAllAppRules(), DateTimeOffset.Now);
                return BuildDashboardState();
            }
            default:
                return new IpcResponse(false, $"Unknown IPC command: {req.Command}");
        }
    }

    private void RecordAdminAudit(string actor, string action, string detail)
    {
        _repo.RecordEvent(new GuardEvent
        {
            Category = "admin",
            TargetName = action,
            TargetPathOrDomain = actor,
            Decision = "allowed",
            ReasonCode = "ADMIN_POLICY_UPDATED",
            ReasonDetail = detail,
            Severity = "info",
            SyncState = "queued_offline"
        });
    }

    private IpcResponse BuildDashboardState()
    {
        var policy = _repo.GetPolicy();
        var apps = _repo.GetAllAppRules();
        var events = _repo.GetRecentEvents(150);
        var audit = _enforcement.AuditEffectiveEnforcement(policy, apps, DateTimeOffset.Now);
        var (osEdition, appLockerOk) = _adapter.DetectOsEnforcementCapabilities();
        var (integrityOk, signedOk, _) = _security.VerifyComponentIntegrity(AppContext.BaseDirectory);

        var health = new SystemHealthSnapshot(
            ClientVersion: "2.0.0-stage2",
            DotNetVersion: Environment.Version.ToString(),
            OsEdition: osEdition,
            ServiceRunning: true,
            RestrictionsEnabled: policy.RestrictionsEnabled,
            DatabaseHealthy: _repo.CheckHealth(),
            DatabasePath: _repo.DatabasePath,
            QueuedOfflineEvents: _repo.CountQueuedOfflineEvents(),
            IntegrityVerified: integrityOk,
            AuthenticodeSigned: signedOk,
            AppLockerAvailable: appLockerOk,
            ActiveEnforcementSummary: appLockerOk
                ? "IFEO + NTFS Execute-Deny ACL + AppLocker Ready"
                : "IFEO + NTFS Execute-Deny ACL (Cross-Edition Home/Pro)",
            CheckedAt: DateTimeOffset.UtcNow);

        var dto = new DashboardStateDto(policy, apps, events, health, audit);
        return new IpcResponse(true, null, JsonSerializer.Serialize(dto, JsonOpts));
    }
}
