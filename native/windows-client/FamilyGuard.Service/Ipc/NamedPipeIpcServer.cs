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
using FamilyGuard.Service.Monitoring;
using FamilyGuard.Service.Security;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace FamilyGuard.Service.Ipc;

/// <summary>
/// ACL-protected Named Pipe server bridging Session 0 (FamilyGuardService) and Session 1 (FamilyGuard.UI).
/// Every configuration or policy mutation impersonates the client pipe token via RunAsClient()
/// and strictly requires WindowsBuiltInRole.Administrator.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class NamedPipeIpcServer : BackgroundService
{
    private readonly SqlitePolicyRepository _repo;
    private readonly WindowsAppEnforcementEngine _enforcement;
    private readonly IWindowsEnforcementAdapter _adapter;
    private readonly EtwProcessMonitorService _etwMonitor;
    private readonly ServiceSecurityManager _security;
    private readonly ILogger<NamedPipeIpcServer> _logger;
    private static readonly JsonSerializerOptions JsonOpts = new(JsonSerializerDefaults.Web);

    public NamedPipeIpcServer(
        SqlitePolicyRepository repo,
        WindowsAppEnforcementEngine enforcement,
        IWindowsEnforcementAdapter adapter,
        EtwProcessMonitorService etwMonitor,
        ServiceSecurityManager security,
        ILogger<NamedPipeIpcServer> logger)
    {
        _repo = repo;
        _enforcement = enforcement;
        _adapter = adapter;
        _etwMonitor = etwMonitor;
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
            // Standard users may connect ONLY for read-only status (GET_STATE);
            // all write/enforcement mutations strictly enforce WindowsBuiltInRole.Administrator via RunAsClient().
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
                _logger.LogError(ex, "IPC pipe accept error; backing off 500ms.");
                await pipe.DisposeAsync();
                await Task.Delay(500, stoppingToken);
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

                IpcRequest? request;
                try
                {
                    request = JsonSerializer.Deserialize<IpcRequest>(line, JsonOpts);
                }
                catch (JsonException)
                {
                    await writer.WriteLineAsync(JsonSerializer.Serialize(new IpcResponse(false, "Malformed IPC JSON."), JsonOpts));
                    return;
                }

                if (request is null || string.IsNullOrWhiteSpace(request.Command))
                {
                    await writer.WriteLineAsync(JsonSerializer.Serialize(new IpcResponse(false, "Empty IPC command."), JsonOpts));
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
        if (req.Command == "PARENT_INFO") return new IpcResponse(true, null, JsonSerializer.Serialize(ParentAccess.Info()));
        if (req.Command == "PARENT_UNLOCK") return new IpcResponse(ParentAccess.Unlock(TryDeserialize<string>(req.PayloadJson) ?? ""), "Неверный пароль.");
        if (req.Command == "PARENT_INVITE" && isAdmin) return new IpcResponse(true, null, JsonSerializer.Serialize(ParentAccess.Invite()));
        if (req.Command == "GET_STATE")
        {
            return BuildDashboardState();
        }

        if (req.Command == "LOG_EXPERIMENTAL_IFEO_BLOCK" || req.Command == "LOG_IFEO_BLOCK")
        {
            var payload = TryDeserialize<LogBlockedAttemptDto>(req.PayloadJson);
            if (payload is not null)
            {
                _repo.RecordEvent(new GuardEvent
                {
                    Category = "process",
                    TargetName = payload.ExecutableName,
                    TargetPathOrDomain = payload.ExecutablePath,
                    Decision = "blocked",
                    ReasonCode = "EXPERIMENTAL_IFEO_BLOCKED",
                    ReasonDetail = $"[Experimental IFEO] Blocked launch for user {payload.Username}.",
                    Severity = "warning",
                    SyncState = "queued_offline"
                });
            }
            return new IpcResponse(true);
        }

        // All configuration, AppLocker policy, and rollback commands strictly require Administrator elevation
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
                var updated = TryDeserialize<PolicyConfig>(req.PayloadJson);
                if (updated is null) return new IpcResponse(false, "Invalid PolicyConfig payload.");
                if (updated.EnableNtfsSecondaryLayer || updated.EnableExperimentalIfeo)
                {
                    return new IpcResponse(false,
                        "NTFS secondary enforcement and experimental IFEO are disabled in this release. Only the audited Windows AppLocker mechanism is available.");
                }

                var saved = _repo.SavePolicy(updated);
                _etwMonitor.InvalidatePolicyCache();
                _enforcement.ReconcileAllRules(saved, _repo.GetAllAppRules(), DateTimeOffset.Now, actor: clientUser, forceReapply: true);
                RecordAdminAudit(clientUser, "SAVE_POLICY",
                    $"Restrictions={saved.RestrictionsEnabled}, Mode={saved.EnforcementMode}, NTFS={saved.EnableNtfsSecondaryLayer}, Quota={saved.DailyGamingQuotaMinutes}m");
                return BuildDashboardState();
            }
            case "SET_ENFORCEMENT_MODE":
            {
                var dto = TryDeserialize<SetEnforcementModeDto>(req.PayloadJson);
                if (dto is null) return new IpcResponse(false, "Invalid SetEnforcementModeDto payload.");
                if (dto.EnableNtfsSecondaryLayer || dto.EnableExperimentalIfeo)
                {
                    return new IpcResponse(false,
                        "NTFS secondary enforcement and experimental IFEO are disabled in this release. Only the audited Windows AppLocker mechanism is available.");
                }

                var current = _repo.GetPolicy();
                var saved = _repo.SavePolicy(current with
                {
                    RestrictionsEnabled = dto.Mode != EnforcementMode.Disabled,
                    EnforcementMode = dto.Mode,
                    EnableNtfsSecondaryLayer = dto.EnableNtfsSecondaryLayer,
                    EnableExperimentalIfeo = dto.EnableExperimentalIfeo
                });
                _etwMonitor.InvalidatePolicyCache();
                _enforcement.ReconcileAllRules(saved, _repo.GetAllAppRules(), DateTimeOffset.Now, actor: clientUser, forceReapply: true);
                RecordAdminAudit(clientUser, "SET_ENFORCEMENT_MODE",
                    $"Switched Windows AppLocker mode -> {dto.Mode} (NtfsSecondary={dto.EnableNtfsSecondaryLayer}, ExperimentalIfeo={dto.EnableExperimentalIfeo})");
                return BuildDashboardState();
            }
            case "UPSERT_APP":
            {
                var rule = TryDeserialize<AppRule>(req.PayloadJson);
                if (rule is null || string.IsNullOrWhiteSpace(rule.ExecutableName))
                    return new IpcResponse(false, "Invalid AppRule payload.");

                _repo.UpsertAppRule(rule);
                _etwMonitor.InvalidatePolicyCache();
                _enforcement.ReconcileAllRules(_repo.GetPolicy(), _repo.GetAllAppRules(), DateTimeOffset.Now, actor: clientUser, forceReapply: true);
                RecordAdminAudit(clientUser, "UPSERT_APP", $"{rule.Name} ({rule.ExecutableName}) -> {rule.RuleMode}");
                return BuildDashboardState();
            }
            case "DELETE_APP":
            {
                var appId = TryDeserialize<string>(req.PayloadJson) ?? req.PayloadJson?.Trim('"') ?? string.Empty;
                var existing = _repo.GetAllAppRules().FirstOrDefault(a => a.Id == appId);
                if (existing is not null)
                {
                    var policy = _repo.GetPolicy();
                    _repo.DeleteAppRule(appId);
                    // Remove only the explicitly marked experimental IFEO value, then re-reconcile AppLocker.
                    // Do not remove generic NTFS Deny ACEs whose original ownership cannot be proven.
                    _adapter.RemoveExperimentalIfeoDebugger(existing.ExecutableName);
                    _etwMonitor.InvalidatePolicyCache();
                    _enforcement.ReconcileAllRules(policy, _repo.GetAllAppRules(), DateTimeOffset.Now, actor: clientUser, forceReapply: true);
                    RecordAdminAudit(clientUser, "DELETE_APP", $"Removed rule and re-synced Windows AppLocker for {existing.Name}");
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
                        _repo.UpsertAppRule(app with { RuleMode = AppRuleMode.Whitelist });
                        addedCount++;
                    }
                }
                _etwMonitor.InvalidatePolicyCache();
                _enforcement.ReconcileAllRules(_repo.GetPolicy(), _repo.GetAllAppRules(), DateTimeOffset.Now, actor: clientUser, forceReapply: true);
                RecordAdminAudit(clientUser, "RESCAN_APPS", $"Discovered {found.Count} executables ({addedCount} new).");
                return BuildDashboardState();
            }
            case "VERIFY_ENFORCEMENT":
            {
                _enforcement.ReconcileAllRules(_repo.GetPolicy(), _repo.GetAllAppRules(), DateTimeOffset.Now, actor: clientUser, forceReapply: true);
                return BuildDashboardState();
            }
            case "ROLLBACK_BASELINE":
            {
                var policy = _repo.GetPolicy();
                var apps = _repo.GetAllAppRules();
                var (ok, detail) = _enforcement.RollbackToBaseline(apps, policy, clientUser);
                if (!ok)
                {
                    return new IpcResponse(false, detail);
                }

                _repo.SavePolicy(policy with
                {
                    RestrictionsEnabled = false,
                    EnforcementMode = EnforcementMode.Disabled,
                    EnableNtfsSecondaryLayer = false,
                    EnableExperimentalIfeo = false
                });
                _etwMonitor.InvalidatePolicyCache();
                return BuildDashboardState();
            }
            case "TEST_APPLOCKER_PATH":
            {
                var dto = TryDeserialize<TestAppLockerPathDto>(req.PayloadJson);
                if (dto is null || string.IsNullOrWhiteSpace(dto.ExecutablePath))
                    return new IpcResponse(false, "ExecutablePath is required.");

                var targetUser = string.IsNullOrWhiteSpace(dto.Username)
                    ? _repo.GetPolicy().MonitoredChildUsername
                    : dto.Username;
                var (decision, raw) = _adapter.TestAppLockerPath(dto.ExecutablePath, targetUser);
                var result = new AppLockerTestResultDto(dto.ExecutablePath, string.IsNullOrWhiteSpace(targetUser) ? "Everyone" : targetUser, decision, raw);
                return new IpcResponse(true, null, JsonSerializer.Serialize(result, JsonOpts));
            }
            default:
                return new IpcResponse(false, $"Unknown IPC command: {req.Command}");
        }
    }

    private static T? TryDeserialize<T>(string? json)
    {
        if (string.IsNullOrWhiteSpace(json)) return default;
        try { return JsonSerializer.Deserialize<T>(json, JsonOpts); }
        catch { return default; }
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
        var history = _repo.GetEnforcementHistory(30);
        var compat = _adapter.DetectOsCompatibility();
        var (integrityOk, signedOk, integrityDetail) = _security.VerifyComponentIntegrity(AppContext.BaseDirectory);

        var summaryParts = new List<string> { $"AppLocker ({policy.EnforcementMode})" };
        if (policy.EnableNtfsSecondaryLayer) summaryParts.Add("NTFS Execute-Deny (Secondary)");
        if (policy.EnableExperimentalIfeo) summaryParts.Add("IFEO (Experimental)");

        var health = new SystemHealthSnapshot(
            ClientVersion: "2.1.0-stage2.1",
            DotNetVersion: Environment.Version.ToString(),
            OsEdition: $"{compat.OsProductName} ({compat.EditionId}, build {compat.BuildNumber}.{compat.UpdateBuildRevision})",
            ServiceRunning: true,
            RestrictionsEnabled: policy.RestrictionsEnabled,
            EnforcementMode: policy.EnforcementMode,
            DatabaseHealthy: _repo.CheckHealth(),
            DatabasePath: _repo.DatabasePath,
            QueuedOfflineEvents: _repo.CountQueuedOfflineEvents(),
            IntegrityVerified: integrityOk,
            IntegrityStatusDetail: integrityDetail,
            AuthenticodeSigned: signedOk,
            AppLockerAvailable: compat.AppLockerEditionSupported,
            AppIdSvcRunning: compat.AppIdSvcRunning,
            HasBaselineBackup: !string.IsNullOrWhiteSpace(_repo.GetAppLockerBaseline()),
            LastAppliedPolicyHash: _repo.GetLastAppliedPolicyHash(),
            ActiveEnforcementSummary: string.Join(" + ", summaryParts),
            Compatibility: compat,
            CheckedAt: DateTimeOffset.UtcNow);

        var dto = new DashboardStateDto(policy, apps, events, health, audit, history);
        return new IpcResponse(true, null, JsonSerializer.Serialize(dto, JsonOpts));
    }
}
