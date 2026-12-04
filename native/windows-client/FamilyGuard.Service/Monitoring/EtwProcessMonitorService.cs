using System.Diagnostics.Eventing.Reader;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;
using FamilyGuard.Core.Models;
using FamilyGuard.Core.Policy;
using FamilyGuard.Core.Storage;
using FamilyGuard.Service.Enforcement;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Session;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace FamilyGuard.Service.Monitoring;

/// <summary>
/// Stage 2.1 Detection & Telemetry Service (STRICTLY SEPARATED from Pre-Execution Prevention):
///   1. Real-time ETW listener on Microsoft-Windows-Kernel-Process ({22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716})
///      observing ProcessStart events (PID, EXE, full path, UTC timestamp).
///   2. Real-time Windows AppLocker Event Log watcher (Microsoft-Windows-AppLocker/EXE and DLL)
///      capturing OS-native Audit (Event ID 8003) and Enforced Block (Event ID 8004) verdicts.
///   3. 30-second schedule-boundary reconciler that updates AppLocker policy ONLY when schedule windows
///      open/close or drift is detected.
///
/// IMPORTANT ARCHITECTURAL RULE:
///   This monitor NEVER disguises post-launch Process.Kill() as pre-execution prevention.
///   Pre-execution blocking is enforced exclusively by Windows AppLocker (AppIDSvc) via WindowsAppEnforcementEngine.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class EtwProcessMonitorService : BackgroundService
{
    private const string EtwSessionName = "FamilyGuard-KernelProcess-Session";
    private const string AppLockerExeLogName = "Microsoft-Windows-AppLocker/EXE and DLL";
    private static readonly Guid KernelProcessProviderGuid = new("22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716");
    private const int ProcessStartEventId = 1;

    private readonly SqlitePolicyRepository _repo;
    private readonly WindowsAppEnforcementEngine _enforcement;
    private readonly ILogger<EtwProcessMonitorService> _logger;

    private readonly object _cacheLock = new();
    private PolicyConfig _cachedPolicy;
    private List<AppRule> _cachedApps;
    private DateTimeOffset _cacheLoadedAt = DateTimeOffset.MinValue;

    private TraceEventSession? _session;
    private EventLogWatcher? _appLockerWatcher;

    public EtwProcessMonitorService(
        SqlitePolicyRepository repo,
        WindowsAppEnforcementEngine enforcement,
        ILogger<EtwProcessMonitorService> logger)
    {
        _repo = repo;
        _enforcement = enforcement;
        _logger = logger;
        _cachedPolicy = _repo.GetPolicy();
        _cachedApps = _repo.GetAllAppRules();
        _cacheLoadedAt = DateTimeOffset.UtcNow;
    }

    /// <summary>
    /// Called by IPC server after admin policy mutations so ETW immediately observes new rules
    /// without hitting SQLite synchronously on every OS process creation.
    /// </summary>
    public void InvalidatePolicyCache()
    {
        lock (_cacheLock)
        {
            _cachedPolicy = _repo.GetPolicy();
            _cachedApps = _repo.GetAllAppRules();
            _cacheLoadedAt = DateTimeOffset.UtcNow;
        }
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        // Initial OS enforcement reconciliation on Windows boot / service start
        ReconcileNow();

        // Start watching Microsoft-Windows-AppLocker/EXE and DLL for genuine Event ID 8003/8004 verdicts
        StartAppLockerEventLogWatcher();

        // Schedule-boundary watchdog (updates AppLocker only when policy hash changes or drift is detected)
        var scheduleLoop = Task.Run(() => RunScheduleReconcilerAsync(stoppingToken), stoppingToken);

        // Real ETW kernel event listener on a dedicated background thread
        var etwLoop = Task.Run(() => RunEtwSession(stoppingToken), stoppingToken);

        try
        {
            await Task.WhenAll(scheduleLoop, etwLoop);
        }
        finally
        {
            StopAppLockerEventLogWatcher();
        }
    }

    private async Task RunScheduleReconcilerAsync(CancellationToken ct)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(30));
        while (!ct.IsCancellationRequested && await timer.WaitForNextTickAsync(ct))
        {
            ReconcileNow();
        }
    }

    private void ReconcileNow()
    {
        try
        {
            InvalidatePolicyCache();
            var (policy, apps) = GetCachedPolicySnapshot();
            _enforcement.ReconcileAllRules(policy, apps, DateTimeOffset.Now, actor: "ScheduleWatchdog");
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Schedule enforcement reconciliation failed.");
        }
    }

    private (PolicyConfig Policy, List<AppRule> Apps) GetCachedPolicySnapshot()
    {
        lock (_cacheLock)
        {
            if ((DateTimeOffset.UtcNow - _cacheLoadedAt) > TimeSpan.FromSeconds(15))
            {
                _cachedPolicy = _repo.GetPolicy();
                _cachedApps = _repo.GetAllAppRules();
                _cacheLoadedAt = DateTimeOffset.UtcNow;
            }
            return (_cachedPolicy, _cachedApps);
        }
    }

    private void StartAppLockerEventLogWatcher()
    {
        try
        {
            // Event ID 8003 = would have been blocked (AuditOnly), 8004 = blocked (Enforced)
            var query = new EventLogQuery(AppLockerExeLogName, PathType.LogName, "*[System[(EventID=8003 or EventID=8004)]]");
            _appLockerWatcher = new EventLogWatcher(query);
            _appLockerWatcher.EventRecordWritten += OnAppLockerEventRecord;
            _appLockerWatcher.Enabled = true;
            _logger.LogInformation("Subscribed to Windows AppLocker Event Log ({LogName}) for Event IDs 8003/8004.", AppLockerExeLogName);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Could not attach AppLocker EventLogWatcher ({LogName}). Ensure EventLog service is running.", AppLockerExeLogName);
        }
    }

    private void StopAppLockerEventLogWatcher()
    {
        if (_appLockerWatcher is null) return;
        try
        {
            _appLockerWatcher.Enabled = false;
            _appLockerWatcher.EventRecordWritten -= OnAppLockerEventRecord;
            _appLockerWatcher.Dispose();
        }
        catch
        {
            // shutting down
        }
        finally
        {
            _appLockerWatcher = null;
        }
    }

    private void OnAppLockerEventRecord(object? sender, EventRecordWrittenEventArgs args)
    {
        try
        {
            var record = args.EventRecord;
            if (record is null) return;

            var eventId = record.Id;
            var description = record.FormatDescription() ?? $"AppLocker Event ID {eventId}";
            var isAuditOnly = eventId == 8003;

            _repo.RecordEvent(new GuardEvent
            {
                Category = "applocker",
                TargetName = isAuditOnly ? "AppLocker Audit (8003)" : "AppLocker Pre-Execution Block (8004)",
                TargetPathOrDomain = ExtractFilePathHint(description),
                OccurredAt = record.TimeCreated?.ToUniversalTime() ?? DateTimeOffset.UtcNow,
                Decision = isAuditOnly ? "audited" : "blocked",
                ReasonCode = isAuditOnly ? "APPLOCKER_AUDIT_WOULD_BLOCK" : "APPLOCKER_PRE_EXECUTION_BLOCKED",
                ReasonDetail = description,
                Severity = isAuditOnly ? "warning" : "critical",
                SyncState = "queued_offline"
            });
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to process AppLocker Event Log record.");
        }
    }

    private void RunEtwSession(CancellationToken ct)
    {
        try
        {
            if (!(TraceEventSession.IsElevated() ?? false))
            {
                _logger.LogError("FamilyGuardService must run elevated (LocalSystem) to attach ETW Kernel-Process session.");
                return;
            }

            TraceEventSession.GetActiveSession(EtwSessionName)?.Dispose();

            _session = new TraceEventSession(EtwSessionName);
            _session.EnableProvider(KernelProcessProviderGuid, TraceEventLevel.Informational, matchAnyKeywords: 0x10);

            using var registration = ct.Register(() =>
            {
                try { _session?.Stop(); } catch { /* shutting down */ }
            });

            _session.Source.Dynamic.All += OnKernelProcessEvent;
            _logger.LogInformation("ETW session {Session} attached to Microsoft-Windows-Kernel-Process (observation-only mode).", EtwSessionName);
            _session.Source.Process();
        }
        catch (Exception ex) when (!ct.IsCancellationRequested)
        {
            _logger.LogError(ex, "ETW Kernel-Process listener terminated unexpectedly.");
            _repo.RecordEvent(new GuardEvent
            {
                Category = "security",
                TargetName = "ETW Process Monitor",
                TargetPathOrDomain = EtwSessionName,
                Decision = "blocked",
                ReasonCode = "ETW_SESSION_FAULT",
                ReasonDetail = ex.Message,
                Severity = "critical"
            });
        }
        finally
        {
            _session?.Dispose();
            _session = null;
        }
    }

    private void OnKernelProcessEvent(TraceEvent data)
    {
        if ((int)data.ID != ProcessStartEventId) return;

        var pid = Convert.ToInt32(data.PayloadByName("ProcessID") ?? data.ProcessID);
        var rawImageName = data.PayloadByName("ImageName")?.ToString() ?? data.ProcessName ?? string.Empty;
        var fullPath = TryQueryFullProcessImagePath(pid) ?? NormalizeNtDevicePath(rawImageName);
        var exeName = Path.GetFileName(fullPath);
        if (string.IsNullOrWhiteSpace(exeName)) return;

        // Never log or interfere with FamilyGuard itself
        if (exeName.StartsWith("FamilyGuard.", StringComparison.OrdinalIgnoreCase)) return;

        // Fast in-memory lookup avoids blocking ETW callback with synchronous SQLite queries on every OS process
        var (policy, apps) = GetCachedPolicySnapshot();
        var isManaged = apps.Any(a =>
            a.ExecutableName.Equals(exeName, StringComparison.OrdinalIgnoreCase)
            || (!string.IsNullOrWhiteSpace(fullPath)
                && a.ExecutablePath.Equals(fullPath, StringComparison.OrdinalIgnoreCase)));
        if (!isManaged) return;

        var recent = _repo.GetRecentEvents(40);
        var outcome = PolicyEngine.EvaluateProcessLaunch(
            executableName: exeName,
            executablePath: fullPath,
            localNow: DateTimeOffset.Now,
            policy: policy,
            rules: apps,
            recentEvents: recent);

        // Distinguish AuditOnly observation from actual blocked execution clearly
        var isAuditMode = policy.RestrictionsEnabled && policy.EnforcementMode == EnforcementMode.AuditOnly;
        var recordedDecision = outcome.Allowed
            ? "allowed"
            : (isAuditMode ? "audited" : "blocked");
        var recordedReasonCode = !outcome.Allowed && isAuditMode
            ? $"AUDIT_{outcome.ReasonCode}"
            : (!outcome.Allowed ? $"OBSERVED_BYPASS_{outcome.ReasonCode}" : outcome.ReasonCode);
        var recordedDetail = !outcome.Allowed && isAuditMode
            ? $"[РЕЖИМ АУДИТА] Процесс запущен (без блокировки): {outcome.ReasonDetail}"
            : (!outcome.Allowed
                ? $"[ETW] Зафиксирован старт запрещённого процесса (проверьте состояние AppLocker / AppIDSvc): {outcome.ReasonDetail}"
                : outcome.ReasonDetail);

        _repo.RecordEvent(new GuardEvent
        {
            Category = outcome.SuspiciousFollowUpCode is not null ? "suspicious" : "process",
            TargetName = outcome.DisplayName,
            TargetPathOrDomain = fullPath,
            ProcessId = pid,
            OccurredAt = data.TimeStamp.ToUniversalTime(),
            Decision = recordedDecision,
            ReasonCode = recordedReasonCode,
            ReasonDetail = recordedDetail,
            Severity = !outcome.Allowed && !isAuditMode ? "critical" : outcome.Severity,
            SyncState = "queued_offline"
        });

        if (outcome.SuspiciousFollowUpCode is not null)
        {
            _repo.RecordEvent(new GuardEvent
            {
                Category = "suspicious",
                TargetName = $"Alert: {outcome.DisplayName}",
                TargetPathOrDomain = fullPath,
                ProcessId = pid,
                Decision = recordedDecision,
                ReasonCode = outcome.SuspiciousFollowUpCode,
                ReasonDetail = outcome.SuspiciousFollowUpDetail ?? outcome.ReasonDetail,
                Severity = "critical",
                SyncState = "queued_offline"
            });
        }
    }

    private static string ExtractFilePathHint(string description)
    {
        // AppLocker Event 8003/8004 descriptions typically start with the full file path (e.g. "%OSDRIVE%\GAMES\CS2.EXE was prevented...")
        var idx = description.IndexOf(" was ", StringComparison.OrdinalIgnoreCase);
        return idx > 0 ? description[..idx].Trim() : description.Length > 120 ? description[..120] : description;
    }

    private static string NormalizeNtDevicePath(string rawPath)
    {
        if (string.IsNullOrWhiteSpace(rawPath) || !rawPath.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase))
        {
            return rawPath;
        }

        try
        {
            foreach (var drive in DriveInfo.GetDrives())
            {
                var driveLetter = drive.Name.TrimEnd('\\');
                var sb = new StringBuilder(512);
                if (QueryDosDevice(driveLetter, sb, sb.Capacity) > 0)
                {
                    var devicePrefix = sb.ToString();
                    if (rawPath.StartsWith(devicePrefix, StringComparison.OrdinalIgnoreCase))
                    {
                        return string.Concat(driveLetter, rawPath.AsSpan(devicePrefix.Length));
                    }
                }
            }
        }
        catch
        {
            // Keep original NT device path if volume lookup fails
        }

        return rawPath;
    }

    private static string? TryQueryFullProcessImagePath(int pid)
    {
        const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
        var handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (handle == IntPtr.Zero) return null;
        try
        {
            var sb = new StringBuilder(1024);
            var size = sb.Capacity;
            return QueryFullProcessImageName(handle, 0, sb, ref size) ? sb.ToString() : null;
        }
        finally
        {
            CloseHandle(handle);
        }
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint desiredAccess, bool inheritHandle, int processId);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool QueryFullProcessImageName(IntPtr hProcess, int flags, StringBuilder exeName, ref int size);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern uint QueryDosDevice(string lpDeviceName, StringBuilder lpTargetPath, int ucchMax);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);
}
