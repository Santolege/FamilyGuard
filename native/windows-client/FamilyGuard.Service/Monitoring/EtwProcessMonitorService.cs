using System.Diagnostics;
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
/// Real-time Windows ETW process monitor subscribing to Microsoft-Windows-Kernel-Process
/// (GUID {22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}) — zero polling loops!
///
/// Architectural separation:
///   - Pre-execution blocking is enforced BEFORE launch by WindowsAppEnforcementEngine (IFEO + NTFS Execute Deny ACL).
///   - This ETW monitor records actual ProcessStart telemetry (PID, EXE, full path, timestamp),
///     reconciles OS pre-execution locks whenever a schedule boundary changes, and enforces
///     mid-session cutoffs when allowed gaming hours end while a game was already open.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class EtwProcessMonitorService : BackgroundService
{
    private const string EtwSessionName = "FamilyGuard-KernelProcess-Session";
    private static readonly Guid KernelProcessProviderGuid = new("22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716");
    private const int ProcessStartEventId = 1;

    private readonly SqlitePolicyRepository _repo;
    private readonly WindowsAppEnforcementEngine _enforcement;
    private readonly ILogger<EtwProcessMonitorService> _logger;
    private TraceEventSession? _session;

    public EtwProcessMonitorService(
        SqlitePolicyRepository repo,
        WindowsAppEnforcementEngine enforcement,
        ILogger<EtwProcessMonitorService> logger)
    {
        _repo = repo;
        _enforcement = enforcement;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        // Initial reconciliation of pre-execution blocks on service boot (restores/verifies rules after Windows reboot)
        ReconcileNow();

        // Schedule-boundary watchdog: reconciles IFEO + NTFS locks every 30s when schedule windows open/close
        var scheduleLoop = Task.Run(() => RunScheduleReconcilerAsync(stoppingToken), stoppingToken);

        // Real ETW kernel event listener on a dedicated background thread
        var etwLoop = Task.Run(() => RunEtwSession(stoppingToken), stoppingToken);

        await Task.WhenAll(scheduleLoop, etwLoop);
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
            var policy = _repo.GetPolicy();
            var apps = _repo.GetAllAppRules();
            _enforcement.ReconcileAllRules(policy, apps, DateTimeOffset.Now);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Schedule enforcement reconciliation failed.");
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

            // Clean up any stale ETW session from an unexpected crash
            TraceEventSession.GetActiveSession(EtwSessionName)?.Dispose();

            _session = new TraceEventSession(EtwSessionName);
            _session.EnableProvider(KernelProcessProviderGuid, TraceEventLevel.Informational, matchAnyKeywords: 0x10); // WINEVENT_KEYWORD_PROCESS

            using var registration = ct.Register(() =>
            {
                try { _session?.Stop(); } catch { /* shutting down */ }
            });

            _session.Source.Dynamic.All += OnKernelProcessEvent;
            _logger.LogInformation("ETW session {Session} attached to Microsoft-Windows-Kernel-Process.", EtwSessionName);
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
        var fullPath = TryQueryFullProcessImagePath(pid) ?? rawImageName;
        var exeName = Path.GetFileName(fullPath);
        if (string.IsNullOrWhiteSpace(exeName)) return;

        // Never intercept FamilyGuard itself
        if (exeName.StartsWith("FamilyGuard.", StringComparison.OrdinalIgnoreCase)) return;

        var policy = _repo.GetPolicy();
        var apps = _repo.GetAllAppRules();
        var recent = _repo.GetRecentEvents(50);

        // Only evaluate & log managed games/apps/macros to keep SQLite clean and privacy-preserving
        var isManaged = apps.Any(a =>
            a.ExecutableName.Equals(exeName, StringComparison.OrdinalIgnoreCase)
            || a.ExecutablePath.Equals(fullPath, StringComparison.OrdinalIgnoreCase));
        if (!isManaged) return;

        var outcome = PolicyEngine.EvaluateProcessLaunch(
            executableName: exeName,
            executablePath: fullPath,
            localNow: DateTimeOffset.Now,
            policy: policy,
            rules: apps,
            recentEvents: recent);

        _repo.RecordEvent(new GuardEvent
        {
            Category = outcome.SuspiciousFollowUpCode is not null ? "suspicious" : "process",
            TargetName = outcome.DisplayName,
            TargetPathOrDomain = fullPath,
            ProcessId = pid,
            OccurredAt = data.TimeStamp.ToUniversalTime(),
            Decision = outcome.Allowed ? "allowed" : "blocked",
            ReasonCode = outcome.ReasonCode,
            ReasonDetail = outcome.ReasonDetail,
            Severity = outcome.Severity,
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
                Decision = "blocked",
                ReasonCode = outcome.SuspiciousFollowUpCode,
                ReasonDetail = outcome.SuspiciousFollowUpDetail ?? outcome.ReasonDetail,
                Severity = "critical",
                SyncState = "queued_offline"
            });
        }

        // Defense-in-depth fallback ONLY if a process bypassed pre-execution lock (e.g. copied/renamed during active window)
        if (!outcome.Allowed)
        {
            try
            {
                using var proc = Process.GetProcessById(pid);
                proc.Kill(entireProcessTree: true);
                _logger.LogWarning("ETW defense-in-depth terminated disallowed process {Exe} (PID {Pid}): {Reason}", exeName, pid, outcome.ReasonCode);
            }
            catch
            {
                // Already exited or pre-blocked by IFEO/NTFS
            }
        }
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

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);
}
