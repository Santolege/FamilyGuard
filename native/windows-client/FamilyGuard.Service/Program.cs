using System.Runtime.Versioning;
using FamilyGuard.Core.Models;
using FamilyGuard.Core.Storage;
using FamilyGuard.Service.Enforcement;
using FamilyGuard.Service.Ipc;
using FamilyGuard.Service.Monitoring;
using FamilyGuard.Service.Security;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace FamilyGuard.Service;

[SupportedOSPlatform("windows")]
public static class Program
{
    public static async Task Main(string[] args)
    {
        var dataDir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "FamilyGuard");
        var dbPath = Path.Combine(dataDir, "familyguard.db");
        var blockerPath = Path.Combine(AppContext.BaseDirectory, "FamilyGuard.Blocker.exe");

        var security = new ServiceSecurityManager();
        try
        {
            security.HardenDataDirectoryAcl(dataDir);
        }
        catch
        {
            // Non-elevated local debug run will continue without modifying ProgramData ACL
        }

        var builder = Host.CreateApplicationBuilder(args);
        builder.Services.AddWindowsService(options =>
        {
            options.ServiceName = "FamilyGuardService";
        });

        builder.Logging.AddEventLog(settings =>
        {
            settings.SourceName = "FamilyGuardService";
        });

        builder.Services.AddSingleton(security);
        builder.Services.AddSingleton(_ => new SqlitePolicyRepository(dbPath));
        builder.Services.AddSingleton<IWindowsEnforcementAdapter, NativeWindowsEnforcementAdapter>();
        builder.Services.AddSingleton(sp => new WindowsAppEnforcementEngine(
            sp.GetRequiredService<IWindowsEnforcementAdapter>(),
            sp.GetRequiredService<ILogger<WindowsAppEnforcementEngine>>(),
            blockerPath));

        builder.Services.AddHostedService<ServiceLifecycleAuditWorker>();
        builder.Services.AddHostedService<EtwProcessMonitorService>();
        builder.Services.AddHostedService<NamedPipeIpcServer>();
        builder.Services.AddHostedService<DomainFilterService>();

        using var host = builder.Build();
        await host.RunAsync();
    }
}

/// <summary>
/// Logs service startup, integrity verification, and stop/shutdown requests into SQLite
/// so parents receive tamper/stop notifications on next sync.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class ServiceLifecycleAuditWorker : IHostedService
{
    private readonly SqlitePolicyRepository _repo;
    private readonly ServiceSecurityManager _security;
    private readonly ILogger<ServiceLifecycleAuditWorker> _logger;

    public ServiceLifecycleAuditWorker(
        SqlitePolicyRepository repo,
        ServiceSecurityManager security,
        ILogger<ServiceLifecycleAuditWorker> logger)
    {
        _repo = repo;
        _security = security;
        _logger = logger;
    }

    public Task StartAsync(CancellationToken cancellationToken)
    {
        var (integrityOk, signedOk, detail) = _security.VerifyComponentIntegrity(AppContext.BaseDirectory);
        _repo.RecordEvent(new GuardEvent
        {
            Category = "security",
            TargetName = "FamilyGuardService",
            TargetPathOrDomain = Environment.ProcessPath ?? "FamilyGuard.Service.exe",
            Decision = integrityOk ? "allowed" : "blocked",
            ReasonCode = integrityOk ? "SERVICE_STARTED" : "INTEGRITY_VIOLATION",
            ReasonDetail = $"{detail} (AuthenticodeSigned={signedOk})",
            Severity = integrityOk ? "info" : "critical",
            SyncState = "queued_offline"
        });
        _logger.LogInformation("FamilyGuardService started. Integrity={Ok}, Authenticode={Signed}", integrityOk, signedOk);
        return Task.CompletedTask;
    }

    public Task StopAsync(CancellationToken cancellationToken)
    {
        _repo.RecordEvent(new GuardEvent
        {
            Category = "security",
            TargetName = "FamilyGuardService",
            TargetPathOrDomain = Environment.ProcessPath ?? "FamilyGuard.Service.exe",
            Decision = "blocked",
            ReasonCode = "SERVICE_STOPPED",
            ReasonDetail = "FamilyGuardService received SCM stop/shutdown signal.",
            Severity = "critical",
            SyncState = "queued_offline"
        });
        _logger.LogWarning("FamilyGuardService stopping — recorded SERVICE_STOPPED audit event.");
        return Task.CompletedTask;
    }
}
