using System.Runtime.Versioning;
using System.Security.Principal;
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
        var experimentalBlockerPath = Path.Combine(AppContext.BaseDirectory, "FamilyGuard.Blocker.exe");

        var security = new ServiceSecurityManager();
        string? aclWarning = null;
        try
        {
            security.HardenDataDirectoryAcl(dataDir);
        }
        catch (Exception ex)
        {
            aclWarning = $"ProgramData NTFS ACL hardening skipped (likely non-elevated local run): {ex.Message}";
        }

        var builder = Host.CreateApplicationBuilder(args);
        builder.Services.AddWindowsService(options =>
        {
            options.ServiceName = "FamilyGuardService";
        });

        // Register Windows EventLog provider only when elevated to avoid SecurityException during non-admin local debug
        if (IsProcessElevated())
        {
            builder.Logging.AddEventLog(settings =>
            {
                settings.SourceName = "FamilyGuardService";
            });
        }

        builder.Services.AddSingleton(security);
        builder.Services.AddSingleton(_ => new SqlitePolicyRepository(dbPath));
        builder.Services.AddSingleton<IWindowsEnforcementAdapter>(_ =>
            new NativeWindowsEnforcementAdapter(Path.Combine(dataDir, "applocker")));
        builder.Services.AddSingleton(sp => new WindowsAppEnforcementEngine(
            sp.GetRequiredService<IWindowsEnforcementAdapter>(),
            sp.GetRequiredService<SqlitePolicyRepository>(),
            sp.GetRequiredService<ILogger<WindowsAppEnforcementEngine>>(),
            experimentalBlockerPath,
            Path.Combine(dataDir, "applocker-baseline-backup.xml")));

        // Register EtwProcessMonitorService as singleton + hosted service so NamedPipeIpcServer can invalidate its policy cache
        builder.Services.AddSingleton<EtwProcessMonitorService>();
        builder.Services.AddHostedService(sp => sp.GetRequiredService<EtwProcessMonitorService>());
        builder.Services.AddHostedService<ServiceLifecycleAuditWorker>();
        builder.Services.AddHostedService<NamedPipeIpcServer>();
        // Website/domain filtering is not registered until a real DNS/WFP enforcement module exists.
        // DomainFilterService currently contains domain normalization helpers only.

        using var host = builder.Build();
        if (!string.IsNullOrWhiteSpace(aclWarning))
        {
            host.Services.GetRequiredService<ILoggerFactory>()
                .CreateLogger("Startup")
                .LogWarning("{Warning}", aclWarning);
        }

        await host.RunAsync();
    }

    private static bool IsProcessElevated()
    {
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch
        {
            return false;
        }
    }
}

/// <summary>
/// Logs service startup, OS/.NET compatibility assessment, integrity verification, and SCM stop signals
/// into local SQLite so parents receive tamper/stop notifications on next sync.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class ServiceLifecycleAuditWorker : IHostedService
{
    private readonly SqlitePolicyRepository _repo;
    private readonly ServiceSecurityManager _security;
    private readonly IWindowsEnforcementAdapter _adapter;
    private readonly ILogger<ServiceLifecycleAuditWorker> _logger;

    public ServiceLifecycleAuditWorker(
        SqlitePolicyRepository repo,
        ServiceSecurityManager security,
        IWindowsEnforcementAdapter adapter,
        ILogger<ServiceLifecycleAuditWorker> logger)
    {
        _repo = repo;
        _security = security;
        _adapter = adapter;
        _logger = logger;
    }

    public Task StartAsync(CancellationToken cancellationToken)
    {
        var (integrityOk, signedOk, detail) = _security.VerifyComponentIntegrity(AppContext.BaseDirectory);
        var compat = _adapter.DetectOsCompatibility();

        _repo.RecordEvent(new GuardEvent
        {
            Category = "security",
            TargetName = "FamilyGuardService",
            TargetPathOrDomain = Environment.ProcessPath ?? "FamilyGuard.Service.exe",
            Decision = integrityOk ? "allowed" : "audited",
            ReasonCode = integrityOk ? "SERVICE_STARTED" : "INTEGRITY_UNVERIFIED",
            ReasonDetail = $"{detail} | Authenticode={signedOk} | {compat.Summary}",
            Severity = integrityOk ? "info" : "warning",
            SyncState = "queued_offline"
        });
        _logger.LogInformation(
            "FamilyGuardService started. Integrity={Ok}, Authenticode={Signed}, Compatibility={Tier}, AppIDSvc={AppId}",
            integrityOk, signedOk, compat.DotNetSupportTier, compat.AppIdSvcRunning);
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
