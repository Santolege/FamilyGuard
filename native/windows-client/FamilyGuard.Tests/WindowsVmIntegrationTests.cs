using System.Runtime.Versioning;
using FamilyGuard.Core.Models;
using FamilyGuard.Core.Policy;
using FamilyGuard.Core.Storage;
using FamilyGuard.Service.Enforcement;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace FamilyGuard.Tests;

/// <summary>
/// Real Windows 10/11 OS integration tests designed to execute inside an isolated Windows VM
/// (with a clean VM snapshot taken beforehand!).
///
/// How to run on a Windows 10/11 test VM (elevated PowerShell):
///   $env:FAMILYGUARD_RUN_WINDOWS_VM_TESTS = "1"
///   dotnet test FamilyGuard.Windows.sln --filter "Category=WindowsVM"
///
/// Safety guarantees:
///   - Skips safely if FAMILYGUARD_RUN_WINDOWS_VM_TESTS != "1" so normal CI/dev runs never touch host AppLocker.
///   - Tests AppLocker in AuditOnly mode first and ALWAYS restores pre-existing baseline XML in finally{}.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsVmIntegrationTests
{
    private static bool IsVmIntegrationEnabled() =>
        OperatingSystem.IsWindows()
        && string.Equals(Environment.GetEnvironmentVariable("FAMILYGUARD_RUN_WINDOWS_VM_TESTS"), "1", StringComparison.Ordinal);

    [Fact]
    [Trait("Category", "WindowsVM")]
    public void VmTest1_DetectRealOsCompatibilityAndAppIdSvcStatus()
    {
        if (!IsVmIntegrationEnabled()) return;

        var adapter = new NativeWindowsEnforcementAdapter();
        var report = adapter.DetectOsCompatibility();

        Assert.False(string.IsNullOrWhiteSpace(report.OsProductName));
        Assert.True(report.BuildNumber >= 19041, $"Expected Windows 10 2004+ / Windows 11, got build {report.BuildNumber}");
        Assert.True(report.AppLockerEditionSupported, $"AppLocker not supported on this VM: {report.Summary}");
    }

    [Fact]
    [Trait("Category", "WindowsVM")]
    public void VmTest2_ApplyAuditOnlyAppLockerPolicyVerifyEffectiveStateAndRollbackCleanly()
    {
        if (!IsVmIntegrationEnabled()) return;

        var dbPath = Path.Combine(Path.GetTempPath(), $"fg-vm-int-{Guid.NewGuid():N}.db");
        var backupFile = Path.Combine(Path.GetTempPath(), $"fg-vm-baseline-{Guid.NewGuid():N}.xml");
        var dummyExePath = Path.Combine(Path.GetTempPath(), $"fg-dummy-game-{Guid.NewGuid():N}.exe");

        using var repo = new SqlitePolicyRepository(dbPath);
        var adapter = new NativeWindowsEnforcementAdapter();
        var engine = new WindowsAppEnforcementEngine(
            adapter,
            repo,
            NullLogger<WindowsAppEnforcementEngine>.Instance,
            @"C:\Program Files\FamilyGuard\FamilyGuard.Blocker.exe",
            backupFile);

        // The integration VM must have the standard (non-admin) local account created by the setup guide.
        // Resolve a concrete account SID just like the production service does; never test a broad Users-group rule.
        var childAccount = $@"{Environment.MachineName}\ChildUser";
        var childSid = adapter.ResolveChildTargetSid(childAccount);
        Assert.StartsWith("S-1-5-21-", childSid);

        var policy = new PolicyConfig
        {
            RestrictionsEnabled = true,
            EnforcementMode = EnforcementMode.AuditOnly,
            EnableNtfsSecondaryLayer = false,
            EnableExperimentalIfeo = false,
            MonitoredChildUsername = childAccount,
            WeeklySchedule = PolicyEngine.CreateDefaultWeeklySchedule()
        };

        var apps = new List<AppRule>
        {
            new()
            {
                Id = "vm-test-game",
                Name = "VM Dummy Game",
                ExecutableName = Path.GetFileName(dummyExePath),
                ExecutablePath = dummyExePath,
                RuleMode = AppRuleMode.Blacklist
            }
        };

        try
        {
            File.WriteAllText(dummyExePath, "MZ-test-placeholder");

            var (svcOk, svcDetail) = adapter.EnsureAppIdSvcRunning();
            Assert.True(svcOk, $"AppIDSvc must be running on test VM: {svcDetail}");

            // 1. Apply in AuditOnly mode
            var audit = engine.ReconcileAllRules(policy, apps, DateTimeOffset.Now, actor: "VmIntegrationTest", forceReapply: true);
            var item = Assert.Single(audit);
            Assert.True(item.AppLockerDenyRulePresent, $"Deny rule missing from effective AppLocker policy: {item.Detail}");
            Assert.Equal(EnforcementMode.AuditOnly, item.EffectiveAppLockerMode);
            Assert.True(item.InSync, item.Detail);

            // 2. Verify via Test-AppLockerPolicy for the exact same child account targeted by the Deny rule.
            var (decision, raw) = adapter.TestAppLockerPath(dummyExePath, childAccount);
            Assert.False(string.Equals(decision, "Error", StringComparison.OrdinalIgnoreCase), $"Test-AppLockerPolicy failed: {raw}");
        }
        finally
        {
            // 3. Always restore exact pre-test AppLocker baseline
            engine.RollbackToBaseline(apps, policy, actor: "VmIntegrationTestCleanup");
            if (File.Exists(dummyExePath)) File.Delete(dummyExePath);
            if (File.Exists(backupFile)) File.Delete(backupFile);
            foreach (var f in new[] { dbPath, dbPath + "-wal", dbPath + "-shm" })
            {
                if (File.Exists(f)) File.Delete(f);
            }
        }
    }
}
