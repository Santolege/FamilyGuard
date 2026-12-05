using FamilyGuard.Core.Compatibility;
using FamilyGuard.Core.Discovery;
using FamilyGuard.Core.Models;
using FamilyGuard.Core.Policy;
using FamilyGuard.Core.Storage;
using FamilyGuard.Service.Enforcement;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace FamilyGuard.Tests;

public sealed class PolicyAndStorageTests
{
    private static PolicyConfig DefaultPolicy(
        EnforcementMode mode = EnforcementMode.AuditOnly,
        string childUser = @".\ChildUser",
        bool ntfsSecondary = false,
        bool experimentalIfeo = false) => new()
    {
        RestrictionsEnabled = mode != EnforcementMode.Disabled,
        EnforcementMode = mode,
        EnableNtfsSecondaryLayer = ntfsSecondary,
        EnableExperimentalIfeo = experimentalIfeo,
        DailyGamingQuotaMinutes = 120,
        UsedGamingMinutesToday = 20,
        RepeatedAttemptThreshold = 3,
        RepeatedAttemptWindowMinutes = 15,
        MonitoredChildUsername = childUser,
        WeeklySchedule = PolicyEngine.CreateDefaultWeeklySchedule()
    };

    private static List<AppRule> SampleApps() =>
    [
        new AppRule
        {
            Id = "app-code",
            Name = "Visual Studio Code",
            ExecutableName = "Code.exe",
            ExecutablePath = @"C:\Programs\VSCode\Code.exe",
            RuleMode = AppRuleMode.Whitelist
        },
        new AppRule
        {
            Id = "app-cs2",
            Name = "Counter-Strike 2",
            ExecutableName = "cs2.exe",
            ExecutablePath = @"C:\Games\CS2\cs2.exe",
            RuleMode = AppRuleMode.Blacklist
        },
        new AppRule
        {
            Id = "app-mc",
            Name = "Minecraft",
            ExecutableName = "Minecraft.exe",
            ExecutablePath = @"C:\Games\Minecraft\Minecraft.exe",
            RuleMode = AppRuleMode.Schedule,
            DailyLimitMinutes = 90,
            UsedMinutesToday = 15
        }
    ];

    [Fact]
    public void Scenario1_DiscoversInstalledGameExecutablesAndIgnoresSetupHelpers()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"fg-scan-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var gameExe = Path.Combine(tempDir, "SpaceQuest.exe");
            var helperExe = Path.Combine(tempDir, "unins000.exe");
            File.WriteAllText(gameExe, "dummy-game-binary");
            File.WriteAllText(helperExe, "dummy-uninstaller");

            var scanner = new InstalledAppScanner();
            var discovered = scanner.ScanDirectories([tempDir]);

            Assert.Single(discovered);
            Assert.Equal("SpaceQuest.exe", discovered[0].ExecutableName);
            Assert.False(string.IsNullOrWhiteSpace(discovered[0].Sha256Hash));
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void Scenario2_AllowsWhitelistedApplicationEvenDuringRestrictedHours()
    {
        var friMorning = new DateTimeOffset(2026, 12, 4, 11, 0, 0, TimeSpan.Zero);
        var result = PolicyEngine.EvaluateProcessLaunch(
            "Code.exe", @"C:\Programs\VSCode\Code.exe", friMorning, DefaultPolicy(EnforcementMode.Enforced), SampleApps(), []);

        Assert.True(result.Allowed);
        Assert.Equal("APP_WHITELISTED", result.ReasonCode);
        Assert.False(result.ShouldEnforcePreExecution);
    }

    [Fact]
    public void Scenario3_And_4_BlocksBlacklistedGameAndFlagsRepeatedAttempts()
    {
        var satAfternoon = new DateTimeOffset(2026, 12, 5, 14, 0, 0, TimeSpan.Zero);
        var priorBlocked = new List<GuardEvent>
        {
            new() { Category = "process", Decision = "blocked", TargetName = "Counter-Strike 2", OccurredAt = satAfternoon.AddMinutes(-3) },
            new() { Category = "process", Decision = "blocked", TargetName = "Counter-Strike 2", OccurredAt = satAfternoon.AddMinutes(-1) }
        };

        var result = PolicyEngine.EvaluateProcessLaunch(
            "cs2.exe", @"C:\Games\CS2\cs2.exe", satAfternoon, DefaultPolicy(EnforcementMode.Enforced), SampleApps(), priorBlocked);

        Assert.False(result.Allowed);
        Assert.Equal("APP_BLACKLISTED", result.ReasonCode);
        Assert.True(result.ShouldEnforcePreExecution);
        Assert.Equal("REPEATED_BLOCKED_ATTEMPTS", result.SuspiciousFollowUpCode);
    }

    [Fact]
    public void Scenario5_And_6_EnforcesAllowedAndForbiddenScheduleHours()
    {
        var friAllowed = new DateTimeOffset(2026, 12, 4, 17, 0, 0, TimeSpan.Zero);
        var friForbidden = new DateTimeOffset(2026, 12, 4, 13, 30, 0, TimeSpan.Zero);

        var ok = PolicyEngine.EvaluateProcessLaunch(
            "Minecraft.exe", @"C:\Games\Minecraft\Minecraft.exe", friAllowed, DefaultPolicy(EnforcementMode.Enforced), SampleApps(), []);
        var blocked = PolicyEngine.EvaluateProcessLaunch(
            "Minecraft.exe", @"C:\Games\Minecraft\Minecraft.exe", friForbidden, DefaultPolicy(EnforcementMode.Enforced), SampleApps(), []);

        Assert.True(ok.Allowed);
        Assert.False(blocked.Allowed);
        Assert.Equal("OUTSIDE_SCHEDULE", blocked.ReasonCode);
    }

    [Fact]
    public void Scenario7_8_And_9_SqlitePersistsRulesOfflineAndTracksSyncAckQueue()
    {
        var dbPath = Path.Combine(Path.GetTempPath(), $"fg-db-{Guid.NewGuid():N}.db");
        try
        {
            using (var repo = new SqlitePolicyRepository(dbPath))
            {
                Assert.True(repo.CheckHealth());
                // Fresh policy defaults safely to AuditOnly
                Assert.Equal(EnforcementMode.AuditOnly, repo.GetPolicy().EnforcementMode);

                repo.SavePolicy(DefaultPolicy(EnforcementMode.Enforced));
                repo.UpsertAppRule(SampleApps()[1]);
                repo.RecordEvent(new GuardEvent
                {
                    EventId = "evt-offline-1",
                    Category = "applocker",
                    TargetName = "Counter-Strike 2",
                    TargetPathOrDomain = @"C:\Games\CS2\cs2.exe",
                    Decision = "blocked",
                    ReasonCode = "APPLOCKER_PRE_EXECUTION_BLOCKED",
                    ReasonDetail = "Blocked by AppLocker while offline (Event ID 8004)",
                    SyncState = "queued_offline"
                });
                Assert.Equal(1, repo.CountQueuedOfflineEvents());
            }

            // Re-open database from disk (verifies persistence across Windows reboot)
            using (var reopened = new SqlitePolicyRepository(dbPath))
            {
                Assert.Equal(EnforcementMode.Enforced, reopened.GetPolicy().EnforcementMode);
                var apps = reopened.GetAllAppRules();
                Assert.Single(apps);
                Assert.Equal(AppRuleMode.Blacklist, apps[0].RuleMode);

                var pending = reopened.GetPendingOfflineEvents();
                Assert.Single(pending);
                Assert.Equal("evt-offline-1", pending[0].EventId);

                var acked = reopened.MarkEventsAcked(["evt-offline-1"], DateTimeOffset.UtcNow);
                Assert.Equal(1, acked);
                Assert.Equal(0, reopened.CountQueuedOfflineEvents());
            }
        }
        finally
        {
            TryDeleteDb(dbPath);
        }
    }

    [Fact]
    public void AppLockerEngineRefusesToChangePolicyWhenOriginalBaselineCannotBeRead()
    {
        var dbPath = Path.Combine(Path.GetTempPath(), $"fg-no-baseline-{Guid.NewGuid():N}.db");
        var backupFile = Path.Combine(Path.GetTempPath(), $"fg-no-baseline-{Guid.NewGuid():N}.xml");
        try
        {
            using var repo = new SqlitePolicyRepository(dbPath);
            var fakeOs = new InMemoryEnforcementAdapter { LocalPolicyXml = null, AppIdSvcRunning = true };
            var engine = new WindowsAppEnforcementEngine(
                fakeOs,
                repo,
                NullLogger<WindowsAppEnforcementEngine>.Instance,
                @"C:\Program Files\FamilyGuard\FamilyGuard.Blocker.exe",
                backupFile);
            var blockedApp = new AppRule
            {
                Id = "baseline-guard",
                Name = "Baseline Guard Test",
                ExecutableName = "blocked.exe",
                ExecutablePath = @"C:\Games\blocked.exe",
                RuleMode = AppRuleMode.Blacklist
            };

            Assert.Throws<InvalidOperationException>(() =>
                engine.ReconcileAllRules(
                    DefaultPolicy(EnforcementMode.Enforced),
                    [blockedApp],
                    new DateTimeOffset(2026, 12, 4, 13, 0, 0, TimeSpan.Zero),
                    "Admin",
                    forceReapply: true));

            Assert.Null(fakeOs.LocalPolicyXml);
            Assert.Equal(string.Empty, repo.GetLastAppliedPolicyHash());
            Assert.False(File.Exists(backupFile));
        }
        finally
        {
            TryDeleteDb(dbPath);
            if (File.Exists(backupFile)) File.Delete(backupFile);
        }
    }

    [Fact]
    public void AppLockerEngineStartsInAuditOnlyTransitionsToEnforcedDetectsAppIdSvcDriftAndRollsBackBaseline()
    {
        var dbPath = Path.Combine(Path.GetTempPath(), $"fg-enf-{Guid.NewGuid():N}.db");
        var backupFile = Path.Combine(Path.GetTempPath(), $"fg-baseline-{Guid.NewGuid():N}.xml");
        try
        {
            using var repo = new SqlitePolicyRepository(dbPath);
            var fakeOs = new InMemoryEnforcementAdapter
            {
                LocalPolicyXml = "<AppLockerPolicy Version=\"1\" />",
                AppIdSvcRunning = true
            };

            var engine = new WindowsAppEnforcementEngine(
                fakeOs,
                repo,
                NullLogger<WindowsAppEnforcementEngine>.Instance,
                @"C:\Program Files\FamilyGuard\FamilyGuard.Blocker.exe",
                backupFile);

            var apps = SampleApps();
            var friForbidden = new DateTimeOffset(2026, 12, 4, 13, 0, 0, TimeSpan.Zero);

            // 1. Apply in AuditOnly mode first (safe staging mode)
            var auditModeReport = engine.ReconcileAllRules(DefaultPolicy(EnforcementMode.AuditOnly), apps, friForbidden, "Admin");
            Assert.All(auditModeReport, entry => Assert.True(entry.InSync));
            Assert.Contains("EnforcementMode=\"AuditOnly\"", fakeOs.LocalPolicyXml);
            // Administrators must always remain explicitly allowed
            Assert.Contains("UserOrGroupSid=\"S-1-5-32-544\"", fakeOs.LocalPolicyXml);
            // Experimental IFEO and secondary NTFS must NOT be activated automatically
            Assert.Empty(fakeOs.IfeoEntries);
            Assert.Empty(fakeOs.NtfsEntries);

            // 2. Switch to Enforced mode -> generates Enabled policy with Deny rules for cs2.exe & Minecraft.exe (not Code.exe)
            var enforcedReport = engine.ReconcileAllRules(DefaultPolicy(EnforcementMode.Enforced), apps, friForbidden, "Admin");
            Assert.All(enforcedReport, entry => Assert.True(entry.InSync));
            Assert.Contains("EnforcementMode=\"Enabled\"", fakeOs.LocalPolicyXml);

            var cs2 = enforcedReport.Single(e => e.ExecutableName == "cs2.exe");
            var code = enforcedReport.Single(e => e.ExecutableName == "Code.exe");
            Assert.True(cs2.AppLockerDenyRulePresent);
            Assert.Equal(EnforcementMode.Enforced, cs2.EffectiveAppLockerMode);
            Assert.False(code.AppLockerDenyRulePresent);

            // 3. If AppIDSvc stops on Windows, audit MUST report InSync=false (never hide enforcement failure)
            fakeOs.AppIdSvcRunning = false;
            var appIdDownAudit = engine.AuditEffectiveEnforcement(DefaultPolicy(EnforcementMode.Enforced), apps, friForbidden);
            Assert.False(appIdDownAudit.Single(e => e.ExecutableName == "cs2.exe").InSync);
            fakeOs.AppIdSvcRunning = true;

            // 4. Rollback restores exact pre-FamilyGuard baseline XML and clears all rules
            var (rolledBack, _) = engine.RollbackToBaseline(apps, DefaultPolicy(EnforcementMode.Enforced), "Admin");
            Assert.True(rolledBack);
            Assert.Equal("<AppLockerPolicy Version=\"1\" />", fakeOs.LocalPolicyXml);
            Assert.NotEmpty(repo.GetEnforcementHistory());
        }
        finally
        {
            TryDeleteDb(dbPath);
            if (File.Exists(backupFile)) File.Delete(backupFile);
        }
    }

    [Fact]
    public void OsCompatibilityEvaluatorClassifiesWindows11LtscAndWin10HomeHonestly()
    {
        // Windows 11 Home (build 26100 / 24H2) -> Officially supported .NET 10 + AppLocker supported on ALL editions
        var win11Home = OsCompatibilityEvaluator.Evaluate("Windows 11 Home", "Core", 26100, 2033, appIdSvcRunning: true);
        Assert.Equal(DotNetOsSupportTier.OfficiallySupported, win11Home.DotNetSupportTier);
        Assert.True(win11Home.AppLockerEditionSupported);
        Assert.True(win11Home.Kb5024351RequirementMet);

        // Windows 10 Enterprise LTSC 2021 (19044.4529) -> Supported LTSC + AppLocker KB5024351 met
        var win10Ltsc = OsCompatibilityEvaluator.Evaluate("Windows 10 Enterprise LTSC 2021", "EnterpriseS", 19044, 4529, appIdSvcRunning: true);
        Assert.Equal(DotNetOsSupportTier.SupportedLtscOrEnterprise, win10Ltsc.DotNetSupportTier);
        Assert.True(win10Ltsc.AppLockerEditionSupported);

        // Windows 10 Home 22H2 (19045.5011) -> Honestly flagged as outside official .NET 10 matrix, but AppLocker IS supported after KB5024351
        var win10HomePatched = OsCompatibilityEvaluator.Evaluate("Windows 10 Home", "Core", 19045, 5011, appIdSvcRunning: true);
        Assert.Equal(DotNetOsSupportTier.BestEffortUnsupportedWin10Consumer, win10HomePatched.DotNetSupportTier);
        Assert.True(win10HomePatched.AppLockerEditionSupported);
        Assert.True(win10HomePatched.Kb5024351RequirementMet);

        // Unpatched Windows 10 Home 2004 (19041.500 < 2728) -> KB5024351 not met
        var win10HomeOld = OsCompatibilityEvaluator.Evaluate("Windows 10 Home", "Core", 19041, 500, appIdSvcRunning: true);
        Assert.False(win10HomeOld.Kb5024351RequirementMet);
        Assert.False(win10HomeOld.AppLockerEditionSupported);

        // Windows 10 Education may support AppLocker after the servicing update, but is not
        // classified as officially supported for .NET 10 on Windows 10.
        var win10Education = OsCompatibilityEvaluator.Evaluate("Windows 10 Education", "Education", 19045, 5011, appIdSvcRunning: true);
        Assert.Equal(DotNetOsSupportTier.BestEffortUnsupportedWin10Consumer, win10Education.DotNetSupportTier);
        Assert.True(win10Education.AppLockerEditionSupported);
    }

    [Theory]
    [InlineData("")]
    [InlineData("not-a-sid")]
    [InlineData("S-1-5-32-544")]
    [InlineData("S-1-5-32-545")]
    [InlineData("S-1-1-0")]
    [InlineData("S-1-5-11")]
    public void AppLockerPolicyRejectsMissingInvalidOrBroadTargetSids(string targetSid)
    {
        var blocked = new[]
        {
            new AppRule
            {
                Id = "blocked-test",
                Name = "Blocked test app",
                ExecutableName = "blocked.exe",
                ExecutablePath = @"C:\Games\blocked.exe",
                RuleMode = AppRuleMode.Blacklist
            }
        };

        Assert.Throws<ArgumentException>(() =>
            WindowsAppEnforcementEngine.BuildAppLockerPolicyXml(blocked, EnforcementMode.Enforced, targetSid));
    }

    [Fact]
    public void AppLockerCompositionPreservesExistingNonExeRuleCollections()
    {
        const string baseline = """
            <AppLockerPolicy Version="1">
              <RuleCollection Type="Script" EnforcementMode="AuditOnly">
                <FilePathRule Id="11111111-1111-1111-1111-111111111111" Name="Existing Script Allow" Description="Pre-existing script rule" UserOrGroupSid="S-1-1-0" Action="Allow">
                  <Conditions><FilePathCondition Path="%WINDIR%\\*"/></Conditions>
                </FilePathRule>
              </RuleCollection>
              <RuleCollection Type="Msi" EnforcementMode="Enabled">
                <FilePathRule Id="22222222-2222-2222-2222-222222222222" Name="Existing MSI Allow" Description="Pre-existing MSI rule" UserOrGroupSid="S-1-1-0" Action="Allow">
                  <Conditions><FilePathCondition Path="%WINDIR%\\Installer\\*"/></Conditions>
                </FilePathRule>
              </RuleCollection>
            </AppLockerPolicy>
            """;

        var familyExe = WindowsAppEnforcementEngine.BuildAppLockerPolicyXml(
            [],
            EnforcementMode.AuditOnly,
            string.Empty);

        var merged = WindowsAppEnforcementEngine.ComposePolicyPreservingNonExeCollections(baseline, familyExe);

        Assert.Contains("Type=\"Script\"", merged);
        Assert.Contains("Existing Script Allow", merged);
        Assert.Contains("Type=\"Msi\"", merged);
        Assert.Contains("Existing MSI Allow", merged);
        Assert.Contains("Type=\"Exe\"", merged);
        Assert.Contains("FamilyGuard Baseline: Allow Administrators", merged);
    }

    [Fact]
    public void AppLockerCompositionRefusesToOverwritePreExistingExeRules()
    {
        const string baseline = """
            <AppLockerPolicy Version="1">
              <RuleCollection Type="Exe" EnforcementMode="Enabled">
                <FilePathRule Id="33333333-3333-3333-3333-333333333333" Name="Existing EXE Deny" Description="Keep this rule" UserOrGroupSid="S-1-1-0" Action="Deny">
                  <Conditions><FilePathCondition Path="%OSDRIVE%\\LegacyTool.exe"/></Conditions>
                </FilePathRule>
              </RuleCollection>
              <RuleCollection Type="Script" EnforcementMode="AuditOnly" />
            </AppLockerPolicy>
            """;

        var familyExe = WindowsAppEnforcementEngine.BuildAppLockerPolicyXml(
            [],
            EnforcementMode.AuditOnly,
            string.Empty);

        Assert.Throws<InvalidOperationException>(() =>
            WindowsAppEnforcementEngine.ComposePolicyPreservingNonExeCollections(baseline, familyExe));
    }

    private static void TryDeleteDb(string dbPath)
    {
        foreach (var path in new[] { dbPath, dbPath + "-wal", dbPath + "-shm" })
        {
            if (File.Exists(path)) File.Delete(path);
        }
    }

    private sealed class InMemoryEnforcementAdapter : IWindowsEnforcementAdapter
    {
        public string? LocalPolicyXml { get; set; } = "<AppLockerPolicy Version=\"1\" />";
        public bool AppIdSvcRunning { get; set; } = true;
        public Dictionary<string, string> IfeoEntries { get; } = new(StringComparer.OrdinalIgnoreCase);
        public HashSet<string> NtfsEntries { get; } = new(StringComparer.OrdinalIgnoreCase);

        public string? GetLocalAppLockerPolicyXml() => LocalPolicyXml;
        public string? GetEffectiveAppLockerPolicyXml() => LocalPolicyXml;

        public (bool Success, string Detail) ApplyLocalAppLockerPolicyXml(string policyXml)
        {
            LocalPolicyXml = policyXml;
            return (true, "Applied in-memory.");
        }

        public (bool Success, string Detail) ClearLocalAppLockerPolicy()
        {
            LocalPolicyXml = "<AppLockerPolicy Version=\"1\" />";
            return (true, "Cleared in-memory.");
        }

        public (string Decision, string RawOutput) TestAppLockerPath(string executablePath, string? username)
        {
            var (_, denyPaths) = WindowsAppEnforcementEngine.ParseEffectiveAppLockerExeCollection(LocalPolicyXml);
            var denied = denyPaths.Contains(executablePath.ToLowerInvariant());
            return (denied ? "DeniedByDefault" : "Allowed", "InMemoryTest");
        }

        public (string? AuthenticodeSha256Hex, long FileLength) TryGetAppLockerFileHash(string executablePath) => (null, 0);
        public bool IsAppIdSvcRunning() => AppIdSvcRunning;
        public (bool Success, string Detail) EnsureAppIdSvcRunning()
        {
            AppIdSvcRunning = true;
            return (true, "Started in-memory.");
        }

        public string ResolveChildTargetSid(string? childUsername) => "S-1-5-21-1000-2000-3000-1002";

        public OsCompatibilityReport DetectOsCompatibility() =>
            OsCompatibilityEvaluator.Evaluate("Windows 11 Pro", "Professional", 26100, 2033, AppIdSvcRunning);

        public bool SetNtfsExecuteDeny(string executablePath, string childUsername) =>
            NtfsEntries.Add($"{executablePath}|{childUsername}");

        public bool RemoveNtfsExecuteDeny(string executablePath, string childUsername) =>
            NtfsEntries.Remove($"{executablePath}|{childUsername}");

        public bool HasNtfsExecuteDeny(string executablePath, string childUsername) =>
            NtfsEntries.Contains($"{executablePath}|{childUsername}");

        public bool SetExperimentalIfeoDebugger(string executableName, string blockerExecutablePath)
        {
            IfeoEntries[executableName] = blockerExecutablePath;
            return true;
        }

        public bool RemoveExperimentalIfeoDebugger(string executableName) => IfeoEntries.Remove(executableName);
        public string? GetExperimentalIfeoDebugger(string executableName) =>
            IfeoEntries.TryGetValue(executableName, out var v) ? v : null;
    }
}
