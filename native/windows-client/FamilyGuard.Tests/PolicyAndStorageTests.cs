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
    private static PolicyConfig DefaultPolicy(string childUser = @".\ChildUser") => new()
    {
        RestrictionsEnabled = true,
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
            "Code.exe", @"C:\Programs\VSCode\Code.exe", friMorning, DefaultPolicy(), SampleApps(), []);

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
            "cs2.exe", @"C:\Games\CS2\cs2.exe", satAfternoon, DefaultPolicy(), SampleApps(), priorBlocked);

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
            "Minecraft.exe", @"C:\Games\Minecraft\Minecraft.exe", friAllowed, DefaultPolicy(), SampleApps(), []);
        var blocked = PolicyEngine.EvaluateProcessLaunch(
            "Minecraft.exe", @"C:\Games\Minecraft\Minecraft.exe", friForbidden, DefaultPolicy(), SampleApps(), []);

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
                repo.SavePolicy(DefaultPolicy());
                repo.UpsertAppRule(SampleApps()[1]);
                repo.RecordEvent(new GuardEvent
                {
                    EventId = "evt-offline-1",
                    Category = "process",
                    TargetName = "Counter-Strike 2",
                    TargetPathOrDomain = @"C:\Games\CS2\cs2.exe",
                    Decision = "blocked",
                    ReasonCode = "PRE_EXECUTION_IFEO_BLOCKED",
                    ReasonDetail = "Blocked while offline",
                    SyncState = "queued_offline"
                });
                Assert.Equal(1, repo.CountQueuedOfflineEvents());
            }

            // Re-open database from disk (verifies persistence across Windows Service/OS restart)
            using (var reopened = new SqlitePolicyRepository(dbPath))
            {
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
            if (File.Exists(dbPath)) File.Delete(dbPath);
        }
    }

    [Fact]
    public void EnforcementEngineAppliesAndAuditsPreExecutionLocksAndDetectsDrift()
    {
        var fakeOs = new InMemoryEnforcementAdapter();
        var engine = new WindowsAppEnforcementEngine(
            fakeOs,
            NullLogger<WindowsAppEnforcementEngine>.Instance,
            @"C:\Program Files\FamilyGuard\FamilyGuard.Blocker.exe");

        var policy = DefaultPolicy();
        var apps = SampleApps();
        var friForbidden = new DateTimeOffset(2026, 12, 4, 13, 0, 0, TimeSpan.Zero);

        var audit = engine.ReconcileAllRules(policy, apps, friForbidden);
        Assert.All(audit, entry => Assert.True(entry.InSync));

        // cs2.exe (blacklist) & Minecraft.exe (outside schedule) must have pre-execution locks
        var cs2Audit = audit.Single(a => a.ExecutableName == "cs2.exe");
        Assert.True(cs2Audit.ExpectedBlocked);
        Assert.True(cs2Audit.IfeoActive);
        Assert.True(cs2Audit.NtfsDenyActive);

        // Code.exe (whitelist) must remain unlocked
        var codeAudit = audit.Single(a => a.ExecutableName == "Code.exe");
        Assert.False(codeAudit.ExpectedBlocked);
        Assert.False(codeAudit.IfeoActive);
        Assert.False(codeAudit.NtfsDenyActive);

        // Simulate manual tampering that removes IFEO + NTFS lock -> audit must detect drift
        fakeOs.RemoveIfeoDebugger("cs2.exe", "FamilyGuard.Blocker.exe");
        fakeOs.RemoveNtfsExecuteDeny(@"C:\Games\CS2\cs2.exe", policy.MonitoredChildUsername);
        var drifted = engine.AuditEffectiveEnforcement(policy, apps, friForbidden)
            .Single(a => a.ExecutableName == "cs2.exe");
        Assert.False(drifted.InSync);
    }

    private sealed class InMemoryEnforcementAdapter : IWindowsEnforcementAdapter
    {
        private readonly Dictionary<string, string> _ifeo = new(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> _ntfsDeny = new(StringComparer.OrdinalIgnoreCase);

        public bool SetIfeoDebugger(string executableName, string blockerExecutablePath)
        {
            _ifeo[executableName] = $"\"{blockerExecutablePath}\"";
            return true;
        }

        public bool RemoveIfeoDebugger(string executableName, string expectedBlockerPath) =>
            _ifeo.Remove(executableName);

        public string? GetIfeoDebugger(string executableName) =>
            _ifeo.TryGetValue(executableName, out var v) ? v : null;

        public bool SetNtfsExecuteDeny(string executablePath, string childUsername)
        {
            _ntfsDeny.Add($"{executablePath}|{childUsername}");
            return true;
        }

        public bool RemoveNtfsExecuteDeny(string executablePath, string childUsername) =>
            _ntfsDeny.Remove($"{executablePath}|{childUsername}");

        public bool HasNtfsExecuteDeny(string executablePath, string childUsername) =>
            _ntfsDeny.Contains($"{executablePath}|{childUsername}");

        public (string OsEdition, bool AppLockerSupported) DetectOsEnforcementCapabilities() =>
            ("Windows 11 Pro (Test)", true);
    }
}
