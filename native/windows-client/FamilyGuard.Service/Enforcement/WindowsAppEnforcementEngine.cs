using System.Diagnostics;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Xml.Linq;
using FamilyGuard.Core.Compatibility;
using FamilyGuard.Core.Models;
using FamilyGuard.Core.Policy;
using FamilyGuard.Core.Storage;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;

namespace FamilyGuard.Service.Enforcement;

/// <summary>
/// Abstraction over documented Windows application-control primitives so unit tests can
/// deterministically verify AppLocker XML generation, AuditOnly vs Enforced transitions,
/// baseline backup, rollback, drift detection, and secondary/experimental layer isolation.
/// </summary>
public interface IWindowsEnforcementAdapter
{
    // Primary mechanism: Windows AppLocker (documented OS application control)
    string? GetLocalAppLockerPolicyXml();
    string? GetEffectiveAppLockerPolicyXml();
    (bool Success, string Detail) ApplyLocalAppLockerPolicyXml(string policyXml);
    (bool Success, string Detail) ClearLocalAppLockerPolicy();
    (string Decision, string RawOutput) TestAppLockerPath(string executablePath, string? username);
    (string? AuthenticodeSha256Hex, long FileLength) TryGetAppLockerFileHash(string executablePath);
    bool IsAppIdSvcRunning();
    (bool Success, string Detail) EnsureAppIdSvcRunning();
    string ResolveChildTargetSid(string? childUsername);
    OsCompatibilityReport DetectOsCompatibility();

    // Secondary optional layer: NTFS ExecuteFile Deny ACL (off by default)
    bool SetNtfsExecuteDeny(string executablePath, string childUsername);
    bool RemoveNtfsExecuteDeny(string executablePath, string childUsername);
    bool HasNtfsExecuteDeny(string executablePath, string childUsername);

    // Isolated experimental mechanism: IFEO Debugger (NEVER enabled automatically)
    bool SetExperimentalIfeoDebugger(string executableName, string blockerExecutablePath);
    bool RemoveExperimentalIfeoDebugger(string executableName);
    string? GetExperimentalIfeoDebugger(string executableName);
}

[SupportedOSPlatform("windows")]
public sealed class NativeWindowsEnforcementAdapter : IWindowsEnforcementAdapter
{
    private const string AdministratorsSid = "S-1-5-32-544";
    private const string BuiltinUsersSid = "S-1-5-32-545";
    private const string IfeoBaseKey = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
    private const string EmptyAppLockerXml = "<AppLockerPolicy Version=\"1\" />";

    private readonly string _workingDir;

    public NativeWindowsEnforcementAdapter(string? workingDir = null)
    {
        _workingDir = workingDir ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "FamilyGuard",
            "applocker");
        Directory.CreateDirectory(_workingDir);
    }

    public string? GetLocalAppLockerPolicyXml()
    {
        var (ok, stdout, _) = RunPowerShell(
            "Import-Module AppLocker -ErrorAction Stop; Get-AppLockerPolicy -Local -Xml",
            envVars: null,
            timeoutMs: 15000);
        return ok && !string.IsNullOrWhiteSpace(stdout) ? stdout.Trim() : null;
    }

    public string? GetEffectiveAppLockerPolicyXml()
    {
        var (ok, stdout, _) = RunPowerShell(
            "Import-Module AppLocker -ErrorAction Stop; Get-AppLockerPolicy -Effective -Xml",
            envVars: null,
            timeoutMs: 15000);
        return ok && !string.IsNullOrWhiteSpace(stdout) ? stdout.Trim() : null;
    }

    public (bool Success, string Detail) ApplyLocalAppLockerPolicyXml(string policyXml)
    {
        var tempXmlPath = Path.Combine(_workingDir, $"fg-policy-{Guid.NewGuid():N}.xml");
        try
        {
            // Validate XML structure before handing it to Windows AppLocker
            _ = XDocument.Parse(policyXml);
            File.WriteAllText(tempXmlPath, policyXml, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));

            // Pass path strictly via environment variable — zero shell string interpolation
            var (ok, stdout, stderr) = RunPowerShell(
                "Import-Module AppLocker -ErrorAction Stop; Set-AppLockerPolicy -XmlPolicy $env:FG_APPLOCKER_XML -ErrorAction Stop",
                new Dictionary<string, string> { ["FG_APPLOCKER_XML"] = tempXmlPath },
                timeoutMs: 20000);

            return ok
                ? (true, string.IsNullOrWhiteSpace(stdout) ? "Set-AppLockerPolicy applied cleanly." : stdout.Trim())
                : (false, string.IsNullOrWhiteSpace(stderr) ? "Set-AppLockerPolicy failed." : stderr.Trim());
        }
        catch (Exception ex)
        {
            return (false, $"AppLocker policy apply error: {ex.Message}");
        }
        finally
        {
            try { if (File.Exists(tempXmlPath)) File.Delete(tempXmlPath); } catch { /* ignore temp cleanup failure */ }
        }
    }

    public (bool Success, string Detail) ClearLocalAppLockerPolicy() =>
        ApplyLocalAppLockerPolicyXml(EmptyAppLockerXml);

    public (string Decision, string RawOutput) TestAppLockerPath(string executablePath, string? username)
    {
        if (string.IsNullOrWhiteSpace(executablePath))
        {
            return ("InvalidInput", "Executable path is empty.");
        }

        var userArg = string.IsNullOrWhiteSpace(username) ? "Everyone" : username.Trim();
        var (ok, stdout, stderr) = RunPowerShell(
            "$p = Get-AppLockerPolicy -Effective; " +
            "$res = Test-AppLockerPolicy -PolicyObject $p -Path $env:FG_TEST_PATH -User $env:FG_TEST_USER; " +
            "$res | Select-Object -First 1 | ForEach-Object { \"$($_.PolicyDecision)|$($_.MatchingRule)\" }",
            new Dictionary<string, string>
            {
                ["FG_TEST_PATH"] = executablePath,
                ["FG_TEST_USER"] = userArg
            },
            timeoutMs: 15000);

        if (!ok)
        {
            return ("Error", string.IsNullOrWhiteSpace(stderr) ? "Test-AppLockerPolicy failed." : stderr.Trim());
        }

        var line = stdout.Trim();
        var decision = line.Split('|', 2)[0].Trim();
        return (string.IsNullOrWhiteSpace(decision) ? "Unknown" : decision, line);
    }

    public (string? AuthenticodeSha256Hex, long FileLength) TryGetAppLockerFileHash(string executablePath)
    {
        if (string.IsNullOrWhiteSpace(executablePath) || !File.Exists(executablePath))
        {
            return (null, 0);
        }

        var (ok, stdout, _) = RunPowerShell(
            "$info = Get-AppLockerFileInformation -Path $env:FG_HASH_PATH -ErrorAction Stop; " +
            "if ($info.Hash) { \"$($info.Hash.HashDataString)|$($info.Hash.SourceFileLength)\" }",
            new Dictionary<string, string> { ["FG_HASH_PATH"] = executablePath },
            timeoutMs: 10000);

        if (!ok || string.IsNullOrWhiteSpace(stdout))
        {
            return (null, 0);
        }

        var parts = stdout.Trim().Split('|', 2);
        if (parts.Length == 2 && parts[0].StartsWith("0x", StringComparison.OrdinalIgnoreCase) && long.TryParse(parts[1], out var len))
        {
            return (parts[0].Trim(), len);
        }

        return (null, 0);
    }

    public bool IsAppIdSvcRunning()
    {
        try
        {
            using var sc = new ServiceController("AppIDSvc");
            return sc.Status == ServiceControllerStatus.Running;
        }
        catch
        {
            return false;
        }
    }

    public (bool Success, string Detail) EnsureAppIdSvcRunning()
    {
        try
        {
            if (IsAppIdSvcRunning())
            {
                return (true, "AppIDSvc is already running.");
            }

            // AppIDSvc is a Protected Process Light (PPL) service; sc.exe config sets start=auto
            var psi = new ProcessStartInfo("sc.exe")
            {
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            };
            psi.ArgumentList.Add("config");
            psi.ArgumentList.Add("appidsvc");
            psi.ArgumentList.Add("start=");
            psi.ArgumentList.Add("auto");
            using (var cfgProc = Process.Start(psi))
            {
                cfgProc?.WaitForExit(5000);
            }

            using var sc = new ServiceController("AppIDSvc");
            if (sc.Status != ServiceControllerStatus.Running && sc.Status != ServiceControllerStatus.StartPending)
            {
                sc.Start();
            }
            sc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(10));
            return (true, "AppIDSvc configured to Automatic and started.");
        }
        catch (Exception ex)
        {
            return (false, $"Unable to start AppIDSvc: {ex.Message}");
        }
    }

    public string ResolveChildTargetSid(string? childUsername)
    {
        if (string.IsNullOrWhiteSpace(childUsername))
        {
            return BuiltinUsersSid;
        }

        var trimmed = childUsername.Trim();
        if (trimmed.StartsWith("S-1-", StringComparison.OrdinalIgnoreCase))
        {
            // Safety guard: never allow targeting Administrators SID in Deny rules
            return trimmed.Equals(AdministratorsSid, StringComparison.OrdinalIgnoreCase)
                ? BuiltinUsersSid
                : trimmed;
        }

        try
        {
            var sid = (SecurityIdentifier)new NTAccount(trimmed).Translate(typeof(SecurityIdentifier));
            return sid.Value.Equals(AdministratorsSid, StringComparison.OrdinalIgnoreCase)
                ? BuiltinUsersSid
                : sid.Value;
        }
        catch
        {
            return BuiltinUsersSid;
        }
    }

    public OsCompatibilityReport DetectOsCompatibility()
    {
        var productName = "Windows";
        var editionId = "Unknown";
        var buildNumber = Environment.OSVersion.Version.Build;
        var ubr = 0;

        try
        {
            using var cv = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
            productName = cv?.GetValue("ProductName")?.ToString() ?? productName;
            editionId = cv?.GetValue("EditionID")?.ToString() ?? editionId;
            if (int.TryParse(cv?.GetValue("CurrentBuildNumber")?.ToString(), out var parsedBuild))
            {
                buildNumber = parsedBuild;
            }
            if (cv?.GetValue("UBR") is int ubrInt)
            {
                ubr = ubrInt;
            }
        }
        catch
        {
            // Fall back to Environment.OSVersion values
        }

        return OsCompatibilityEvaluator.Evaluate(
            productName: productName,
            editionId: editionId,
            buildNumber: buildNumber,
            ubr: ubr,
            appIdSvcRunning: IsAppIdSvcRunning());
    }

    public bool SetNtfsExecuteDeny(string executablePath, string childUsername)
    {
        if (string.IsNullOrWhiteSpace(childUsername) || !File.Exists(executablePath)) return false;
        if (HasNtfsExecuteDeny(executablePath, childUsername)) return true; // Idempotent: never duplicate ACE

        var sid = TryResolveUserSid(childUsername);
        if (sid is null || sid.Value.Equals(AdministratorsSid, StringComparison.OrdinalIgnoreCase)) return false;

        var fileInfo = new FileInfo(executablePath);
        var acl = fileInfo.GetAccessControl();
        var denyRule = new FileSystemAccessRule(
            sid,
            FileSystemRights.ExecuteFile,
            AccessControlType.Deny);

        acl.AddAccessRule(denyRule);
        fileInfo.SetAccessControl(acl);
        return true;
    }

    public bool RemoveNtfsExecuteDeny(string executablePath, string childUsername)
    {
        if (string.IsNullOrWhiteSpace(childUsername) || !File.Exists(executablePath)) return true;
        var sid = TryResolveUserSid(childUsername);
        if (sid is null) return false;

        var fileInfo = new FileInfo(executablePath);
        var acl = fileInfo.GetAccessControl();
        var rules = acl.GetAccessRules(includeExplicit: true, includeInherited: false, typeof(SecurityIdentifier));
        var modified = false;
        foreach (FileSystemAccessRule rule in rules)
        {
            if (rule.IdentityReference.Equals(sid) && rule.AccessControlType == AccessControlType.Deny)
            {
                acl.RemoveAccessRule(rule);
                modified = true;
            }
        }
        if (modified)
        {
            fileInfo.SetAccessControl(acl);
        }
        return true;
    }

    public bool HasNtfsExecuteDeny(string executablePath, string childUsername)
    {
        if (string.IsNullOrWhiteSpace(childUsername) || !File.Exists(executablePath)) return false;
        var sid = TryResolveUserSid(childUsername);
        if (sid is null) return false;

        var acl = new FileInfo(executablePath).GetAccessControl();
        var rules = acl.GetAccessRules(includeExplicit: true, includeInherited: false, typeof(SecurityIdentifier));
        foreach (FileSystemAccessRule rule in rules)
        {
            if (rule.IdentityReference.Equals(sid)
                && rule.AccessControlType == AccessControlType.Deny
                && (rule.FileSystemRights & FileSystemRights.ExecuteFile) == FileSystemRights.ExecuteFile)
            {
                return true;
            }
        }
        return false;
    }

    public bool SetExperimentalIfeoDebugger(string executableName, string blockerExecutablePath)
    {
        var safeExe = Path.GetFileName(executableName.Trim());
        if (string.IsNullOrEmpty(safeExe)) return false;

        using var key = Registry.LocalMachine.CreateSubKey($@"{IfeoBaseKey}\{safeExe}", writable: true);
        if (key is null) return false;
        key.SetValue("Debugger", $"\"{blockerExecutablePath}\"", RegistryValueKind.String);
        key.SetValue("FamilyGuardManaged", 1, RegistryValueKind.DWord);
        return true;
    }

    public bool RemoveExperimentalIfeoDebugger(string executableName)
    {
        var safeExe = Path.GetFileName(executableName.Trim());
        if (string.IsNullOrEmpty(safeExe)) return false;

        using var key = Registry.LocalMachine.OpenSubKey($@"{IfeoBaseKey}\{safeExe}", writable: true);
        if (key is null) return true;

        var managed = key.GetValue("FamilyGuardManaged");
        var current = key.GetValue("Debugger")?.ToString() ?? string.Empty;
        if ((managed is int flag && flag == 1) || current.Contains("FamilyGuard.Blocker", StringComparison.OrdinalIgnoreCase))
        {
            key.DeleteValue("Debugger", throwOnMissingValue: false);
            key.DeleteValue("FamilyGuardManaged", throwOnMissingValue: false);
        }
        return true;
    }

    public string? GetExperimentalIfeoDebugger(string executableName)
    {
        var safeExe = Path.GetFileName(executableName.Trim());
        if (string.IsNullOrEmpty(safeExe)) return null;
        using var key = Registry.LocalMachine.OpenSubKey($@"{IfeoBaseKey}\{safeExe}", writable: false);
        return key?.GetValue("Debugger")?.ToString();
    }

    private static SecurityIdentifier? TryResolveUserSid(string username)
    {
        try
        {
            var trimmed = username.Trim();
            if (trimmed.StartsWith("S-1-", StringComparison.OrdinalIgnoreCase))
            {
                return new SecurityIdentifier(trimmed);
            }
            return (SecurityIdentifier)new NTAccount(trimmed).Translate(typeof(SecurityIdentifier));
        }
        catch
        {
            return null;
        }
    }

    private static (bool Ok, string StdOut, string StdErr) RunPowerShell(
        string script,
        IReadOnlyDictionary<string, string>? envVars,
        int timeoutMs)
    {
        try
        {
            var psi = new ProcessStartInfo("powershell.exe")
            {
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            };
            psi.ArgumentList.Add("-NoProfile");
            psi.ArgumentList.Add("-NonInteractive");
            psi.ArgumentList.Add("-ExecutionPolicy");
            psi.ArgumentList.Add("Bypass");
            psi.ArgumentList.Add("-Command");
            psi.ArgumentList.Add(script);

            if (envVars is not null)
            {
                foreach (var (k, v) in envVars)
                {
                    psi.Environment[k] = v;
                }
            }

            using var proc = Process.Start(psi);
            if (proc is null)
            {
                return (false, string.Empty, "Failed to start powershell.exe.");
            }

            var stdOutTask = proc.StandardOutput.ReadToEndAsync();
            var stdErrTask = proc.StandardError.ReadToEndAsync();
            if (!proc.WaitForExit(timeoutMs))
            {
                try { proc.Kill(entireProcessTree: true); } catch { /* best-effort */ }
                return (false, string.Empty, $"PowerShell timed out after {timeoutMs}ms.");
            }

            return (proc.ExitCode == 0, stdOutTask.GetAwaiter().GetResult(), stdErrTask.GetAwaiter().GetResult());
        }
        catch (Exception ex)
        {
            return (false, string.Empty, ex.Message);
        }
    }
}

/// <summary>
/// Stage 2.1 Application Control Engine:
///   - PRIMARY: Documented Windows AppLocker policies (AuditOnly by default -> Enforced when verified),
///     supported across all Windows 11 editions and Windows 10 2004+ (KB 5024351+) with AppIDSvc.
///   - SAFETY: Preserves pre-FamilyGuard baseline XML for 1-click rollback, always keeps Administrators
///     and Windows system binaries unrestricted, verifies effective OS state after every apply, and logs
///     every transition to SQLite.
///   - SECONDARY (Opt-In): NTFS ExecuteFile Deny ACL strictly scoped to the child Windows SID.
///   - EXPERIMENTAL (Isolated, Off by Default): IFEO Debugger redirect (FamilyGuard.Blocker.exe) — NEVER auto-enabled.
/// </summary>
public sealed class WindowsAppEnforcementEngine
{
    public const string AdministratorsSid = "S-1-5-32-544";
    public const string EveryoneSid = "S-1-1-0";
    public const string EmptyAppLockerPolicyXml = "<AppLockerPolicy Version=\"1\" />";

    private readonly IWindowsEnforcementAdapter _adapter;
    private readonly SqlitePolicyRepository _repo;
    private readonly ILogger<WindowsAppEnforcementEngine> _logger;
    private readonly string _experimentalBlockerExePath;
    private readonly string _baselineBackupFilePath;
    private readonly object _reconcileLock = new();

    public WindowsAppEnforcementEngine(
        IWindowsEnforcementAdapter adapter,
        SqlitePolicyRepository repo,
        ILogger<WindowsAppEnforcementEngine> logger,
        string experimentalBlockerExePath,
        string? baselineBackupFilePath = null)
    {
        _adapter = adapter;
        _repo = repo;
        _logger = logger;
        _experimentalBlockerExePath = experimentalBlockerExePath;
        _baselineBackupFilePath = baselineBackupFilePath ?? Path.Combine(
            Path.GetDirectoryName(repo.DatabasePath) ?? Path.GetTempPath(),
            "applocker-baseline-backup.xml");
    }

    public List<EnforcementAuditEntry> ReconcileAllRules(
        PolicyConfig policy,
        IReadOnlyList<AppRule> apps,
        DateTimeOffset localNow,
        string actor = "SYSTEM",
        bool forceReapply = false)
    {
        lock (_reconcileLock)
        {
            var effectiveMode = policy.RestrictionsEnabled
                ? policy.EnforcementMode
                : EnforcementMode.Disabled;

            var blockedApps = effectiveMode == EnforcementMode.Disabled
                ? new List<AppRule>()
                : apps.Where(a => PolicyEngine.ShouldBlockPreExecutionNow(a, policy, localNow)).ToList();

            var targetSid = _adapter.ResolveChildTargetSid(policy.MonitoredChildUsername);

            // 1. Primary Windows AppLocker layer
            if (effectiveMode == EnforcementMode.Disabled)
            {
                var desiredHash = $"DISABLED:{ComputeSha256(EmptyAppLockerPolicyXml)}";
                if (forceReapply || !string.Equals(_repo.GetLastAppliedPolicyHash(), desiredHash, StringComparison.Ordinal))
                {
                    RestoreBaselineOrClearInternal(actor, "RECONCILE_DISABLED");
                    _repo.UpdateLastAppliedPolicyHash(desiredHash);
                }
            }
            else
            {
                CaptureBaselineBackupOnce();

                if (!_adapter.IsAppIdSvcRunning())
                {
                    var (svcOk, svcDetail) = _adapter.EnsureAppIdSvcRunning();
                    if (!svcOk)
                    {
                        _logger.LogWarning("AppIDSvc could not be started automatically: {Detail}", svcDetail);
                    }
                }

                var policyXml = BuildAppLockerPolicyXml(
                    blockedApps,
                    effectiveMode,
                    targetSid,
                    exePath => _adapter.TryGetAppLockerFileHash(exePath));
                var desiredHash = $"{effectiveMode}:{ComputeSha256(policyXml)}";

                var currentAuditBefore = AuditEffectiveEnforcement(policy, apps, localNow);
                var hasDrift = currentAuditBefore.Any(a => !a.InSync);

                if (forceReapply || hasDrift || !string.Equals(_repo.GetLastAppliedPolicyHash(), desiredHash, StringComparison.Ordinal))
                {
                    var (applied, detail) = _adapter.ApplyLocalAppLockerPolicyXml(policyXml);
                    if (applied)
                    {
                        _repo.UpdateLastAppliedPolicyHash(desiredHash);
                    }
                    else
                    {
                        _logger.LogError("Failed to apply Windows AppLocker policy: {Detail}", detail);
                    }

                    _repo.RecordEnforcementHistory(new EnforcementHistoryEntry(
                        Id: Guid.NewGuid().ToString("N")[..12],
                        AppliedAt: DateTimeOffset.UtcNow,
                        Actor: actor,
                        Action: forceReapply ? "APPLY_APPLOCKER_POLICY_FORCED" : "APPLY_APPLOCKER_POLICY",
                        Mode: effectiveMode,
                        PolicyHash: desiredHash,
                        Succeeded: applied,
                        Detail: applied
                            ? $"AppLocker ({effectiveMode}) applied for {blockedApps.Count} restricted app(s), target SID {targetSid}."
                            : detail));
                }
            }

            // 2. Optional secondary NTFS Execute-Deny layer (only if explicitly enabled; otherwise ensure clean)
            ReconcileOptionalNtfsLayer(policy, apps, blockedApps, effectiveMode);

            // 3. Isolated experimental IFEO layer (NEVER enabled unless explicitly opted in; always cleaned when off)
            ReconcileExperimentalIfeoLayer(policy, apps, blockedApps, effectiveMode);

            // 4. Verify actual OS state after reconciliation
            return AuditEffectiveEnforcement(policy, apps, localNow);
        }
    }

    /// <summary>
    /// Restores the exact pre-FamilyGuard local AppLocker XML backup (or clears AppLocker if none existed)
    /// and cleanly removes all optional NTFS ACLs and experimental IFEO entries.
    /// </summary>
    public (bool Success, string Detail) RollbackToBaseline(IReadOnlyList<AppRule> apps, PolicyConfig policy, string actor)
    {
        lock (_reconcileLock)
        {
            var (ok, detail) = RestoreBaselineOrClearInternal(actor, "ROLLBACK_TO_BASELINE");

            foreach (var app in apps)
            {
                if (!string.IsNullOrWhiteSpace(policy.MonitoredChildUsername))
                {
                    try { _adapter.RemoveNtfsExecuteDeny(app.ExecutablePath, policy.MonitoredChildUsername); } catch { /* best-effort */ }
                }
                try { _adapter.RemoveExperimentalIfeoDebugger(app.ExecutableName); } catch { /* best-effort */ }
            }

            _repo.UpdateLastAppliedPolicyHash(string.Empty);
            _repo.RecordEvent(new GuardEvent
            {
                Category = "admin",
                TargetName = "Windows AppLocker Rollback",
                TargetPathOrDomain = actor,
                Decision = ok ? "allowed" : "blocked",
                ReasonCode = ok ? "POLICY_ROLLED_BACK" : "POLICY_ROLLBACK_FAILED",
                ReasonDetail = detail,
                Severity = ok ? "warning" : "critical",
                SyncState = "queued_offline"
            });

            return (ok, detail);
        }
    }

    /// <summary>
    /// Reads ACTUAL Windows effective AppLocker policy XML, AppIDSvc service state, and optional layers
    /// to verify whether declared rules are genuinely enforced by Windows (never assumes success).
    /// </summary>
    public List<EnforcementAuditEntry> AuditEffectiveEnforcement(
        PolicyConfig policy,
        IReadOnlyList<AppRule> apps,
        DateTimeOffset localNow)
    {
        var effectiveXml = _adapter.GetEffectiveAppLockerPolicyXml();
        var appIdRunning = _adapter.IsAppIdSvcRunning();
        var (parsedMode, activeDenyPaths) = ParseEffectiveAppLockerExeCollection(effectiveXml);

        var desiredMode = policy.RestrictionsEnabled ? policy.EnforcementMode : EnforcementMode.Disabled;
        var results = new List<EnforcementAuditEntry>(apps.Count);

        foreach (var app in apps)
        {
            var expectedBlocked = desiredMode != EnforcementMode.Disabled
                                  && PolicyEngine.ShouldBlockPreExecutionNow(app, policy, localNow);

            var denyRulePresent = activeDenyPaths.Contains(NormalizePathForComparison(app.ExecutablePath));
            var ntfsActive = !string.IsNullOrWhiteSpace(policy.MonitoredChildUsername)
                             && _adapter.HasNtfsExecuteDeny(app.ExecutablePath, policy.MonitoredChildUsername);
            var ifeoVal = _adapter.GetExperimentalIfeoDebugger(app.ExecutableName);
            var ifeoActive = !string.IsNullOrWhiteSpace(ifeoVal)
                             && ifeoVal.Contains("FamilyGuard.Blocker", StringComparison.OrdinalIgnoreCase);

            bool inSync;
            string detail;

            if (desiredMode == EnforcementMode.Disabled)
            {
                inSync = !denyRulePresent && !ntfsActive && !ifeoActive;
                detail = inSync
                    ? "Ограничения отключены; системных блокировок нет."
                    : "ДРЕЙФ: обнаружены остаточные правила ОС при отключённом режиме.";
            }
            else if (expectedBlocked)
            {
                var modeMatches = parsedMode == desiredMode;
                inSync = denyRulePresent && modeMatches && appIdRunning;
                if (inSync)
                {
                    detail = desiredMode == EnforcementMode.AuditOnly
                        ? "AppLocker AuditOnly активен (AppIDSvc запущена; события пишутся в Event ID 8003 без блокировки)."
                        : $"AppLocker Enforced активен (AppIDSvc запущена; предзапусковая блокировка Event ID 8004{(ntfsActive ? " + NTFS ACL" : "")}).";
                }
                else if (!appIdRunning)
                {
                    detail = "ТРЕБУЕТСЯ AppIDSvc: политика AppLocker записана, но служба Application Identity не запущена!";
                }
                else if (!modeMatches)
                {
                    detail = $"ДРЕЙФ РЕЖИМА AppLocker: ожидался {desiredMode}, фактически {parsedMode}.";
                }
                else
                {
                    detail = "ДРЕЙФ ПОЛИТИКИ: правило Deny для файла отсутствует в эффективной политике AppLocker.";
                }
            }
            else
            {
                inSync = !denyRulePresent && !ntfsActive && !ifeoActive;
                detail = inSync
                    ? "Запуск разрешён текущей политикой Windows."
                    : "ДРЕЙФ: осталось устаревшее запрещающее правило ОС для разрешённого приложения.";
            }

            results.Add(new EnforcementAuditEntry(
                AppId: app.Id,
                ExecutableName: app.ExecutableName,
                ExecutablePath: app.ExecutablePath,
                ExpectedBlocked: expectedBlocked,
                EffectiveAppLockerMode: parsedMode,
                AppLockerDenyRulePresent: denyRulePresent,
                AppIdSvcRunning: appIdRunning,
                NtfsSecondaryActive: ntfsActive,
                ExperimentalIfeoActive: ifeoActive,
                InSync: inSync,
                Detail: detail));
        }

        return results;
    }

    /// <summary>
    /// Generates a safe, deterministic Windows AppLocker Exe RuleCollection XML:
    ///   - ALWAYS allows BUILTIN\Administrators (S-1-5-32-544) on '*' so parents/admins can never be locked out.
    ///   - ALWAYS allows Windows OS binaries (%WINDIR%\*), Program Files (%PROGRAMFILES%\*), and unmanaged apps ('*')
    ///     while explicit Deny rules scoped to the child's SID override Allow rules for restricted games.
    ///   - Uses deterministic GUIDs so policy SHA-256 hashing avoids unnecessary re-writes on 30s ticks.
    /// </summary>
    public static string BuildAppLockerPolicyXml(
        IReadOnlyList<AppRule> blockedApps,
        EnforcementMode mode,
        string childTargetSid,
        Func<string, (string? AuthenticodeSha256Hex, long FileLength)>? hashProvider = null)
    {
        var safeTargetSid = string.IsNullOrWhiteSpace(childTargetSid)
                            || childTargetSid.Equals(AdministratorsSid, StringComparison.OrdinalIgnoreCase)
            ? "S-1-5-32-545" // Fallback to BUILTIN\Users, NEVER Administrators
            : childTargetSid.Trim();

        var xmlMode = mode == EnforcementMode.Enforced ? "Enabled" : "AuditOnly";
        var ruleElements = new List<XElement>
        {
            // Mandatory baseline Allow rules — prevents locking out Windows OS, FamilyGuard, or Administrators
            CreatePathRule(
                DeterministicGuid("allow:admins:all"),
                "FamilyGuard Baseline: Allow Administrators",
                "Administrators always retain unrestricted execution and recovery access.",
                AdministratorsSid,
                "Allow",
                "*"),
            CreatePathRule(
                DeterministicGuid("allow:everyone:windir"),
                "FamilyGuard Baseline: Allow Windows Directory",
                "Allows Windows operating system binaries.",
                EveryoneSid,
                "Allow",
                @"%WINDIR%\*"),
            CreatePathRule(
                DeterministicGuid("allow:everyone:programfiles"),
                "FamilyGuard Baseline: Allow Program Files",
                "Allows installed system and productivity software unless explicitly denied.",
                EveryoneSid,
                "Allow",
                @"%PROGRAMFILES%\*"),
            CreatePathRule(
                DeterministicGuid("allow:everyone:default-unmanaged"),
                "FamilyGuard Baseline: Allow Unmanaged Executables",
                "Permits non-blacklisted apps in user profiles while explicit child-scoped Deny rules override Allow.",
                EveryoneSid,
                "Allow",
                "*")
        };

        foreach (var app in blockedApps.OrderBy(a => a.ExecutablePath, StringComparer.OrdinalIgnoreCase))
        {
            if (string.IsNullOrWhiteSpace(app.ExecutablePath)) continue;

            ruleElements.Add(CreatePathRule(
                DeterministicGuid($"deny:path:{safeTargetSid}:{app.ExecutablePath.ToLowerInvariant()}"),
                $"FamilyGuard Deny Path: {app.Name}",
                $"Blocks {app.ExecutableName} for monitored account ({mode}).",
                safeTargetSid,
                "Deny",
                app.ExecutablePath));

            // Optional hash-based Deny rule stops bypass by copying/renaming the game EXE
            if (hashProvider is not null)
            {
                var (authHash, fileLen) = hashProvider(app.ExecutablePath);
                if (!string.IsNullOrWhiteSpace(authHash) && fileLen > 0)
                {
                    ruleElements.Add(new XElement("FileHashRule",
                        new XAttribute("Id", DeterministicGuid($"deny:hash:{safeTargetSid}:{authHash.ToLowerInvariant()}")),
                        new XAttribute("Name", $"FamilyGuard Deny Hash: {app.Name}"),
                        new XAttribute("Description", $"Blocks copied/renamed {app.ExecutableName} by Authenticode hash."),
                        new XAttribute("UserOrGroupSid", safeTargetSid),
                        new XAttribute("Action", "Deny"),
                        new XElement("Conditions",
                            new XElement("FileHashCondition",
                                new XElement("FileHash",
                                    new XAttribute("Type", "SHA256"),
                                    new XAttribute("Data", authHash),
                                    new XAttribute("SourceFileName", app.ExecutableName),
                                    new XAttribute("SourceFileLength", fileLen.ToString()))))));
                }
            }
        }

        var doc = new XDocument(
            new XElement("AppLockerPolicy",
                new XAttribute("Version", "1"),
                new XElement("RuleCollection",
                    new XAttribute("Type", "Exe"),
                    new XAttribute("EnforcementMode", xmlMode),
                    ruleElements)));

        return doc.ToString(SaveOptions.None);
    }

    public static (EnforcementMode Mode, HashSet<string> DenyPaths) ParseEffectiveAppLockerExeCollection(string? xml)
    {
        var denyPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (string.IsNullOrWhiteSpace(xml))
        {
            return (EnforcementMode.Disabled, denyPaths);
        }

        try
        {
            var doc = XDocument.Parse(xml);
            var exeCollection = doc.Root?
                .Elements("RuleCollection")
                .FirstOrDefault(e => string.Equals(e.Attribute("Type")?.Value, "Exe", StringComparison.OrdinalIgnoreCase));

            if (exeCollection is null)
            {
                return (EnforcementMode.Disabled, denyPaths);
            }

            var modeAttr = exeCollection.Attribute("EnforcementMode")?.Value ?? "NotConfigured";
            var mode = modeAttr.Equals("Enabled", StringComparison.OrdinalIgnoreCase)
                ? EnforcementMode.Enforced
                : modeAttr.Equals("AuditOnly", StringComparison.OrdinalIgnoreCase)
                    ? EnforcementMode.AuditOnly
                    : EnforcementMode.Disabled;

            foreach (var rule in exeCollection.Elements("FilePathRule"))
            {
                if (!string.Equals(rule.Attribute("Action")?.Value, "Deny", StringComparison.OrdinalIgnoreCase))
                    continue;
                foreach (var cond in rule.Descendants("FilePathCondition"))
                {
                    var path = cond.Attribute("Path")?.Value;
                    if (!string.IsNullOrWhiteSpace(path))
                    {
                        denyPaths.Add(NormalizePathForComparison(path));
                    }
                }
            }

            return (mode, denyPaths);
        }
        catch
        {
            return (EnforcementMode.Disabled, denyPaths);
        }
    }

    private void CaptureBaselineBackupOnce()
    {
        if (!string.IsNullOrWhiteSpace(_repo.GetAppLockerBaseline()))
        {
            return;
        }

        var existingXml = _adapter.GetLocalAppLockerPolicyXml();
        var baseline = string.IsNullOrWhiteSpace(existingXml) ? EmptyAppLockerPolicyXml : existingXml;

        if (_repo.SaveAppLockerBaselineIfAbsent(baseline))
        {
            try
            {
                var dir = Path.GetDirectoryName(_baselineBackupFilePath);
                if (!string.IsNullOrWhiteSpace(dir)) Directory.CreateDirectory(dir);
                if (!File.Exists(_baselineBackupFilePath))
                {
                    File.WriteAllText(_baselineBackupFilePath, baseline, Encoding.UTF8);
                }
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Saved AppLocker baseline to SQLite, but file backup write failed.");
            }
        }
    }

    private (bool Success, string Detail) RestoreBaselineOrClearInternal(string actor, string action)
    {
        var baseline = _repo.GetAppLockerBaseline();
        var (ok, detail) = !string.IsNullOrWhiteSpace(baseline)
            ? _adapter.ApplyLocalAppLockerPolicyXml(baseline)
            : _adapter.ClearLocalAppLockerPolicy();

        _repo.RecordEnforcementHistory(new EnforcementHistoryEntry(
            Id: Guid.NewGuid().ToString("N")[..12],
            AppliedAt: DateTimeOffset.UtcNow,
            Actor: actor,
            Action: action,
            Mode: EnforcementMode.Disabled,
            PolicyHash: string.Empty,
            Succeeded: ok,
            Detail: ok
                ? (string.IsNullOrWhiteSpace(baseline)
                    ? "Local AppLocker policy cleared to default empty state."
                    : "Pre-FamilyGuard local AppLocker baseline XML restored.")
                : detail));

        return (ok, detail);
    }

    private void ReconcileOptionalNtfsLayer(
        PolicyConfig policy,
        IReadOnlyList<AppRule> apps,
        IReadOnlyList<AppRule> blockedApps,
        EnforcementMode effectiveMode)
    {
        if (string.IsNullOrWhiteSpace(policy.MonitoredChildUsername)) return;

        var blockedIds = blockedApps.Select(b => b.Id).ToHashSet(StringComparer.Ordinal);
        var applyNtfs = policy.EnableNtfsSecondaryLayer && effectiveMode == EnforcementMode.Enforced;

        foreach (var app in apps)
        {
            try
            {
                if (applyNtfs && blockedIds.Contains(app.Id))
                {
                    _adapter.SetNtfsExecuteDeny(app.ExecutablePath, policy.MonitoredChildUsername);
                }
                else
                {
                    _adapter.RemoveNtfsExecuteDeny(app.ExecutablePath, policy.MonitoredChildUsername);
                }
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Optional NTFS ACL reconciliation error for {App}", app.ExecutablePath);
            }
        }
    }

    private void ReconcileExperimentalIfeoLayer(
        PolicyConfig policy,
        IReadOnlyList<AppRule> apps,
        IReadOnlyList<AppRule> blockedApps,
        EnforcementMode effectiveMode)
    {
        var blockedIds = blockedApps.Select(b => b.Id).ToHashSet(StringComparer.Ordinal);
        var applyIfeo = policy.EnableExperimentalIfeo && effectiveMode == EnforcementMode.Enforced;

        foreach (var app in apps)
        {
            try
            {
                if (applyIfeo && blockedIds.Contains(app.Id))
                {
                    _adapter.SetExperimentalIfeoDebugger(app.ExecutableName, _experimentalBlockerExePath);
                }
                else
                {
                    // Always clean up any stale experimental IFEO entry when experimental flag is off
                    _adapter.RemoveExperimentalIfeoDebugger(app.ExecutableName);
                }
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Experimental IFEO cleanup/reconcile error for {Exe}", app.ExecutableName);
            }
        }
    }

    private static XElement CreatePathRule(string id, string name, string description, string sid, string action, string path) =>
        new("FilePathRule",
            new XAttribute("Id", id),
            new XAttribute("Name", name),
            new XAttribute("Description", description),
            new XAttribute("UserOrGroupSid", sid),
            new XAttribute("Action", action),
            new XElement("Conditions",
                new XElement("FilePathCondition", new XAttribute("Path", path))));

    private static string DeterministicGuid(string seed)
    {
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes($"FamilyGuard.AppLocker.v21:{seed}"));
        Span<byte> guidBytes = stackalloc byte[16];
        hash.AsSpan(0, 16).CopyTo(guidBytes);
        return new Guid(guidBytes).ToString();
    }

    private static string ComputeSha256(string content) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(content))).ToLowerInvariant();

    private static string NormalizePathForComparison(string path) =>
        path.Trim().Trim('"').Replace('/', '\\').ToLowerInvariant();
}
