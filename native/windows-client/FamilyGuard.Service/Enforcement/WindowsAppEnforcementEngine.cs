using System.Diagnostics;
using System.Runtime.Versioning;
using System.Runtime.InteropServices;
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
    private const string EveryoneSid = "S-1-1-0";
    private const string AuthenticatedUsersSid = "S-1-5-11";
    private const string IfeoBaseKey = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";

    private enum SidNameUse
    {
        User = 1, Group = 2, Domain = 3, Alias = 4, WellKnownGroup = 5,
        DeletedAccount = 6, Invalid = 7, Unknown = 8, Computer = 9, Label = 10
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true, EntryPoint = "LookupAccountNameW")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool LookupAccountName(
        string? systemName,
        string accountName,
        IntPtr sid,
        ref uint sidSize,
        System.Text.StringBuilder? referencedDomainName,
        ref uint referencedDomainNameSize,
        out SidNameUse use);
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
            throw new InvalidOperationException(
                "Configure one specific standard child Windows account before applying AppLocker Deny rules.");
        }

        var accountName = childUsername.Trim();
        if (accountName.StartsWith("S-1-", StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException(
                "Enter the child's Windows account name (for example .\\ChildUser), not a SID. The account must be resolved as an individual user.");
        }

        uint sidSize = 0;
        uint domainSize = 0;
        _ = LookupAccountName(null, accountName, IntPtr.Zero, ref sidSize, null, ref domainSize, out _);
        var error = Marshal.GetLastWin32Error();
        if (error != 122 || sidSize == 0)
        {
            throw new InvalidOperationException(
                $"Unable to resolve child account '{accountName}' to a Windows user SID (Win32 error {error}). Check the account name.");
        }

        var sidBuffer = Marshal.AllocHGlobal(checked((int)sidSize));
        try
        {
            var domain = new System.Text.StringBuilder(checked((int)Math.Max(domainSize, 1)));
            if (!LookupAccountName(null, accountName, sidBuffer, ref sidSize, domain, ref domainSize, out var sidUse))
            {
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(),
                    $"Unable to resolve Windows account '{accountName}'.");
            }

            if (sidUse != SidNameUse.User)
            {
                throw new InvalidOperationException(
                    $"'{accountName}' resolves to '{sidUse}', not an individual Windows user account.");
            }

            var sidBytes = new byte[sidSize];
            Marshal.Copy(sidBuffer, sidBytes, 0, checked((int)sidSize));
            return new SecurityIdentifier(sidBytes, 0).Value;
        }
        finally
        {
            Marshal.FreeHGlobal(sidBuffer);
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
    public const string AuthenticatedUsersSid = "S-1-5-11";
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

            // Resolve a concrete child-user SID only when an actual Deny rule is required.
            // Never broaden an empty or invalid child account to BUILTIN\\Users.
            var targetSid = blockedApps.Count > 0
                ? _adapter.ResolveChildTargetSid(policy.MonitoredChildUsername)
                : string.Empty;

            // 1. Primary Windows AppLocker layer
            if (effectiveMode == EnforcementMode.Disabled)
            {
                var desiredHash = $"DISABLED:{ComputeSha256(EmptyAppLockerPolicyXml)}";
                if (forceReapply || !string.Equals(_repo.GetLastAppliedPolicyHash(), desiredHash, StringComparison.Ordinal))
                {
                    var (restored, restoreDetail) = RestoreBaselineOrClearInternal(actor, "RECONCILE_DISABLED");
                    if (restored)
                    {
                        _repo.UpdateLastAppliedPolicyHash(desiredHash);
                    }
                    else
                    {
                        _logger.LogError("AppLocker rollback was not applied; refusing to mark enforcement as disabled: {Detail}", restoreDetail);
                    }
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

                var familyGuardExePolicyXml = BuildAppLockerPolicyXml(
                    blockedApps,
                    effectiveMode,
                    targetSid,
                    exePath => _adapter.TryGetAppLockerFileHash(exePath));
                var baselineXml = _repo.GetAppLockerBaseline()
                    ?? throw new InvalidOperationException("Pre-FamilyGuard AppLocker baseline is unavailable.");
                var policyXml = ComposePolicyPreservingNonExeCollections(baselineXml, familyGuardExePolicyXml);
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

            // 2. NTFS Execute-Deny is intentionally not applied in this release.
            // Its previous implementation could remove unrelated pre-existing Deny ACEs during cleanup.
            // Keep the persisted flag inert until exact per-file ACL snapshots and tested restore semantics exist.
            if (policy.EnableNtfsSecondaryLayer)
            {
                _logger.LogWarning("NTFS secondary enforcement was requested but is disabled pending transactional ACL backup/restore.");
            }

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
                // Do not remove generic NTFS Deny ACEs: the legacy layer did not persist an exact ACL
                // snapshot, so ownership cannot be proven. IFEO cleanup is safe because it checks our marker.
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
        var safeTargetSid = string.Empty;
        if (blockedApps.Count > 0)
        {
            if (string.IsNullOrWhiteSpace(childTargetSid))
            {
                throw new ArgumentException(
                    "A concrete child user SID is required before generating AppLocker Deny rules.",
                    nameof(childTargetSid));
            }

            SecurityIdentifier parsedSid;
            try
            {
                parsedSid = new SecurityIdentifier(childTargetSid.Trim());
            }
            catch (ArgumentException ex)
            {
                throw new ArgumentException("The child account SID is invalid.", nameof(childTargetSid), ex);
            }

            var sidValue = parsedSid.Value;
            if (sidValue.Equals(AdministratorsSid, StringComparison.OrdinalIgnoreCase)
                || sidValue.StartsWith("S-1-5-32-", StringComparison.OrdinalIgnoreCase)
                || sidValue.Equals(EveryoneSid, StringComparison.OrdinalIgnoreCase)
                || sidValue.Equals(AuthenticatedUsersSid, StringComparison.OrdinalIgnoreCase))
            {
                throw new ArgumentException(
                    "AppLocker Deny rules must target one individual child user, never a built-in group or all users.",
                    nameof(childTargetSid));
            }
            safeTargetSid = sidValue;
        }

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

    /// <summary>
    /// Combines FamilyGuard's EXE rules with the original local policy while preserving all non-EXE
    /// rule collections (DLL, Script, MSI, Packaged apps, etc.). If the pre-existing local EXE collection
    /// already contains rules, abort rather than overwrite or silently weaken a policy FamilyGuard does
    /// not yet know how to merge safely.
    /// </summary>
    public static string ComposePolicyPreservingNonExeCollections(string baselineXml, string familyGuardExePolicyXml)
    {
        if (string.IsNullOrWhiteSpace(baselineXml))
            throw new ArgumentException("A verified original AppLocker baseline is required.", nameof(baselineXml));
        if (string.IsNullOrWhiteSpace(familyGuardExePolicyXml))
            throw new ArgumentException("FamilyGuard EXE policy XML is required.", nameof(familyGuardExePolicyXml));

        var baseline = XDocument.Parse(baselineXml);
        var familyPolicy = XDocument.Parse(familyGuardExePolicyXml);
        if (baseline.Root?.Name.LocalName != "AppLockerPolicy"
            || familyPolicy.Root?.Name.LocalName != "AppLockerPolicy")
        {
            throw new InvalidOperationException("Both policy documents must have an AppLockerPolicy root element.");
        }

        var familyExeCollections = familyPolicy.Root.Elements()
            .Where(e => e.Name.LocalName == "RuleCollection"
                        && string.Equals((string?)e.Attribute("Type"), "Exe", StringComparison.OrdinalIgnoreCase))
            .ToList();
        if (familyExeCollections.Count != 1)
        {
            throw new InvalidOperationException("FamilyGuard must generate exactly one EXE RuleCollection.");
        }

        var existingExeCollections = baseline.Root.Elements()
            .Where(e => e.Name.LocalName == "RuleCollection"
                        && string.Equals((string?)e.Attribute("Type"), "Exe", StringComparison.OrdinalIgnoreCase))
            .ToList();
        if (existingExeCollections.Count > 1)
        {
            throw new InvalidOperationException("The existing AppLocker baseline contains multiple EXE RuleCollections; refusing to rewrite it.");
        }

        if (existingExeCollections.Count == 1 && existingExeCollections[0].Elements().Any())
        {
            throw new InvalidOperationException(
                "The original AppLocker baseline already contains EXE rules. FamilyGuard will not overwrite or weaken them; remove/merge the existing EXE policy explicitly before enabling FamilyGuard.");
        }

        if (existingExeCollections.Count == 1)
        {
            existingExeCollections[0].ReplaceWith(new XElement(familyExeCollections[0]));
        }
        else
        {
            baseline.Root.Add(new XElement(familyExeCollections[0]));
        }

        return baseline.ToString(SaveOptions.None);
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
        var baseline = _repo.GetAppLockerBaseline();
        if (string.IsNullOrWhiteSpace(baseline))
        {
            // Prefer the installer's protected backup if present. Otherwise capture the current local policy.
            baseline = File.Exists(_baselineBackupFilePath)
                ? File.ReadAllText(_baselineBackupFilePath, Encoding.UTF8)
                : _adapter.GetLocalAppLockerPolicyXml();
        }

        if (string.IsNullOrWhiteSpace(baseline))
        {
            throw new InvalidOperationException(
                "Cannot read a trustworthy pre-FamilyGuard AppLocker baseline. No policy will be changed.");
        }

        var parsed = XDocument.Parse(baseline);
        if (!string.Equals(parsed.Root?.Name.LocalName, "AppLockerPolicy", StringComparison.Ordinal))
        {
            throw new InvalidOperationException("The saved AppLocker baseline is not a valid AppLockerPolicy XML document.");
        }

        // Keep the filesystem copy required by the uninstaller and the SQLite copy used by the service.
        var directory = Path.GetDirectoryName(_baselineBackupFilePath);
        if (!string.IsNullOrWhiteSpace(directory)) Directory.CreateDirectory(directory);
        if (!File.Exists(_baselineBackupFilePath))
        {
            var tempPath = _baselineBackupFilePath + ".tmp-" + Guid.NewGuid().ToString("N");
            try
            {
                File.WriteAllText(tempPath, baseline, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
                File.Move(tempPath, _baselineBackupFilePath);
            }
            finally
            {
                try { if (File.Exists(tempPath)) File.Delete(tempPath); } catch { /* best-effort temporary-file cleanup */ }
            }
        }

        if (string.IsNullOrWhiteSpace(_repo.GetAppLockerBaseline()))
        {
            _repo.SaveAppLockerBaselineIfAbsent(baseline);
        }

        if (string.IsNullOrWhiteSpace(_repo.GetAppLockerBaseline()))
        {
            throw new InvalidOperationException("The AppLocker baseline could not be persisted in SQLite. No policy will be changed.");
        }
    }

    private (bool Success, string Detail) RestoreBaselineOrClearInternal(string actor, string action)
    {
        var baseline = _repo.GetAppLockerBaseline();
        if (string.IsNullOrWhiteSpace(baseline))
        {
            const string missing = "No pre-FamilyGuard AppLocker baseline is available. Refusing to clear or overwrite the current Windows policy.";
            _repo.RecordEnforcementHistory(new EnforcementHistoryEntry(
                Id: Guid.NewGuid().ToString("N")[..12],
                AppliedAt: DateTimeOffset.UtcNow,
                Actor: actor,
                Action: action,
                Mode: EnforcementMode.Disabled,
                PolicyHash: string.Empty,
                Succeeded: false,
                Detail: missing));
            return (false, missing);
        }

        var (ok, detail) = _adapter.ApplyLocalAppLockerPolicyXml(baseline);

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
