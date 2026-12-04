using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using System.ServiceProcess;
using System.Xml.Linq;
using FamilyGuard.Core.Models;
using FamilyGuard.Core.Policy;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;

namespace FamilyGuard.Service.Enforcement;

/// <summary>
/// Abstraction over OS enforcement primitives so unit tests can verify planning and audit logic
/// deterministically while Windows Service runs against real HKLM Registry, NTFS ACLs, and AppIDSvc.
/// </summary>
public interface IWindowsEnforcementAdapter
{
    bool SetIfeoDebugger(string executableName, string blockerExecutablePath);
    bool RemoveIfeoDebugger(string executableName, string expectedBlockerPath);
    string? GetIfeoDebugger(string executableName);
    bool SetNtfsExecuteDeny(string executablePath, string childUsername);
    bool RemoveNtfsExecuteDeny(string executablePath, string childUsername);
    bool HasNtfsExecuteDeny(string executablePath, string childUsername);
    (string OsEdition, bool AppLockerSupported) DetectOsEnforcementCapabilities();
}

[SupportedOSPlatform("windows")]
public sealed class NativeWindowsEnforcementAdapter : IWindowsEnforcementAdapter
{
    private const string IfeoBaseKey = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";

    public bool SetIfeoDebugger(string executableName, string blockerExecutablePath)
    {
        var safeExe = Path.GetFileName(executableName.Trim());
        if (string.IsNullOrEmpty(safeExe)) return false;

        using var key = Registry.LocalMachine.CreateSubKey($@"{IfeoBaseKey}\{safeExe}", writable: true);
        if (key is null) return false;
        key.SetValue("Debugger", $"\"{blockerExecutablePath}\"", RegistryValueKind.String);
        key.SetValue("FamilyGuardManaged", 1, RegistryValueKind.DWord);
        return true;
    }

    public bool RemoveIfeoDebugger(string executableName, string expectedBlockerPath)
    {
        var safeExe = Path.GetFileName(executableName.Trim());
        if (string.IsNullOrEmpty(safeExe)) return false;

        using var key = Registry.LocalMachine.OpenSubKey($@"{IfeoBaseKey}\{safeExe}", writable: true);
        if (key is null) return true;

        var managed = key.GetValue("FamilyGuardManaged");
        var current = key.GetValue("Debugger")?.ToString() ?? string.Empty;
        if (managed is int flag && flag == 1 || current.Contains("FamilyGuard.Blocker", StringComparison.OrdinalIgnoreCase))
        {
            key.DeleteValue("Debugger", throwOnMissingValue: false);
            key.DeleteValue("FamilyGuardManaged", throwOnMissingValue: false);
        }
        return true;
    }

    public string? GetIfeoDebugger(string executableName)
    {
        var safeExe = Path.GetFileName(executableName.Trim());
        if (string.IsNullOrEmpty(safeExe)) return null;
        using var key = Registry.LocalMachine.OpenSubKey($@"{IfeoBaseKey}\{safeExe}", writable: false);
        return key?.GetValue("Debugger")?.ToString();
    }

    public bool SetNtfsExecuteDeny(string executablePath, string childUsername)
    {
        if (string.IsNullOrWhiteSpace(childUsername) || !File.Exists(executablePath)) return false;

        var sid = ResolveUserSid(childUsername);
        if (sid is null) return false;

        var fileInfo = new FileInfo(executablePath);
        var acl = fileInfo.GetAccessControl();
        var denyRule = new FileSystemAccessRule(
            sid,
            FileSystemRights.ExecuteFile | FileSystemRights.ReadAndExecute,
            AccessControlType.Deny);

        acl.AddAccessRule(denyRule);
        fileInfo.SetAccessControl(acl);
        return true;
    }

    public bool RemoveNtfsExecuteDeny(string executablePath, string childUsername)
    {
        if (string.IsNullOrWhiteSpace(childUsername) || !File.Exists(executablePath)) return true;

        var sid = ResolveUserSid(childUsername);
        if (sid is null) return false;

        var fileInfo = new FileInfo(executablePath);
        var acl = fileInfo.GetAccessControl();
        var rules = acl.GetAccessRules(includeExplicit: true, includeInherited: false, typeof(SecurityIdentifier));
        foreach (FileSystemAccessRule rule in rules)
        {
            if (rule.IdentityReference.Equals(sid) && rule.AccessControlType == AccessControlType.Deny)
            {
                acl.RemoveAccessRule(rule);
            }
        }
        fileInfo.SetAccessControl(acl);
        return true;
    }

    public bool HasNtfsExecuteDeny(string executablePath, string childUsername)
    {
        if (string.IsNullOrWhiteSpace(childUsername) || !File.Exists(executablePath)) return false;
        var sid = ResolveUserSid(childUsername);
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

    public (string OsEdition, bool AppLockerSupported) DetectOsEnforcementCapabilities()
    {
        string edition = "Windows 10/11";
        try
        {
            using var cv = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
            var prodName = cv?.GetValue("ProductName")?.ToString() ?? "Windows";
            var editionId = cv?.GetValue("EditionID")?.ToString() ?? string.Empty;
            edition = string.IsNullOrEmpty(editionId) ? prodName : $"{prodName} ({editionId})";

            var appIdRunning = false;
            try
            {
                using var sc = new ServiceController("AppIDSvc");
                appIdRunning = sc.Status == ServiceControllerStatus.Running;
            }
            catch
            {
                appIdRunning = false;
            }

            // AppLocker GPO/MDM enforcement is supported on Enterprise, Education, and Pro (via CSP/MDM) when AppIDSvc runs;
            // Windows Home editions do NOT enforce AppLocker policies.
            var isHome = editionId.Contains("Core", StringComparison.OrdinalIgnoreCase)
                         || prodName.Contains("Home", StringComparison.OrdinalIgnoreCase);
            return (edition, !isHome && appIdRunning);
        }
        catch
        {
            return (edition, false);
        }
    }

    private static SecurityIdentifier? ResolveUserSid(string username)
    {
        try
        {
            var account = new NTAccount(username);
            return (SecurityIdentifier)account.Translate(typeof(SecurityIdentifier));
        }
        catch
        {
            return null;
        }
    }
}

/// <summary>
/// Reconciles SQLite policy rules with genuine Windows OS pre-execution blocking mechanisms:
///   1. HKLM Image File Execution Options (IFEO) Debugger redirect -> FamilyGuard.Blocker.exe (blocks copies & launches before entry point)
///   2. NTFS ExecuteFile Deny ACL scoped strictly to the child's standard Windows account SID (never blocking Administrators/SYSTEM)
///   3. Optional AppLocker XML policy export on Enterprise/Education/Pro editions where AppIDSvc is running.
/// Persists across Windows reboots and operates 100% offline.
/// </summary>
public sealed class WindowsAppEnforcementEngine
{
    private readonly IWindowsEnforcementAdapter _adapter;
    private readonly ILogger<WindowsAppEnforcementEngine> _logger;
    private readonly string _blockerExePath;

    public WindowsAppEnforcementEngine(
        IWindowsEnforcementAdapter adapter,
        ILogger<WindowsAppEnforcementEngine> logger,
        string blockerExePath)
    {
        _adapter = adapter;
        _logger = logger;
        _blockerExePath = blockerExePath;
    }

    public List<EnforcementAuditEntry> ReconcileAllRules(
        PolicyConfig policy,
        IReadOnlyList<AppRule> apps,
        DateTimeOffset localNow)
    {
        foreach (var app in apps)
        {
            var shouldBlock = PolicyEngine.ShouldBlockPreExecutionNow(app, policy, localNow);
            try
            {
                if (shouldBlock)
                {
                    _adapter.SetIfeoDebugger(app.ExecutableName, _blockerExePath);
                    if (!string.IsNullOrWhiteSpace(policy.MonitoredChildUsername))
                    {
                        _adapter.SetNtfsExecuteDeny(app.ExecutablePath, policy.MonitoredChildUsername);
                    }
                }
                else
                {
                    _adapter.RemoveIfeoDebugger(app.ExecutableName, _blockerExePath);
                    if (!string.IsNullOrWhiteSpace(policy.MonitoredChildUsername))
                    {
                        _adapter.RemoveNtfsExecuteDeny(app.ExecutablePath, policy.MonitoredChildUsername);
                    }
                }
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Failed to reconcile OS enforcement for {App} ({Path})", app.Name, app.ExecutablePath);
            }
        }

        return AuditEffectiveEnforcement(policy, apps, localNow);
    }

    /// <summary>
    /// Reads actual OS state (HKLM IFEO registry + NTFS file DACL) to verify that declared rules
    /// are genuinely applied on Windows rather than assuming success.
    /// </summary>
    public List<EnforcementAuditEntry> AuditEffectiveEnforcement(
        PolicyConfig policy,
        IReadOnlyList<AppRule> apps,
        DateTimeOffset localNow)
    {
        var (_, appLockerSupported) = _adapter.DetectOsEnforcementCapabilities();
        var results = new List<EnforcementAuditEntry>(apps.Count);

        foreach (var app in apps)
        {
            var expectedBlocked = PolicyEngine.ShouldBlockPreExecutionNow(app, policy, localNow);
            var debuggerVal = _adapter.GetIfeoDebugger(app.ExecutableName);
            var ifeoActive = !string.IsNullOrWhiteSpace(debuggerVal)
                             && debuggerVal.Contains("FamilyGuard.Blocker", StringComparison.OrdinalIgnoreCase);
            var ntfsDenyActive = !string.IsNullOrWhiteSpace(policy.MonitoredChildUsername)
                                 && _adapter.HasNtfsExecuteDeny(app.ExecutablePath, policy.MonitoredChildUsername);

            var effectiveBlocked = ifeoActive || ntfsDenyActive;
            var inSync = expectedBlocked == effectiveBlocked;

            var detail = expectedBlocked
                ? (inSync
                    ? $"Pre-execution blocked (IFEO={ifeoActive}, NTFS-Deny={ntfsDenyActive})"
                    : "DRIFT DETECTED: expected pre-execution block is missing in OS state")
                : (inSync
                    ? "Execution permitted by OS policy"
                    : "DRIFT DETECTED: stale OS block remains active");

            results.Add(new EnforcementAuditEntry(
                AppId: app.Id,
                ExecutableName: app.ExecutableName,
                ExecutablePath: app.ExecutablePath,
                ExpectedBlocked: expectedBlocked,
                IfeoActive: ifeoActive,
                NtfsDenyActive: ntfsDenyActive,
                AppLockerSupported: appLockerSupported,
                InSync: inSync,
                Detail: detail));
        }

        return results;
    }

    /// <summary>
    /// Generates standard Windows AppLocker XML policy for Enterprise/Education/Pro systems
    /// where administrators wish to layer AppIDSvc hash/path deny rules alongside IFEO + NTFS ACLs.
    /// </summary>
    public static string GenerateAppLockerPolicyXml(IReadOnlyList<AppRule> blockedApps, string childSidOrUsers = "S-1-5-32-545")
    {
        var rules = blockedApps.Select(app =>
            new XElement("FilePathRule",
                new XAttribute("Id", Guid.NewGuid().ToString()),
                new XAttribute("Name", $"FamilyGuard Deny: {app.Name}"),
                new XAttribute("Description", $"Blocked executable {app.ExecutableName}"),
                new XAttribute("UserOrGroupSid", childSidOrUsers),
                new XAttribute("Action", "Deny"),
                new XElement("Conditions",
                    new XElement("FilePathCondition", new XAttribute("Path", app.ExecutablePath)))));

        var doc = new XDocument(
            new XElement("AppLockerPolicy",
                new XAttribute("Version", "1"),
                new XElement("RuleCollection",
                    new XAttribute("Type", "Exe"),
                    new XAttribute("EnforcementMode", "Enabled"),
                    rules)));

        return doc.ToString();
    }
}
