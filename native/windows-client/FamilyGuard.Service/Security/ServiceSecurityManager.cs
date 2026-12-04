using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;

namespace FamilyGuard.Service.Security;

/// <summary>
/// Protects FamilyGuard configuration and binaries using documented Windows security primitives:
///   - NTFS DACL restricting C:\ProgramData\FamilyGuard strictly to SYSTEM and BUILTIN\Administrators
///     (purging any pre-existing non-privileged explicit ACEs)
///   - Authenticode digital signature verification via WinVerifyTrust (wintrust.dll)
///   - SHA-256 self-integrity check of FamilyGuard binaries against manifest.sha256.json
/// Never disables Task Manager, never interferes with antivirus, never blocks Administrator uninstallation.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class ServiceSecurityManager
{
    private static readonly Guid WintrustActionGenericVerifyV2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

    public void HardenDataDirectoryAcl(string dataDirectory)
    {
        Directory.CreateDirectory(dataDirectory);
        var dirInfo = new DirectoryInfo(dataDirectory);
        var security = dirInfo.GetAccessControl();

        // Disable inheritance from C:\ProgramData so standard child accounts cannot read/modify/delete SQLite DB or AppLocker backups
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);

        var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);

        // Purge any pre-existing non-SYSTEM, non-Administrator explicit ACEs on the folder
        var existingRules = security.GetAccessRules(includeExplicit: true, includeInherited: false, typeof(SecurityIdentifier));
        foreach (FileSystemAccessRule rule in existingRules)
        {
            if (!rule.IdentityReference.Equals(systemSid) && !rule.IdentityReference.Equals(adminsSid))
            {
                security.RemoveAccessRuleSpecific(rule);
            }
        }

        security.SetAccessRule(new FileSystemAccessRule(
            systemSid,
            FileSystemRights.FullControl,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None,
            AccessControlType.Allow));

        security.SetAccessRule(new FileSystemAccessRule(
            adminsSid,
            FileSystemRights.FullControl,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None,
            AccessControlType.Allow));

        dirInfo.SetAccessControl(security);
    }

    public (bool IntegrityOk, bool AuthenticodeSigned, string Detail) VerifyComponentIntegrity(string installDir)
    {
        var serviceExe = Path.Combine(installDir, "FamilyGuard.Service.exe");
        var coreDll = Path.Combine(installDir, "FamilyGuard.Core.dll");
        var manifestPath = Path.Combine(installDir, "manifest.sha256.json");

        var authenticodeOk = File.Exists(serviceExe) && VerifyAuthenticodeSignature(serviceExe);

        if (!File.Exists(manifestPath))
        {
            // Explicitly distinguish unprovisioned dev runs from verified production integrity
            return (false, authenticodeOk, "manifest.sha256.json отсутствует (режим разработки; для продакшена выполните install-service.ps1).");
        }

        try
        {
            var expected = JsonSerializer.Deserialize<Dictionary<string, string>>(File.ReadAllText(manifestPath))
                           ?? new Dictionary<string, string>();
            if (expected.Count == 0)
            {
                return (false, authenticodeOk, "manifest.sha256.json пуст.");
            }

            foreach (var (fileName, expectedHash) in expected)
            {
                var safeFileName = Path.GetFileName(fileName);
                var fullPath = Path.Combine(installDir, safeFileName);
                if (!File.Exists(fullPath))
                {
                    return (false, authenticodeOk, $"Отсутствует файл из манифеста: {safeFileName}");
                }
                using var fs = File.OpenRead(fullPath);
                var actualHash = Convert.ToHexString(SHA256.HashData(fs)).ToLowerInvariant();
                if (!actualHash.Equals(expectedHash.Trim(), StringComparison.OrdinalIgnoreCase))
                {
                    return (false, authenticodeOk, $"Несовпадение SHA-256 для {safeFileName}");
                }
            }

            if (!File.Exists(coreDll))
            {
                return (false, authenticodeOk, "Отсутствует FamilyGuard.Core.dll.");
            }

            return (true, authenticodeOk, "Все SHA-256 хеши соответствуют manifest.sha256.json.");
        }
        catch (Exception ex)
        {
            return (false, authenticodeOk, $"Ошибка проверки целостности: {ex.Message}");
        }
    }

    public static bool VerifyAuthenticodeSignature(string filePath)
    {
        if (!File.Exists(filePath)) return false;

        IntPtr filePathPtr = IntPtr.Zero;
        IntPtr fileInfoPtr = IntPtr.Zero;
        try
        {
            filePathPtr = Marshal.StringToCoTaskMemUni(filePath);
            var fileInfo = new WINTRUST_FILE_INFO
            {
                cbStruct = (uint)Marshal.SizeOf<WINTRUST_FILE_INFO>(),
                pcwszFilePath = filePathPtr,
                hFile = IntPtr.Zero,
                pgKnownSubject = IntPtr.Zero
            };

            fileInfoPtr = Marshal.AllocCoTaskMem(Marshal.SizeOf<WINTRUST_FILE_INFO>());
            Marshal.StructureToPtr(fileInfo, fileInfoPtr, false);

            var trustData = new WINTRUST_DATA
            {
                cbStruct = (uint)Marshal.SizeOf<WINTRUST_DATA>(),
                dwUIChoice = 2,             // WTD_UI_NONE
                fdwRevocationChecks = 0,    // WTD_REVOKE_NONE (offline-compatible verification)
                dwUnionChoice = 1,          // WTD_CHOICE_FILE
                pFile = fileInfoPtr,
                dwStateAction = 1,          // WTD_STATEACTION_VERIFY
                dwProvFlags = 0x00000010    // WTD_REVOCATION_CHECK_NONE
            };

            try
            {
                var actionGuid = WintrustActionGenericVerifyV2;
                var status = WinVerifyTrust(IntPtr.Zero, ref actionGuid, ref trustData);
                return status == 0;
            }
            finally
            {
                trustData.dwStateAction = 2; // WTD_STATEACTION_CLOSE
                var closeGuid = WintrustActionGenericVerifyV2;
                WinVerifyTrust(IntPtr.Zero, ref closeGuid, ref trustData);
            }
        }
        catch
        {
            return false;
        }
        finally
        {
            if (filePathPtr != IntPtr.Zero) Marshal.FreeCoTaskMem(filePathPtr);
            if (fileInfoPtr != IntPtr.Zero) Marshal.FreeCoTaskMem(fileInfoPtr);
        }
    }

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = false, CharSet = CharSet.Unicode)]
    private static extern int WinVerifyTrust(IntPtr hwnd, ref Guid pgActionID, ref WINTRUST_DATA pWVTData);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WINTRUST_FILE_INFO
    {
        public uint cbStruct;
        public IntPtr pcwszFilePath;
        public IntPtr hFile;
        public IntPtr pgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WINTRUST_DATA
    {
        public uint cbStruct;
        public IntPtr pPolicyCallbackData;
        public IntPtr pSIPClientData;
        public uint dwUIChoice;
        public uint fdwRevocationChecks;
        public uint dwUnionChoice;
        public IntPtr pFile;
        public uint dwStateAction;
        public IntPtr hWVTStateData;
        public IntPtr pwszURLReference;
        public uint dwProvFlags;
        public uint dwUIContext;
        public IntPtr pSignatureSettings;
    }
}
