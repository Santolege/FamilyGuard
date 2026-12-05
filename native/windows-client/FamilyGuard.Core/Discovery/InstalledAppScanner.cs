using System.Diagnostics;
using System.Security.Cryptography;
using FamilyGuard.Core.Models;

namespace FamilyGuard.Core.Discovery;

/// <summary>
/// Discovers installed games and desktop executables on Windows 10/11
/// from well-known game library directories (Steam, Epic Games, XboxGames, Riot, Program Files)
/// and extracts FileVersionInfo metadata + SHA-256 hash.
/// </summary>
public sealed class InstalledAppScanner
{
    private static readonly string[] IgnoredHelperPrefixes =
    [
        "unins", "setup", "install", "vcredist", "dxsetup", "crashhandler",
        "ue4prereq", "unitycrashhandler", "easyanticheat_eos_setup"
    ];

    public static IReadOnlyList<string> GetDefaultWindowsGameRoots()
    {
        var roots = new List<string> { Path.Combine(AppContext.BaseDirectory, "TestApps") };
        var pf86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
        var pf64 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);

        if (!string.IsNullOrEmpty(pf86))
        {
            roots.Add(Path.Combine(pf86, "Steam", "steamapps", "common"));
        }
        if (!string.IsNullOrEmpty(pf64))
        {
            roots.Add(Path.Combine(pf64, "Epic Games"));
        }
        if (!string.IsNullOrEmpty(localAppData))
        {
            roots.Add(Path.Combine(localAppData, "Roblox", "Versions"));
        }
        roots.Add(@"C:\XboxGames");
        roots.Add(@"C:\Riot Games");
        return roots;
    }

    public List<AppRule> ScanDirectories(IEnumerable<string> rootDirectories, int maxDepth = 3)
    {
        var discovered = new Dictionary<string, AppRule>(StringComparer.OrdinalIgnoreCase);

        foreach (var root in rootDirectories)
        {
            if (string.IsNullOrWhiteSpace(root) || !Directory.Exists(root)) continue;
            ScanRecursive(root, 0, maxDepth, discovered);
        }

        return discovered.Values.OrderBy(a => a.Name, StringComparer.OrdinalIgnoreCase).ToList();
    }

    private static void ScanRecursive(
        string currentDir,
        int depth,
        int maxDepth,
        Dictionary<string, AppRule> discovered)
    {
        if (depth > maxDepth) return;

        try
        {
            foreach (var exePath in Directory.EnumerateFiles(currentDir, "*.exe"))
            {
                var fileName = Path.GetFileName(exePath);
                if (IsIgnoredHelper(fileName)) continue;

                var rule = InspectExecutable(exePath);
                if (rule is not null && !discovered.ContainsKey(rule.ExecutablePath))
                {
                    discovered[rule.ExecutablePath] = rule;
                }
            }

            if (depth == maxDepth) return;

            foreach (var subDir in Directory.EnumerateDirectories(currentDir))
            {
                ScanRecursive(subDir, depth + 1, maxDepth, discovered);
            }
        }
        catch (UnauthorizedAccessException)
        {
            // Skip protected folders gracefully
        }
        catch (IOException)
        {
            // Skip unreadable junctions/reparse points
        }
    }

    public static AppRule? InspectExecutable(string executablePath, AppRuleMode defaultMode = AppRuleMode.Schedule)
    {
        if (!File.Exists(executablePath)) return null;

        var fileName = Path.GetFileName(executablePath);
        string displayName = Path.GetFileNameWithoutExtension(executablePath);
        string publisher = "Unknown Publisher";

        try
        {
            var info = FileVersionInfo.GetVersionInfo(executablePath);
            if (!string.IsNullOrWhiteSpace(info.ProductName))
            {
                displayName = info.ProductName.Trim();
            }
            else if (!string.IsNullOrWhiteSpace(info.FileDescription))
            {
                displayName = info.FileDescription.Trim();
            }
            if (!string.IsNullOrWhiteSpace(info.CompanyName))
            {
                publisher = info.CompanyName.Trim();
            }
        }
        catch
        {
            // Fallback to filename metadata
        }

        var sha256 = ComputeFileSha256(executablePath);

        return new AppRule
        {
            Id = $"app-{sha256[..12]}",
            Name = displayName,
            ExecutableName = fileName,
            ExecutablePath = Path.GetFullPath(executablePath),
            Publisher = publisher,
            Sha256Hash = sha256,
            Category = "game",
            RuleMode = defaultMode,
            DetectedAt = DateTimeOffset.UtcNow
        };
    }

    public static string ComputeFileSha256(string filePath)
    {
        using var stream = File.OpenRead(filePath);
        var hash = SHA256.HashData(stream);
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    private static bool IsIgnoredHelper(string fileName)
    {
        var lower = fileName.ToLowerInvariant();
        return IgnoredHelperPrefixes.Any(prefix => lower.StartsWith(prefix, StringComparison.Ordinal));
    }
}
