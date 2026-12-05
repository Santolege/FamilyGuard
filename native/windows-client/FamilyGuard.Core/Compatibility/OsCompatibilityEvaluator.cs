using FamilyGuard.Core.Models;

namespace FamilyGuard.Core.Compatibility;

/// <summary>
/// Evaluates real Windows 10/11 edition, build number, and UBR against:
///   1. Official .NET 10 LTS OS support matrix (Windows 11 + Windows 10 Enterprise LTSC / IoT LTSC).
///   2. Official Microsoft AppLocker policy enforcement requirements (Windows 11 all editions;
///      Windows 10 version 2004 [build 19041]+ with KB 5024351 [March 2023 CU, UBR >= 2728] all editions).
/// Never claims full official support solely because TargetFramework is net10.0-windows10.0.19041.0.
/// </summary>
public static class OsCompatibilityEvaluator
{
    /// <summary>
    /// Windows 10 2004/20H2/21H2/22H2 March 2023 cumulative update (KB 5024351 / KB 5023696)
    /// corresponds to build 1904x.2728+, which removed AppLocker edition checks across all editions.
    /// </summary>
    public const int Windows10Version2004Build = 19041;
    public const int Windows10Kb5024351MinUbr = 2728;
    public const int Windows11InitialBuild = 22000;

    public static OsCompatibilityReport Evaluate(
        string productName,
        string editionId,
        int buildNumber,
        int ubr,
        bool appIdSvcRunning)
    {
        var safeProduct = string.IsNullOrWhiteSpace(productName) ? "Windows" : productName.Trim();
        var safeEdition = string.IsNullOrWhiteSpace(editionId) ? "Unknown" : editionId.Trim();

        // Windows 11 reports ProductName="Windows 10 ..." in legacy registry keys on many builds,
        // so buildNumber >= 22000 is the authoritative indicator for Windows 11.
        var isWindows11 = buildNumber >= Windows11InitialBuild;
        var displayProduct = isWindows11 && safeProduct.Contains("Windows 10", StringComparison.OrdinalIgnoreCase)
            ? safeProduct.Replace("Windows 10", "Windows 11", StringComparison.OrdinalIgnoreCase)
            : safeProduct;

        var isLtsc = safeEdition.Contains("EnterpriseS", StringComparison.OrdinalIgnoreCase)
                     || safeEdition.Contains("IoTEnterpriseS", StringComparison.OrdinalIgnoreCase)
                     || displayProduct.Contains("LTSC", StringComparison.OrdinalIgnoreCase);

        var isEnterprise = safeEdition.Contains("Enterprise", StringComparison.OrdinalIgnoreCase);
        var isEducation = safeEdition.Contains("Education", StringComparison.OrdinalIgnoreCase);

        DotNetOsSupportTier dotNetTier;
        string summary;
        string recommendation;

        if (isWindows11)
        {
            dotNetTier = DotNetOsSupportTier.OfficiallySupported;
            summary = $"Windows 11 ({safeEdition}, build {buildNumber}.{ubr}): официальная поддержка .NET 10 LTS и AppLocker (все редакции).";
            recommendation = appIdSvcRunning
                ? "Рекомендуется первичная проверка в режиме AuditOnly, затем перевод AppLocker в режим Enforced."
                : "Запустите службу Application Identity (AppIDSvc) с автозапуском: sc.exe config appidsvc start= auto && net start appidsvc.";
        }
        else if (buildNumber >= Windows10Version2004Build && isLtsc)
        {
            dotNetTier = DotNetOsSupportTier.SupportedLtscOrEnterprise;
            summary = $"Windows 10 LTSC ({safeEdition}, build {buildNumber}.{ubr}): поддерживается .NET 10 LTS в рамках канала LTSC.";
            recommendation = ubr >= Windows10Kb5024351MinUbr
                ? "Требования KB 5024351 для AppLocker выполнены. Проверьте запуск AppIDSvc и начните с режима AuditOnly."
                : $"Текущий UBR ({ubr}) ниже минимального уровня KB 5024351 ({Windows10Kb5024351MinUbr}). Установите актуальное накопительное обновление Windows 10.";
        }
        else if (buildNumber >= Windows10Version2004Build && isEnterprise)
        {
            dotNetTier = DotNetOsSupportTier.SupportedLtscOrEnterprise;
            summary = $"Windows 10 Enterprise ({safeEdition}, build {buildNumber}.{ubr}): .NET 10 LTS поддерживается в пределах жизненного цикла Windows/ESU.";
            recommendation = ubr >= Windows10Kb5024351MinUbr
                ? "AppLocker поддерживается (KB 5024351 выполнен). Для дальнейшей поддержки рекомендуется Windows 11 или Windows 10 LTSC."
                : "Установите актуальное накопительное обновление с поддержкой AppLocker и проверьте AppIDSvc.";
        }
        else if (buildNumber >= Windows10Version2004Build && isEducation)
        {
            dotNetTier = DotNetOsSupportTier.BestEffortUnsupportedWin10Consumer;
            summary = $"Windows 10 Education ({safeEdition}, build {buildNumber}.{ubr}): AppLocker может поддерживаться после необходимого обновления, но редакция отсутствует в официальной матрице .NET 10.";
            recommendation = ubr >= Windows10Kb5024351MinUbr
                ? "AppLocker доступен после KB 5024351 при работающей AppIDSvc. Для официальной поддержки .NET 10 используйте Windows 11 или Windows 10 Enterprise/LTSC."
                : "Установите накопительное обновление с поддержкой AppLocker; для официальной поддержки .NET 10 используйте Windows 11 или Windows 10 Enterprise/LTSC.";
        }
        else if (buildNumber >= Windows10Version2004Build)
        {
            // Windows 10 Home / Pro (Core / Professional): consumer mainstream support ended Oct 14, 2025;
            // .NET 10 official matrix lists Windows 11 and Windows 10 LTSC/Enterprise only.
            dotNetTier = DotNetOsSupportTier.BestEffortUnsupportedWin10Consumer;
            summary = $"Windows 10 Home/Pro ({safeEdition}, build {buildNumber}.{ubr}): вне официальной матрицы поддержки .NET 10 LTS (режим совместимости).";
            recommendation = ubr >= Windows10Kb5024351MinUbr
                ? "AppLocker доступен после KB 5024351 при запущенной службе AppIDSvc. Используйте self-contained сборку и планируйте обновление ОС до Windows 11."
                : "Установите накопительное обновление Windows 10 с KB 5024351+ (UBR >= 2728) для работы AppLocker и планируйте обновление до Windows 11.";
        }
        else
        {
            dotNetTier = DotNetOsSupportTier.UnsupportedLegacyOs;
            summary = $"Устаревшая сборка Windows ({safeEdition}, build {buildNumber}.{ubr}): не поддерживается ни .NET 10 LTS, ни универсальным AppLocker.";
            recommendation = "Требуется обновление минимум до Windows 10 2004+ с KB 5024351 (рекомендуется Windows 11).";
        }

        var kbMet = isWindows11 || (buildNumber >= Windows10Version2004Build && ubr >= Windows10Kb5024351MinUbr);
        var appLockerEditionSupported = isWindows11
                                        || (buildNumber >= Windows10Version2004Build && (kbMet || isEnterprise || isEducation));

        return new OsCompatibilityReport(
            OsProductName: displayProduct,
            EditionId: safeEdition,
            BuildNumber: buildNumber,
            UpdateBuildRevision: ubr,
            DotNetSupportTier: dotNetTier,
            AppLockerEditionSupported: appLockerEditionSupported,
            Kb5024351RequirementMet: kbMet,
            AppIdSvcRunning: appIdSvcRunning,
            Summary: summary,
            Recommendation: recommendation);
    }
}
