using FamilyGuard.Core.Models;

namespace FamilyGuard.Core.Policy;

public static class PolicyEngine
{
    public static List<DaySchedule> CreateDefaultWeeklySchedule()
    {
        // Mon–Fri: forbidden 22:00..15:00 -> allowed 15:00..22:00
        // Sat–Sun: allowed 10:00..21:00
        var weekday = new List<TimeWindow> { new(15 * 60, 22 * 60) };
        var weekend = new List<TimeWindow> { new(10 * 60, 21 * 60) };

        return
        [
            new DaySchedule(0, weekend),
            new DaySchedule(1, weekday),
            new DaySchedule(2, weekday),
            new DaySchedule(3, weekday),
            new DaySchedule(4, weekday),
            new DaySchedule(5, weekday),
            new DaySchedule(6, weekend),
        ];
    }

    public static bool IsTimeInsideSchedule(DateTimeOffset localNow, IReadOnlyList<DaySchedule> schedule)
    {
        var day = (int)localNow.DayOfWeek;
        var minuteOfDay = localNow.Hour * 60 + localNow.Minute;
        var entry = schedule.FirstOrDefault(s => s.DayOfWeek == day);
        if (entry is null || entry.AllowedWindows.Count == 0)
        {
            return false;
        }
        return entry.AllowedWindows.Any(w => minuteOfDay >= w.StartMin && minuteOfDay < w.EndMin);
    }

    public static string FormatWindowSummary(DateTimeOffset localNow, IReadOnlyList<DaySchedule> schedule)
    {
        var day = (int)localNow.DayOfWeek;
        var entry = schedule.FirstOrDefault(s => s.DayOfWeek == day);
        if (entry is null || entry.AllowedWindows.Count == 0)
        {
            return "00:00–00:00";
        }
        return string.Join(", ", entry.AllowedWindows.Select(w => $"{FormatMin(w.StartMin)}–{FormatMin(w.EndMin)}"));
    }

    public static string FormatMin(int totalMinutes)
    {
        var clamped = Math.Clamp(totalMinutes, 0, 1440);
        return $"{clamped / 60:D2}:{clamped % 60:D2}";
    }

    /// <summary>
    /// Determines whether an application must be actively blocked at the OS pre-execution layer
    /// (IFEO + NTFS Execute Deny ACL) at the current moment.
    /// </summary>
    public static bool ShouldBlockPreExecutionNow(AppRule app, PolicyConfig policy, DateTimeOffset localNow)
    {
        if (!policy.RestrictionsEnabled) return false;
        if (app.TempAllowUntil.HasValue && localNow < app.TempAllowUntil.Value) return false;

        return app.RuleMode switch
        {
            AppRuleMode.Blacklist => true,
            AppRuleMode.Whitelist => false,
            AppRuleMode.AutomationMonitored => !IsTimeInsideSchedule(localNow, policy.WeeklySchedule),
            AppRuleMode.Schedule =>
                !IsTimeInsideSchedule(localNow, app.CustomSchedule ?? policy.WeeklySchedule)
                || (app.DailyLimitMinutes.HasValue && app.UsedMinutesToday >= app.DailyLimitMinutes.Value)
                || policy.UsedGamingMinutesToday >= policy.DailyGamingQuotaMinutes,
            _ => false
        };
    }

    public static ProcessEvaluationResult EvaluateProcessLaunch(
        string executableName,
        string executablePath,
        DateTimeOffset localNow,
        PolicyConfig policy,
        IReadOnlyList<AppRule> rules,
        IReadOnlyList<GuardEvent> recentEvents)
    {
        var normExe = Path.GetFileName(executableName.Trim());
        var normPath = executablePath.Trim();

        var matched = rules.FirstOrDefault(r =>
            r.ExecutableName.Equals(normExe, StringComparison.OrdinalIgnoreCase)
            || (!string.IsNullOrEmpty(normPath)
                && r.ExecutablePath.Equals(normPath, StringComparison.OrdinalIgnoreCase)));

        if (!policy.RestrictionsEnabled)
        {
            return new ProcessEvaluationResult(
                Allowed: true,
                DisplayName: matched?.Name ?? normExe,
                ReasonCode: "RESTRICTIONS_PAUSED",
                ReasonDetail: "Restrictions are disabled by parent.",
                Severity: "info",
                ShouldEnforcePreExecution: false);
        }

        if (matched is null)
        {
            // System and non-managed executables are permitted unless explicitly managed,
            // preventing accidental lockout of Windows shell, Task Manager, or recovery tools.
            return new ProcessEvaluationResult(
                Allowed: true,
                DisplayName: normExe,
                ReasonCode: "UNMANAGED_PROCESS",
                ReasonDetail: $"Process \"{normExe}\" is not in the managed games/apps policy list.",
                Severity: "info",
                ShouldEnforcePreExecution: false);
        }

        if (matched.RuleMode == AppRuleMode.AutomationMonitored)
        {
            var inside = IsTimeInsideSchedule(localNow, policy.WeeklySchedule);
            if (!inside)
            {
                return new ProcessEvaluationResult(
                    Allowed: false,
                    DisplayName: matched.Name,
                    ReasonCode: "AUTOMATION_RESTRICTED_HOURS",
                    ReasonDetail: $"Controlled automation tool \"{matched.Name}\" launched outside permitted hours.",
                    Severity: "critical",
                    ShouldEnforcePreExecution: true,
                    SuspiciousFollowUpCode: "BYPASS_SUSPECTED_MACRO",
                    SuspiciousFollowUpDetail: $"Automation process ({matched.ExecutableName}) detected during restricted window.");
            }
            return new ProcessEvaluationResult(
                Allowed: true,
                DisplayName: matched.Name,
                ReasonCode: "AUTOMATION_LOGGED_ALLOWED_HOURS",
                ReasonDetail: $"Automation tool \"{matched.Name}\" allowed within permitted hours and logged.",
                Severity: "warning",
                ShouldEnforcePreExecution: false);
        }

        if (matched.TempAllowUntil.HasValue && localNow < matched.TempAllowUntil.Value)
        {
            return new ProcessEvaluationResult(
                Allowed: true,
                DisplayName: matched.Name,
                ReasonCode: "TEMP_PARENT_GRANT",
                ReasonDetail: $"Temporarily allowed by parent until {matched.TempAllowUntil.Value:HH:mm}.",
                Severity: "info",
                ShouldEnforcePreExecution: false);
        }

        if (matched.RuleMode == AppRuleMode.Blacklist)
        {
            var repeated = DetectRepeatedBlockedAttempts(matched.Name, localNow, policy, recentEvents);
            return new ProcessEvaluationResult(
                Allowed: false,
                DisplayName: matched.Name,
                ReasonCode: "APP_BLACKLISTED",
                ReasonDetail: $"\"{matched.Name}\" is blocked by parent blacklist.",
                Severity: "warning",
                ShouldEnforcePreExecution: true,
                SuspiciousFollowUpCode: repeated?.Code,
                SuspiciousFollowUpDetail: repeated?.Detail);
        }

        if (matched.RuleMode == AppRuleMode.Whitelist)
        {
            return new ProcessEvaluationResult(
                Allowed: true,
                DisplayName: matched.Name,
                ReasonCode: "APP_WHITELISTED",
                ReasonDetail: $"\"{matched.Name}\" is explicitly allowed in parent whitelist.",
                Severity: "info",
                ShouldEnforcePreExecution: false);
        }

        var effectiveSchedule = matched.CustomSchedule ?? policy.WeeklySchedule;
        if (!IsTimeInsideSchedule(localNow, effectiveSchedule))
        {
            var repeated = DetectRepeatedBlockedAttempts(matched.Name, localNow, policy, recentEvents);
            return new ProcessEvaluationResult(
                Allowed: false,
                DisplayName: matched.Name,
                ReasonCode: "OUTSIDE_SCHEDULE",
                ReasonDetail: $"Blocked outside allowed schedule ({FormatWindowSummary(localNow, effectiveSchedule)}).",
                Severity: "warning",
                ShouldEnforcePreExecution: true,
                SuspiciousFollowUpCode: repeated?.Code,
                SuspiciousFollowUpDetail: repeated?.Detail);
        }

        if (matched.DailyLimitMinutes.HasValue && matched.UsedMinutesToday >= matched.DailyLimitMinutes.Value)
        {
            var repeated = DetectRepeatedBlockedAttempts(matched.Name, localNow, policy, recentEvents);
            return new ProcessEvaluationResult(
                Allowed: false,
                DisplayName: matched.Name,
                ReasonCode: "APP_DAILY_QUOTA_EXCEEDED",
                ReasonDetail: $"Per-game daily limit reached ({matched.UsedMinutesToday}/{matched.DailyLimitMinutes.Value} min).",
                Severity: "warning",
                ShouldEnforcePreExecution: true,
                SuspiciousFollowUpCode: repeated?.Code,
                SuspiciousFollowUpDetail: repeated?.Detail);
        }

        if (policy.UsedGamingMinutesToday >= policy.DailyGamingQuotaMinutes)
        {
            var repeated = DetectRepeatedBlockedAttempts(matched.Name, localNow, policy, recentEvents);
            return new ProcessEvaluationResult(
                Allowed: false,
                DisplayName: matched.Name,
                ReasonCode: "GLOBAL_DAILY_QUOTA_EXCEEDED",
                ReasonDetail: $"Daily gaming quota reached ({policy.UsedGamingMinutesToday}/{policy.DailyGamingQuotaMinutes} min).",
                Severity: "warning",
                ShouldEnforcePreExecution: true,
                SuspiciousFollowUpCode: repeated?.Code,
                SuspiciousFollowUpDetail: repeated?.Detail);
        }

        return new ProcessEvaluationResult(
            Allowed: true,
            DisplayName: matched.Name,
            ReasonCode: "SCHEDULE_AND_QUOTA_OK",
            ReasonDetail: $"Allowed within schedule ({FormatWindowSummary(localNow, effectiveSchedule)}).",
            Severity: "info",
            ShouldEnforcePreExecution: false);
    }

    private static (string Code, string Detail)? DetectRepeatedBlockedAttempts(
        string appName,
        DateTimeOffset now,
        PolicyConfig policy,
        IReadOnlyList<GuardEvent> recentEvents)
    {
        var window = TimeSpan.FromMinutes(policy.RepeatedAttemptWindowMinutes);
        var count = recentEvents.Count(ev =>
            ev.Category == "process"
            && ev.Decision == "blocked"
            && ev.TargetName.Equals(appName, StringComparison.OrdinalIgnoreCase)
            && now >= ev.OccurredAt
            && (now - ev.OccurredAt) <= window);

        if (count + 1 >= policy.RepeatedAttemptThreshold)
        {
            return (
                "REPEATED_BLOCKED_ATTEMPTS",
                $"{count + 1} blocked attempts to launch \"{appName}\" within {policy.RepeatedAttemptWindowMinutes} min."
            );
        }
        return null;
    }
}
