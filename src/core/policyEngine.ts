import type {
  DaySchedule,
  EvaluationOutcome,
  GameAppRule,
  GuardEvent,
  PolicyConfig,
  TimeWindow,
  WebsiteRule,
} from './types';

/**
 * Extracts only the normalized lowercase hostname (domain) from any URL or host string.
 * Privacy by design: strips scheme, credentials, port, path, query parameters, and fragments.
 */
export function extractDomainOnly(rawInput: string): string {
  const trimmed = rawInput.trim();
  if (!trimmed) return '';
  try {
    const withScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed)
      ? trimmed
      : `https://${trimmed}`;
    const parsed = new URL(withScheme);
    return parsed.hostname.toLowerCase().replace(/^www\./, '');
  } catch {
    const cleaned = trimmed
      .toLowerCase()
      .replace(/^[a-z]+:\/\//, '')
      .split(/[/?#:]/)[0]
      .replace(/^www\./, '');
    return cleaned;
  }
}

/**
 * Checks whether a target domain equals a rule domain or is its subdomain.
 * Example: 'play.roblox.com' matches 'roblox.com', while 'notroblox.com' does not.
 */
export function domainMatchesRule(targetDomain: string, ruleDomain: string): boolean {
  const normTarget = extractDomainOnly(targetDomain);
  const normRule = extractDomainOnly(ruleDomain);
  if (!normTarget || !normRule) return false;
  return normTarget === normRule || normTarget.endsWith(`.${normRule}`);
}

export function formatMinutesToHHMM(minutes: number): string {
  const clamped = Math.max(0, Math.min(1440, Math.floor(minutes)));
  const hh = Math.floor(clamped / 60)
    .toString()
    .padStart(2, '0');
  const mm = (clamped % 60).toString().padStart(2, '0');
  return `${hh}:${mm}`;
}

export function parseHHMMToMinutes(hhmm: string): number {
  const match = /^(\d{1,2}):(\d{2})$/.exec(hhmm.trim());
  if (!match) return 0;
  const h = Number(match[1]);
  const m = Number(match[2]);
  if (h === 24 && m === 0) return 1440;
  return Math.max(0, Math.min(1439, h * 60 + m));
}

/**
 * Converts a forbidden window (including overnight wrap-around such as 22:00 -> 15:00)
 * into explicit allowed windows within the 0..1440 day range.
 */
export function allowedWindowsFromForbidden(
  forbiddenStartHHMM: string,
  forbiddenEndHHMM: string
): TimeWindow[] {
  const start = parseHHMMToMinutes(forbiddenStartHHMM);
  const end = parseHHMMToMinutes(forbiddenEndHHMM);
  if (start === end) return [{ startMin: 0, endMin: 1440 }];
  if (start > end) {
    // Overnight forbidden (e.g. 22:00..15:00) -> allowed is 15:00..22:00
    return [{ startMin: end, endMin: start }];
  }
  const windows: TimeWindow[] = [];
  if (start > 0) windows.push({ startMin: 0, endMin: start });
  if (end < 1440) windows.push({ startMin: end, endMin: 1440 });
  return windows;
}

export function isTimeInsideSchedule(date: Date, schedule: DaySchedule[]): boolean {
  const day = date.getDay();
  const minuteOfDay = date.getHours() * 60 + date.getMinutes();
  const dayEntry = schedule.find((entry) => entry.dayOfWeek === day);
  if (!dayEntry || dayEntry.allowedWindows.length === 0) return false;
  return dayEntry.allowedWindows.some(
    (win) => minuteOfDay >= win.startMin && minuteOfDay < win.endMin
  );
}

export function getActiveScheduleDescription(date: Date, schedule: DaySchedule[]): string {
  const day = date.getDay();
  const dayEntry = schedule.find((entry) => entry.dayOfWeek === day);
  if (!dayEntry || dayEntry.allowedWindows.length === 0) {
    return '00:00–00:00';
  }
  return dayEntry.allowedWindows
    .map((w) => `${formatMinutesToHHMM(w.startMin)}–${formatMinutesToHHMM(w.endMin)}`)
    .join(', ');
}

/**
 * Evaluates a Windows executable launch request deterministically against:
 * 1. Global restrictions switch
 * 2. Controlled macro/automation list during forbidden hours
 * 3. Temporary parent-authorized unlock grant
 * 4. Explicit blacklist / whitelist
 * 5. Daily gaming quota (global + per-game)
 * 6. Per-game schedule override or global weekly schedule
 * 7. Repeated blocked launch anomaly detector
 */
export function evaluateProcessLaunch(params: {
  executableName: string;
  executablePath: string;
  now: Date;
  policy: PolicyConfig;
  apps: GameAppRule[];
  recentEvents: GuardEvent[];
}): EvaluationOutcome {
  const { executableName, executablePath, now, policy, apps, recentEvents } = params;
  const normExe = executableName.trim().toLowerCase();
  const normPath = executablePath.trim().toLowerCase();

  const matchedApp = apps.find(
    (app) =>
      app.executableName.toLowerCase() === normExe ||
      (normPath && app.executablePath.toLowerCase() === normPath)
  );

  if (!policy.restrictionsEnabled) {
    return {
      decision: 'allowed',
      reasonCode: 'RESTRICTIONS_PAUSED',
      reasonDetail: 'Restrictions mode is currently disabled by parent.',
      severity: 'info',
    };
  }

  // Automation / macro monitoring (explicitly controlled list, no keylogging)
  if (matchedApp && matchedApp.ruleMode === 'automation_monitored') {
    const insideAllowed = isTimeInsideSchedule(now, policy.weeklySchedule);
    if (!insideAllowed) {
      return {
        decision: 'blocked',
        reasonCode: 'AUTOMATION_RESTRICTED_HOURS',
        reasonDetail: `Monitored automation tool "${matchedApp.name}" launched outside permitted gaming hours.`,
        severity: 'critical',
        suspiciousFollowUp: {
          reasonCode: 'BYPASS_SUSPECTED_MACRO',
          reasonDetail: `Controlled automation process (${matchedApp.executableName}) detected during restricted window.`,
          severity: 'critical',
        },
      };
    }
    return {
      decision: 'allowed',
      reasonCode: 'AUTOMATION_LOGGED_ALLOWED_HOURS',
      reasonDetail: `Monitored automation tool "${matchedApp.name}" permitted within allowed hours and logged.`,
      severity: 'warning',
    };
  }

  // Unknown executable not in parent whitelist -> block by default if unrecognized game/app
  if (!matchedApp) {
    return {
      decision: 'blocked',
      reasonCode: 'UNLISTED_EXECUTABLE',
      reasonDetail: `Executable "${executableName}" is not approved in the parent whitelist.`,
      severity: 'warning',
    };
  }

  // Check active temporary parent unlock grant
  if (matchedApp.tempAllowUntil) {
    const expiresAt = new Date(matchedApp.tempAllowUntil);
    if (!Number.isNaN(expiresAt.getTime()) && now.getTime() < expiresAt.getTime()) {
      return {
        decision: 'allowed',
        reasonCode: 'TEMP_PARENT_GRANT',
        reasonDetail: `Temporarily approved by parent until ${expiresAt.toISOString().slice(11, 16)} UTC.`,
        severity: 'info',
      };
    }
  }

  // Explicit blacklist
  if (matchedApp.ruleMode === 'blacklist') {
    const suspicious = detectRepeatedAttempts(matchedApp.name, now, policy, recentEvents);
    return {
      decision: 'blocked',
      reasonCode: 'APP_BLACKLISTED',
      reasonDetail: `"${matchedApp.name}" is in the parent blacklist.`,
      severity: 'warning',
      suspiciousFollowUp: suspicious,
    };
  }

  // Explicit whitelist (always allowed regardless of gaming schedule, e.g. study apps or always-approved apps)
  if (matchedApp.ruleMode === 'whitelist') {
    return {
      decision: 'allowed',
      reasonCode: 'APP_WHITELISTED',
      reasonDetail: `"${matchedApp.name}" is explicitly allowed in the parent whitelist.`,
      severity: 'info',
    };
  }

  // Schedule-governed game/launcher: check per-game schedule or global weekly schedule
  const effectiveSchedule = matchedApp.customSchedule ?? policy.weeklySchedule;
  if (!isTimeInsideSchedule(now, effectiveSchedule)) {
    const suspicious = detectRepeatedAttempts(matchedApp.name, now, policy, recentEvents);
    return {
      decision: 'blocked',
      reasonCode: 'OUTSIDE_SCHEDULE',
      reasonDetail: `Launch outside allowed schedule (${getActiveScheduleDescription(now, effectiveSchedule)}).`,
      severity: 'warning',
      suspiciousFollowUp: suspicious,
    };
  }

  // Per-game daily quota check
  if (
    matchedApp.dailyLimitMinutes !== null &&
    matchedApp.usedMinutesToday >= matchedApp.dailyLimitMinutes
  ) {
    const suspicious = detectRepeatedAttempts(matchedApp.name, now, policy, recentEvents);
    return {
      decision: 'blocked',
      reasonCode: 'APP_DAILY_QUOTA_EXCEEDED',
      reasonDetail: `Per-game daily limit reached (${matchedApp.usedMinutesToday}/${matchedApp.dailyLimitMinutes} min).`,
      severity: 'warning',
      suspiciousFollowUp: suspicious,
    };
  }

  // Global daily gaming quota check
  if (policy.usedGamingMinutesToday >= policy.dailyGamingQuotaMinutes) {
    const suspicious = detectRepeatedAttempts(matchedApp.name, now, policy, recentEvents);
    return {
      decision: 'blocked',
      reasonCode: 'GLOBAL_DAILY_QUOTA_EXCEEDED',
      reasonDetail: `Global daily gaming limit reached (${policy.usedGamingMinutesToday}/${policy.dailyGamingQuotaMinutes} min).`,
      severity: 'warning',
      suspiciousFollowUp: suspicious,
    };
  }

  return {
    decision: 'allowed',
    reasonCode: 'SCHEDULE_AND_QUOTA_OK',
    reasonDetail: `Allowed by schedule (${getActiveScheduleDescription(now, effectiveSchedule)}) with quota remaining.`,
    severity: 'info',
  };
}

function detectRepeatedAttempts(
  appName: string,
  now: Date,
  policy: PolicyConfig,
  recentEvents: GuardEvent[]
): EvaluationOutcome['suspiciousFollowUp'] {
  const windowMs = policy.repeatedAttemptWindowMinutes * 60_000;
  const recentBlocked = recentEvents.filter(
    (ev) =>
      ev.category === 'process' &&
      ev.decision === 'blocked' &&
      ev.targetName.toLowerCase() === appName.toLowerCase() &&
      now.getTime() - new Date(ev.occurredAt).getTime() <= windowMs &&
      now.getTime() >= new Date(ev.occurredAt).getTime()
  );

  // +1 accounts for the current blocked attempt
  if (recentBlocked.length + 1 >= policy.repeatedAttemptThreshold) {
    return {
      reasonCode: 'REPEATED_BLOCKED_ATTEMPTS',
      reasonDetail: `${recentBlocked.length + 1} blocked launch attempts for "${appName}" within ${policy.repeatedAttemptWindowMinutes} min.`,
      severity: 'critical',
    };
  }
  return undefined;
}

/**
 * Evaluates a website navigation against gaming domain policies.
 * Privacy guarantee: only domain name is processed and returned.
 */
export function evaluateWebsiteAccess(params: {
  rawUrlOrDomain: string;
  browser: 'Chrome' | 'Edge' | 'Firefox';
  now: Date;
  policy: PolicyConfig;
  websites: WebsiteRule[];
}): EvaluationOutcome & { normalizedDomain: string } {
  const normalizedDomain = extractDomainOnly(params.rawUrlOrDomain);
  if (!normalizedDomain) {
    return {
      normalizedDomain: '',
      decision: 'blocked',
      reasonCode: 'INVALID_DOMAIN',
      reasonDetail: 'Empty or invalid domain identifier.',
      severity: 'info',
    };
  }

  if (!params.policy.restrictionsEnabled) {
    return {
      normalizedDomain,
      decision: 'allowed',
      reasonCode: 'RESTRICTIONS_PAUSED',
      reasonDetail: 'Restrictions mode is currently disabled by parent.',
      severity: 'info',
    };
  }

  const matched = params.websites.find(
    (rule) =>
      rule.browserScope.includes(params.browser) &&
      domainMatchesRule(normalizedDomain, rule.domain)
  );

  if (!matched) {
    return {
      normalizedDomain,
      decision: 'allowed',
      reasonCode: 'DOMAIN_UNRESTRICTED',
      reasonDetail: `Domain "${normalizedDomain}" is not in a restricted gaming list.`,
      severity: 'info',
    };
  }

  if (matched.ruleMode === 'whitelist') {
    return {
      normalizedDomain,
      decision: 'allowed',
      reasonCode: 'DOMAIN_WHITELISTED',
      reasonDetail: `Domain "${normalizedDomain}" is in the parent allowed list.`,
      severity: 'info',
    };
  }

  if (matched.ruleMode === 'blacklist') {
    return {
      normalizedDomain,
      decision: 'blocked',
      reasonCode: 'DOMAIN_BLACKLISTED',
      reasonDetail: `Domain "${normalizedDomain}" is blocked across ${matched.browserScope.join(', ')}.`,
      severity: 'warning',
    };
  }

  // Schedule-controlled gaming website
  if (!isTimeInsideSchedule(params.now, params.policy.weeklySchedule)) {
    return {
      normalizedDomain,
      decision: 'blocked',
      reasonCode: 'DOMAIN_OUTSIDE_SCHEDULE',
      reasonDetail: `Gaming site "${normalizedDomain}" blocked outside schedule (${getActiveScheduleDescription(params.now, params.policy.weeklySchedule)}).`,
      severity: 'warning',
    };
  }

  return {
    normalizedDomain,
    decision: 'allowed',
    reasonCode: 'DOMAIN_SCHEDULE_OK',
    reasonDetail: `Gaming site "${normalizedDomain}" allowed within active gaming hours.`,
    severity: 'info',
  };
}

/**
 * Builds the default weekly schedule specified in the brief:
 * - Mon–Fri: forbidden 22:00–15:00 (i.e. allowed 15:00–22:00)
 * - Sat–Sun: allowed 10:00–21:00
 */
export function createDefaultWeeklySchedule(): DaySchedule[] {
  const weekdayAllowed = allowedWindowsFromForbidden('22:00', '15:00');
  const weekendAllowed: TimeWindow[] = [
    { startMin: parseHHMMToMinutes('10:00'), endMin: parseHHMMToMinutes('21:00') },
  ];
  return [
    { dayOfWeek: 0, allowedWindows: weekendAllowed },
    { dayOfWeek: 1, allowedWindows: weekdayAllowed },
    { dayOfWeek: 2, allowedWindows: weekdayAllowed },
    { dayOfWeek: 3, allowedWindows: weekdayAllowed },
    { dayOfWeek: 4, allowedWindows: weekdayAllowed },
    { dayOfWeek: 5, allowedWindows: weekdayAllowed },
    { dayOfWeek: 6, allowedWindows: weekendAllowed },
  ];
}
