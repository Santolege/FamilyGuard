import React, { useMemo, useState } from 'react';
import {
  Bell,
  Clock,
  Code2,
  Cpu,
  Gamepad2,
  Globe,
  Layers,
  Plus,
  RefreshCw,
  Search,
  ShieldAlert,
  Trash2,
} from 'lucide-react';
import {
  formatMinutesToHHMM,
  getActiveScheduleDescription,
  isTimeInsideSchedule,
  parseHHMMToMinutes,
} from '../core/policyEngine';
import type {
  AppRuleMode,
  DomainRuleMode,
  EventCategory,
  GameAppRule,
  NotificationSettings,
} from '../core/types';
import type { Translations } from '../i18n/translations';
import type { AppStatePayload } from '../services/api';

interface ParentDashboardViewProps {
  t: Translations;
  state: AppStatePayload;
  busy: boolean;
  onCommand: (action: string, payload: Record<string, unknown>) => Promise<void>;
  onSyncNow: () => Promise<void>;
}

export const ParentDashboardView: React.FC<ParentDashboardViewProps> = ({
  t,
  state,
  busy,
  onCommand,
  onSyncNow,
}) => {
  const [searchQuery, setSearchQuery] = useState('');
  const [eventFilter, setEventFilter] = useState<'all' | EventCategory>('all');

  // Add application form
  const [newAppName, setNewAppName] = useState('');
  const [newAppExe, setNewAppExe] = useState('');
  const [newAppMode, setNewAppMode] = useState<AppRuleMode>('blacklist');
  const [appFormError, setAppFormError] = useState('');

  // Add website form
  const [newDomain, setNewDomain] = useState('');
  const [newDomainMode, setNewDomainMode] = useState<DomainRuleMode>('blacklist');
  const [domainFormError, setDomainFormError] = useState('');

  // Schedule editor state derived from current policy
  const weekdayWindow = state.policy.weeklySchedule.find((d) => d.dayOfWeek === 1)?.allowedWindows[0] ?? {
    startMin: 15 * 60,
    endMin: 22 * 60,
  };
  const weekendWindow = state.policy.weeklySchedule.find((d) => d.dayOfWeek === 6)?.allowedWindows[0] ?? {
    startMin: 10 * 60,
    endMin: 21 * 60,
  };

  const [wkStart, setWkStart] = useState(formatMinutesToHHMM(weekdayWindow.startMin));
  const [wkEnd, setWkEnd] = useState(formatMinutesToHHMM(weekdayWindow.endMin));
  const [weStart, setWeStart] = useState(formatMinutesToHHMM(weekendWindow.startMin));
  const [weEnd, setWeEnd] = useState(formatMinutesToHHMM(weekendWindow.endMin));

  const now = new Date();
  const isGamingAllowedNow = isTimeInsideSchedule(now, state.policy.weeklySchedule);
  const todayWindowText = getActiveScheduleDescription(now, state.policy.weeklySchedule);

  const blockedAttemptsCount = useMemo(
    () =>
      state.events.filter(
        (e) => e.decision === 'blocked' && (e.category === 'process' || e.category === 'website')
      ).length,
    [state.events]
  );

  const suspiciousAlertsCount = useMemo(
    () =>
      state.events.filter(
        (e) => e.category === 'suspicious' || (e.category === 'security' && e.severity === 'critical')
      ).length,
    [state.events]
  );

  // Build 8-bucket activity chart from actual local SQLite events
  const chartBuckets = useMemo(() => {
    const labels = ['00–03', '03–06', '06–09', '09–12', '12–15', '15–18', '18–21', '21–24'];
    const buckets = labels.map((label) => ({ label, allowed: 0, blocked: 0 }));
    for (const ev of state.events) {
      const hour = new Date(ev.occurredAt).getHours();
      const idx = Math.min(7, Math.floor(hour / 3));
      if (ev.decision === 'blocked') {
        buckets[idx].blocked += 1;
      } else {
        buckets[idx].allowed += 1;
      }
    }
    const maxVal = Math.max(3, ...buckets.map((b) => Math.max(b.allowed, b.blocked)));
    return { buckets, maxVal };
  }, [state.events]);

  const filteredEvents = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return state.events.filter((ev) => {
      if (eventFilter !== 'all' && ev.category !== eventFilter) return false;
      if (!q) return true;
      return (
        ev.targetName.toLowerCase().includes(q) ||
        ev.targetPathOrDomain.toLowerCase().includes(q) ||
        ev.reasonCode.toLowerCase().includes(q) ||
        ev.reasonDetail.toLowerCase().includes(q)
      );
    });
  }, [state.events, eventFilter, searchQuery]);

  const handleAddApp = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmedName = newAppName.trim();
    const trimmedExe = newAppExe.trim();
    if (!trimmedName || !trimmedExe) {
      setAppFormError('Укажите название и исполняемый файл (.exe)');
      return;
    }
    setAppFormError('');
    await onCommand('UPSERT_APP_RULE', {
      name: trimmedName,
      executableName: trimmedExe.endsWith('.exe') ? trimmedExe : `${trimmedExe}.exe`,
      executablePath: `C:\\Games\\${trimmedName.replace(/[^a-zA-Z0-9_-]/g, '')}\\${
        trimmedExe.endsWith('.exe') ? trimmedExe : `${trimmedExe}.exe`
      }`,
      category: newAppMode === 'automation_monitored' ? 'automation' : 'game',
      ruleMode: newAppMode,
      dailyLimitMinutes: newAppMode === 'schedule' ? 60 : null,
    });
    setNewAppName('');
    setNewAppExe('');
  };

  const handleAddWebsite = async (e: React.FormEvent) => {
    e.preventDefault();
    const cleaned = newDomain.trim();
    if (!cleaned || !cleaned.includes('.')) {
      setDomainFormError('Введите корректный домен, например epicgames.com');
      return;
    }
    setDomainFormError('');
    await onCommand('UPSERT_WEBSITE_RULE', {
      domain: cleaned,
      category: 'gaming',
      ruleMode: newDomainMode,
      browserScope: ['Chrome', 'Edge', 'Firefox'],
    });
    setNewDomain('');
  };

  const handleSaveSchedule = async (e: React.FormEvent) => {
    e.preventDefault();
    const wkS = parseHHMMToMinutes(wkStart);
    const wkE = parseHHMMToMinutes(wkEnd);
    const weS = parseHHMMToMinutes(weStart);
    const weE = parseHHMMToMinutes(weEnd);
    const weeklySchedule = [0, 1, 2, 3, 4, 5, 6].map((dayOfWeek) => ({
      dayOfWeek,
      allowedWindows:
        dayOfWeek === 0 || dayOfWeek === 6
          ? [{ startMin: Math.min(weS, weE), endMin: Math.max(weS, weE) }]
          : [{ startMin: Math.min(wkS, wkE), endMin: Math.max(wkS, wkE) }],
    }));
    await onCommand('UPDATE_SCHEDULE', { weeklySchedule });
  };

  const renderCategoryIcon = (category: GameAppRule['category']) => {
    switch (category) {
      case 'study':
        return <Code2 className="w-4 h-4 text-[#60A5FA] shrink-0" aria-hidden="true" />;
      case 'automation':
        return <Cpu className="w-4 h-4 text-[#F59E0B] shrink-0" aria-hidden="true" />;
      case 'launcher':
        return <Layers className="w-4 h-4 text-[#94A3B8] shrink-0" aria-hidden="true" />;
      default:
        return <Gamepad2 className="w-4 h-4 text-[#CBD5E1] shrink-0" aria-hidden="true" />;
    }
  };

  const transportLabel =
    state.childPc.transportMode === 'lan_mtls'
      ? t.status.onlineLan
      : state.childPc.transportMode === 'wireguard_vpn'
        ? t.status.onlineWg
        : t.status.offlineAutonomous;

  return (
    <div className="space-y-8">
      {/* Header & Master Switch */}
      <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
        <div className="space-y-1">
          <h1 className="text-2xl font-bold tracking-tight text-white">{t.parent.title}</h1>
          <p className="text-sm text-[#94A3B8]">{t.parent.subtitle}</p>
        </div>

        <div className="flex flex-wrap items-center gap-3 shrink-0">
          <button
            type="button"
            disabled={busy}
            onClick={() =>
              onCommand('SET_RESTRICTIONS', {
                restrictionsEnabled: !state.policy.restrictionsEnabled,
              })
            }
            aria-pressed={state.policy.restrictionsEnabled}
            className={`px-4 py-2 text-xs font-semibold rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
              state.policy.restrictionsEnabled
                ? 'bg-[#2563EB] hover:bg-[#1D4ED8] text-white'
                : 'bg-[#1E293B] hover:bg-[#273549] text-[#E2E8F0] border border-[#334155]'
            }`}
          >
            {t.parent.restrictionsToggle}:{' '}
            {state.policy.restrictionsEnabled ? t.status.restrictionsOn : t.status.restrictionsOff}
          </button>
        </div>
      </div>

      {/* 4-Column Full-Width KPI Strip */}
      <section className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <div className="rounded-xl bg-[#111827] border border-[#1F293B] p-5 space-y-2">
          <span className="text-xs text-[#94A3B8]">{t.parent.pcState}</span>
          <div className="text-base font-semibold text-white truncate">{state.childPc.deviceName}</div>
          <div className="text-xs flex flex-wrap items-center gap-x-2 gap-y-1">
            <span
              className={
                state.childPc.transportMode === 'offline' ? 'text-[#F59E0B]' : 'text-[#22C55E]'
              }
            >
              {transportLabel}
            </span>
            <span className="text-[#475569]" aria-hidden="true">·</span>
            <span className={state.childPc.serviceRunning ? 'text-[#CBD5E1]' : 'text-[#EF4444]'}>
              {state.childPc.serviceRunning ? t.status.serviceRunning : t.status.serviceStopped}
            </span>
          </div>
        </div>

        <div className="rounded-xl bg-[#111827] border border-[#1F293B] p-5 space-y-2">
          <span className="text-xs text-[#94A3B8]">{t.parent.scheduleStatus}</span>
          <div className="text-base font-semibold text-white">
            {isGamingAllowedNow ? t.status.allowedNow : t.status.restrictedNow}
          </div>
          <div className="text-xs text-[#94A3B8] font-mono tabular-nums">
            {todayWindowText} · {state.policy.usedGamingMinutesToday}/{state.policy.dailyGamingQuotaMinutes} min
          </div>
        </div>

        <div className="rounded-xl bg-[#111827] border border-[#1F293B] p-5 space-y-2">
          <span className="text-xs text-[#94A3B8]">{t.parent.blockedCount}</span>
          <div className="text-2xl font-bold text-white font-mono tabular-nums">
            {blockedAttemptsCount}
          </div>
          <div className="text-xs flex items-center gap-2">
            <span className={suspiciousAlertsCount > 0 ? 'text-[#EF4444]' : 'text-[#94A3B8]'}>
              {suspiciousAlertsCount} · {t.parent.blockedCount.toLowerCase()}
            </span>
          </div>
        </div>

        <div className="rounded-xl bg-[#111827] border border-[#1F293B] p-5 space-y-2">
          <div className="flex items-center justify-between">
            <span className="text-xs text-[#94A3B8]">{t.parent.syncQueue}</span>
            <button
              type="button"
              disabled={busy || state.childPc.transportMode === 'offline'}
              onClick={onSyncNow}
              className="text-xs font-medium text-[#60A5FA] hover:text-[#93C5FD] disabled:text-[#475569] disabled:cursor-not-allowed flex items-center gap-1 cursor-pointer"
            >
              <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{t.topbar.syncNow}</span>
            </button>
          </div>
          <div className="text-2xl font-bold text-white font-mono tabular-nums">
            {state.queuedOfflineCount}
          </div>
          <div className="text-xs text-[#94A3B8]">
            {state.queuedOfflineCount === 0
              ? t.status.syncedAcked
              : `${state.queuedOfflineCount} ${t.status.queuedOffline.toLowerCase()}`}
          </div>
        </div>
      </section>

      {/* Activity Chart & Schedule Editor (2-column balanced split) */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-12 items-stretch">
        <section className="xl:col-span-7 rounded-xl bg-[#111827] border border-[#1F293B] p-6 flex flex-col justify-between space-y-5">
          <div className="flex flex-col gap-1 sm:flex-row sm:items-center sm:justify-between">
            <div>
              <h2 className="text-base font-semibold text-white">{t.parent.activityTitle}</h2>
              <p className="text-xs text-[#94A3B8]">{t.parent.activitySubtitle}</p>
            </div>
            <div className="flex items-center gap-4 text-xs text-[#94A3B8]">
              <span className="flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-xs bg-[#22C55E]" aria-hidden="true" />
                {t.status.allowed}
              </span>
              <span className="flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-xs bg-[#EF4444]" aria-hidden="true" />
                {t.status.blocked}
              </span>
            </div>
          </div>

          <div className="w-full h-48 flex items-end gap-3 pt-4 border-t border-[#1F293B]">
            {chartBuckets.buckets.map((bucket) => {
              const allowedPct = Math.round((bucket.allowed / chartBuckets.maxVal) * 100);
              const blockedPct = Math.round((bucket.blocked / chartBuckets.maxVal) * 100);
              return (
                <div key={bucket.label} className="flex-1 flex flex-col items-center gap-2 h-full justify-end">
                  <div className="w-full flex items-end justify-center gap-1.5 h-36">
                    <div
                      title={`${bucket.label} — ${t.status.allowed}: ${bucket.allowed}`}
                      className="w-3.5 sm:w-4 rounded-t bg-[#16A34A]/85 transition-all"
                      style={{ height: `${Math.max(bucket.allowed > 0 ? 10 : 3, allowedPct)}%` }}
                    />
                    <div
                      title={`${bucket.label} — ${t.status.blocked}: ${bucket.blocked}`}
                      className="w-3.5 sm:w-4 rounded-t bg-[#DC2626]/90 transition-all"
                      style={{ height: `${Math.max(bucket.blocked > 0 ? 10 : 3, blockedPct)}%` }}
                    />
                  </div>
                  <span className="text-[11px] font-mono text-[#94A3B8] tabular-nums">
                    {bucket.label}
                  </span>
                </div>
              );
            })}
          </div>
        </section>

        <section className="xl:col-span-5 rounded-xl bg-[#111827] border border-[#1F293B] p-6 space-y-5">
          <div className="flex items-center gap-2">
            <Clock className="w-4 h-4 text-[#60A5FA]" aria-hidden="true" />
            <h2 className="text-base font-semibold text-white">{t.parent.scheduleTitle}</h2>
          </div>

          <form onSubmit={handleSaveSchedule} className="space-y-4">
            <div className="space-y-1.5">
              <label className="block text-xs text-[#94A3B8]">{t.parent.weekdaysLabel}</label>
              <div className="grid grid-cols-2 gap-3">
                <input
                  type="time"
                  aria-label="Weekday start time"
                  value={wkStart}
                  onChange={(e) => setWkStart(e.target.value)}
                  className="w-full rounded-lg bg-[#0B0F17] border border-[#263248] px-3 py-2 text-sm font-mono text-white focus:outline-none focus:border-[#3B82F6]"
                />
                <input
                  type="time"
                  aria-label="Weekday end time"
                  value={wkEnd}
                  onChange={(e) => setWkEnd(e.target.value)}
                  className="w-full rounded-lg bg-[#0B0F17] border border-[#263248] px-3 py-2 text-sm font-mono text-white focus:outline-none focus:border-[#3B82F6]"
                />
              </div>
            </div>

            <div className="space-y-1.5">
              <label className="block text-xs text-[#94A3B8]">{t.parent.weekendsLabel}</label>
              <div className="grid grid-cols-2 gap-3">
                <input
                  type="time"
                  aria-label="Weekend start time"
                  value={weStart}
                  onChange={(e) => setWeStart(e.target.value)}
                  className="w-full rounded-lg bg-[#0B0F17] border border-[#263248] px-3 py-2 text-sm font-mono text-white focus:outline-none focus:border-[#3B82F6]"
                />
                <input
                  type="time"
                  aria-label="Weekend end time"
                  value={weEnd}
                  onChange={(e) => setWeEnd(e.target.value)}
                  className="w-full rounded-lg bg-[#0B0F17] border border-[#263248] px-3 py-2 text-sm font-mono text-white focus:outline-none focus:border-[#3B82F6]"
                />
              </div>
            </div>

            <div className="pt-2 border-t border-[#1F293B] flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-2">
                <label htmlFor="daily-quota-select" className="text-xs text-[#94A3B8]">
                  {t.parent.dailyQuota}:
                </label>
                <select
                  id="daily-quota-select"
                  value={state.policy.dailyGamingQuotaMinutes}
                  disabled={busy}
                  onChange={(e) =>
                    onCommand('UPDATE_QUOTA', { dailyGamingQuotaMinutes: Number(e.target.value) })
                  }
                  className="rounded-lg bg-[#0B0F17] border border-[#263248] px-2.5 py-1.5 text-xs font-mono text-white focus:outline-none focus:border-[#3B82F6]"
                >
                  <option value={60}>60 min</option>
                  <option value={90}>90 min</option>
                  <option value={120}>120 min</option>
                  <option value={180}>180 min</option>
                  <option value={240}>240 min</option>
                </select>
              </div>

              <button
                type="submit"
                disabled={busy}
                className="px-4 py-2 text-xs font-semibold text-white bg-[#2563EB] hover:bg-[#1D4ED8] rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                {t.parent.saveSchedule}
              </button>
            </div>
          </form>
        </section>
      </div>

      {/* Games & Applications Control Table */}
      <section className="rounded-xl bg-[#111827] border border-[#1F293B] overflow-hidden">
        <div className="px-6 py-4 border-b border-[#1F293B] flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
          <h2 className="text-base font-semibold text-white">{t.parent.appsTitle}</h2>

          <form onSubmit={handleAddApp} className="flex flex-wrap items-center gap-2">
            <input
              type="text"
              value={newAppName}
              onChange={(e) => setNewAppName(e.target.value)}
              placeholder="Valorant"
              aria-label="Application name"
              className="w-36 rounded-lg bg-[#0B0F17] border border-[#263248] px-3 py-1.5 text-xs text-white placeholder-[#64748B] focus:outline-none focus:border-[#3B82F6]"
            />
            <input
              type="text"
              value={newAppExe}
              onChange={(e) => setNewAppExe(e.target.value)}
              placeholder="VALORANT.exe"
              aria-label="Executable file name"
              className="w-36 rounded-lg bg-[#0B0F17] border border-[#263248] px-3 py-1.5 text-xs font-mono text-white placeholder-[#64748B] focus:outline-none focus:border-[#3B82F6]"
            />
            <select
              value={newAppMode}
              onChange={(e) => setNewAppMode(e.target.value as AppRuleMode)}
              aria-label="New application rule mode"
              className="rounded-lg bg-[#0B0F17] border border-[#263248] px-2.5 py-1.5 text-xs text-white focus:outline-none focus:border-[#3B82F6]"
            >
              <option value="blacklist">{t.rules.blacklist}</option>
              <option value="schedule">{t.rules.schedule}</option>
              <option value="whitelist">{t.rules.whitelist}</option>
              <option value="automation_monitored">{t.rules.automation_monitored}</option>
            </select>
            <button
              type="submit"
              disabled={busy}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-white bg-[#2563EB] hover:bg-[#1D4ED8] rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Plus className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{t.parent.addApp}</span>
            </button>
          </form>
        </div>

        {appFormError && (
          <div className="px-6 py-2 text-xs text-[#EF4444] border-b border-[#1F293B]">
            {appFormError}
          </div>
        )}

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-[#1F293B] text-xs text-[#94A3B8]">
                <th className="py-3 px-6 font-medium">Application & Path</th>
                <th className="py-3 px-4 font-medium whitespace-nowrap">Policy Rule</th>
                <th className="py-3 px-4 font-medium text-right whitespace-nowrap">Today</th>
                <th className="py-3 px-6 font-medium text-right whitespace-nowrap">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1F293B] text-sm">
              {state.apps.map((app) => {
                const tempActive =
                  app.tempAllowUntil && new Date(app.tempAllowUntil).getTime() > Date.now();
                return (
                  <tr key={app.id} className="hover:bg-[#161F30]/60 transition-colors">
                    <td className="py-3 px-6">
                      <div className="flex items-start gap-3">
                        <div className="mt-0.5">{renderCategoryIcon(app.category)}</div>
                        <div className="min-w-0">
                          <div className="font-medium text-white flex flex-wrap items-center gap-2">
                            <span>{app.name}</span>
                            <span className="text-xs font-mono text-[#94A3B8]">
                              {app.executableName}
                            </span>
                            {tempActive && (
                              <span className="text-xs text-[#22C55E] font-medium">
                                · Temp grant active
                              </span>
                            )}
                          </div>
                          <div className="text-xs font-mono text-[#64748B] truncate max-w-md">
                            {app.executablePath} · sha256:{app.sha256Prefix}
                          </div>
                        </div>
                      </div>
                    </td>
                    <td className="py-3 px-4 whitespace-nowrap">
                      <select
                        aria-label={`Rule for ${app.name}`}
                        value={app.ruleMode}
                        disabled={busy}
                        onChange={(e) =>
                          onCommand('UPSERT_APP_RULE', {
                            id: app.id,
                            name: app.name,
                            executableName: app.executableName,
                            executablePath: app.executablePath,
                            ruleMode: e.target.value,
                            dailyLimitMinutes: app.dailyLimitMinutes,
                          })
                        }
                        className={`rounded-lg bg-[#0B0F17] border border-[#263248] px-2.5 py-1.5 text-xs font-medium focus:outline-none focus:border-[#3B82F6] ${
                          app.ruleMode === 'whitelist'
                            ? 'text-[#22C55E]'
                            : app.ruleMode === 'blacklist'
                              ? 'text-[#EF4444]'
                              : app.ruleMode === 'automation_monitored'
                                ? 'text-[#F59E0B]'
                                : 'text-[#93C5FD]'
                        }`}
                      >
                        <option value="whitelist">{t.rules.whitelist}</option>
                        <option value="schedule">{t.rules.schedule}</option>
                        <option value="blacklist">{t.rules.blacklist}</option>
                        <option value="automation_monitored">{t.rules.automation_monitored}</option>
                      </select>
                    </td>
                    <td className="py-3 px-4 text-right font-mono text-xs text-[#CBD5E1] tabular-nums whitespace-nowrap">
                      {app.usedMinutesToday}m{app.dailyLimitMinutes !== null ? ` / ${app.dailyLimitMinutes}m` : ''}
                    </td>
                    <td className="py-3 px-6 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-2">
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() =>
                            onCommand('TEMP_UNLOCK_APP', { id: app.id, minutes: 30 })
                          }
                          aria-label={`Temporarily allow ${app.name} for 30 minutes`}
                          className="px-2.5 py-1.5 text-xs font-medium text-[#CBD5E1] bg-[#161F30] hover:bg-[#1E293B] border border-[#263248] rounded-md transition-colors cursor-pointer"
                        >
                          {t.parent.tempUnlock}
                        </button>
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => onCommand('DELETE_APP_RULE', { id: app.id })}
                          aria-label={`Delete ${app.name}`}
                          className="p-1.5 text-[#94A3B8] hover:text-[#EF4444] transition-colors cursor-pointer"
                        >
                          <Trash2 className="w-4 h-4" aria-hidden="true" />
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>

      {/* Gaming Websites Control */}
      <section className="rounded-xl bg-[#111827] border border-[#1F293B] overflow-hidden">
        <div className="px-6 py-4 border-b border-[#1F293B] flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
          <div>
            <div className="flex items-center gap-2">
              <Globe className="w-4 h-4 text-[#60A5FA]" aria-hidden="true" />
              <h2 className="text-base font-semibold text-white">{t.parent.websitesTitle}</h2>
            </div>
            <p className="text-xs text-[#94A3B8] mt-0.5">{t.parent.privacyHint}</p>
          </div>

          <form onSubmit={handleAddWebsite} className="flex flex-wrap items-center gap-2">
            <input
              type="text"
              value={newDomain}
              onChange={(e) => setNewDomain(e.target.value)}
              placeholder="epicgames.com"
              aria-label="Website domain"
              className="w-44 rounded-lg bg-[#0B0F17] border border-[#263248] px-3 py-1.5 text-xs font-mono text-white placeholder-[#64748B] focus:outline-none focus:border-[#3B82F6]"
            />
            <select
              value={newDomainMode}
              onChange={(e) => setNewDomainMode(e.target.value as DomainRuleMode)}
              aria-label="Website rule mode"
              className="rounded-lg bg-[#0B0F17] border border-[#263248] px-2.5 py-1.5 text-xs text-white focus:outline-none focus:border-[#3B82F6]"
            >
              <option value="blacklist">{t.rules.blacklist}</option>
              <option value="schedule">{t.rules.schedule}</option>
              <option value="whitelist">{t.rules.whitelist}</option>
            </select>
            <button
              type="submit"
              disabled={busy}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-white bg-[#2563EB] hover:bg-[#1D4ED8] rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Plus className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{t.parent.addWebsite}</span>
            </button>
          </form>
        </div>

        {domainFormError && (
          <div className="px-6 py-2 text-xs text-[#EF4444] border-b border-[#1F293B]">
            {domainFormError}
          </div>
        )}

        <div className="divide-y divide-[#1F293B]">
          {state.websites.map((site) => (
            <div
              key={site.id}
              className="px-6 py-3 flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between hover:bg-[#161F30]/60 transition-colors"
            >
              <div className="space-y-0.5">
                <div className="text-sm font-mono font-medium text-white">{site.domain}</div>
                <div className="text-xs text-[#94A3B8]">
                  {site.browserScope.join(' · ')} · {site.category}
                </div>
              </div>
              <div className="flex items-center gap-3">
                <select
                  aria-label={`Rule for ${site.domain}`}
                  value={site.ruleMode}
                  disabled={busy}
                  onChange={(e) =>
                    onCommand('UPSERT_WEBSITE_RULE', {
                      domain: site.domain,
                      category: site.category,
                      ruleMode: e.target.value,
                      browserScope: site.browserScope,
                    })
                  }
                  className={`rounded-lg bg-[#0B0F17] border border-[#263248] px-2.5 py-1.5 text-xs font-medium ${
                    site.ruleMode === 'whitelist'
                      ? 'text-[#22C55E]'
                      : site.ruleMode === 'blacklist'
                        ? 'text-[#EF4444]'
                        : 'text-[#93C5FD]'
                  }`}
                >
                  <option value="whitelist">{t.rules.whitelist}</option>
                  <option value="schedule">{t.rules.schedule}</option>
                  <option value="blacklist">{t.rules.blacklist}</option>
                </select>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => onCommand('DELETE_WEBSITE_RULE', { id: site.id })}
                  aria-label={`Delete ${site.domain}`}
                  className="p-1.5 text-[#94A3B8] hover:text-[#EF4444] transition-colors cursor-pointer"
                >
                  <Trash2 className="w-4 h-4" aria-hidden="true" />
                </button>
              </div>
            </div>
          ))}
        </div>
      </section>

      {/* Event Log & Notification Preferences */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-12">
        <section className="xl:col-span-8 rounded-xl bg-[#111827] border border-[#1F293B] overflow-hidden">
          <div className="px-6 py-4 border-b border-[#1F293B] space-y-3">
            <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
              <div className="flex items-center gap-2">
                <ShieldAlert className="w-4 h-4 text-[#60A5FA]" aria-hidden="true" />
                <h2 className="text-base font-semibold text-white">{t.parent.eventsTitle}</h2>
              </div>
              <div className="relative">
                <Search className="w-3.5 h-3.5 text-[#64748B] absolute left-3 top-1/2 -translate-y-1/2" aria-hidden="true" />
                <input
                  type="search"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder={t.parent.searchPlaceholder}
                  aria-label={t.parent.searchPlaceholder}
                  className="w-full sm:w-64 rounded-lg bg-[#0B0F17] border border-[#263248] pl-8 pr-3 py-1.5 text-xs text-white placeholder-[#64748B] focus:outline-none focus:border-[#3B82F6]"
                />
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-1 p-1 bg-[#0B0F17] rounded-lg w-fit border border-[#1F293B]">
              {(['all', 'process', 'website', 'suspicious', 'security', 'admin'] as const).map(
                (cat) => (
                  <button
                    key={cat}
                    type="button"
                    onClick={() => setEventFilter(cat)}
                    className={`px-2.5 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                      eventFilter === cat
                        ? 'bg-[#1E293B] text-white'
                        : 'text-[#94A3B8] hover:text-white'
                    }`}
                  >
                    {cat}
                  </button>
                )
              )}
            </div>
          </div>

          {filteredEvents.length === 0 ? (
            <div className="p-8 text-center text-sm text-[#94A3B8]">{t.parent.emptyEvents}</div>
          ) : (
            <div className="divide-y divide-[#1F293B] max-h-[420px] overflow-y-auto">
              {filteredEvents.slice(0, 35).map((ev) => (
                <div key={ev.eventId} className="px-6 py-3 space-y-1 hover:bg-[#161F30]/50">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                    <div className="flex items-center gap-2 font-medium text-white">
                      <span>{ev.targetName}</span>
                      <span className="text-[#475569]" aria-hidden="true">·</span>
                      <span
                        className={
                          ev.decision === 'blocked' ? 'text-[#EF4444]' : 'text-[#22C55E]'
                        }
                      >
                        {ev.decision === 'blocked' ? t.status.blocked : t.status.allowed}
                      </span>
                      <span className="text-[#475569]" aria-hidden="true">·</span>
                      <span
                        className={
                          ev.syncState === 'queued_offline'
                            ? 'text-[#F59E0B]'
                            : 'text-[#94A3B8]'
                        }
                      >
                        {ev.syncState === 'queued_offline'
                          ? t.status.queuedOffline
                          : t.status.syncedAcked}
                      </span>
                    </div>
                    <span className="font-mono text-[#94A3B8] tabular-nums">
                      {new Date(ev.occurredAt).toLocaleTimeString([], {
                        hour: '2-digit',
                        minute: '2-digit',
                        second: '2-digit',
                      })}
                    </span>
                  </div>
                  <div className="text-xs text-[#94A3B8]">{ev.reasonDetail}</div>
                  <div className="text-[11px] font-mono text-[#64748B] truncate">
                    {ev.targetPathOrDomain} · {ev.reasonCode}
                    {ev.browser ? ` · ${ev.browser}` : ''}
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>

        <section className="xl:col-span-4 rounded-xl bg-[#111827] border border-[#1F293B] p-6 space-y-4">
          <div className="flex items-center gap-2">
            <Bell className="w-4 h-4 text-[#60A5FA]" aria-hidden="true" />
            <h2 className="text-base font-semibold text-white">{t.parent.notificationsTitle}</h2>
          </div>

          <div className="divide-y divide-[#1F293B]">
            {(
              [
                ['blockedGameAttempt', 'Попытка запуска запрещённой игры'],
                ['blockedWebsiteAttempt', 'Попытка открыть запрещённый сайт'],
                ['macroToolDetected', 'Запуск программы автоматизации / макросов'],
                ['serviceStoppedOrFault', 'Остановка или сбой службы FamilyGuard'],
                ['unauthorizedConfigChange', 'Попытка изменения защищённых настроек'],
                ['connectionLost', 'Потеря соединения с компьютером'],
                ['connectionRestored', 'Восстановление соединения'],
                ['offlineBatchSynced', 'Получение накопленного офлайн-журнала'],
              ] as [keyof NotificationSettings, string][]
            ).map(([key, label]) => {
              const checked = state.notifications[key];
              return (
                <label
                  key={key}
                  className="py-2.5 flex items-center justify-between gap-3 cursor-pointer"
                >
                  <span className="text-xs text-[#CBD5E1]">{label}</span>
                  <input
                    type="checkbox"
                    checked={checked}
                    disabled={busy}
                    onChange={() =>
                      onCommand('UPDATE_NOTIFICATIONS', {
                        settings: { [key]: !checked },
                      })
                    }
                    className="h-4 w-4 accent-[#2563EB] rounded cursor-pointer shrink-0"
                  />
                </label>
              );
            })}
          </div>
        </section>
      </div>
    </div>
  );
};
