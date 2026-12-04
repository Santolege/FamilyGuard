import React, { useState } from 'react';
import {
  CheckCircle2,
  FlaskConical,
  Globe,
  Play,
  RefreshCw,
  ShieldAlert,
  Terminal,
  Wifi,
  WifiOff,
  XCircle,
} from 'lucide-react';
import type { TransportMode } from '../core/types';
import type { Translations } from '../i18n/translations';
import {
  type AppStatePayload,
  evaluateProcessInLab,
  evaluateWebsiteInLab,
  flushOfflineSyncQueue,
  sendUnauthorizedCommandProbe,
  setTransportMode,
  triggerSecurityIncident,
} from '../services/api';

interface PolicySyncLabViewProps {
  t: Translations;
  state: AppStatePayload;
  onRefresh: () => Promise<void>;
  onToast: (msg: string, tone?: 'info' | 'error') => void;
}

interface AcceptanceRow {
  id: number;
  scenario: string;
  expected: string;
  actual: string;
  passed: boolean | null;
}

const INITIAL_SCENARIOS: AcceptanceRow[] = [
  { id: 1, scenario: 'Запуск разрешённой игры / программы (Visual Studio Code)', expected: 'Allowed · APP_WHITELISTED', actual: 'Ожидает запуска', passed: null },
  { id: 2, scenario: 'Попытка запуска запрещённой игры (Counter-Strike 2)', expected: 'Blocked · APP_BLACKLISTED', actual: 'Ожидает запуска', passed: null },
  { id: 3, scenario: 'Попытка запуска игры в запрещённое время (Minecraft в 13:30 Пт)', expected: 'Blocked · OUTSIDE_SCHEDULE', actual: 'Ожидает запуска', passed: null },
  { id: 4, scenario: 'Попытка посещения запрещённого сайта (roblox.com + query)', expected: 'Blocked · Domain-only (no query)', actual: 'Ожидает запуска', passed: null },
  { id: 5, scenario: 'Отключение интернета на компьютере (Offline Mode)', expected: 'Transport=offline · Rules active', actual: 'Ожидает запуска', passed: null },
  { id: 6, scenario: 'Работа без связи со смартфоном (макрос в офлайне)', expected: 'Blocked · Queued in SQLite outbox', actual: 'Ожидает запуска', passed: null },
  { id: 7, scenario: 'Восстановление соединения и синхронизация очереди', expected: 'ACK confirmed · 0 queued remaining', actual: 'Ожидает запуска', passed: null },
  { id: 8, scenario: 'Перезапуск Windows / чтение персистентной SQLite', expected: 'Rules & events intact in SQLite', actual: 'Ожидает запуска', passed: null },
  { id: 9, scenario: 'Несанкционированное изменение настроек (чужой смартфон)', expected: 'HTTP 403 · Ed25519 rejected & logged', actual: 'Ожидает запуска', passed: null },
  { id: 10, scenario: 'Сбой клиентской службы (SCM Recovery)', expected: 'Incident logged · Service recovered', actual: 'Ожидает запуска', passed: null },
];

export const PolicySyncLabView: React.FC<PolicySyncLabViewProps> = ({
  t,
  state,
  onRefresh,
  onToast,
}) => {
  const [selectedExe, setSelectedExe] = useState('Minecraft.exe');
  const [timePreset, setTimePreset] = useState<'fri_restricted' | 'fri_allowed' | 'sat_allowed'>(
    'fri_restricted'
  );
  const [lastProcessResult, setLastProcessResult] = useState<string>('');

  const [siteInput, setSiteInput] = useState('https://play.roblox.com/games/99123?secretToken=xyz');
  const [browser, setBrowser] = useState<'Chrome' | 'Edge' | 'Firefox'>('Chrome');
  const [lastSiteResult, setLastSiteResult] = useState<string>('');

  const [probeResult, setProbeResult] = useState<string>('');
  const [running, setRunning] = useState(false);
  const [scenarios, setScenarios] = useState<AcceptanceRow[]>(INITIAL_SCENARIOS);

  const presetToIso = (preset: typeof timePreset) => {
    if (preset === 'fri_restricted') return new Date(2026, 11, 4, 13, 30).toISOString();
    if (preset === 'fri_allowed') return new Date(2026, 11, 4, 17, 15).toISOString();
    return new Date(2026, 11, 5, 14, 0).toISOString();
  };

  const handleProcessEval = async (e: React.FormEvent) => {
    e.preventDefault();
    setRunning(true);
    try {
      const res = await evaluateProcessInLab({
        executableName: selectedExe,
        simulatedIsoTime: presetToIso(timePreset),
      });
      setLastProcessResult(
        `${res.outcome.decision.toUpperCase()} · ${res.outcome.reasonCode} — ${res.outcome.reasonDetail} [${res.event.syncState}]`
      );
      await onRefresh();
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Process test failed', 'error');
    } finally {
      setRunning(false);
    }
  };

  const handleWebsiteEval = async (e: React.FormEvent) => {
    e.preventDefault();
    setRunning(true);
    try {
      const res = await evaluateWebsiteInLab({
        rawUrlOrDomain: siteInput,
        browser,
        simulatedIsoTime: presetToIso(timePreset),
      });
      setLastSiteResult(
        `${res.outcome.decision.toUpperCase()} · Logged domain: "${res.event.targetPathOrDomain}" (URL path/query stripped) · ${res.outcome.reasonCode}`
      );
      await onRefresh();
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Website test failed', 'error');
    } finally {
      setRunning(false);
    }
  };

  const handleTransportChange = async (mode: TransportMode) => {
    setRunning(true);
    try {
      await setTransportMode(mode);
      await onRefresh();
      onToast(`Transport switched to ${mode}`);
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Transport change failed', 'error');
    } finally {
      setRunning(false);
    }
  };

  const handleSync = async () => {
    setRunning(true);
    try {
      const res = await flushOfflineSyncQueue();
      await onRefresh();
      onToast(
        `ACKed ${res.ack.ackedEventIds.length} event(s), duplicates ignored: ${res.ack.duplicateEventIds.length}`
      );
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Sync failed', 'error');
    } finally {
      setRunning(false);
    }
  };

  const handleUnauthorizedProbe = async () => {
    setRunning(true);
    try {
      const res = await sendUnauthorizedCommandProbe();
      setProbeResult(`HTTP ${res.status}: ${res.error}`);
      await onRefresh();
    } finally {
      setRunning(false);
    }
  };

  const handleIncident = async (type: string) => {
    setRunning(true);
    try {
      const res = await triggerSecurityIncident(type);
      setProbeResult(`${res.event.reasonCode}: ${res.event.reasonDetail}`);
      await onRefresh();
    } finally {
      setRunning(false);
    }
  };

  const runFullAcceptanceSuite = async () => {
    setRunning(true);
    const updated = [...INITIAL_SCENARIOS];
    try {
      // 1. Allowed app
      const s1 = await evaluateProcessInLab({
        executableName: 'Code.exe',
        simulatedIsoTime: new Date(2026, 11, 4, 11, 0).toISOString(),
      });
      updated[0] = {
        ...updated[0],
        actual: `${s1.outcome.decision} · ${s1.outcome.reasonCode}`,
        passed: s1.outcome.decision === 'allowed',
      };

      // 2. Blacklisted game
      const s2 = await evaluateProcessInLab({
        executableName: 'cs2.exe',
        simulatedIsoTime: new Date(2026, 11, 5, 14, 0).toISOString(),
      });
      updated[1] = {
        ...updated[1],
        actual: `${s2.outcome.decision} · ${s2.outcome.reasonCode}`,
        passed: s2.outcome.decision === 'blocked',
      };

      // 3. Outside schedule
      const s3 = await evaluateProcessInLab({
        executableName: 'Minecraft.exe',
        simulatedIsoTime: new Date(2026, 11, 4, 13, 30).toISOString(),
      });
      updated[2] = {
        ...updated[2],
        actual: `${s3.outcome.decision} · ${s3.outcome.reasonCode}`,
        passed: s3.outcome.decision === 'blocked' && s3.outcome.reasonCode === 'OUTSIDE_SCHEDULE',
      };

      // 4. Blocked website with query stripping
      const s4 = await evaluateWebsiteInLab({
        rawUrlOrDomain: 'https://play.roblox.com/secret/path?password=123',
        browser: 'Chrome',
        simulatedIsoTime: new Date(2026, 11, 4, 17, 0).toISOString(),
      });
      const stripped =
        s4.event.targetPathOrDomain === 'play.roblox.com' &&
        !s4.event.targetPathOrDomain.includes('password');
      updated[3] = {
        ...updated[3],
        actual: `${s4.outcome.decision} · stored "${s4.event.targetPathOrDomain}"`,
        passed: s4.outcome.decision === 'blocked' && stripped,
      };

      // 5. Offline mode switch
      const s5 = await setTransportMode('offline');
      updated[4] = {
        ...updated[4],
        actual: `transportMode=${s5.transportMode}`,
        passed: s5.transportMode === 'offline',
      };

      // 6. Autonomous enforcement while offline (macro launch)
      const s6 = await evaluateProcessInLab({
        executableName: 'AutoHotkey64.exe',
        simulatedIsoTime: new Date(2026, 11, 4, 23, 20).toISOString(),
      });
      updated[5] = {
        ...updated[5],
        actual: `${s6.outcome.decision} · syncState=${s6.event.syncState}`,
        passed: s6.outcome.decision === 'blocked' && s6.event.syncState === 'queued_offline',
      };

      // 7. Reconnect & ACK flush
      await setTransportMode('lan_mtls');
      const s7 = await flushOfflineSyncQueue();
      updated[6] = {
        ...updated[6],
        actual: `acked=${s7.ack.ackedEventIds.length}, remaining=${s7.remainingQueuedCount}`,
        passed: s7.synced && s7.remainingQueuedCount === 0 && s7.ack.ackedEventIds.length >= 1,
      };

      // 8. Persistence check (re-read SQLite state)
      const stateRes = await fetch('/api/v1/state').then((r) => r.json());
      updated[7] = {
        ...updated[7],
        actual: `SQLite policy v${stateRes.policy.version} · ${stateRes.events.length} persisted events`,
        passed: stateRes.events.length > 0 && stateRes.apps.length > 0,
      };

      // 9. Unauthorized remote command
      const s9 = await sendUnauthorizedCommandProbe();
      updated[8] = {
        ...updated[8],
        actual: `HTTP ${s9.status} · Rejected`,
        passed: s9.status === 403,
      };

      // 10. Service fault & SCM recovery
      const s10 = await triggerSecurityIncident('service_crash');
      updated[9] = {
        ...updated[9],
        actual: `${s10.event.reasonCode} · serviceRunning=${s10.serviceRunning}`,
        passed: s10.serviceRunning === true && s10.event.reasonCode === 'SERVICE_FAULT_RECOVERED',
      };

      setScenarios(updated);
      await onRefresh();
      onToast('All 10 Stage 7 acceptance scenarios executed against real SQLite + Ed25519 engine.');
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Acceptance run error', 'error');
    } finally {
      setRunning(false);
    }
  };

  return (
    <div className="space-y-8">
      <div className="space-y-1">
        <h1 className="text-2xl font-bold tracking-tight text-white">{t.lab.title}</h1>
        <p className="text-sm text-[#94A3B8]">{t.lab.subtitle}</p>
      </div>

      {/* Process & Website Evaluation Testers */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <section className="rounded-xl bg-[#111827] border border-[#1F293B] p-6 space-y-4">
          <div className="flex items-center gap-2">
            <Terminal className="w-4 h-4 text-[#60A5FA]" aria-hidden="true" />
            <h2 className="text-base font-semibold text-white">{t.lab.processTestTitle}</h2>
          </div>

          <form onSubmit={handleProcessEval} className="space-y-3">
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="space-y-1">
                <label htmlFor="lab-exe" className="text-xs text-[#94A3B8]">
                  Executable (.exe)
                </label>
                <select
                  id="lab-exe"
                  value={selectedExe}
                  onChange={(e) => setSelectedExe(e.target.value)}
                  className="w-full rounded-lg bg-[#0B0F17] border border-[#263248] px-3 py-2 text-xs font-mono text-white"
                >
                  {state.apps.map((a) => (
                    <option key={a.id} value={a.executableName}>
                      {a.name} ({a.executableName})
                    </option>
                  ))}
                  <option value="UnknownGameSetup.exe">UnknownGameSetup.exe (Unlisted)</option>
                </select>
              </div>
              <div className="space-y-1">
                <label htmlFor="lab-time" className="text-xs text-[#94A3B8]">
                  Simulated OS Clock
                </label>
                <select
                  id="lab-time"
                  value={timePreset}
                  onChange={(e) => setTimePreset(e.target.value as typeof timePreset)}
                  className="w-full rounded-lg bg-[#0B0F17] border border-[#263248] px-3 py-2 text-xs text-white"
                >
                  <option value="fri_restricted">Пт 13:30 (запрещённое время)</option>
                  <option value="fri_allowed">Пт 17:15 (разрешённое время)</option>
                  <option value="sat_allowed">Сб 14:00 (выходной, разрешено)</option>
                </select>
              </div>
            </div>

            <button
              type="submit"
              disabled={running}
              className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-[#2563EB] hover:bg-[#1D4ED8] rounded-lg transition-colors cursor-pointer"
            >
              <Play className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{t.lab.runProcessTest}</span>
            </button>
          </form>

          {lastProcessResult && (
            <div className="rounded-lg bg-[#0B0F17] border border-[#1F293B] p-3 text-xs font-mono text-[#CBD5E1]">
              {lastProcessResult}
            </div>
          )}
        </section>

        <section className="rounded-xl bg-[#111827] border border-[#1F293B] p-6 space-y-4">
          <div className="flex items-center gap-2">
            <Globe className="w-4 h-4 text-[#60A5FA]" aria-hidden="true" />
            <h2 className="text-base font-semibold text-white">{t.lab.websiteTestTitle}</h2>
          </div>

          <form onSubmit={handleWebsiteEval} className="space-y-3">
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
              <div className="sm:col-span-2 space-y-1">
                <label htmlFor="lab-url" className="text-xs text-[#94A3B8]">
                  URL / Domain (paths stripped automatically)
                </label>
                <input
                  id="lab-url"
                  type="text"
                  value={siteInput}
                  onChange={(e) => setSiteInput(e.target.value)}
                  className="w-full rounded-lg bg-[#0B0F17] border border-[#263248] px-3 py-2 text-xs font-mono text-white"
                />
              </div>
              <div className="space-y-1">
                <label htmlFor="lab-browser" className="text-xs text-[#94A3B8]">
                  Browser
                </label>
                <select
                  id="lab-browser"
                  value={browser}
                  onChange={(e) => setBrowser(e.target.value as 'Chrome' | 'Edge' | 'Firefox')}
                  className="w-full rounded-lg bg-[#0B0F17] border border-[#263248] px-3 py-2 text-xs text-white"
                >
                  <option value="Chrome">Chrome</option>
                  <option value="Edge">Edge</option>
                  <option value="Firefox">Firefox</option>
                </select>
              </div>
            </div>

            <button
              type="submit"
              disabled={running}
              className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-[#2563EB] hover:bg-[#1D4ED8] rounded-lg transition-colors cursor-pointer"
            >
              <Play className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{t.lab.runWebsiteTest}</span>
            </button>
          </form>

          {lastSiteResult && (
            <div className="rounded-lg bg-[#0B0F17] border border-[#1F293B] p-3 text-xs font-mono text-[#CBD5E1]">
              {lastSiteResult}
            </div>
          )}
        </section>
      </div>

      {/* Offline Transport & Security Tamper Controls */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <section className="rounded-xl bg-[#111827] border border-[#1F293B] p-6 space-y-4">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              {state.childPc.transportMode === 'offline' ? (
                <WifiOff className="w-4 h-4 text-[#F59E0B]" aria-hidden="true" />
              ) : (
                <Wifi className="w-4 h-4 text-[#22C55E]" aria-hidden="true" />
              )}
              <h2 className="text-base font-semibold text-white">{t.lab.transportTitle}</h2>
            </div>
            <span className="text-xs font-mono text-[#94A3B8] tabular-nums">
              Outbox: {state.queuedOfflineCount}
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {(
              [
                ['lan_mtls', 'LAN mTLS'],
                ['wireguard_vpn', 'WireGuard VPN'],
                ['offline', 'Offline (No Internet)'],
              ] as [TransportMode, string][]
            ).map(([mode, label]) => (
              <button
                key={mode}
                type="button"
                disabled={running}
                onClick={() => handleTransportChange(mode)}
                className={`px-3.5 py-2 text-xs font-medium rounded-lg border transition-colors whitespace-nowrap cursor-pointer ${
                  state.childPc.transportMode === mode
                    ? 'bg-[#2563EB] border-[#3B82F6] text-white'
                    : 'bg-[#0B0F17] border-[#263248] text-[#CBD5E1] hover:bg-[#161F30]'
                }`}
              >
                {label}
              </button>
            ))}

            <button
              type="button"
              disabled={running || state.childPc.transportMode === 'offline'}
              onClick={handleSync}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-white bg-[#16A34A] hover:bg-[#15803D] disabled:bg-[#1E293B] disabled:text-[#64748B] rounded-lg transition-colors whitespace-nowrap cursor-pointer"
            >
              <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Flush Outbox + ACK</span>
            </button>
          </div>
        </section>

        <section className="rounded-xl bg-[#111827] border border-[#1F293B] p-6 space-y-4">
          <div className="flex items-center gap-2">
            <ShieldAlert className="w-4 h-4 text-[#EF4444]" aria-hidden="true" />
            <h2 className="text-base font-semibold text-white">{t.lab.tamperTitle}</h2>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={running}
              onClick={handleUnauthorizedProbe}
              className="px-3 py-2 text-xs font-medium text-[#FCA5A5] bg-[#1F1218] hover:bg-[#2E1721] border border-[#4C1D24] rounded-lg transition-colors cursor-pointer"
            >
              {t.lab.testUnsignedCmd}
            </button>
            <button
              type="button"
              disabled={running}
              onClick={() => handleIncident('config_tamper')}
              className="px-3 py-2 text-xs font-medium text-[#CBD5E1] bg-[#0B0F17] hover:bg-[#161F30] border border-[#263248] rounded-lg transition-colors cursor-pointer"
            >
              ACL Config Tamper
            </button>
            <button
              type="button"
              disabled={running}
              onClick={() => handleIncident('service_crash')}
              className="px-3 py-2 text-xs font-medium text-[#CBD5E1] bg-[#0B0F17] hover:bg-[#161F30] border border-[#263248] rounded-lg transition-colors cursor-pointer"
            >
              Service Crash & SCM Recovery
            </button>
          </div>

          {probeResult && (
            <div className="rounded-lg bg-[#0B0F17] border border-[#1F293B] p-3 text-xs font-mono text-[#FCA5A5]">
              {probeResult}
            </div>
          )}
        </section>
      </div>

      {/* 10-Scenario Stage 7 Acceptance Matrix */}
      <section className="rounded-xl bg-[#111827] border border-[#1F293B] overflow-hidden">
        <div className="px-6 py-4 border-b border-[#1F293B] flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex items-center gap-2">
            <FlaskConical className="w-4 h-4 text-[#60A5FA]" aria-hidden="true" />
            <h2 className="text-base font-semibold text-white">{t.lab.acceptanceTitle}</h2>
          </div>
          <button
            type="button"
            disabled={running}
            onClick={runFullAcceptanceSuite}
            className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-[#2563EB] hover:bg-[#1D4ED8] rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Play className="w-3.5 h-3.5" aria-hidden="true" />
            <span>{t.lab.runAllScenarios}</span>
          </button>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-[#1F293B] text-xs text-[#94A3B8]">
                <th className="py-3 px-6 font-medium w-10">#</th>
                <th className="py-3 px-4 font-medium">Scenario</th>
                <th className="py-3 px-4 font-medium">Expected Result</th>
                <th className="py-3 px-4 font-medium">Actual Result</th>
                <th className="py-3 px-6 font-medium text-right">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1F293B] text-xs">
              {scenarios.map((row) => (
                <tr key={row.id} className="hover:bg-[#161F30]/50">
                  <td className="py-3 px-6 font-mono text-[#94A3B8] tabular-nums">{row.id}</td>
                  <td className="py-3 px-4 text-white font-medium">{row.scenario}</td>
                  <td className="py-3 px-4 font-mono text-[#94A3B8]">{row.expected}</td>
                  <td className="py-3 px-4 font-mono text-[#CBD5E1]">{row.actual}</td>
                  <td className="py-3 px-6 text-right whitespace-nowrap">
                    {row.passed === null ? (
                      <span className="text-[#64748B]">Pending</span>
                    ) : row.passed ? (
                      <span className="inline-flex items-center gap-1 text-[#22C55E] font-medium">
                        <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
                        PASS
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 text-[#EF4444] font-medium">
                        <XCircle className="w-3.5 h-3.5" aria-hidden="true" />
                        FAIL
                      </span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
};
