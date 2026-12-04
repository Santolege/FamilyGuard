import React, { useCallback, useEffect, useState } from 'react';
import {
  FileCode2,
  FlaskConical,
  KeyRound,
  Layers,
  RefreshCw,
  Shield,
  SlidersHorizontal,
} from 'lucide-react';
import type { Locale } from './core/types';
import { TRANSLATIONS } from './i18n/translations';
import {
  type AppStatePayload,
  ensureParentSessionPaired,
  fetchAppState,
  flushOfflineSyncQueue,
  sendSignedParentCommand,
} from './services/api';
import { ArchitectureView } from './components/ArchitectureView';
import { ParentDashboardView } from './components/ParentDashboardView';
import { PolicySyncLabView } from './components/PolicySyncLabView';
import { LicensingPairingView } from './components/LicensingPairingView';
import { NativeSourcesView } from './components/NativeSourcesView';

type TabKey = 'architecture' | 'parent' | 'lab' | 'licensing' | 'sources';

export default function App() {
  const [locale, setLocale] = useState<Locale>('ru');
  const [activeTab, setActiveTab] = useState<TabKey>('architecture');
  const [state, setState] = useState<AppStatePayload | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [toast, setToast] = useState<{ msg: string; tone: 'info' | 'error' } | null>(null);

  const t = TRANSLATIONS[locale];

  const showToast = useCallback((msg: string, tone: 'info' | 'error' = 'info') => {
    setToast({ msg, tone });
  }, []);

  useEffect(() => {
    if (!toast) return;
    const timer = setTimeout(() => setToast(null), 4000);
    return () => clearTimeout(timer);
  }, [toast]);

  const refreshState = useCallback(async () => {
    try {
      const next = await fetchAppState();
      setState(next);
      setLoadError(null);
      return next;
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : 'Unable to reach Local-First daemon');
      return null;
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    refreshState().then((initial) => {
      if (initial?.pairing.activeCode) {
        ensureParentSessionPaired(initial.pairing.activeCode).catch(() => {
          // Will retry lazily on first command
        });
      }
    });
  }, [refreshState]);

  const handleSignedCommand = async (action: string, payload: Record<string, unknown>) => {
    if (!state) return;
    setBusy(true);
    try {
      const ack = await sendSignedParentCommand(action, payload, state.pairing.activeCode);
      await refreshState();
      showToast(`Ed25519 command ${action} verified & applied (policy v${ack.newPolicyVersion}).`);
    } catch (err) {
      showToast(err instanceof Error ? err.message : 'Signed command failed', 'error');
    } finally {
      setBusy(false);
    }
  };

  const handleSyncNow = async () => {
    setBusy(true);
    try {
      const res = await flushOfflineSyncQueue();
      await refreshState();
      showToast(
        `Sync ACK: ${res.ack.ackedEventIds.length} delivered, ${res.remainingQueuedCount} queued.`
      );
    } catch (err) {
      showToast(err instanceof Error ? err.message : 'Sync failed', 'error');
    } finally {
      setBusy(false);
    }
  };

  const navItems: Array<{
    key: TabKey;
    label: string;
    shortLabel: string;
    icon: React.ReactNode;
  }> = [
    {
      key: 'architecture',
      label: t.nav.architecture,
      shortLabel: locale === 'en' ? 'Arch' : 'Схема',
      icon: <Layers className="w-4 h-4" aria-hidden="true" />,
    },
    {
      key: 'parent',
      label: t.nav.parent,
      shortLabel: locale === 'en' ? 'Parent' : locale === 'uk' ? 'Батьки' : 'Родитель',
      icon: <SlidersHorizontal className="w-4 h-4" aria-hidden="true" />,
    },
    {
      key: 'lab',
      label: t.nav.lab,
      shortLabel: locale === 'en' ? 'Tests' : 'Тесты',
      icon: <FlaskConical className="w-4 h-4" aria-hidden="true" />,
    },
    {
      key: 'licensing',
      label: t.nav.licensing,
      shortLabel: 'QR / Lic',
      icon: <KeyRound className="w-4 h-4" aria-hidden="true" />,
    },
    {
      key: 'sources',
      label: t.nav.sources,
      shortLabel: locale === 'en' ? 'Code' : 'Код',
      icon: <FileCode2 className="w-4 h-4" aria-hidden="true" />,
    },
  ];

  const handleTabChange = (nextTab: TabKey) => {
    setActiveTab(nextTab);
    if (typeof window !== 'undefined') {
      window.scrollTo({ top: 0, behavior: 'instant' as ScrollBehavior });
    }
  };

  const activeNavLabel = navItems.find((i) => i.key === activeTab)?.label ?? t.nav.architecture;

  return (
    <div className="min-h-screen bg-[#0B0F17] text-[#E6EDF5] flex flex-col lg:flex-row">
      {/* Desktop Left Sidebar (256px sticky) */}
      <aside className="hidden lg:flex lg:flex-col lg:w-64 lg:shrink-0 lg:sticky lg:top-0 lg:h-screen border-r border-[#1F293B] bg-[#0D131F]">
        <div className="h-16 px-6 flex items-center gap-2.5 border-b border-[#1F293B] shrink-0">
          <Shield className="w-5 h-5 text-[#3B82F6] shrink-0" aria-hidden="true" />
          <span className="text-base font-bold tracking-tight text-white whitespace-nowrap">
            {t.appName}
          </span>
        </div>

        <nav aria-label="Primary navigation" className="flex-1 px-3 py-4 space-y-1 overflow-y-auto">
          {navItems.map((item) => {
            const active = item.key === activeTab;
            return (
              <button
                key={item.key}
                type="button"
                onClick={() => handleTabChange(item.key)}
                className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm font-medium transition-colors whitespace-nowrap cursor-pointer ${
                  active
                    ? 'bg-[#1B263B] text-white'
                    : 'text-[#94A3B8] hover:text-white hover:bg-[#141D2E]'
                }`}
              >
                <span className={active ? 'text-[#60A5FA]' : 'text-[#64748B]'}>{item.icon}</span>
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        {/* Monitored PC Summary + Locale Switcher */}
        <div className="p-4 border-t border-[#1F293B] space-y-4 shrink-0">
          {state && (
            <div className="space-y-1 text-xs">
              <div className="font-medium text-white truncate">{state.childPc.deviceName}</div>
              <div
                className={
                  state.childPc.transportMode === 'offline' ? 'text-[#F59E0B]' : 'text-[#22C55E]'
                }
              >
                {state.childPc.transportMode === 'offline'
                  ? t.topbar.offlineBadge
                  : t.topbar.pairedReady}
              </div>
            </div>
          )}

          <div
            role="group"
            aria-label="Language switcher"
            className="grid grid-cols-3 gap-1 p-1 bg-[#0B0F17] rounded-lg border border-[#1F293B]"
          >
            {(['ru', 'en', 'uk'] as Locale[]).map((code) => (
              <button
                key={code}
                type="button"
                onClick={() => setLocale(code)}
                className={`py-1 text-xs font-semibold rounded-md transition-colors uppercase cursor-pointer ${
                  locale === code
                    ? 'bg-[#2563EB] text-white'
                    : 'text-[#94A3B8] hover:text-white'
                }`}
              >
                {code}
              </button>
            ))}
          </div>
        </div>
      </aside>

      {/* Main Content Workspace */}
      <div className="flex-1 flex flex-col min-w-0 pb-16 lg:pb-0">
        {/* Contextual Top Bar (Solid opaque background so scrolled content never ghosts through) */}
        <header className="h-14 lg:h-16 px-4 sm:px-6 lg:px-8 border-b border-[#1F293B] bg-[#0B0F17] flex items-center justify-between gap-4 sticky top-0 z-20">
          <div className="flex items-center gap-2 text-sm min-w-0">
            <span className="hidden sm:inline font-semibold text-[#94A3B8] whitespace-nowrap shrink-0">
              {t.topbar.sectionPrefix}
            </span>
            <span className="hidden sm:inline text-[#475569]" aria-hidden="true">/</span>
            <span className="font-semibold text-white truncate">{activeNavLabel}</span>
          </div>

          <div className="flex items-center gap-2.5 shrink-0">
            {/* Compact mobile locale toggle */}
            <button
              type="button"
              onClick={() =>
                setLocale((prev) => (prev === 'ru' ? 'en' : prev === 'en' ? 'uk' : 'ru'))
              }
              aria-label="Switch language"
              className="lg:hidden px-2.5 py-1.5 text-xs font-semibold uppercase text-[#CBD5E1] bg-[#161F30] border border-[#263248] rounded-lg cursor-pointer"
            >
              {locale}
            </button>

            <button
              type="button"
              disabled={busy || !state || state.childPc.transportMode === 'offline'}
              onClick={handleSyncNow}
              aria-label={t.topbar.syncNow}
              className="inline-flex items-center gap-2 px-3 sm:px-3.5 py-2 text-xs font-semibold text-white bg-[#2563EB] hover:bg-[#1D4ED8] disabled:bg-[#1E293B] disabled:text-[#64748B] rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${busy ? 'animate-spin' : ''}`} aria-hidden="true" />
              <span className="hidden sm:inline">{busy ? t.topbar.syncing : t.topbar.syncNow}</span>
            </button>
          </div>
        </header>

        {/* Toast Banner */}
        {toast && (
          <div
            role="status"
            className={`mx-4 sm:mx-6 lg:mx-8 mt-4 px-4 py-2.5 rounded-lg border text-xs font-medium ${
              toast.tone === 'error'
                ? 'bg-[#1F1218] border-[#7F1D1D] text-[#FCA5A5]'
                : 'bg-[#0F1F38] border-[#1D4ED8] text-[#BFDBFE]'
            }`}
          >
            {toast.msg}
          </div>
        )}

        {/* Active View Viewport */}
        <main className="flex-1 px-4 sm:px-6 lg:px-8 py-6 lg:py-8 max-w-[1280px] w-full mx-auto">
          {loading && !state ? (
            <div className="space-y-4 animate-pulse">
              <div className="h-8 bg-[#111827] rounded-lg w-1/3" />
              <div className="grid grid-cols-1 sm:grid-cols-4 gap-4">
                {[1, 2, 3, 4].map((n) => (
                  <div key={n} className="h-28 bg-[#111827] rounded-xl border border-[#1F293B]" />
                ))}
              </div>
              <div className="h-72 bg-[#111827] rounded-xl border border-[#1F293B]" />
            </div>
          ) : loadError ? (
            <div className="rounded-xl bg-[#111827] border border-[#7F1D1D] p-6 space-y-3">
              <div className="text-sm font-semibold text-[#FCA5A5]">{loadError}</div>
              <button
                type="button"
                onClick={() => refreshState()}
                className="px-4 py-2 text-xs font-semibold text-white bg-[#2563EB] rounded-lg cursor-pointer"
              >
                Retry Connection
              </button>
            </div>
          ) : (
            <>
              {activeTab === 'architecture' && (
                <ArchitectureView t={t} locale={locale} onNavigate={handleTabChange} />
              )}
              {activeTab === 'parent' && state && (
                <ParentDashboardView
                  t={t}
                  state={state}
                  busy={busy}
                  onCommand={handleSignedCommand}
                  onSyncNow={handleSyncNow}
                />
              )}
              {activeTab === 'lab' && state && (
                <PolicySyncLabView
                  t={t}
                  state={state}
                  onRefresh={async () => {
                    await refreshState();
                  }}
                  onToast={showToast}
                />
              )}
              {activeTab === 'licensing' && state && (
                <LicensingPairingView
                  t={t}
                  state={state}
                  onRefresh={async () => {
                    await refreshState();
                  }}
                  onToast={showToast}
                />
              )}
              {activeTab === 'sources' && <NativeSourcesView t={t} />}
            </>
          )}
        </main>
      </div>

      {/* Mobile Compact Bottom Navigation (<= 56px, well under 15% sticky cap) */}
      <nav
        aria-label="Mobile navigation"
        className="lg:hidden fixed bottom-0 inset-x-0 h-14 bg-[#0D131F] border-t border-[#1F293B] grid grid-cols-5 z-30"
      >
        {navItems.map((item) => {
          const active = item.key === activeTab;
          return (
            <button
              key={item.key}
              type="button"
              aria-label={item.label}
              onClick={() => handleTabChange(item.key)}
              className={`flex flex-col items-center justify-center gap-0.5 text-[11px] font-medium cursor-pointer ${
                active ? 'text-[#60A5FA]' : 'text-[#94A3B8]'
              }`}
            >
              {item.icon}
              <span className="truncate max-w-[72px]">{item.shortLabel}</span>
            </button>
          );
        })}
      </nav>
    </div>
  );
}
