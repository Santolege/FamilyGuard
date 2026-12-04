import React from 'react';
import {
  ArrowRightLeft,
  Database,
  HardDrive,
  KeyRound,
  Layers,
  Lock,
  Monitor,
  ShieldCheck,
  Smartphone,
  Wifi,
} from 'lucide-react';
import type { Locale } from '../core/types';
import type { Translations } from '../i18n/translations';

interface ArchitectureViewProps {
  t: Translations;
  locale: Locale;
  onNavigate: (tab: 'parent' | 'lab' | 'licensing' | 'sources') => void;
}

const STACK_ROWS: Record<
  Locale,
  Array<{ subsystem: string; tech: string; mechanism: string }>
> = {
  ru: [
    {
      subsystem: '1. Клиент Windows 10/11',
      tech: 'C# / .NET 10 LTS Windows Service + WPF UI',
      mechanism:
        'Основная предзапусковая блокировка через штатный Windows AppLocker (AppIDSvc, AuditOnly → Enforced, все редакции Win 11 и Win 10 2004+ с KB 5024351, резервная копия baseline и откат); строго отделённый мониторинг ETW + Event Log (8003/8004); IPC Named Pipes (Admin ACL). IFEO вынесен в Experimental (выкл.).',
    },
    {
      subsystem: '2. Родительское Android',
      tech: 'Kotlin 2 + Jetpack Compose (Material 3 Dark)',
      mechanism:
        'Android Keystore / StrongBox (Ed25519), NSD (mDNS) поиск ПК в LAN, детектор туннеля WireGuard, локальный кэш Room + SQLCipher, биометрическая авторизация родителя.',
    },
    {
      subsystem: '3. Родительское iOS / iPadOS',
      tech: 'Swift 6 + SwiftUI (Dark Theme)',
      mechanism:
        'CryptoKit (Curve25519.Signing) + Keychain/Face ID, Network.framework (NWBrowser Bonjour + TLS 1.3 mTLS), локальная SQLite, адаптация под iPhone и iPad.',
    },
    {
      subsystem: '4. Локальная БД (Local-First)',
      tech: 'SQLite 3 + SQLCipher (AES-256, WAL)',
      mechanism:
        'Единая схема таблиц (policy_config, app_rules, website_rules, guard_events, used_nonces). Ключ шифрования защищён DPAPI (Windows) / Keystore (Android) / Keychain (iOS).',
    },
    {
      subsystem: '5. Передача данных P2P',
      tech: 'TLS 1.3 mTLS (LAN) + WireGuard VPN + Protobuf v3',
      mechanism:
        'Прямое соединение в LAN через _familyguard._tcp.local, удалённое через WireGuard. Каждая команда дополнительно подписана Ed25519 с одноразовым nonce и TTL.',
    },
    {
      subsystem: '6. Лицензирование',
      tech: 'Офлайн-файл .fglic (Ed25519) + SHA-256 отпечаток',
      mechanism:
        'Необратимый двойной SHA-256 от Installation ID + UUID материнской платы + серийного номера диска + MachineGuid с солью. Проверка 100% локально без сервера.',
    },
    {
      subsystem: '7. Уведомления',
      tech: 'Локальные системные уведомления (LAN/VPN Push)',
      mechanism:
        'Доставка при активном соединении LAN или WireGuard без облачных посредников; при разрыве события буферизуются и приходят сводным пакетом после ACK.',
    },
  ],
  en: [
    {
      subsystem: '1. Windows 10/11 Client',
      tech: 'C# / .NET 10 LTS Windows Service + WPF UI',
      mechanism:
        'Primary pre-execution control via native Windows AppLocker (AppIDSvc, AuditOnly → Enforced, all Win 11 editions & Win 10 2004+ with KB 5024351, baseline backup & rollback); strictly separated ETW + AppLocker Event Log (8003/8004) telemetry; Admin-verified Named Pipe IPC. IFEO isolated in Experimental (off by default).',
    },
    {
      subsystem: '2. Android Parent App',
      tech: 'Kotlin 2 + Jetpack Compose (Material 3 Dark)',
      mechanism:
        'Android Keystore / StrongBox (Ed25519), NSD (mDNS) LAN discovery, WireGuard interface detection, Room + SQLCipher local store, biometric parent lock.',
    },
    {
      subsystem: '3. iOS / iPadOS Parent App',
      tech: 'Swift 6 + SwiftUI (Dark Theme)',
      mechanism:
        'CryptoKit (Curve25519.Signing) + Keychain/Face ID, Network.framework (NWBrowser Bonjour + TLS 1.3 mTLS), local SQLite cache, adaptive iPhone/iPad UI.',
    },
    {
      subsystem: '4. Local Database (Local-First)',
      tech: 'SQLite 3 + SQLCipher (AES-256, WAL)',
      mechanism:
        'Shared schema (policy_config, app_rules, website_rules, guard_events, used_nonces). Encryption key sealed by DPAPI (Windows), Keystore (Android), and Keychain (iOS).',
    },
    {
      subsystem: '5. Peer-to-Peer Transport',
      tech: 'TLS 1.3 mTLS (LAN) + WireGuard VPN + Protobuf v3',
      mechanism:
        'Direct LAN connection via _familyguard._tcp.local; remote internet via WireGuard tunnel. Application-layer Ed25519 signatures + single-use nonces on every command.',
    },
    {
      subsystem: '6. Offline Licensing',
      tech: 'Signed .fglic (Ed25519) + Irreversible SHA-256 Digest',
      mechanism:
        'Double-round salted SHA-256 of Installation ID + Motherboard UUID + Disk Serial + MachineGuid. Raw serials never stored or transmitted. Verified 100% offline.',
    },
    {
      subsystem: '7. Notifications',
      tech: 'Local OS Notifications over LAN/VPN Peer Stream',
      mechanism:
        'Real-time local alerts when connected via LAN or WireGuard without cloud push brokers; offline incidents flush in an ACKed batch upon reconnect.',
    },
  ],
  uk: [
    {
      subsystem: '1. Клієнт Windows 10/11',
      tech: 'C# / .NET 10 LTS Windows Service + WPF UI',
      mechanism:
        'Основне блокування до запуску через штатний Windows AppLocker (AppIDSvc, AuditOnly → Enforced, усі редакції Win 11 та Win 10 2004+ з KB 5024351, резервна копія та відкат); окремий моніторинг ETW + Event Log (8003/8004); Named Pipe IPC (Admin ACL).',
    },
    {
      subsystem: '2. Android для батьків',
      tech: 'Kotlin 2 + Jetpack Compose (Material 3 Dark)',
      mechanism:
        'Android Keystore (Ed25519), NSD (mDNS) пошук ПК у LAN, підтримка тунелю WireGuard, локальна база Room + SQLCipher, біометрія.',
    },
    {
      subsystem: '3. iOS / iPadOS для батьків',
      tech: 'Swift 6 + SwiftUI (Dark Theme)',
      mechanism:
        'CryptoKit (Curve25519.Signing) + Keychain/Face ID, Network.framework (NWBrowser Bonjour + TLS 1.3 mTLS), локальна SQLite.',
    },
    {
      subsystem: '4. Локальна БД (Local-First)',
      tech: 'SQLite 3 + SQLCipher (AES-256, WAL)',
      mechanism:
        'Єдина схема таблиць для правил, подій і черги синхронізації з шифруванням ключа через DPAPI / Keystore / Keychain.',
    },
    {
      subsystem: '5. Передача даних P2P',
      tech: 'TLS 1.3 mTLS (LAN) + WireGuard VPN + Protobuf v3',
      mechanism:
        'Пряме з’єднання в локальній мережі та віддалене через WireGuard. Кожна команда підписана Ed25519 з nonce.',
    },
    {
      subsystem: '6. Ліцензування',
      tech: 'Офлайн-файл .fglic (Ed25519) + SHA-256 відбиток',
      mechanism:
        'Незворотний хеш обладнання без збереження відкритих серійних номерів. Повністю локальна перевірка без сервера.',
    },
    {
      subsystem: '7. Сповіщення',
      tech: 'Локальні системні сповіщення без хмарного сервера',
      mechanism:
        'Миттєві сповіщення в LAN/WireGuard і пакетна доставка після відновлення зв’язку з підтвердженням ACK.',
    },
  ],
};

const REPO_TREE = `familyguard/
├── native/
│   ├── windows-client/
│   │   ├── FamilyGuard.Windows.sln           # Visual Studio Solution (.NET 10 LTS)
│   │   ├── WINDOWS_SETUP_AND_TEST_GUIDE.md   # Сравнение, матрица .NET 10/ОС и тест на ВМ
│   │   ├── scripts/
│   │   │   ├── install-service.ps1           # AppIDSvc, baseline AppLocker, DACL, SCM Recovery
│   │   │   └── uninstall-service.ps1         # Чистое удаление и возврат AppLocker baseline
│   │   ├── FamilyGuard.Core/                 # PolicyEngine, SQLite WAL, OsCompatibilityEvaluator
│   │   ├── FamilyGuard.Service/              # Session 0: AppLocker Engine, ETW+8003/8004, IPC
│   │   ├── FamilyGuard.UI/                   # Session 1: WPF Dark Desktop UI (AuditOnly/Enforced/Rollback)
│   │   ├── FamilyGuard.Tests/                # xUnit unit + isolated Windows VM integration tests
│   │   └── FamilyGuard.Blocker/              # [Experimental / Disabled by default] IFEO stub
│   ├── shared-protocol/                      # schema.sql + familyguard_v1.proto
│   ├── android-parent/                       # Kotlin Keystore Ed25519 + NSD mDNS
│   └── ios-parent/                           # SwiftUI CryptoKit + Bonjour NWBrowser
├── src/core/                                 # Shared TS Engine + 9/9 passing node:test specs
└── server/ + server.ts                       # Local-First SQLite API & Web Workbench`;

const ROADMAP: Record<Locale, Array<{ stage: string; title: string; status: string; detail: string }>> = {
  ru: [
    { stage: 'Этап 1', title: 'Архитектура, БД, криптография и ядро', status: 'Выполнено (проверено)', detail: 'Схема SQLite, Protobuf v3, движок политик, Ed25519, офлайн-очередь и веб-консоль.' },
    { stage: 'Этап 2.1', title: 'Windows Client (.NET 10 LTS · AppLocker)', status: 'Реализовано (тест на ВМ Windows)', detail: 'Штатный Windows AppLocker (AuditOnly → Enforced, baseline-откат), отдельный ETW + 8003/8004 мониторинг, оценка совместимости ОС, WPF UI и xUnit/VM-тесты.' },
    { stage: 'Этап 3', title: 'Android Parent App', status: 'Криптомодуль готов', detail: 'Сборка экранов Jetpack Compose, QR-сканера CameraX и локальной БД Room/SQLCipher.' },
    { stage: 'Этап 4', title: 'iOS Parent App', status: 'Криптомодуль готов', detail: 'Сборка SwiftUI-интерфейса, AVFoundation QR-сопряжения и Bonjour mTLS-клиента.' },
    { stage: 'Этап 5', title: 'Синхронизация LAN + WireGuard', status: 'Протокол проверен', detail: 'Очередь с UUID-дедупликацией и ACK; интеграция конфигов WireGuard.' },
    { stage: 'Этап 6', title: 'Лицензирование и самозащита', status: 'Ядро проверено', detail: 'Подписанный .fglic, необратимый SHA-256 отпечаток, Authenticode и NTFS DACL.' },
    { stage: 'Этап 7', title: 'Приёмочное тестирование на ВМ Windows', status: 'xUnit + план ВМ готовы', detail: 'Проверка на изолированной ВМ со снимком: AuditOnly (8003) → Enforced (8004) → откат.' },
  ],
  en: [
    { stage: 'Stage 1', title: 'Architecture, DB, Crypto & Core Engine', status: 'Completed (Verified)', detail: 'SQLite schema, Protobuf v3, policy engine, Ed25519, offline queue, and web console.' },
    { stage: 'Stage 2.1', title: 'Windows Client (.NET 10 LTS · AppLocker)', status: 'Implemented (Verify on Windows VM)', detail: 'Native Windows AppLocker (AuditOnly → Enforced, baseline rollback), decoupled ETW + 8003/8004 telemetry, OS compatibility evaluator, WPF UI, and xUnit/VM tests.' },
    { stage: 'Stage 3', title: 'Android Parent App', status: 'Crypto Module Ready', detail: 'Jetpack Compose screens, CameraX QR pairing, and Room/SQLCipher local storage.' },
    { stage: 'Stage 4', title: 'iOS Parent App', status: 'Crypto Module Ready', detail: 'SwiftUI interface, AVFoundation QR pairing, and Network.framework mTLS client.' },
    { stage: 'Stage 5', title: 'LAN + WireGuard Sync', status: 'Protocol Verified', detail: 'Idempotent UUID outbox & ACK verified in core; WireGuard tunnel profile onboarding.' },
    { stage: 'Stage 6', title: 'Licensing & Tamper Protection', status: 'Core Verified', detail: 'Signed .fglic, irreversible SHA-256 hardware digest, Authenticode, and NTFS DACL hardening.' },
    { stage: 'Stage 7', title: 'Windows VM Acceptance Testing', status: 'xUnit + VM Guide Ready', detail: 'Snapshot-backed Windows VM validation: AuditOnly (8003) → Enforced (8004) → clean rollback.' },
  ],
  uk: [
    { stage: 'Етап 1', title: 'Архітектура, БД, криптографія та ядро', status: 'Виконано (перевірено)', detail: 'Схема SQLite, Protobuf v3, рушій політик, Ed25519 та офлайн-черга.' },
    { stage: 'Етап 2.1', title: 'Windows Client (.NET 10 LTS · AppLocker)', status: 'Реалізовано (тест на ВМ Windows)', detail: 'Штатний Windows AppLocker (AuditOnly → Enforced, відкат baseline), окремий ETW + 8003/8004, оцінка сумісності ОС, WPF UI та xUnit/ВМ-тести.' },
    { stage: 'Етап 3', title: 'Android Parent App', status: 'Криптомодуль готовий', detail: 'Екрани Jetpack Compose, QR-сканер і локальна БД Room/SQLCipher.' },
    { stage: 'Етап 4', title: 'iOS Parent App', status: 'Криптомодуль готовий', detail: 'Інтерфейс SwiftUI, QR-спарення та Bonjour mTLS.' },
    { stage: 'Етап 5', title: 'Синхронізація LAN + WireGuard', status: 'Протокол перевірено', detail: 'Ідемпотентна черга з UUID-дедуплікацією та ACK.' },
    { stage: 'Етап 6', title: 'Ліцензування та самозахист', status: 'Ядро перевірено', detail: 'Підписаний .fglic, незворотний SHA-256 відбиток, Authenticode та NTFS DACL.' },
    { stage: 'Етап 7', title: 'Приймальне тестування на ВМ Windows', status: 'xUnit + план ВМ готові', detail: 'Перевірка на ізольованій ВМ зі знімком: AuditOnly (8003) → Enforced (8004) → відкат.' },
  ],
};

export const ArchitectureView: React.FC<ArchitectureViewProps> = ({ t, locale, onNavigate }) => {
  const stackRows = STACK_ROWS[locale];
  const roadmapRows = ROADMAP[locale];

  return (
    <div className="space-y-8">
      {/* Intro & Honest Engineering Scope */}
      <section className="space-y-4">
        <div className="flex flex-col gap-3 lg:flex-row lg:items-end lg:justify-between">
          <div className="max-w-3xl space-y-2">
            <h1 className="text-2xl font-bold tracking-tight text-white lg:text-3xl">
              {t.architecture.title}
            </h1>
            <p className="text-sm leading-relaxed text-[#94A3B8]">
              {t.architecture.subtitle}
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-3 shrink-0">
            <button
              type="button"
              onClick={() => onNavigate('parent')}
              className="px-4 py-2 text-xs font-semibold text-white bg-[#2563EB] hover:bg-[#1D4ED8] rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              {t.nav.parent}
            </button>
            <button
              type="button"
              onClick={() => onNavigate('sources')}
              className="px-4 py-2 text-xs font-semibold text-[#CBD5E1] bg-[#161F30] hover:bg-[#1E293B] border border-[#263248] rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              {t.nav.sources}
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          <div className="rounded-xl bg-[#111827] border border-[#1F293B] p-5 space-y-2">
            <div className="flex items-center gap-2 text-xs font-semibold text-[#60A5FA]">
              <ShieldCheck className="w-4 h-4 shrink-0" aria-hidden="true" />
              <span>{t.architecture.honestyTitle}</span>
            </div>
            <p className="text-sm leading-relaxed text-[#CBD5E1]">{t.architecture.honestyBody}</p>
          </div>
          <div className="rounded-xl bg-[#111827] border border-[#1F293B] p-5 space-y-2">
            <div className="flex items-center gap-2 text-xs font-semibold text-[#F59E0B]">
              <Wifi className="w-4 h-4 shrink-0" aria-hidden="true" />
              <span>{t.architecture.natNoteTitle}</span>
            </div>
            <p className="text-sm leading-relaxed text-[#CBD5E1]">{t.architecture.natNoteBody}</p>
          </div>
        </div>
      </section>

      {/* Interactive System Topology */}
      <section className="rounded-xl bg-[#111827] border border-[#1F293B] p-6 space-y-5">
        <div className="flex flex-col gap-1 sm:flex-row sm:items-center sm:justify-between">
          <h2 className="text-lg font-semibold text-white">{t.architecture.topologyTitle}</h2>
          <span className="text-xs text-[#94A3B8] font-mono">
            Local-First · Zero Mandatory Cloud · TLS 1.3 mTLS + Ed25519
          </span>
        </div>

        <div className="grid grid-cols-1 gap-4 lg:grid-cols-3 items-stretch">
          {/* Windows Node */}
          <div className="rounded-lg bg-[#0E1525] border border-[#1F293B] p-5 flex flex-col justify-between space-y-4">
            <div className="space-y-3">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2.5">
                  <Monitor className="w-5 h-5 text-[#60A5FA]" aria-hidden="true" />
                  <h3 className="text-sm font-semibold text-white">FamilyGuard Client</h3>
                </div>
                <span className="text-xs font-mono text-[#94A3B8]">Windows 10/11</span>
              </div>
              <div className="space-y-2 text-xs text-[#CBD5E1] border-t border-[#1F293B] pt-3">
                <p className="flex items-start justify-between gap-2">
                  <span className="text-[#94A3B8]">Service</span>
                  <span className="font-mono text-right">.NET 10 LTS LocalSystem</span>
                </p>
                <p className="flex items-start justify-between gap-2">
                  <span className="text-[#94A3B8]">Pre-Exec Block</span>
                  <span className="font-mono text-right">AppLocker (Audit → Enforced)</span>
                </p>
                <p className="flex items-start justify-between gap-2">
                  <span className="text-[#94A3B8]">Process Monitor</span>
                  <span className="font-mono text-right">ETW + Event 8003/8004</span>
                </p>
                <p className="flex items-start justify-between gap-2">
                  <span className="text-[#94A3B8]">IPC / Storage</span>
                  <span className="font-mono text-right">Named Pipe + SQLite WAL</span>
                </p>
                <p className="flex items-start justify-between gap-2">
                  <span className="text-[#94A3B8]">Desktop UI</span>
                  <span className="font-mono text-right">WPF Dark App (Session 1)</span>
                </p>
              </div>
            </div>
            <div className="pt-3 border-t border-[#1F293B] text-xs text-[#22C55E]">
              Autonomous offline enforcement active even with zero network
            </div>
          </div>

          {/* Encrypted Channel Node */}
          <div className="rounded-lg bg-[#0E1525] border border-[#1F293B] p-5 flex flex-col justify-between space-y-4">
            <div className="space-y-3">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2.5">
                  <ArrowRightLeft className="w-5 h-5 text-[#22C55E]" aria-hidden="true" />
                  <h3 className="text-sm font-semibold text-white">Encrypted P2P Channel</h3>
                </div>
                <span className="text-xs font-mono text-[#94A3B8]">No Central DB</span>
              </div>
              <div className="space-y-2 text-xs text-[#CBD5E1] border-t border-[#1F293B] pt-3">
                <p className="flex items-start justify-between gap-2">
                  <span className="text-[#94A3B8]">Home LAN</span>
                  <span className="font-mono text-right">mDNS + TLS 1.3 mTLS</span>
                </p>
                <p className="flex items-start justify-between gap-2">
                  <span className="text-[#94A3B8]">Remote Internet</span>
                  <span className="font-mono text-right">WireGuard VPN Tunnel</span>
                </p>
                <p className="flex items-start justify-between gap-2">
                  <span className="text-[#94A3B8]">Command Auth</span>
                  <span className="font-mono text-right">Ed25519 + Nonce</span>
                </p>
                <p className="flex items-start justify-between gap-2">
                  <span className="text-[#94A3B8]">Event Delivery</span>
                  <span className="font-mono text-right">UUIDv4 + ACK Batch</span>
                </p>
                <p className="flex items-start justify-between gap-2">
                  <span className="text-[#94A3B8]">Wire Schema</span>
                  <span className="font-mono text-right">Protobuf v3</span>
                </p>
              </div>
            </div>
            <div className="pt-3 border-t border-[#1F293B] text-xs text-[#F59E0B]">
              Cross-NAT without WireGuard queues events locally until reconnect
            </div>
          </div>

          {/* Parent Mobile Nodes */}
          <div className="rounded-lg bg-[#0E1525] border border-[#1F293B] p-5 flex flex-col justify-between space-y-4">
            <div className="space-y-3">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2.5">
                  <Smartphone className="w-5 h-5 text-[#60A5FA]" aria-hidden="true" />
                  <h3 className="text-sm font-semibold text-white">FamilyGuard Parent</h3>
                </div>
                <span className="text-xs font-mono text-[#94A3B8]">Android + iOS</span>
              </div>
              <div className="space-y-2 text-xs text-[#CBD5E1] border-t border-[#1F293B] pt-3">
                <p className="flex items-start justify-between gap-2">
                  <span className="text-[#94A3B8]">Android</span>
                  <span className="font-mono text-right">Kotlin · Compose · NSD</span>
                </p>
                <p className="flex items-start justify-between gap-2">
                  <span className="text-[#94A3B8]">iOS / iPadOS</span>
                  <span className="font-mono text-right">SwiftUI · Bonjour</span>
                </p>
                <p className="flex items-start justify-between gap-2">
                  <span className="text-[#94A3B8]">Key Vault</span>
                  <span className="font-mono text-right">Keystore / Keychain</span>
                </p>
                <p className="flex items-start justify-between gap-2">
                  <span className="text-[#94A3B8]">Pairing</span>
                  <span className="font-mono text-right">QR + One-Time Code</span>
                </p>
                <p className="flex items-start justify-between gap-2">
                  <span className="text-[#94A3B8]">Parent Auth</span>
                  <span className="font-mono text-right">PIN + Biometrics</span>
                </p>
              </div>
            </div>
            <div className="pt-3 border-t border-[#1F293B] text-xs text-[#94A3B8]">
              Domain-only audit logs · Zero keystroke, password, or screen capture
            </div>
          </div>
        </div>
      </section>

      {/* Technology Stack Table */}
      <section className="rounded-xl bg-[#111827] border border-[#1F293B] overflow-hidden">
        <div className="px-6 py-4 border-b border-[#1F293B] flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Layers className="w-4 h-4 text-[#60A5FA]" aria-hidden="true" />
            <h2 className="text-base font-semibold text-white">{t.architecture.stackTitle}</h2>
          </div>
          <span className="text-xs text-[#94A3B8] tabular-nums">7 subsystems</span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-[#1F293B] text-xs text-[#94A3B8]">
                <th className="py-3 px-6 font-medium whitespace-nowrap">Subsystem</th>
                <th className="py-3 px-4 font-medium whitespace-nowrap">Recommended Stack</th>
                <th className="py-3 px-6 font-medium">System & Security Mechanism</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1F293B] text-sm">
              {stackRows.map((row) => (
                <tr key={row.subsystem} className="hover:bg-[#161F30]/60 transition-colors">
                  <td className="py-3.5 px-6 font-medium text-white whitespace-nowrap">
                    {row.subsystem}
                  </td>
                  <td className="py-3.5 px-4 font-mono text-xs text-[#60A5FA] whitespace-nowrap">
                    {row.tech}
                  </td>
                  <td className="py-3.5 px-6 text-[#CBD5E1] text-xs leading-relaxed">
                    {row.mechanism}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Project Directory Structure & Roadmap */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2 items-stretch">
        <section className="rounded-xl bg-[#111827] border border-[#1F293B] p-6 flex flex-col justify-between space-y-4">
          <div className="space-y-4">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <HardDrive className="w-4 h-4 text-[#60A5FA]" aria-hidden="true" />
                <h2 className="text-base font-semibold text-white">{t.architecture.structureTitle}</h2>
              </div>
              <button
                type="button"
                onClick={() => onNavigate('sources')}
                className="text-xs font-medium text-[#60A5FA] hover:text-[#93C5FD] transition-colors cursor-pointer whitespace-nowrap"
              >
                {t.nav.sources} →
              </button>
            </div>
            <pre className="rounded-lg bg-[#0B0F17] border border-[#1F293B] p-4 text-xs font-mono text-[#CBD5E1] overflow-x-auto leading-relaxed">
              {REPO_TREE}
            </pre>
          </div>
          <div className="flex flex-wrap items-center gap-4 text-xs text-[#94A3B8] pt-2 border-t border-[#1F293B]">
            <span className="flex items-center gap-1.5">
              <Database className="w-3.5 h-3.5 text-[#22C55E]" aria-hidden="true" />
              SQLite WAL live
            </span>
            <span className="flex items-center gap-1.5">
              <KeyRound className="w-3.5 h-3.5 text-[#60A5FA]" aria-hidden="true" />
              Ed25519 verified
            </span>
            <span className="flex items-center gap-1.5">
              <Lock className="w-3.5 h-3.5 text-[#F59E0B]" aria-hidden="true" />
              No keylogging / No PII
            </span>
          </div>
        </section>

        <section className="rounded-xl bg-[#111827] border border-[#1F293B] p-6 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-base font-semibold text-white">{t.architecture.roadmapTitle}</h2>
            <button
              type="button"
              onClick={() => onNavigate('lab')}
              className="text-xs font-medium text-[#60A5FA] hover:text-[#93C5FD] transition-colors cursor-pointer whitespace-nowrap"
            >
              {t.nav.lab} →
            </button>
          </div>
          <div className="divide-y divide-[#1F293B]">
            {roadmapRows.map((item, idx) => (
              <div key={item.stage} className="py-3 first:pt-0 last:pb-0 space-y-1">
                <div className="flex items-center justify-between gap-3">
                  <div className="flex items-center gap-2 text-sm font-medium text-white">
                    <span className="font-mono text-xs text-[#94A3B8] tabular-nums">
                      0{idx + 1}.
                    </span>
                    <span>{item.title}</span>
                  </div>
                  <span
                    className={`text-xs font-medium whitespace-nowrap ${
                      idx === 0 || idx === 4 || idx === 5
                        ? 'text-[#22C55E]'
                        : idx === 6
                          ? 'text-[#60A5FA]'
                          : 'text-[#94A3B8]'
                    }`}
                  >
                    {item.status}
                  </span>
                </div>
                <p className="text-xs text-[#94A3B8] leading-relaxed">{item.detail}</p>
              </div>
            ))}
          </div>
        </section>
      </div>
    </div>
  );
};
