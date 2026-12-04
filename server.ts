import express from 'express';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { createServer as createViteServer } from 'vite';
import {
  getDb,
  getServerCryptoState,
  initDatabase,
  insertEvent,
  readApps,
  readDevices,
  readEvents,
  readNotificationSettings,
  readPolicy,
  readStoredLicense,
  readWebsites,
  regeneratePairingCode,
  upsertWebsiteRule,
} from './server/db';
import {
  computeHardwareFingerprint,
  signOfflineLicense,
  verifyCommandEnvelope,
  verifyOfflineLicense,
} from './src/core/crypto';
import {
  evaluateProcessLaunch,
  evaluateWebsiteAccess,
} from './src/core/policyEngine';
import { applyAckToLocalQueue, mergeEventsIdempotently } from './src/core/syncProtocol';
import type {
  GameAppRule,
  GuardEvent,
  NotificationSettings,
  SignedCommandEnvelope,
  SignedLicenseFile,
  TransportMode,
  WebsiteRule,
} from './src/core/types';

const PORT = 3000;
const NATIVE_ROOT = path.resolve(process.cwd(), 'native');

const NATIVE_CATALOG = [
  // Stage 2.1 — Windows Client (.NET 10 LTS · AppLocker + ETW)
  {
    id: 'win-guide-md',
    title: 'Windows 10/11 Compatibility, AppLocker & VM Test Guide (Stage 2.1)',
    platform: 'Windows (.NET 10)',
    language: 'markdown',
    relativePath: 'windows-client/WINDOWS_SETUP_AND_TEST_GUIDE.md',
  },
  {
    id: 'win-sln',
    title: 'Visual Studio Solution (FamilyGuard.Windows.sln)',
    platform: 'Windows (.NET 10)',
    language: 'text',
    relativePath: 'windows-client/FamilyGuard.Windows.sln',
  },
  {
    id: 'win-install-ps1',
    title: 'Install Service, AppIDSvc & Baseline Backup (install-service.ps1)',
    platform: 'Windows (.NET 10)',
    language: 'powershell',
    relativePath: 'windows-client/scripts/install-service.ps1',
  },
  {
    id: 'win-uninstall-ps1',
    title: 'Clean Admin Uninstaller & AppLocker Restore (uninstall-service.ps1)',
    platform: 'Windows (.NET 10)',
    language: 'powershell',
    relativePath: 'windows-client/scripts/uninstall-service.ps1',
  },
  {
    id: 'win-enforcement-cs',
    title: 'Windows AppLocker Enforcement & Rollback Engine (AuditOnly / Enforced)',
    platform: 'Windows (.NET 10)',
    language: 'csharp',
    relativePath: 'windows-client/FamilyGuard.Service/Enforcement/WindowsAppEnforcementEngine.cs',
  },
  {
    id: 'win-etw-cs',
    title: 'ETW Kernel-Process & AppLocker Event Log (8003/8004) Monitor',
    platform: 'Windows (.NET 10)',
    language: 'csharp',
    relativePath: 'windows-client/FamilyGuard.Service/Monitoring/EtwProcessMonitorService.cs',
  },
  {
    id: 'win-security-cs',
    title: 'Service Security (NTFS DACL + WinVerifyTrust + SHA-256)',
    platform: 'Windows (.NET 10)',
    language: 'csharp',
    relativePath: 'windows-client/FamilyGuard.Service/Security/ServiceSecurityManager.cs',
  },
  {
    id: 'win-ipc-server-cs',
    title: 'Named Pipe IPC Server (Session 0 Admin Auth)',
    platform: 'Windows (.NET 10)',
    language: 'csharp',
    relativePath: 'windows-client/FamilyGuard.Service/Ipc/NamedPipeIpcServer.cs',
  },
  {
    id: 'win-service-cs',
    title: 'Windows Service Host & Lifecycle Audit (Program.cs)',
    platform: 'Windows (.NET 10)',
    language: 'csharp',
    relativePath: 'windows-client/FamilyGuard.Service/Program.cs',
  },
  {
    id: 'win-domain-cs',
    title: 'Windows Privacy-First Domain Filter',
    platform: 'Windows (.NET 10)',
    language: 'csharp',
    relativePath: 'windows-client/FamilyGuard.Service/DomainFilterService.cs',
  },
  {
    id: 'win-csproj',
    title: 'FamilyGuard.Service.csproj (.NET 10 LTS)',
    platform: 'Windows (.NET 10)',
    language: 'xml',
    relativePath: 'windows-client/FamilyGuard.Service/FamilyGuard.Service.csproj',
  },
  {
    id: 'win-core-models-cs',
    title: 'Core Domain Models (DomainModels.cs)',
    platform: 'Windows (.NET 10)',
    language: 'csharp',
    relativePath: 'windows-client/FamilyGuard.Core/Models/DomainModels.cs',
  },
  {
    id: 'win-core-policy-cs',
    title: 'Core Policy & Schedule Engine (PolicyEngine.cs)',
    platform: 'Windows (.NET 10)',
    language: 'csharp',
    relativePath: 'windows-client/FamilyGuard.Core/Policy/PolicyEngine.cs',
  },
  {
    id: 'win-core-sqlite-cs',
    title: 'Local-First SQLite Repository (SqlitePolicyRepository.cs)',
    platform: 'Windows (.NET 10)',
    language: 'csharp',
    relativePath: 'windows-client/FamilyGuard.Core/Storage/SqlitePolicyRepository.cs',
  },
  {
    id: 'win-core-scanner-cs',
    title: 'Installed Game & EXE Scanner (InstalledAppScanner.cs)',
    platform: 'Windows (.NET 10)',
    language: 'csharp',
    relativePath: 'windows-client/FamilyGuard.Core/Discovery/InstalledAppScanner.cs',
  },
  {
    id: 'win-core-compat-cs',
    title: 'OS & .NET 10 / KB 5024351 Compatibility Evaluator',
    platform: 'Windows (.NET 10)',
    language: 'csharp',
    relativePath: 'windows-client/FamilyGuard.Core/Compatibility/OsCompatibilityEvaluator.cs',
  },
  {
    id: 'win-core-ipc-cs',
    title: 'IPC Contracts (IpcContracts.cs)',
    platform: 'Windows (.NET 10)',
    language: 'csharp',
    relativePath: 'windows-client/FamilyGuard.Core/Ipc/IpcContracts.cs',
  },
  {
    id: 'win-blocker-cs',
    title: '[Experimental / Disabled] IFEO Blocker Stub (FamilyGuard.Blocker)',
    platform: 'Windows (.NET 10)',
    language: 'csharp',
    relativePath: 'windows-client/FamilyGuard.Blocker/Program.cs',
  },
  {
    id: 'win-ui-xaml',
    title: 'Desktop Dark UI Layout (MainWindow.xaml)',
    platform: 'Windows (.NET 10)',
    language: 'xml',
    relativePath: 'windows-client/FamilyGuard.UI/MainWindow.xaml',
  },
  {
    id: 'win-ui-cs',
    title: 'Desktop UI Logic & Admin IPC (MainWindow.xaml.cs)',
    platform: 'Windows (.NET 10)',
    language: 'csharp',
    relativePath: 'windows-client/FamilyGuard.UI/MainWindow.xaml.cs',
  },
  {
    id: 'win-ui-ipc-cs',
    title: 'Desktop Named Pipe IPC Client (ServiceIpcClient.cs)',
    platform: 'Windows (.NET 10)',
    language: 'csharp',
    relativePath: 'windows-client/FamilyGuard.UI/Ipc/ServiceIpcClient.cs',
  },
  {
    id: 'win-tests-cs',
    title: 'Automated xUnit Unit Tests (PolicyAndStorageTests.cs)',
    platform: 'Windows (.NET 10)',
    language: 'csharp',
    relativePath: 'windows-client/FamilyGuard.Tests/PolicyAndStorageTests.cs',
  },
  {
    id: 'win-vm-tests-cs',
    title: 'Isolated Windows VM Integration Tests (WindowsVmIntegrationTests.cs)',
    platform: 'Windows (.NET 10)',
    language: 'csharp',
    relativePath: 'windows-client/FamilyGuard.Tests/WindowsVmIntegrationTests.cs',
  },
  // Stage 1 — Shared Protocol & Mobile Modules
  {
    id: 'schema-sql',
    title: 'Local-First SQLite / SQLCipher Schema',
    platform: 'Shared Protocol',
    language: 'sql',
    relativePath: 'shared-protocol/schema.sql',
  },
  {
    id: 'protocol-proto',
    title: 'mTLS & Ed25519 Wire Protocol (Protobuf v3)',
    platform: 'Shared Protocol',
    language: 'protobuf',
    relativePath: 'shared-protocol/familyguard_v1.proto',
  },
  {
    id: 'android-signer-kt',
    title: 'Android Keystore Ed25519 Signer & mDNS',
    platform: 'Android (Kotlin)',
    language: 'kotlin',
    relativePath: 'android-parent/app/src/main/java/com/familyguard/parent/crypto/CommandSigner.kt',
  },
  {
    id: 'ios-signer-swift',
    title: 'iOS CryptoKit Ed25519 & Bonjour Peer',
    platform: 'iOS (SwiftUI)',
    language: 'swift',
    relativePath: 'ios-parent/FamilyGuardParent/Crypto/CommandSigner.swift',
  },
] as const;

async function startServer() {
  await initDatabase();

  const app = express();
  app.use(express.json({ limit: '512kb' }));

  // Basic security headers (never X-Frame-Options, as preview runs in AI Studio iframe)
  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    next();
  });

  // 1. Full Local-First state snapshot
  app.get('/api/v1/state', (_req, res) => {
    const devices = readDevices();
    const childPc = devices.find((d) => d.role === 'child_pc') ?? devices[0];
    const events = readEvents(120);
    const queuedCount = events.filter((e) => e.syncState === 'queued_offline').length;
    const cryptoMeta = getServerCryptoState();

    res.json({
      policy: readPolicy(),
      apps: readApps(),
      websites: readWebsites(),
      devices,
      childPc,
      events,
      queuedOfflineCount: queuedCount,
      notifications: readNotificationSettings(),
      license: readStoredLicense(),
      pairing: {
        activeCode: cryptoMeta.activePairingCode,
        expiresAt: cryptoMeta.pairingCodeExpiresAt,
        targetDeviceId: childPc?.deviceId ?? 'win-pc-01',
        lanAddress: childPc?.lanAddress ?? '192.168.1.42:8443',
        wireguardAddress: childPc?.wireguardAddress ?? '10.66.0.2:8443',
      },
    });
  });

  // 2. Pair a Parent device public key (requires valid active pairing code)
  app.post('/api/v1/pairing/register', (req, res) => {
    const { pairingCode, deviceId, deviceName, platform, publicKeyHex } = req.body ?? {};
    const cryptoMeta = getServerCryptoState();

    if (
      typeof pairingCode !== 'string' ||
      pairingCode.trim().toUpperCase() !== cryptoMeta.activePairingCode
    ) {
      return res.status(403).json({ error: 'Invalid or expired pairing code.' });
    }
    if (
      typeof publicKeyHex !== 'string' ||
      !/^[0-9a-fA-F]{64}$/.test(publicKeyHex.trim())
    ) {
      return res.status(400).json({ error: 'Invalid Ed25519 public key format (expected 64 hex chars).' });
    }

    const safeDeviceId =
      typeof deviceId === 'string' && /^[a-zA-Z0-9_-]{4,48}$/.test(deviceId)
        ? deviceId
        : `parent-web-${crypto.randomUUID().slice(0, 8)}`;
    const safeName =
      typeof deviceName === 'string' && deviceName.trim().length > 0
        ? deviceName.trim().slice(0, 64)
        : 'Parent Console (Ed25519 Paired)';
    const safePlatform = platform === 'android' || platform === 'ios' ? platform : 'ios';
    const nowIso = new Date().toISOString();

    const db = getDb();
    db.prepare(
      `INSERT INTO device_identity (
        device_id, device_name, platform, role, installation_id, hardware_fingerprint,
        public_key_hex, lan_address, wireguard_address, service_running, integrity_valid,
        transport_mode, paired_at, last_seen_at
      ) VALUES (?, ?, ?, 'parent_mobile', ?, ?, ?, '192.168.1.50', '10.66.0.12', 1, 1, 'lan_mtls', ?, ?)
      ON CONFLICT(device_id) DO UPDATE SET
        public_key_hex = excluded.public_key_hex,
        device_name = excluded.device_name,
        last_seen_at = excluded.last_seen_at`
    ).run(
      safeDeviceId,
      safeName,
      safePlatform,
      `fg-pair-${safeDeviceId.slice(-8)}`,
      `fgfp_paired_${publicKeyHex.slice(0, 24).toLowerCase()}`,
      publicKeyHex.toLowerCase(),
      nowIso,
      nowIso
    );

    insertEvent({
      eventId: crypto.randomUUID(),
      deviceId: 'win-pc-01',
      category: 'admin',
      targetName: safeName,
      targetPathOrDomain: `Ed25519:${publicKeyHex.slice(0, 12)}...`,
      occurredAt: nowIso,
      decision: 'allowed',
      reasonCode: 'PARENT_DEVICE_PAIRED',
      reasonDetail: `Authorized parent device "${safeName}" paired via one-time code.`,
      severity: 'info',
      syncState: 'synced_acked',
      ackedAt: nowIso,
    });

    return res.json({
      paired: true,
      deviceId: safeDeviceId,
      deviceName: safeName,
      pairedAt: nowIso,
    });
  });

  app.post('/api/v1/pairing/rotate-code', (_req, res) => {
    const next = regeneratePairingCode();
    res.json(next);
  });

  // 3. Execute cryptographically signed Parent command (verifies Ed25519 signature + nonce + freshness)
  app.post('/api/v1/commands', async (req, res) => {
    const envelope = req.body as SignedCommandEnvelope<Record<string, unknown>>;
    if (!envelope || typeof envelope.issuerDeviceId !== 'string' || typeof envelope.action !== 'string') {
      return res.status(400).json({ error: 'Malformed signed command envelope.' });
    }

    const db = getDb();
    const issuer = db
      .prepare("SELECT public_key_hex, device_name FROM device_identity WHERE device_id = ? AND role = 'parent_mobile'")
      .get(envelope.issuerDeviceId) as { public_key_hex: string; device_name: string } | undefined;

    if (!issuer) {
      insertEvent({
        eventId: crypto.randomUUID(),
        deviceId: 'win-pc-01',
        category: 'security',
        targetName: 'Unauthorized Remote Command',
        targetPathOrDomain: envelope.issuerDeviceId.slice(0, 48),
        occurredAt: new Date().toISOString(),
        decision: 'blocked',
        reasonCode: 'UNPAIRED_PARENT_REJECTED',
        reasonDetail: `Rejected remote command "${envelope.action}" from unknown/unpaired device "${envelope.issuerDeviceId}".`,
        severity: 'critical',
        syncState: 'queued_offline',
        ackedAt: null,
      });
      return res.status(403).json({
        accepted: false,
        error: 'Unknown or unpaired parent device. Command rejected and logged.',
      });
    }

    const existingNonce = db
      .prepare('SELECT nonce FROM used_nonces WHERE nonce = ?')
      .get(envelope.nonce);
    const usedNonces = new Set<string>(existingNonce ? [envelope.nonce] : []);

    const verification = await verifyCommandEnvelope(envelope, issuer.public_key_hex, {
      usedNonces,
    });

    if (!verification.valid) {
      insertEvent({
        eventId: crypto.randomUUID(),
        deviceId: 'win-pc-01',
        category: 'security',
        targetName: `Invalid Signature (${envelope.action})`,
        targetPathOrDomain: issuer.device_name,
        occurredAt: new Date().toISOString(),
        decision: 'blocked',
        reasonCode: 'SIGNATURE_VERIFICATION_FAILED',
        reasonDetail: verification.error ?? 'Ed25519 verification failed.',
        severity: 'critical',
        syncState: 'queued_offline',
        ackedAt: null,
      });
      return res.status(403).json({
        accepted: false,
        error: verification.error,
      });
    }

    const nowIso = new Date().toISOString();
    db.prepare('INSERT INTO used_nonces (nonce, issuer_device_id, consumed_at) VALUES (?, ?, ?)').run(
      envelope.nonce,
      envelope.issuerDeviceId,
      nowIso
    );

    const payload = envelope.payload ?? {};
    const currentPolicy = readPolicy();
    const childPc = readDevices().find((d) => d.role === 'child_pc');
    const isOffline = childPc?.transportMode === 'offline';

    try {
      switch (envelope.action) {
        case 'SET_RESTRICTIONS': {
          const enabled = Boolean(payload.restrictionsEnabled);
          db.prepare(
            'UPDATE policy_config SET restrictions_enabled = ?, updated_at = ?, version = version + 1 WHERE id = 1'
          ).run(enabled ? 1 : 0, nowIso);
          break;
        }
        case 'UPDATE_QUOTA': {
          const minutes = Math.max(15, Math.min(720, Number(payload.dailyGamingQuotaMinutes) || 120));
          db.prepare(
            'UPDATE policy_config SET daily_gaming_quota_minutes = ?, updated_at = ?, version = version + 1 WHERE id = 1'
          ).run(minutes, nowIso);
          break;
        }
        case 'UPDATE_SCHEDULE': {
          if (!Array.isArray(payload.weeklySchedule) || payload.weeklySchedule.length !== 7) {
            return res.status(400).json({ accepted: false, error: 'Weekly schedule must contain 7 days.' });
          }
          db.prepare(
            'UPDATE policy_config SET weekly_schedule_json = ?, updated_at = ?, version = version + 1 WHERE id = 1'
          ).run(JSON.stringify(payload.weeklySchedule), nowIso);
          break;
        }
        case 'UPSERT_APP_RULE': {
          const name = String(payload.name ?? '').trim().slice(0, 80);
          const exe = String(payload.executableName ?? '').trim().slice(0, 80);
          const exePath = String(payload.executablePath ?? `C:\\Games\\${exe}`).trim().slice(0, 260);
          const ruleMode = String(payload.ruleMode ?? 'schedule');
          const category = String(payload.category ?? 'game');
          if (!name || !exe) {
            return res.status(400).json({ accepted: false, error: 'App name and executableName are required.' });
          }
          const validModes = ['whitelist', 'blacklist', 'schedule', 'automation_monitored'];
          if (!validModes.includes(ruleMode)) {
            return res.status(400).json({ accepted: false, error: 'Invalid ruleMode.' });
          }
          const appId = typeof payload.id === 'string' && payload.id ? payload.id : `app-${crypto.randomUUID().slice(0, 8)}`;
          const exists = db.prepare('SELECT id FROM app_rules WHERE id = ?').get(appId);
          const dailyLimit =
            payload.dailyLimitMinutes === null || payload.dailyLimitMinutes === undefined
              ? null
              : Math.max(0, Math.min(720, Number(payload.dailyLimitMinutes)));

          if (exists) {
            db.prepare(
              `UPDATE app_rules SET name = ?, executable_name = ?, executable_path = ?, rule_mode = ?, daily_limit_minutes = ? WHERE id = ?`
            ).run(name, exe, exePath, ruleMode, dailyLimit, appId);
          } else {
            db.prepare(
              `INSERT INTO app_rules (
                id, name, executable_name, executable_path, publisher, sha256_prefix,
                category, rule_mode, daily_limit_minutes, custom_schedule_json, temp_allow_until,
                used_minutes_today, detected_at
              ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, 0, ?)`
            ).run(
              appId,
              name,
              exe,
              exePath,
              String(payload.publisher ?? 'Verified Local Binary').slice(0, 80),
              crypto.createHash('sha256').update(exePath).digest('hex').slice(0, 12),
              ['game', 'launcher', 'browser', 'automation', 'study'].includes(category) ? category : 'game',
              ruleMode,
              dailyLimit,
              nowIso
            );
          }
          db.prepare('UPDATE policy_config SET updated_at = ?, version = version + 1 WHERE id = 1').run(nowIso);
          break;
        }
        case 'DELETE_APP_RULE': {
          const appId = String(payload.id ?? '');
          db.prepare('DELETE FROM app_rules WHERE id = ?').run(appId);
          db.prepare('UPDATE policy_config SET updated_at = ?, version = version + 1 WHERE id = 1').run(nowIso);
          break;
        }
        case 'TEMP_UNLOCK_APP': {
          const appId = String(payload.id ?? '');
          const minutes = Math.max(5, Math.min(240, Number(payload.minutes) || 30));
          const until = new Date(Date.now() + minutes * 60_000).toISOString();
          db.prepare('UPDATE app_rules SET temp_allow_until = ? WHERE id = ?').run(until, appId);
          db.prepare('UPDATE policy_config SET updated_at = ?, version = version + 1 WHERE id = 1').run(nowIso);
          break;
        }
        case 'UPSERT_WEBSITE_RULE': {
          upsertWebsiteRule({
            domain: String(payload.domain ?? ''),
            category: (['gaming', 'streaming', 'education', 'social'].includes(String(payload.category))
              ? String(payload.category)
              : 'gaming') as WebsiteRule['category'],
            ruleMode: (['whitelist', 'blacklist', 'schedule'].includes(String(payload.ruleMode))
              ? String(payload.ruleMode)
              : 'blacklist') as WebsiteRule['ruleMode'],
            browserScope: Array.isArray(payload.browserScope)
              ? (payload.browserScope as ('Chrome' | 'Edge' | 'Firefox')[])
              : ['Chrome', 'Edge', 'Firefox'],
          });
          db.prepare('UPDATE policy_config SET updated_at = ?, version = version + 1 WHERE id = 1').run(nowIso);
          break;
        }
        case 'DELETE_WEBSITE_RULE': {
          db.prepare('DELETE FROM website_rules WHERE id = ?').run(String(payload.id ?? ''));
          db.prepare('UPDATE policy_config SET updated_at = ?, version = version + 1 WHERE id = 1').run(nowIso);
          break;
        }
        case 'UPDATE_NOTIFICATIONS': {
          const current = readNotificationSettings();
          const merged: NotificationSettings = {
            ...current,
            ...(payload.settings as Partial<NotificationSettings>),
          };
          db.prepare('UPDATE notification_settings SET settings_json = ?, updated_at = ? WHERE id = 1').run(
            JSON.stringify(merged),
            nowIso
          );
          break;
        }
        default:
          return res.status(400).json({ accepted: false, error: `Unknown command action: ${envelope.action}` });
      }
    } catch (err) {
      return res.status(400).json({
        accepted: false,
        error: err instanceof Error ? err.message : 'Failed to apply command.',
      });
    }

    insertEvent({
      eventId: crypto.randomUUID(),
      deviceId: 'win-pc-01',
      category: 'admin',
      targetName: `Signed Command: ${envelope.action}`,
      targetPathOrDomain: issuer.device_name,
      occurredAt: nowIso,
      decision: 'allowed',
      reasonCode: 'ED25519_COMMAND_VERIFIED',
      reasonDetail: `Verified Ed25519 signature & nonce (${envelope.nonce.slice(0, 8)}...) from ${issuer.device_name}.`,
      severity: 'info',
      syncState: isOffline ? 'queued_offline' : 'synced_acked',
      ackedAt: isOffline ? null : nowIso,
    });

    return res.json({
      accepted: true,
      commandId: envelope.commandId,
      newPolicyVersion: currentPolicy.version + 1,
      appliedAt: nowIso,
    });
  });

  // 4. Policy Evaluation & Scenario Lab endpoints (real SQLite local-first recording)
  app.post('/api/v1/lab/evaluate-process', (req, res) => {
    const { executableName, executablePath, simulatedIsoTime } = req.body ?? {};
    if (typeof executableName !== 'string' || !executableName.trim()) {
      return res.status(400).json({ error: 'executableName is required.' });
    }
    const now = simulatedIsoTime ? new Date(String(simulatedIsoTime)) : new Date();
    if (Number.isNaN(now.getTime())) {
      return res.status(400).json({ error: 'Invalid simulatedIsoTime.' });
    }

    const policy = readPolicy();
    const apps = readApps();
    const recentEvents = readEvents(60);
    const childPc = readDevices().find((d) => d.role === 'child_pc');
    const isOffline = childPc?.transportMode === 'offline';

    const matched = apps.find(
      (a) => a.executableName.toLowerCase() === executableName.trim().toLowerCase()
    );
    const outcome = evaluateProcessLaunch({
      executableName: executableName.trim(),
      executablePath:
        typeof executablePath === 'string' && executablePath.trim()
          ? executablePath.trim()
          : matched?.executablePath ?? `C:\\Users\\Alex\\Downloads\\${executableName.trim()}`,
      now,
      policy,
      apps,
      recentEvents,
    });

    const occurredIso = now.toISOString();
    const mainEvent: GuardEvent = {
      eventId: crypto.randomUUID(),
      deviceId: 'win-pc-01',
      category: matched?.ruleMode === 'automation_monitored' ? 'suspicious' : 'process',
      targetName: matched?.name ?? executableName.trim(),
      targetPathOrDomain:
        typeof executablePath === 'string' && executablePath.trim()
          ? executablePath.trim()
          : matched?.executablePath ?? `C:\\Users\\Alex\\Downloads\\${executableName.trim()}`,
      occurredAt: occurredIso,
      decision: outcome.decision,
      reasonCode: outcome.reasonCode,
      reasonDetail: outcome.reasonDetail,
      severity: outcome.severity,
      syncState: isOffline ? 'queued_offline' : 'synced_acked',
      ackedAt: isOffline ? null : new Date().toISOString(),
    };
    insertEvent(mainEvent);

    let followUpEvent: GuardEvent | null = null;
    if (outcome.suspiciousFollowUp) {
      followUpEvent = {
        eventId: crypto.randomUUID(),
        deviceId: 'win-pc-01',
        category: 'suspicious',
        targetName: `Alert: ${matched?.name ?? executableName.trim()}`,
        targetPathOrDomain: mainEvent.targetPathOrDomain,
        occurredAt: new Date(now.getTime() + 1000).toISOString(),
        decision: 'blocked',
        reasonCode: outcome.suspiciousFollowUp.reasonCode,
        reasonDetail: outcome.suspiciousFollowUp.reasonDetail,
        severity: outcome.suspiciousFollowUp.severity,
        syncState: isOffline ? 'queued_offline' : 'synced_acked',
        ackedAt: isOffline ? null : new Date().toISOString(),
      };
      insertEvent(followUpEvent);
    }

    res.json({ outcome, event: mainEvent, followUpEvent });
  });

  app.post('/api/v1/lab/evaluate-website', (req, res) => {
    const { rawUrlOrDomain, browser, simulatedIsoTime } = req.body ?? {};
    if (typeof rawUrlOrDomain !== 'string' || !rawUrlOrDomain.trim()) {
      return res.status(400).json({ error: 'rawUrlOrDomain is required.' });
    }
    const safeBrowser =
      browser === 'Edge' || browser === 'Firefox' ? browser : 'Chrome';
    const now = simulatedIsoTime ? new Date(String(simulatedIsoTime)) : new Date();
    const policy = readPolicy();
    const websites = readWebsites();
    const childPc = readDevices().find((d) => d.role === 'child_pc');
    const isOffline = childPc?.transportMode === 'offline';

    const outcome = evaluateWebsiteAccess({
      rawUrlOrDomain,
      browser: safeBrowser,
      now,
      policy,
      websites,
    });

    const event: GuardEvent = {
      eventId: crypto.randomUUID(),
      deviceId: 'win-pc-01',
      category: 'website',
      targetName: outcome.normalizedDomain || 'invalid-domain',
      // Privacy rule: strictly domain only — never full URL or query params
      targetPathOrDomain: outcome.normalizedDomain || 'invalid-domain',
      browser: safeBrowser,
      occurredAt: now.toISOString(),
      decision: outcome.decision,
      reasonCode: outcome.reasonCode,
      reasonDetail: outcome.reasonDetail,
      severity: outcome.severity,
      syncState: isOffline ? 'queued_offline' : 'synced_acked',
      ackedAt: isOffline ? null : new Date().toISOString(),
    };
    insertEvent(event);

    res.json({ outcome, event });
  });

  // 5. Simulate network mode (LAN mTLS / WireGuard VPN / Offline) & service tamper/faults
  app.post('/api/v1/lab/transport-mode', (req, res) => {
    const mode = req.body?.transportMode as TransportMode;
    if (!['lan_mtls', 'wireguard_vpn', 'offline'].includes(mode)) {
      return res.status(400).json({ error: 'Invalid transportMode.' });
    }
    const db = getDb();
    const nowIso = new Date().toISOString();
    db.prepare(
      "UPDATE device_identity SET transport_mode = ?, last_seen_at = ? WHERE device_id = 'win-pc-01'"
    ).run(mode, nowIso);

    insertEvent({
      eventId: crypto.randomUUID(),
      deviceId: 'win-pc-01',
      category: 'security',
      targetName: 'Network Transport State',
      targetPathOrDomain: mode,
      occurredAt: nowIso,
      decision: 'allowed',
      reasonCode: mode === 'offline' ? 'CONNECTION_LOST' : 'CONNECTION_RESTORED',
      reasonDetail:
        mode === 'offline'
          ? 'PC switched to offline autonomous mode. Local SQLite rules remain enforced; events buffer in local outbox.'
          : `Peer channel active via ${mode === 'lan_mtls' ? 'Direct LAN mTLS' : 'WireGuard VPN Tunnel'}.`,
      severity: mode === 'offline' ? 'warning' : 'info',
      syncState: mode === 'offline' ? 'queued_offline' : 'synced_acked',
      ackedAt: mode === 'offline' ? null : nowIso,
    });

    res.json({ transportMode: mode, updatedAt: nowIso });
  });

  app.post('/api/v1/lab/security-incident', (req, res) => {
    const incidentType = String(req.body?.type ?? 'config_tamper');
    const childPc = readDevices().find((d) => d.role === 'child_pc');
    const isOffline = childPc?.transportMode === 'offline';
    const nowIso = new Date().toISOString();
    const db = getDb();

    let reasonCode = 'UNAUTHORIZED_CONFIG_EDIT';
    let targetName = 'C:\\ProgramData\\FamilyGuard\\policy.db';
    let detail = 'Non-admin attempt to modify ACL-protected SQLite policy store was denied by Windows DACL.';
    let serviceRunning = 1;
    let integrityValid = 1;

    if (incidentType === 'service_stop') {
      reasonCode = 'SERVICE_STOP_ATTEMPT';
      targetName = 'FamilyGuardService (SCM)';
      detail = 'Attempt to stop FamilyGuardService detected; Windows SCM recovery restarted service automatically within 5s.';
      serviceRunning = 1;
    } else if (incidentType === 'service_crash') {
      reasonCode = 'SERVICE_FAULT_RECOVERED';
      targetName = 'FamilyGuard.Service.exe';
      detail = 'Simulated service crash triggered SCM automatic recovery and parent notification.';
      serviceRunning = 1;
    } else if (incidentType === 'integrity_mismatch') {
      reasonCode = 'BINARY_INTEGRITY_ALERT';
      targetName = 'FamilyGuard.UI.exe';
      detail = 'Authenticode / SHA-256 manifest mismatch detected on helper binary. Parent alerted.';
      integrityValid = 0;
    } else if (incidentType === 'restore_integrity') {
      reasonCode = 'INTEGRITY_RESTORED';
      targetName = 'FamilyGuardService';
      detail = 'All signed component SHA-256 hashes verified cleanly.';
      integrityValid = 1;
      serviceRunning = 1;
    }

    db.prepare(
      "UPDATE device_identity SET service_running = ?, integrity_valid = ?, last_seen_at = ? WHERE device_id = 'win-pc-01'"
    ).run(serviceRunning, integrityValid, nowIso);

    const event: GuardEvent = {
      eventId: crypto.randomUUID(),
      deviceId: 'win-pc-01',
      category: 'security',
      targetName,
      targetPathOrDomain: targetName,
      occurredAt: nowIso,
      decision: incidentType === 'restore_integrity' ? 'allowed' : 'blocked',
      reasonCode,
      reasonDetail: detail,
      severity: incidentType === 'restore_integrity' ? 'info' : 'critical',
      syncState: isOffline ? 'queued_offline' : 'synced_acked',
      ackedAt: isOffline ? null : nowIso,
    };
    insertEvent(event);

    res.json({ event, serviceRunning: Boolean(serviceRunning), integrityValid: Boolean(integrityValid) });
  });

  // 6. Real Local-First Sync Flush with UUID deduplication & ACK confirmation
  app.post('/api/v1/sync/flush', (_req, res) => {
    const childPc = readDevices().find((d) => d.role === 'child_pc');
    if (childPc?.transportMode === 'offline') {
      return res.status(409).json({
        synced: false,
        error: 'PC is offline. Events remain safely persisted in local SQLite outbox until LAN or WireGuard reconnects.',
      });
    }

    const allEvents = readEvents(200);
    const queued = allEvents.filter((e) => e.syncState === 'queued_offline');
    const alreadySynced = allEvents.filter((e) => e.syncState === 'synced_acked');

    const nowIso = new Date().toISOString();
    const { ack } = mergeEventsIdempotently(
      alreadySynced,
      {
        batchId: `batch-${crypto.randomUUID().slice(0, 8)}`,
        sourceDeviceId: 'win-pc-01',
        sentAt: nowIso,
        events: queued,
      },
      'parent-ios-01',
      nowIso
    );

    const { remainingQueuedCount } = applyAckToLocalQueue(queued, ack);
    const db = getDb();
    const updateStmt = db.prepare(
      "UPDATE guard_events SET sync_state = 'synced_acked', acked_at = ? WHERE event_id = ?"
    );
    for (const id of ack.ackedEventIds) {
      updateStmt.run(ack.ackedAt, id);
    }

    if (ack.ackedEventIds.length > 0) {
      insertEvent({
        eventId: crypto.randomUUID(),
        deviceId: 'win-pc-01',
        category: 'admin',
        targetName: `Offline Sync Batch (${ack.ackedEventIds.length} events)`,
        targetPathOrDomain: childPc?.transportMode ?? 'lan_mtls',
        occurredAt: nowIso,
        decision: 'allowed',
        reasonCode: 'OFFLINE_BATCH_SYNCED_ACKED',
        reasonDetail: `Delivered ${ack.ackedEventIds.length} queued event(s) with UUID deduplication (${ack.duplicateEventIds.length} duplicates ignored) and parent ACK.`,
        severity: 'info',
        syncState: 'synced_acked',
        ackedAt: nowIso,
      });
    }

    res.json({
      synced: true,
      ack,
      remainingQueuedCount,
    });
  });

  // 7. Offline Hardware-Bound Ed25519 Licensing endpoints
  app.post('/api/v1/licensing/issue', async (req, res) => {
    const { installationId, motherboardUuid, systemDiskSerial, osMachineGuid, edition, transfer } =
      req.body ?? {};
    const safeInst = String(installationId ?? 'fg-win11-8f2a9c41').trim();
    const safeMobo = String(motherboardUuid ?? '4C4C4544-0052-4A10-8053-B4C04F465833').trim();
    const safeDisk = String(systemDiskSerial ?? 'NVME-WD-SN850X-00412').trim();
    const safeGuid = String(osMachineGuid ?? '9f8e7d6c-5b4a-3210-fedc-ba9876543210').trim();

    if (!safeInst || !safeMobo) {
      return res.status(400).json({ error: 'installationId and motherboardUuid are required.' });
    }

    const fingerprint = await computeHardwareFingerprint({
      installationId: safeInst,
      motherboardUuid: safeMobo,
      systemDiskSerial: safeDisk,
      osMachineGuid: safeGuid,
      salt: 'fg-stage1-local-salt',
    });

    const current = readStoredLicense();
    const cryptoMeta = getServerCryptoState();
    const nowIso = new Date().toISOString();

    const newLicense = await signOfflineLicense(
      {
        licenseId: current.license.payload.licenseId,
        edition: edition === 'FamilyGuard Home' ? 'FamilyGuard Home' : 'FamilyGuard Family+',
        installationId: safeInst,
        hardwareFingerprint: fingerprint,
        maxChildDevices: edition === 'FamilyGuard Home' ? 1 : 3,
        issuedAt: nowIso,
        expiresAt: new Date(Date.now() + 730 * 24 * 60 * 60_000).toISOString(),
        transferCount: transfer ? current.license.payload.transferCount + 1 : current.license.payload.transferCount,
        issuerPublicKeyHex: cryptoMeta.licenseIssuerPublicKeyHex,
      },
      cryptoMeta.licenseIssuerPrivateKeyHex
    );

    const db = getDb();
    db.prepare(
      'UPDATE license_store SET signed_license_json = ?, issuer_public_key_hex = ?, verified_at = ? WHERE id = 1'
    ).run(JSON.stringify(newLicense), cryptoMeta.licenseIssuerPublicKeyHex, nowIso);

    db.prepare(
      "UPDATE device_identity SET installation_id = ?, hardware_fingerprint = ? WHERE device_id = 'win-pc-01'"
    ).run(safeInst, fingerprint);

    insertEvent({
      eventId: crypto.randomUUID(),
      deviceId: 'win-pc-01',
      category: 'admin',
      targetName: transfer ? 'License Hardware Transfer' : 'Offline License Issued',
      targetPathOrDomain: fingerprint,
      occurredAt: nowIso,
      decision: 'allowed',
      reasonCode: transfer ? 'LICENSE_TRANSFERRED' : 'LICENSE_ISSUED',
      reasonDetail: `Ed25519 offline license bound to irreversible digest ${fingerprint}. Raw hardware serials discarded.`,
      severity: 'info',
      syncState: 'synced_acked',
      ackedAt: nowIso,
    });

    res.json({
      hardwareFingerprint: fingerprint,
      license: newLicense,
      issuerPublicKeyHex: cryptoMeta.licenseIssuerPublicKeyHex,
    });
  });

  app.post('/api/v1/licensing/verify', async (req, res) => {
    const { license, expectedInstallationId, expectedHardwareFingerprint } = req.body as {
      license: SignedLicenseFile;
      expectedInstallationId?: string;
      expectedHardwareFingerprint?: string;
    };
    if (!license || !license.payload) {
      return res.status(400).json({ valid: false, reason: 'Missing license JSON object.' });
    }
    const cryptoMeta = getServerCryptoState();
    const result = await verifyOfflineLicense(license, cryptoMeta.licenseIssuerPublicKeyHex, {
      installationId: expectedInstallationId,
      hardwareFingerprint: expectedHardwareFingerprint,
    });
    res.json(result);
  });

  // 8. Native Stage 1 Source Code Browser API (strictly confined to /native/)
  app.get('/api/v1/sources', (_req, res) => {
    res.json({ files: NATIVE_CATALOG });
  });

  app.get('/api/v1/sources/:id', (req, res) => {
    const entry = NATIVE_CATALOG.find((item) => item.id === req.params.id);
    if (!entry) {
      return res.status(404).json({ error: 'Source file not found.' });
    }
    const resolved = path.resolve(NATIVE_ROOT, entry.relativePath);
    if (!resolved.startsWith(NATIVE_ROOT + path.sep)) {
      return res.status(403).json({ error: 'Path traversal denied.' });
    }
    if (!fs.existsSync(resolved)) {
      return res.status(404).json({ error: 'File missing on disk.' });
    }
    const content = fs.readFileSync(resolved, 'utf8');
    res.json({ ...entry, content });
  });

  // Mount Vite dev middleware or production static assets
  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`FamilyGuard Stage 1 Local-First Server running on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start FamilyGuard server:', err);
  process.exit(1);
});
