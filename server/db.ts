import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import {
  createDefaultWeeklySchedule,
  extractDomainOnly,
} from '../src/core/policyEngine';
import {
  computeHardwareFingerprint,
  generateEd25519Keypair,
  signOfflineLicense,
} from '../src/core/crypto';
import type {
  GameAppRule,
  GuardEvent,
  NotificationSettings,
  PairedDevice,
  PolicyConfig,
  SignedLicenseFile,
  TransportMode,
  WebsiteRule,
} from '../src/core/types';

export interface ServerCryptoState {
  licenseIssuerPrivateKeyHex: string;
  licenseIssuerPublicKeyHex: string;
  activePairingCode: string;
  pairingCodeExpiresAt: string;
}

const DATA_DIR = path.resolve(process.cwd(), 'data');
const DB_PATH = path.join(DATA_DIR, 'familyguard.sqlite');

let dbInstance: DatabaseSync | null = null;
let cryptoState: ServerCryptoState | null = null;

export function getDb(): DatabaseSync {
  if (!dbInstance) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
    dbInstance = new DatabaseSync(DB_PATH);
    dbInstance.exec('PRAGMA journal_mode = WAL;');
    dbInstance.exec('PRAGMA foreign_keys = ON;');
  }
  return dbInstance;
}

export function getServerCryptoState(): ServerCryptoState {
  if (!cryptoState) {
    throw new Error('Database not initialized yet');
  }
  return cryptoState;
}

export function regeneratePairingCode(): { code: string; expiresAt: string } {
  const raw = crypto.randomBytes(4).toString('hex').toUpperCase();
  const code = `${raw.slice(0, 4)}-${raw.slice(4, 8)}`;
  const expiresAt = new Date(Date.now() + 15 * 60_000).toISOString();
  if (cryptoState) {
    cryptoState.activePairingCode = code;
    cryptoState.pairingCodeExpiresAt = expiresAt;
  }
  return { code, expiresAt };
}

export async function initDatabase(): Promise<void> {
  const db = getDb();
  const schemaPath = path.resolve(process.cwd(), 'native', 'shared-protocol', 'schema.sql');
  const schemaSql = fs.readFileSync(schemaPath, 'utf8');
  db.exec(schemaSql);

  // Ephemeral in-memory license issuer keypair for Stage 1 offline license signing & verification
  const issuerKeys = await generateEd25519Keypair();
  const rawCode = crypto.randomBytes(4).toString('hex').toUpperCase();
  cryptoState = {
    licenseIssuerPrivateKeyHex: issuerKeys.privateKeyHex,
    licenseIssuerPublicKeyHex: issuerKeys.publicKeyHex,
    activePairingCode: `${rawCode.slice(0, 4)}-${rawCode.slice(4, 8)}`,
    pairingCodeExpiresAt: new Date(Date.now() + 60 * 60_000).toISOString(),
  };

  const existingPolicy = db.prepare('SELECT id FROM policy_config WHERE id = 1').get();
  if (!existingPolicy) {
    const nowIso = new Date().toISOString();
    const defaultSchedule = createDefaultWeeklySchedule();

    db.prepare(
      `INSERT INTO policy_config (
        id, restrictions_enabled, daily_gaming_quota_minutes, used_gaming_minutes_today,
        repeated_attempt_threshold, repeated_attempt_window_minutes, weekly_schedule_json, updated_at, version
      ) VALUES (1, 1, 120, 42, 3, 15, ?, ?, 1)`
    ).run(JSON.stringify(defaultSchedule), nowIso);

    const winKeys = await generateEd25519Keypair();
    const iosKeys = await generateEd25519Keypair();
    const androidKeys = await generateEd25519Keypair();

    const winInstallationId = 'fg-win11-8f2a9c41';
    const winFingerprint = await computeHardwareFingerprint({
      installationId: winInstallationId,
      motherboardUuid: '4C4C4544-0052-4A10-8053-B4C04F465833',
      systemDiskSerial: 'NVME-WD-SN850X-00412',
      osMachineGuid: '9f8e7d6c-5b4a-3210-fedc-ba9876543210',
      salt: 'fg-stage1-local-salt',
    });

    const insertDevice = db.prepare(
      `INSERT INTO device_identity (
        device_id, device_name, platform, role, installation_id, hardware_fingerprint,
        public_key_hex, lan_address, wireguard_address, service_running, integrity_valid,
        transport_mode, paired_at, last_seen_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    );

    insertDevice.run(
      'win-pc-01',
      'DESKTOP-ALEX-WIN11',
      'windows_11',
      'child_pc',
      winInstallationId,
      winFingerprint,
      winKeys.publicKeyHex,
      '192.168.1.42:8443',
      '10.66.0.2:8443',
      1,
      1,
      'lan_mtls',
      '2026-11-18T14:20:00.000Z',
      nowIso
    );

    insertDevice.run(
      'parent-ios-01',
      'iPhone 15 Pro (Родитель)',
      'ios',
      'parent_mobile',
      'fg-ios-3c19b804',
      'fgfp_ios_secure_enclave_bound_01',
      iosKeys.publicKeyHex,
      '192.168.1.18',
      '10.66.0.10',
      1,
      1,
      'lan_mtls',
      '2026-11-18T14:22:00.000Z',
      nowIso
    );

    insertDevice.run(
      'parent-android-01',
      'Pixel 8 (Родитель)',
      'android',
      'parent_mobile',
      'fg-and-7a40e129',
      'fgfp_android_strongbox_bound_02',
      androidKeys.publicKeyHex,
      '192.168.1.24',
      '10.66.0.11',
      1,
      1,
      'wireguard_vpn',
      '2026-11-20T09:10:00.000Z',
      nowIso
    );

    const seedApps: GameAppRule[] = [
      {
        id: 'app-minecraft',
        name: 'Minecraft Launcher',
        executableName: 'Minecraft.exe',
        executablePath: 'C:\\XboxGames\\Minecraft Launcher\\Content\\Minecraft.exe',
        publisher: 'Mojang AB',
        sha256Prefix: '9a8b7c6d5e4f',
        category: 'game',
        ruleMode: 'schedule',
        dailyLimitMinutes: 90,
        customSchedule: null,
        tempAllowUntil: null,
        usedMinutesToday: 28,
        detectedAt: '2026-11-18T14:25:00.000Z',
      },
      {
        id: 'app-cs2',
        name: 'Counter-Strike 2',
        executableName: 'cs2.exe',
        executablePath: 'C:\\Program Files (x86)\\Steam\\steamapps\\common\\Counter-Strike Global Offensive\\game\\bin\\win64\\cs2.exe',
        publisher: 'Valve Corporation',
        sha256Prefix: '3f1c2d4e5a6b',
        category: 'game',
        ruleMode: 'blacklist',
        dailyLimitMinutes: 0,
        customSchedule: null,
        tempAllowUntil: null,
        usedMinutesToday: 0,
        detectedAt: '2026-11-18T14:25:00.000Z',
      },
      {
        id: 'app-roblox',
        name: 'Roblox Player',
        executableName: 'RobloxPlayerBeta.exe',
        executablePath: 'C:\\Users\\Alex\\AppData\\Local\\Roblox\\Versions\\RobloxPlayerBeta.exe',
        publisher: 'Roblox Corporation',
        sha256Prefix: '44bc910ef21a',
        category: 'game',
        ruleMode: 'schedule',
        dailyLimitMinutes: 60,
        customSchedule: null,
        tempAllowUntil: null,
        usedMinutesToday: 14,
        detectedAt: '2026-11-18T14:26:00.000Z',
      },
      {
        id: 'app-steam',
        name: 'Steam Client',
        executableName: 'steam.exe',
        executablePath: 'C:\\Program Files (x86)\\Steam\\steam.exe',
        publisher: 'Valve Corporation',
        sha256Prefix: '88ef1209ab34',
        category: 'launcher',
        ruleMode: 'schedule',
        dailyLimitMinutes: null,
        customSchedule: null,
        tempAllowUntil: null,
        usedMinutesToday: 42,
        detectedAt: '2026-11-18T14:25:00.000Z',
      },
      {
        id: 'app-vscode',
        name: 'Visual Studio Code',
        executableName: 'Code.exe',
        executablePath: 'C:\\Users\\Alex\\AppData\\Local\\Programs\\Microsoft VS Code\\Code.exe',
        publisher: 'Microsoft Corporation',
        sha256Prefix: '7d6e5f4a3b2c',
        category: 'study',
        ruleMode: 'whitelist',
        dailyLimitMinutes: null,
        customSchedule: null,
        tempAllowUntil: null,
        usedMinutesToday: 55,
        detectedAt: '2026-11-18T14:25:00.000Z',
      },
      {
        id: 'app-ahk',
        name: 'AutoHotkey v2',
        executableName: 'AutoHotkey64.exe',
        executablePath: 'C:\\Program Files\\AutoHotkey\\v2\\AutoHotkey64.exe',
        publisher: 'AutoHotkey Foundation',
        sha256Prefix: '1b2c3d4e5f60',
        category: 'automation',
        ruleMode: 'automation_monitored',
        dailyLimitMinutes: null,
        customSchedule: null,
        tempAllowUntil: null,
        usedMinutesToday: 0,
        detectedAt: '2026-11-29T18:10:00.000Z',
      },
    ];

    const insertApp = db.prepare(
      `INSERT INTO app_rules (
        id, name, executable_name, executable_path, publisher, sha256_prefix,
        category, rule_mode, daily_limit_minutes, custom_schedule_json, temp_allow_until,
        used_minutes_today, detected_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    );

    for (const app of seedApps) {
      insertApp.run(
        app.id,
        app.name,
        app.executableName,
        app.executablePath,
        app.publisher,
        app.sha256Prefix,
        app.category,
        app.ruleMode,
        app.dailyLimitMinutes,
        app.customSchedule ? JSON.stringify(app.customSchedule) : null,
        app.tempAllowUntil,
        app.usedMinutesToday,
        app.detectedAt
      );
    }

    const seedWebsites: WebsiteRule[] = [
      {
        id: 'web-roblox',
        domain: 'roblox.com',
        category: 'gaming',
        ruleMode: 'blacklist',
        browserScope: ['Chrome', 'Edge', 'Firefox'],
        createdAt: '2026-11-18T15:00:00.000Z',
      },
      {
        id: 'web-poki',
        domain: 'poki.com',
        category: 'gaming',
        ruleMode: 'blacklist',
        browserScope: ['Chrome', 'Edge', 'Firefox'],
        createdAt: '2026-11-18T15:05:00.000Z',
      },
      {
        id: 'web-steam',
        domain: 'store.steampowered.com',
        category: 'gaming',
        ruleMode: 'schedule',
        browserScope: ['Chrome', 'Edge', 'Firefox'],
        createdAt: '2026-11-19T10:00:00.000Z',
      },
      {
        id: 'web-twitch',
        domain: 'twitch.tv',
        category: 'streaming',
        ruleMode: 'schedule',
        browserScope: ['Chrome', 'Edge', 'Firefox'],
        createdAt: '2026-11-19T10:15:00.000Z',
      },
      {
        id: 'web-khan',
        domain: 'khanacademy.org',
        category: 'education',
        ruleMode: 'whitelist',
        browserScope: ['Chrome', 'Edge', 'Firefox'],
        createdAt: '2026-11-18T15:10:00.000Z',
      },
    ];

    const insertWeb = db.prepare(
      `INSERT INTO website_rules (id, domain, category, rule_mode, browser_scope_json, created_at)
       VALUES (?, ?, ?, ?, ?, ?)`
    );
    for (const w of seedWebsites) {
      insertWeb.run(
        w.id,
        w.domain,
        w.category,
        w.ruleMode,
        JSON.stringify(w.browserScope),
        w.createdAt
      );
    }

    const defaultNotifs: NotificationSettings = {
      blockedGameAttempt: true,
      blockedWebsiteAttempt: true,
      macroToolDetected: true,
      serviceStoppedOrFault: true,
      unauthorizedConfigChange: true,
      connectionLost: true,
      connectionRestored: true,
      offlineBatchSynced: true,
    };
    db.prepare(
      `INSERT INTO notification_settings (id, settings_json, updated_at) VALUES (1, ?, ?)`
    ).run(JSON.stringify(defaultNotifs), nowIso);

    // Seed realistic recent events
    const baseMs = Date.now();
    const seedEvents: GuardEvent[] = [
      {
        eventId: 'evt-seed-101',
        deviceId: 'win-pc-01',
        category: 'process',
        targetName: 'Counter-Strike 2',
        targetPathOrDomain: 'C:\\Program Files (x86)\\Steam\\steamapps\\common\\Counter-Strike Global Offensive\\game\\bin\\win64\\cs2.exe',
        occurredAt: new Date(baseMs - 14 * 60_000).toISOString(),
        decision: 'blocked',
        reasonCode: 'APP_BLACKLISTED',
        reasonDetail: '"Counter-Strike 2" is in the parent blacklist.',
        severity: 'warning',
        syncState: 'synced_acked',
        ackedAt: new Date(baseMs - 13 * 60_000).toISOString(),
      },
      {
        eventId: 'evt-seed-102',
        deviceId: 'win-pc-01',
        category: 'website',
        targetName: 'roblox.com',
        targetPathOrDomain: 'roblox.com',
        browser: 'Chrome',
        occurredAt: new Date(baseMs - 38 * 60_000).toISOString(),
        decision: 'blocked',
        reasonCode: 'DOMAIN_BLACKLISTED',
        reasonDetail: 'Domain "roblox.com" is blocked across Chrome, Edge, Firefox.',
        severity: 'warning',
        syncState: 'synced_acked',
        ackedAt: new Date(baseMs - 37 * 60_000).toISOString(),
      },
      {
        eventId: 'evt-seed-103',
        deviceId: 'win-pc-01',
        category: 'process',
        targetName: 'Minecraft Launcher',
        targetPathOrDomain: 'C:\\XboxGames\\Minecraft Launcher\\Content\\Minecraft.exe',
        occurredAt: new Date(baseMs - 95 * 60_000).toISOString(),
        decision: 'blocked',
        reasonCode: 'OUTSIDE_SCHEDULE',
        reasonDetail: 'Launch outside allowed schedule (15:00–22:00).',
        severity: 'warning',
        syncState: 'synced_acked',
        ackedAt: new Date(baseMs - 94 * 60_000).toISOString(),
      },
      {
        eventId: 'evt-seed-104',
        deviceId: 'win-pc-01',
        category: 'suspicious',
        targetName: 'AutoHotkey v2',
        targetPathOrDomain: 'C:\\Program Files\\AutoHotkey\\v2\\AutoHotkey64.exe',
        occurredAt: new Date(baseMs - 140 * 60_000).toISOString(),
        decision: 'blocked',
        reasonCode: 'BYPASS_SUSPECTED_MACRO',
        reasonDetail: 'Controlled automation process (AutoHotkey64.exe) detected during restricted window.',
        severity: 'critical',
        syncState: 'synced_acked',
        ackedAt: new Date(baseMs - 139 * 60_000).toISOString(),
      },
      {
        eventId: 'evt-seed-105',
        deviceId: 'win-pc-01',
        category: 'process',
        targetName: 'Visual Studio Code',
        targetPathOrDomain: 'C:\\Users\\Alex\\AppData\\Local\\Programs\\Microsoft VS Code\\Code.exe',
        occurredAt: new Date(baseMs - 210 * 60_000).toISOString(),
        decision: 'allowed',
        reasonCode: 'APP_WHITELISTED',
        reasonDetail: '"Visual Studio Code" is explicitly allowed in the parent whitelist.',
        severity: 'info',
        syncState: 'synced_acked',
        ackedAt: new Date(baseMs - 209 * 60_000).toISOString(),
      },
      {
        eventId: 'evt-seed-106',
        deviceId: 'win-pc-01',
        category: 'website',
        targetName: 'khanacademy.org',
        targetPathOrDomain: 'khanacademy.org',
        browser: 'Edge',
        occurredAt: new Date(baseMs - 260 * 60_000).toISOString(),
        decision: 'allowed',
        reasonCode: 'DOMAIN_WHITELISTED',
        reasonDetail: 'Domain "khanacademy.org" is in the parent allowed list.',
        severity: 'info',
        syncState: 'synced_acked',
        ackedAt: new Date(baseMs - 259 * 60_000).toISOString(),
      },
    ];

    const insertEvent = db.prepare(
      `INSERT INTO guard_events (
        event_id, device_id, category, target_name, target_path_or_domain, browser,
        occurred_at, decision, reason_code, reason_detail, severity, sync_state, acked_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    );
    for (const ev of seedEvents) {
      insertEvent.run(
        ev.eventId,
        ev.deviceId,
        ev.category,
        ev.targetName,
        ev.targetPathOrDomain,
        ev.browser ?? null,
        ev.occurredAt,
        ev.decision,
        ev.reasonCode,
        ev.reasonDetail,
        ev.severity,
        ev.syncState,
        ev.ackedAt
      );
    }

    const signedLicense = await signOfflineLicense(
      {
        licenseId: 'FG-LIC-2026-8841',
        edition: 'FamilyGuard Family+',
        installationId: winInstallationId,
        hardwareFingerprint: winFingerprint,
        maxChildDevices: 3,
        issuedAt: '2026-11-18T14:20:00.000Z',
        expiresAt: '2028-11-18T14:20:00.000Z',
        transferCount: 0,
        issuerPublicKeyHex: issuerKeys.publicKeyHex,
      },
      issuerKeys.privateKeyHex
    );

    db.prepare(
      `INSERT INTO license_store (id, signed_license_json, issuer_public_key_hex, verified_at)
       VALUES (1, ?, ?, ?)`
    ).run(JSON.stringify(signedLicense), issuerKeys.publicKeyHex, nowIso);
  } else {
    // Re-sync license issuer public key if DB already existed from a prior run
    const row = db
      .prepare('SELECT signed_license_json FROM license_store WHERE id = 1')
      .get() as { signed_license_json: string } | undefined;
    if (row) {
      const parsed = JSON.parse(row.signed_license_json) as SignedLicenseFile;
      const reSigned = await signOfflineLicense(
        {
          ...parsed.payload,
          issuerPublicKeyHex: issuerKeys.publicKeyHex,
        },
        issuerKeys.privateKeyHex
      );
      db.prepare(
        'UPDATE license_store SET signed_license_json = ?, issuer_public_key_hex = ?, verified_at = ? WHERE id = 1'
      ).run(JSON.stringify(reSigned), issuerKeys.publicKeyHex, new Date().toISOString());
    }
  }
}

export function readPolicy(): PolicyConfig {
  const db = getDb();
  const row = db.prepare('SELECT * FROM policy_config WHERE id = 1').get() as Record<string, unknown>;
  return {
    restrictionsEnabled: Boolean(row.restrictions_enabled),
    dailyGamingQuotaMinutes: Number(row.daily_gaming_quota_minutes),
    usedGamingMinutesToday: Number(row.used_gaming_minutes_today),
    repeatedAttemptThreshold: Number(row.repeated_attempt_threshold),
    repeatedAttemptWindowMinutes: Number(row.repeated_attempt_window_minutes),
    weeklySchedule: JSON.parse(String(row.weekly_schedule_json)),
    updatedAt: String(row.updated_at),
    version: Number(row.version),
  };
}

export function readApps(): GameAppRule[] {
  const db = getDb();
  const rows = db.prepare('SELECT * FROM app_rules ORDER BY category ASC, name ASC').all() as Record<
    string,
    unknown
  >[];
  return rows.map((r) => ({
    id: String(r.id),
    name: String(r.name),
    executableName: String(r.executable_name),
    executablePath: String(r.executable_path),
    publisher: String(r.publisher),
    sha256Prefix: String(r.sha256_prefix),
    category: r.category as GameAppRule['category'],
    ruleMode: r.rule_mode as GameAppRule['ruleMode'],
    dailyLimitMinutes: r.daily_limit_minutes === null ? null : Number(r.daily_limit_minutes),
    customSchedule: r.custom_schedule_json ? JSON.parse(String(r.custom_schedule_json)) : null,
    tempAllowUntil: r.temp_allow_until ? String(r.temp_allow_until) : null,
    usedMinutesToday: Number(r.used_minutes_today),
    detectedAt: String(r.detected_at),
  }));
}

export function readWebsites(): WebsiteRule[] {
  const db = getDb();
  const rows = db.prepare('SELECT * FROM website_rules ORDER BY domain ASC').all() as Record<
    string,
    unknown
  >[];
  return rows.map((r) => ({
    id: String(r.id),
    domain: String(r.domain),
    category: r.category as WebsiteRule['category'],
    ruleMode: r.rule_mode as WebsiteRule['ruleMode'],
    browserScope: JSON.parse(String(r.browser_scope_json)),
    createdAt: String(r.created_at),
  }));
}

export function readDevices(): PairedDevice[] {
  const db = getDb();
  const rows = db
    .prepare('SELECT * FROM device_identity ORDER BY role ASC, paired_at ASC')
    .all() as Record<string, unknown>[];
  return rows.map((r) => ({
    deviceId: String(r.device_id),
    deviceName: String(r.device_name),
    platform: r.platform as PairedDevice['platform'],
    role: r.role as PairedDevice['role'],
    installationId: String(r.installation_id),
    hardwareFingerprint: String(r.hardware_fingerprint),
    publicKeyHex: String(r.public_key_hex),
    lanAddress: String(r.lan_address),
    wireguardAddress: String(r.wireguard_address),
    serviceRunning: Boolean(r.service_running),
    integrityValid: Boolean(r.integrity_valid),
    transportMode: r.transport_mode as TransportMode,
    pairedAt: String(r.paired_at),
    lastSeenAt: String(r.last_seen_at),
  }));
}

export function readEvents(limit = 100): GuardEvent[] {
  const db = getDb();
  const rows = db
    .prepare('SELECT * FROM guard_events ORDER BY occurred_at DESC LIMIT ?')
    .all(limit) as Record<string, unknown>[];
  return rows.map((r) => ({
    eventId: String(r.event_id),
    deviceId: String(r.device_id),
    category: r.category as GuardEvent['category'],
    targetName: String(r.target_name),
    targetPathOrDomain: String(r.target_path_or_domain),
    browser: r.browser ? String(r.browser) : undefined,
    occurredAt: String(r.occurred_at),
    decision: r.decision as GuardEvent['decision'],
    reasonCode: String(r.reason_code),
    reasonDetail: String(r.reason_detail),
    severity: r.severity as GuardEvent['severity'],
    syncState: r.sync_state as GuardEvent['syncState'],
    ackedAt: r.acked_at ? String(r.acked_at) : null,
  }));
}

export function insertEvent(event: GuardEvent): void {
  const db = getDb();
  db.prepare(
    `INSERT OR IGNORE INTO guard_events (
      event_id, device_id, category, target_name, target_path_or_domain, browser,
      occurred_at, decision, reason_code, reason_detail, severity, sync_state, acked_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
    event.eventId,
    event.deviceId,
    event.category,
    event.targetName,
    event.targetPathOrDomain,
    event.browser ?? null,
    event.occurredAt,
    event.decision,
    event.reasonCode,
    event.reasonDetail,
    event.severity,
    event.syncState,
    event.ackedAt
  );
}

export function readNotificationSettings(): NotificationSettings {
  const db = getDb();
  const row = db
    .prepare('SELECT settings_json FROM notification_settings WHERE id = 1')
    .get() as { settings_json: string };
  return JSON.parse(row.settings_json);
}

export function readStoredLicense(): {
  license: SignedLicenseFile;
  issuerPublicKeyHex: string;
  verifiedAt: string;
} {
  const db = getDb();
  const row = db
    .prepare('SELECT signed_license_json, issuer_public_key_hex, verified_at FROM license_store WHERE id = 1')
    .get() as {
    signed_license_json: string;
    issuer_public_key_hex: string;
    verified_at: string;
  };
  return {
    license: JSON.parse(row.signed_license_json),
    issuerPublicKeyHex: row.issuer_public_key_hex,
    verifiedAt: row.verified_at,
  };
}

export function upsertWebsiteRule(input: {
  domain: string;
  category: WebsiteRule['category'];
  ruleMode: WebsiteRule['ruleMode'];
  browserScope: ('Chrome' | 'Edge' | 'Firefox')[];
}): WebsiteRule {
  const db = getDb();
  const domain = extractDomainOnly(input.domain);
  if (!domain || domain.length > 120 || !/^[a-z0-9.-]+\.[a-z]{2,}$/.test(domain)) {
    throw new Error('Invalid domain name format');
  }
  const existing = db
    .prepare('SELECT id, created_at FROM website_rules WHERE domain = ?')
    .get(domain) as { id: string; created_at: string } | undefined;

  const id = existing?.id ?? `web-${crypto.randomUUID().slice(0, 8)}`;
  const createdAt = existing?.created_at ?? new Date().toISOString();
  const scope: ('Chrome' | 'Edge' | 'Firefox')[] =
    input.browserScope.length > 0 ? input.browserScope : ['Chrome', 'Edge', 'Firefox'];

  if (existing) {
    db.prepare(
      `UPDATE website_rules SET category = ?, rule_mode = ?, browser_scope_json = ? WHERE id = ?`
    ).run(input.category, input.ruleMode, JSON.stringify(scope), id);
  } else {
    db.prepare(
      `INSERT INTO website_rules (id, domain, category, rule_mode, browser_scope_json, created_at)
       VALUES (?, ?, ?, ?, ?, ?)`
    ).run(id, domain, input.category, input.ruleMode, JSON.stringify(scope), createdAt);
  }

  return {
    id,
    domain,
    category: input.category,
    ruleMode: input.ruleMode,
    browserScope: scope,
    createdAt,
  };
}
