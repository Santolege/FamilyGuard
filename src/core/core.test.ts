import test from 'node:test';
import assert from 'node:assert/strict';
import {
  allowedWindowsFromForbidden,
  createDefaultWeeklySchedule,
  domainMatchesRule,
  evaluateProcessLaunch,
  evaluateWebsiteAccess,
  extractDomainOnly,
} from './policyEngine';
import {
  computeHardwareFingerprint,
  generateEd25519Keypair,
  signCommandEnvelope,
  signOfflineLicense,
  verifyCommandEnvelope,
  verifyOfflineLicense,
} from './crypto';
import { applyAckToLocalQueue, mergeEventsIdempotently } from './syncProtocol';
import type { GameAppRule, GuardEvent, PolicyConfig, WebsiteRule } from './types';

function makePolicy(overrides: Partial<PolicyConfig> = {}): PolicyConfig {
  return {
    restrictionsEnabled: true,
    dailyGamingQuotaMinutes: 120,
    usedGamingMinutesToday: 30,
    repeatedAttemptThreshold: 3,
    repeatedAttemptWindowMinutes: 15,
    weeklySchedule: createDefaultWeeklySchedule(),
    updatedAt: '2026-12-04T10:00:00.000Z',
    version: 1,
    ...overrides,
  };
}

const sampleApps: GameAppRule[] = [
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
    usedMinutesToday: 25,
    detectedAt: '2026-12-01T08:00:00.000Z',
  },
  {
    id: 'app-cs2',
    name: 'Counter-Strike 2',
    executableName: 'cs2.exe',
    executablePath: 'C:\\Program Files (x86)\\Steam\\steamapps\\common\\Counter-Strike Global Offensive\\game\\bin\\win64\\cs2.exe',
    publisher: 'Valve Corp.',
    sha256Prefix: '3f1c2d4e5a6b',
    category: 'game',
    ruleMode: 'blacklist',
    dailyLimitMinutes: 0,
    customSchedule: null,
    tempAllowUntil: null,
    usedMinutesToday: 0,
    detectedAt: '2026-12-01T08:00:00.000Z',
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
    usedMinutesToday: 40,
    detectedAt: '2026-12-01T08:00:00.000Z',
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
    detectedAt: '2026-12-02T12:00:00.000Z',
  },
];

const sampleWebsites: WebsiteRule[] = [
  {
    id: 'web-roblox',
    domain: 'roblox.com',
    category: 'gaming',
    ruleMode: 'blacklist',
    browserScope: ['Chrome', 'Edge', 'Firefox'],
    createdAt: '2026-12-01T09:00:00.000Z',
  },
  {
    id: 'web-twitch',
    domain: 'twitch.tv',
    category: 'streaming',
    ruleMode: 'schedule',
    browserScope: ['Chrome', 'Edge', 'Firefox'],
    createdAt: '2026-12-01T09:00:00.000Z',
  },
  {
    id: 'web-khan',
    domain: 'khanacademy.org',
    category: 'education',
    ruleMode: 'whitelist',
    browserScope: ['Chrome', 'Edge', 'Firefox'],
    createdAt: '2026-12-01T09:00:00.000Z',
  },
];

test('weekday overnight forbidden window 22:00-15:00 yields allowed 15:00-22:00', () => {
  const windows = allowedWindowsFromForbidden('22:00', '15:00');
  assert.deepEqual(windows, [{ startMin: 15 * 60, endMin: 22 * 60 }]);
});

test('allows whitelisted study app even during restricted hours', () => {
  // Wednesday 11:00 (restricted gaming time)
  const res = evaluateProcessLaunch({
    executableName: 'Code.exe',
    executablePath: sampleApps[2].executablePath,
    now: new Date(2026, 11, 2, 11, 0),
    policy: makePolicy(),
    apps: sampleApps,
    recentEvents: [],
  });
  assert.equal(res.decision, 'allowed');
  assert.equal(res.reasonCode, 'APP_WHITELISTED');
});

test('blocks blacklisted game at all times and triggers repeated-attempt alert at threshold', () => {
  const now = new Date(2026, 11, 5, 14, 0); // Saturday 14:00 (allowed gaming time)
  const priorBlocked: GuardEvent[] = [1, 2].map((n) => ({
    eventId: `ev-${n}`,
    deviceId: 'win-1',
    category: 'process',
    targetName: 'Counter-Strike 2',
    targetPathOrDomain: sampleApps[1].executablePath,
    occurredAt: new Date(now.getTime() - n * 60_000).toISOString(),
    decision: 'blocked',
    reasonCode: 'APP_BLACKLISTED',
    reasonDetail: 'Blacklisted',
    severity: 'warning',
    syncState: 'queued_offline',
    ackedAt: null,
  }));

  const res = evaluateProcessLaunch({
    executableName: 'cs2.exe',
    executablePath: sampleApps[1].executablePath,
    now,
    policy: makePolicy(),
    apps: sampleApps,
    recentEvents: priorBlocked,
  });
  assert.equal(res.decision, 'blocked');
  assert.equal(res.reasonCode, 'APP_BLACKLISTED');
  assert.equal(res.suspiciousFollowUp?.reasonCode, 'REPEATED_BLOCKED_ATTEMPTS');
});

test('enforces weekday vs weekend schedule and temporary parent unlock grant', () => {
  // Friday 13:30 -> blocked (allowed starts at 15:00)
  const friMorning = evaluateProcessLaunch({
    executableName: 'Minecraft.exe',
    executablePath: sampleApps[0].executablePath,
    now: new Date(2026, 11, 4, 13, 30),
    policy: makePolicy(),
    apps: sampleApps,
    recentEvents: [],
  });
  assert.equal(friMorning.decision, 'blocked');
  assert.equal(friMorning.reasonCode, 'OUTSIDE_SCHEDULE');

  // Friday 16:30 -> allowed
  const friAfternoon = evaluateProcessLaunch({
    executableName: 'Minecraft.exe',
    executablePath: sampleApps[0].executablePath,
    now: new Date(2026, 11, 4, 16, 30),
    policy: makePolicy(),
    apps: sampleApps,
    recentEvents: [],
  });
  assert.equal(friAfternoon.decision, 'allowed');

  // Temporary parent grant overrides schedule block
  const appsWithGrant = sampleApps.map((a) =>
    a.id === 'app-minecraft'
      ? { ...a, tempAllowUntil: new Date(2026, 11, 4, 14, 30).toISOString() }
      : a
  );
  const granted = evaluateProcessLaunch({
    executableName: 'Minecraft.exe',
    executablePath: sampleApps[0].executablePath,
    now: new Date(2026, 11, 4, 13, 30),
    policy: makePolicy(),
    apps: appsWithGrant,
    recentEvents: [],
  });
  assert.equal(granted.decision, 'allowed');
  assert.equal(granted.reasonCode, 'TEMP_PARENT_GRANT');
});

test('detects controlled automation/macro tool during forbidden hours without keylogging', () => {
  const res = evaluateProcessLaunch({
    executableName: 'AutoHotkey64.exe',
    executablePath: sampleApps[3].executablePath,
    now: new Date(2026, 11, 4, 23, 15), // Friday 23:15 -> forbidden hours
    policy: makePolicy(),
    apps: sampleApps,
    recentEvents: [],
  });
  assert.equal(res.decision, 'blocked');
  assert.equal(res.reasonCode, 'AUTOMATION_RESTRICTED_HOURS');
  assert.equal(res.suspiciousFollowUp?.reasonCode, 'BYPASS_SUSPECTED_MACRO');
});

test('website filter strips paths/queries for privacy and matches subdomains', () => {
  assert.equal(
    extractDomainOnly('https://user:secret@play.roblox.com/games/123?token=abc#top'),
    'play.roblox.com'
  );
  assert.equal(domainMatchesRule('play.roblox.com', 'roblox.com'), true);
  assert.equal(domainMatchesRule('notroblox.com', 'roblox.com'), false);

  const blockedSite = evaluateWebsiteAccess({
    rawUrlOrDomain: 'https://www.roblox.com/games/999?private=1',
    browser: 'Chrome',
    now: new Date(2026, 11, 4, 17, 0),
    policy: makePolicy(),
    websites: sampleWebsites,
  });
  assert.equal(blockedSite.decision, 'blocked');
  assert.equal(blockedSite.normalizedDomain, 'roblox.com');
  assert.equal(blockedSite.reasonCode, 'DOMAIN_BLACKLISTED');
});

test('Ed25519 command signing verifies authentic payloads and rejects tampering or replay', async () => {
  const parentKeys = await generateEd25519Keypair();
  const signed = await signCommandEnvelope(
    {
      commandId: 'cmd-1',
      issuerDeviceId: 'parent-ios-1',
      targetDeviceId: 'win-pc-1',
      action: 'SET_RESTRICTIONS',
      payload: { restrictionsEnabled: true },
      issuedAt: new Date().toISOString(),
      nonce: 'nonce-abc-123',
    },
    parentKeys.privateKeyHex
  );

  const usedNonces = new Set<string>();
  const validRes = await verifyCommandEnvelope(signed, parentKeys.publicKeyHex, { usedNonces });
  assert.equal(validRes.valid, true);
  usedNonces.add(signed.nonce);

  // Replay attempt must fail
  const replayRes = await verifyCommandEnvelope(signed, parentKeys.publicKeyHex, { usedNonces });
  assert.equal(replayRes.valid, false);

  // Tampered payload must fail
  const tampered = { ...signed, nonce: 'nonce-new', payload: { restrictionsEnabled: false } };
  const tamperRes = await verifyCommandEnvelope(tampered, parentKeys.publicKeyHex);
  assert.equal(tamperRes.valid, false);
});

test('hardware fingerprint is irreversible and offline Ed25519 license validates binding', async () => {
  const fp = await computeHardwareFingerprint({
    installationId: 'inst-win-001',
    motherboardUuid: '4C4C4544-0052-4A10-8053-B4C04F465833',
    systemDiskSerial: 'S5GXNX0N801234K',
    osMachineGuid: 'a1b2c3d4-e5f6-7890-abcd-ef1234567890',
    salt: 'fg-local-salt-v1',
  });
  assert.ok(fp.startsWith('fgfp_'));
  assert.equal(fp.includes('4C4C4544'), false);
  assert.equal(fp.includes('S5GXNX0N801234K'), false);

  const issuer = await generateEd25519Keypair();
  const license = await signOfflineLicense(
    {
      licenseId: 'FG-LIC-2026-0001',
      edition: 'FamilyGuard Family+',
      installationId: 'inst-win-001',
      hardwareFingerprint: fp,
      maxChildDevices: 3,
      issuedAt: '2026-01-01T00:00:00.000Z',
      expiresAt: '2028-01-01T00:00:00.000Z',
      transferCount: 0,
      issuerPublicKeyHex: issuer.publicKeyHex,
    },
    issuer.privateKeyHex
  );

  const ok = await verifyOfflineLicense(license, issuer.publicKeyHex, {
    installationId: 'inst-win-001',
    hardwareFingerprint: fp,
    now: new Date('2026-12-04T00:00:00.000Z'),
  });
  assert.equal(ok.valid, true);

  // Hardware swap must be detected offline
  const moved = await verifyOfflineLicense(license, issuer.publicKeyHex, {
    installationId: 'inst-win-001',
    hardwareFingerprint: 'fgfp_different_motherboard_digest',
    now: new Date('2026-12-04T00:00:00.000Z'),
  });
  assert.equal(moved.valid, false);
});

test('Local-First sync deduplicates retried eventIds and marks ACKed items cleanly', () => {
  const ev1: GuardEvent = {
    eventId: 'uuid-1001',
    deviceId: 'win-pc-1',
    category: 'process',
    targetName: 'Counter-Strike 2',
    targetPathOrDomain: 'C:\\Games\\cs2.exe',
    occurredAt: '2026-12-04T12:00:00.000Z',
    decision: 'blocked',
    reasonCode: 'APP_BLACKLISTED',
    reasonDetail: 'Blocked',
    severity: 'warning',
    syncState: 'queued_offline',
    ackedAt: null,
  };
  const ev2: GuardEvent = {
    ...ev1,
    eventId: 'uuid-1002',
    occurredAt: '2026-12-04T12:05:00.000Z',
  };

  // First delivery
  const pass1 = mergeEventsIdempotently([], {
    batchId: 'b-1',
    sourceDeviceId: 'win-pc-1',
    sentAt: '2026-12-04T12:10:00.000Z',
    events: [ev1, ev2],
  }, 'parent-1', '2026-12-04T12:10:01.000Z');
  assert.equal(pass1.merged.length, 2);
  assert.equal(pass1.ack.duplicateEventIds.length, 0);

  // Retry of same batch after network drop
  const pass2 = mergeEventsIdempotently(pass1.merged, {
    batchId: 'b-1',
    sourceDeviceId: 'win-pc-1',
    sentAt: '2026-12-04T12:11:00.000Z',
    events: [ev1, ev2],
  }, 'parent-1', '2026-12-04T12:11:01.000Z');
  assert.equal(pass2.merged.length, 2);
  assert.deepEqual(pass2.ack.duplicateEventIds, ['uuid-1001', 'uuid-1002']);

  const localUpdated = applyAckToLocalQueue([ev1, ev2], pass2.ack);
  assert.equal(localUpdated.remainingQueuedCount, 0);
  assert.equal(localUpdated.updated.every((e) => e.syncState === 'synced_acked'), true);
});
