export type Locale = 'ru' | 'en' | 'uk';

export type AppRuleMode = 'whitelist' | 'blacklist' | 'schedule' | 'automation_monitored';
export type DomainRuleMode = 'whitelist' | 'blacklist' | 'schedule';
export type DecisionResult = 'allowed' | 'blocked';
export type EventCategory = 'process' | 'website' | 'suspicious' | 'security' | 'admin';
export type SyncState = 'queued_offline' | 'synced_acked';
export type TransportMode = 'lan_mtls' | 'wireguard_vpn' | 'offline';

export interface TimeWindow {
  /** Minutes from 00:00 (0..1439) */
  startMin: number;
  /** Minutes from 00:00 (1..1440) */
  endMin: number;
}

export interface DaySchedule {
  /** 0 = Sunday, 1 = Monday, ..., 6 = Saturday */
  dayOfWeek: number;
  /** Allowed gaming windows on this day */
  allowedWindows: TimeWindow[];
}

export interface GameAppRule {
  id: string;
  name: string;
  executableName: string;
  executablePath: string;
  publisher: string;
  sha256Prefix: string;
  category: 'game' | 'launcher' | 'browser' | 'automation' | 'study';
  ruleMode: AppRuleMode;
  /** Optional per-game daily limit in minutes (null = inherit global quota) */
  dailyLimitMinutes: number | null;
  /** Optional per-game schedule override */
  customSchedule: DaySchedule[] | null;
  /** Temporary unlock expiration timestamp (ISO string or null) */
  tempAllowUntil: string | null;
  /** Today's tracked minutes */
  usedMinutesToday: number;
  detectedAt: string;
}

export interface WebsiteRule {
  id: string;
  domain: string;
  category: 'gaming' | 'streaming' | 'education' | 'social';
  ruleMode: DomainRuleMode;
  browserScope: ('Chrome' | 'Edge' | 'Firefox')[];
  createdAt: string;
}

export interface PolicyConfig {
  restrictionsEnabled: boolean;
  dailyGamingQuotaMinutes: number;
  usedGamingMinutesToday: number;
  repeatedAttemptThreshold: number;
  repeatedAttemptWindowMinutes: number;
  weeklySchedule: DaySchedule[];
  updatedAt: string;
  version: number;
}

export interface GuardEvent {
  eventId: string;
  deviceId: string;
  category: EventCategory;
  targetName: string;
  targetPathOrDomain: string;
  browser?: string;
  occurredAt: string;
  decision: DecisionResult;
  reasonCode: string;
  reasonDetail: string;
  severity: 'info' | 'warning' | 'critical';
  syncState: SyncState;
  ackedAt: string | null;
}

export interface NotificationSettings {
  blockedGameAttempt: boolean;
  blockedWebsiteAttempt: boolean;
  macroToolDetected: boolean;
  serviceStoppedOrFault: boolean;
  unauthorizedConfigChange: boolean;
  connectionLost: boolean;
  connectionRestored: boolean;
  offlineBatchSynced: boolean;
}

export interface PairedDevice {
  deviceId: string;
  deviceName: string;
  platform: 'windows_11' | 'windows_10' | 'android' | 'ios';
  role: 'child_pc' | 'parent_mobile';
  installationId: string;
  hardwareFingerprint: string;
  publicKeyHex: string;
  lanAddress: string;
  wireguardAddress: string;
  pairedAt: string;
  lastSeenAt: string;
  serviceRunning: boolean;
  integrityValid: boolean;
  transportMode: TransportMode;
}

export interface SignedCommandEnvelope<TPayload = Record<string, unknown>> {
  commandId: string;
  issuerDeviceId: string;
  targetDeviceId: string;
  action: string;
  payload: TPayload;
  issuedAt: string;
  nonce: string;
  signatureHex: string;
}

export interface HardwareComponentsInput {
  installationId: string;
  motherboardUuid: string;
  systemDiskSerial: string;
  osMachineGuid: string;
  salt: string;
}

export interface OfflineLicensePayload {
  licenseId: string;
  edition: 'FamilyGuard Home' | 'FamilyGuard Family+';
  installationId: string;
  hardwareFingerprint: string;
  maxChildDevices: number;
  issuedAt: string;
  expiresAt: string;
  transferCount: number;
  issuerPublicKeyHex: string;
}

export interface SignedLicenseFile {
  formatVersion: 1;
  algorithm: 'Ed25519';
  payload: OfflineLicensePayload;
  signatureHex: string;
}

export interface PolicyEvaluationInput {
  now: Date;
  policy: PolicyConfig;
  apps: GameAppRule[];
  websites: WebsiteRule[];
  recentEvents: GuardEvent[];
}

export interface EvaluationOutcome {
  decision: DecisionResult;
  reasonCode: string;
  reasonDetail: string;
  severity: 'info' | 'warning' | 'critical';
  suspiciousFollowUp?: {
    reasonCode: string;
    reasonDetail: string;
    severity: 'warning' | 'critical';
  };
}
