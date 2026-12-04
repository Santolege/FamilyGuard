import {
  generateEd25519Keypair,
  signCommandEnvelope,
} from '../core/crypto';
import type {
  GameAppRule,
  GuardEvent,
  NotificationSettings,
  PairedDevice,
  PolicyConfig,
  SignedLicenseFile,
  TransportMode,
  WebsiteRule,
} from '../core/types';

export interface AppStatePayload {
  policy: PolicyConfig;
  apps: GameAppRule[];
  websites: WebsiteRule[];
  devices: PairedDevice[];
  childPc: PairedDevice;
  events: GuardEvent[];
  queuedOfflineCount: number;
  notifications: NotificationSettings;
  license: {
    license: SignedLicenseFile;
    issuerPublicKeyHex: string;
    verifiedAt: string;
  };
  pairing: {
    activeCode: string;
    expiresAt: string;
    targetDeviceId: string;
    lanAddress: string;
    wireguardAddress: string;
  };
}

export interface NativeSourceEntry {
  id: string;
  title: string;
  platform: string;
  language: string;
  relativePath: string;
  content?: string;
}

// Ephemeral in-memory Ed25519 signing identity for the active Parent Console session
// (Never stored in localStorage/sessionStorage per security guidelines)
let sessionKeys: {
  deviceId: string;
  privateKeyHex: string;
  publicKeyHex: string;
} | null = null;

function randomNonceHex(): string {
  const bytes = new Uint8Array(16);
  globalThis.crypto.getRandomValues(bytes);
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export async function fetchAppState(): Promise<AppStatePayload> {
  const res = await fetch('/api/v1/state');
  if (!res.ok) throw new Error(`Failed to fetch state (${res.status})`);
  return res.json();
}

export async function ensureParentSessionPaired(pairingCode: string): Promise<{
  deviceId: string;
  publicKeyHex: string;
}> {
  if (sessionKeys) {
    return { deviceId: sessionKeys.deviceId, publicKeyHex: sessionKeys.publicKeyHex };
  }
  const kp = await generateEd25519Keypair();
  const deviceId = 'parent-console-workbench';

  const res = await fetch('/api/v1/pairing/register', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      pairingCode,
      deviceId,
      deviceName: 'Parent Console (Ed25519 Session)',
      platform: 'ios',
      publicKeyHex: kp.publicKeyHex,
    }),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({ error: 'Pairing failed' }));
    throw new Error(err.error ?? 'Pairing failed');
  }
  sessionKeys = {
    deviceId,
    privateKeyHex: kp.privateKeyHex,
    publicKeyHex: kp.publicKeyHex,
  };
  return { deviceId: sessionKeys.deviceId, publicKeyHex: sessionKeys.publicKeyHex };
}

export async function sendSignedParentCommand<TPayload extends Record<string, unknown>>(
  action: string,
  payload: TPayload,
  pairingCodeFallback: string
): Promise<{ accepted: boolean; commandId: string; newPolicyVersion: number }> {
  await ensureParentSessionPaired(pairingCodeFallback);
  if (!sessionKeys) throw new Error('Parent signing session unavailable');

  const signedEnvelope = await signCommandEnvelope(
    {
      commandId: globalThis.crypto.randomUUID(),
      issuerDeviceId: sessionKeys.deviceId,
      targetDeviceId: 'win-pc-01',
      action,
      payload,
      issuedAt: new Date().toISOString(),
      nonce: randomNonceHex(),
    },
    sessionKeys.privateKeyHex
  );

  const res = await fetch('/api/v1/commands', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(signedEnvelope),
  });
  const data = await res.json();
  if (!res.ok) {
    throw new Error(data.error ?? `Command failed (${res.status})`);
  }
  return data;
}

export async function sendUnauthorizedCommandProbe(): Promise<{
  status: number;
  error: string;
}> {
  const rogueKeys = await generateEd25519Keypair();
  const signedEnvelope = await signCommandEnvelope(
    {
      commandId: globalThis.crypto.randomUUID(),
      issuerDeviceId: 'rogue-phone-unknown',
      targetDeviceId: 'win-pc-01',
      action: 'SET_RESTRICTIONS',
      payload: { restrictionsEnabled: false },
      issuedAt: new Date().toISOString(),
      nonce: randomNonceHex(),
    },
    rogueKeys.privateKeyHex
  );

  const res = await fetch('/api/v1/commands', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(signedEnvelope),
  });
  const data = await res.json();
  return { status: res.status, error: data.error ?? 'Rejected' };
}

export async function evaluateProcessInLab(params: {
  executableName: string;
  executablePath?: string;
  simulatedIsoTime?: string;
}) {
  const res = await fetch('/api/v1/lab/evaluate-process', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(params),
  });
  const data = await res.json();
  if (!res.ok) throw new Error(data.error ?? 'Evaluation failed');
  return data;
}

export async function evaluateWebsiteInLab(params: {
  rawUrlOrDomain: string;
  browser: 'Chrome' | 'Edge' | 'Firefox';
  simulatedIsoTime?: string;
}) {
  const res = await fetch('/api/v1/lab/evaluate-website', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(params),
  });
  const data = await res.json();
  if (!res.ok) throw new Error(data.error ?? 'Evaluation failed');
  return data;
}

export async function setTransportMode(transportMode: TransportMode) {
  const res = await fetch('/api/v1/lab/transport-mode', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ transportMode }),
  });
  const data = await res.json();
  if (!res.ok) throw new Error(data.error ?? 'Failed to change transport');
  return data;
}

export async function triggerSecurityIncident(type: string) {
  const res = await fetch('/api/v1/lab/security-incident', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ type }),
  });
  const data = await res.json();
  if (!res.ok) throw new Error(data.error ?? 'Failed to simulate incident');
  return data;
}

export async function flushOfflineSyncQueue() {
  const res = await fetch('/api/v1/sync/flush', { method: 'POST' });
  const data = await res.json();
  if (!res.ok) throw new Error(data.error ?? 'Sync failed');
  return data;
}

export async function rotatePairingCode() {
  const res = await fetch('/api/v1/pairing/rotate-code', { method: 'POST' });
  if (!res.ok) throw new Error('Failed to rotate code');
  return res.json() as Promise<{ code: string; expiresAt: string }>;
}

export async function issueOfflineLicense(params: {
  installationId: string;
  motherboardUuid: string;
  systemDiskSerial: string;
  osMachineGuid: string;
  edition: 'FamilyGuard Home' | 'FamilyGuard Family+';
  transfer?: boolean;
}) {
  const res = await fetch('/api/v1/licensing/issue', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(params),
  });
  const data = await res.json();
  if (!res.ok) throw new Error(data.error ?? 'License issuance failed');
  return data;
}

export async function verifyOfflineLicenseApi(params: {
  license: SignedLicenseFile;
  expectedInstallationId?: string;
  expectedHardwareFingerprint?: string;
}) {
  const res = await fetch('/api/v1/licensing/verify', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(params),
  });
  return res.json() as Promise<{ valid: boolean; reason: string }>;
}

export async function fetchNativeSourceCatalog(): Promise<NativeSourceEntry[]> {
  const res = await fetch('/api/v1/sources');
  if (!res.ok) throw new Error('Failed to fetch native source list');
  const data = await res.json();
  return data.files;
}

export async function fetchNativeSourceContent(id: string): Promise<NativeSourceEntry> {
  const res = await fetch(`/api/v1/sources/${encodeURIComponent(id)}`);
  if (!res.ok) throw new Error('Failed to load source file');
  return res.json();
}
