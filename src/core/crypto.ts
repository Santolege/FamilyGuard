import * as ed from '@noble/ed25519';
import type {
  HardwareComponentsInput,
  OfflineLicensePayload,
  SignedCommandEnvelope,
  SignedLicenseFile,
} from './types';

const encoder = new TextEncoder();

export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export function hexToBytes(hex: string): Uint8Array {
  const clean = hex.trim().toLowerCase();
  if (clean.length % 2 !== 0 || !/^[0-9a-f]*$/.test(clean)) {
    throw new Error('Invalid hex string');
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/**
 * Produces deterministic canonical JSON with recursively sorted object keys
 * so Ed25519 signatures match identically across Windows (.NET), Android (Kotlin), iOS (Swift), and Node.js.
 */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(',')}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj)
    .filter((k) => obj[k] !== undefined)
    .sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`).join(',')}}`;
}

export async function sha256Hex(input: string): Promise<string> {
  const digest = await globalThis.crypto.subtle.digest('SHA-256', encoder.encode(input));
  return bytesToHex(new Uint8Array(digest));
}

export async function generateEd25519Keypair(): Promise<{
  privateKeyHex: string;
  publicKeyHex: string;
}> {
  const { secretKey, publicKey } = await ed.keygenAsync();
  return {
    privateKeyHex: bytesToHex(secretKey),
    publicKeyHex: bytesToHex(publicKey),
  };
}

export async function derivePublicKeyHex(privateKeyHex: string): Promise<string> {
  const pub = await ed.getPublicKeyAsync(hexToBytes(privateKeyHex));
  return bytesToHex(pub);
}

/**
 * Generates an irreversible SHA-256 cryptographic hardware fingerprint.
 * Raw motherboard UUIDs and disk serials are never stored or transmitted in plaintext.
 */
export async function computeHardwareFingerprint(
  input: HardwareComponentsInput
): Promise<string> {
  const canonical = [
    'FG-HWFP-V1',
    input.installationId.trim().toLowerCase(),
    input.motherboardUuid.trim().toUpperCase(),
    input.systemDiskSerial.trim().toUpperCase(),
    input.osMachineGuid.trim().toLowerCase(),
    input.salt.trim(),
  ].join('|');

  // Double-round SHA-256 with domain separation to prevent trivial rainbow lookup
  const round1 = await sha256Hex(canonical);
  const round2 = await sha256Hex(`FG-HWFP-FINAL|${round1}|${input.salt.trim()}`);
  return `fgfp_${round2.slice(0, 40)}`;
}

export function buildCommandSignableString<TPayload>(
  envelope: Omit<SignedCommandEnvelope<TPayload>, 'signatureHex'>
): string {
  return canonicalJson({
    action: envelope.action,
    commandId: envelope.commandId,
    issuedAt: envelope.issuedAt,
    issuerDeviceId: envelope.issuerDeviceId,
    nonce: envelope.nonce,
    payload: envelope.payload,
    targetDeviceId: envelope.targetDeviceId,
  });
}

export async function signCommandEnvelope<TPayload>(
  envelope: Omit<SignedCommandEnvelope<TPayload>, 'signatureHex'>,
  privateKeyHex: string
): Promise<SignedCommandEnvelope<TPayload>> {
  const message = encoder.encode(buildCommandSignableString(envelope));
  const signature = await ed.signAsync(message, hexToBytes(privateKeyHex));
  return {
    ...envelope,
    signatureHex: bytesToHex(signature),
  };
}

export async function verifyCommandEnvelope<TPayload>(
  envelope: SignedCommandEnvelope<TPayload>,
  expectedPublicKeyHex: string,
  options?: {
    maxSkewMs?: number;
    nowMs?: number;
    usedNonces?: Set<string>;
  }
): Promise<{ valid: boolean; error?: string }> {
  try {
    if (!envelope.signatureHex || !envelope.nonce || !envelope.issuedAt) {
      return { valid: false, error: 'Missing required signature fields.' };
    }
    const maxSkewMs = options?.maxSkewMs ?? 5 * 60_000;
    const nowMs = options?.nowMs ?? Date.now();
    const issuedMs = new Date(envelope.issuedAt).getTime();
    if (Number.isNaN(issuedMs) || Math.abs(nowMs - issuedMs) > maxSkewMs) {
      return { valid: false, error: 'Command timestamp outside allowed freshness window.' };
    }
    if (options?.usedNonces?.has(envelope.nonce)) {
      return { valid: false, error: 'Replay detected: command nonce already consumed.' };
    }

    const { signatureHex, ...unsigned } = envelope;
    const message = encoder.encode(buildCommandSignableString(unsigned));
    const ok = await ed.verifyAsync(
      hexToBytes(signatureHex),
      message,
      hexToBytes(expectedPublicKeyHex)
    );
    if (!ok) {
      return { valid: false, error: 'Ed25519 signature verification failed.' };
    }
    return { valid: true };
  } catch (err) {
    return {
      valid: false,
      error: err instanceof Error ? err.message : 'Cryptographic verification error.',
    };
  }
}

export async function signOfflineLicense(
  payload: OfflineLicensePayload,
  issuerPrivateKeyHex: string
): Promise<SignedLicenseFile> {
  const message = encoder.encode(canonicalJson(payload));
  const signature = await ed.signAsync(message, hexToBytes(issuerPrivateKeyHex));
  return {
    formatVersion: 1,
    algorithm: 'Ed25519',
    payload,
    signatureHex: bytesToHex(signature),
  };
}

export async function verifyOfflineLicense(
  license: SignedLicenseFile,
  trustedIssuerPublicKeyHex: string,
  expectedBinding?: {
    installationId?: string;
    hardwareFingerprint?: string;
    now?: Date;
  }
): Promise<{ valid: boolean; reason: string }> {
  try {
    if (license.formatVersion !== 1 || license.algorithm !== 'Ed25519') {
      return { valid: false, reason: 'Unsupported license format or algorithm.' };
    }
    const message = encoder.encode(canonicalJson(license.payload));
    const signatureOk = await ed.verifyAsync(
      hexToBytes(license.signatureHex),
      message,
      hexToBytes(trustedIssuerPublicKeyHex)
    );
    if (!signatureOk) {
      return { valid: false, reason: 'Invalid Ed25519 digital signature (file tampered or untrusted issuer).' };
    }
    if (
      expectedBinding?.installationId &&
      license.payload.installationId !== expectedBinding.installationId
    ) {
      return { valid: false, reason: 'Installation ID mismatch.' };
    }
    if (
      expectedBinding?.hardwareFingerprint &&
      license.payload.hardwareFingerprint !== expectedBinding.hardwareFingerprint
    ) {
      return {
        valid: false,
        reason: 'Hardware fingerprint mismatch (motherboard/system changed — license transfer required).',
      };
    }
    const now = expectedBinding?.now ?? new Date();
    const exp = new Date(license.payload.expiresAt);
    if (Number.isNaN(exp.getTime()) || now.getTime() > exp.getTime()) {
      return { valid: false, reason: 'License has expired.' };
    }
    return { valid: true, reason: 'Valid offline Ed25519 license bound to this installation.' };
  } catch (err) {
    return {
      valid: false,
      reason: err instanceof Error ? err.message : 'License verification error.',
    };
  }
}
