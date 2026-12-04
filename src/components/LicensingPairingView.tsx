import React, { useEffect, useState } from 'react';
import QRCode from 'qrcode';
import {
  CheckCircle2,
  Cpu,
  KeyRound,
  Monitor,
  QrCode,
  RefreshCw,
  ShieldAlert,
  Smartphone,
  XCircle,
} from 'lucide-react';
import type { Translations } from '../i18n/translations';
import {
  type AppStatePayload,
  issueOfflineLicense,
  rotatePairingCode,
  verifyOfflineLicenseApi,
} from '../services/api';

interface LicensingPairingViewProps {
  t: Translations;
  state: AppStatePayload;
  onRefresh: () => Promise<void>;
  onToast: (msg: string, tone?: 'info' | 'error') => void;
}

export const LicensingPairingView: React.FC<LicensingPairingViewProps> = ({
  t,
  state,
  onRefresh,
  onToast,
}) => {
  const [qrDataUrl, setQrDataUrl] = useState<string>('');
  const [installationId, setInstallationId] = useState(state.childPc.installationId);
  const [motherboardUuid, setMotherboardUuid] = useState('4C4C4544-0052-4A10-8053-B4C04F465833');
  const [systemDiskSerial, setSystemDiskSerial] = useState('NVME-WD-SN850X-00412');
  const [osMachineGuid, setOsMachineGuid] = useState('9f8e7d6c-5b4a-3210-fedc-ba9876543210');
  const [edition, setEdition] = useState<'FamilyGuard Home' | 'FamilyGuard Family+'>(
    state.license.license.payload.edition
  );
  const [busy, setBusy] = useState(false);
  const [verifyOutput, setVerifyOutput] = useState<{
    valid: boolean;
    reason: string;
    mode: 'authentic' | 'tampered';
  } | null>(null);

  useEffect(() => {
    const pairingPayload = JSON.stringify({
      proto: 'familyguard-pair-v1',
      targetDeviceId: state.pairing.targetDeviceId,
      code: state.pairing.activeCode,
      lan: state.pairing.lanAddress,
      wg: state.pairing.wireguardAddress,
      expiresAt: state.pairing.expiresAt,
    });
    QRCode.toDataURL(pairingPayload, {
      width: 200,
      margin: 2,
      color: {
        dark: '#0B0F17',
        light: '#F8FAFC',
      },
    })
      .then((url) => setQrDataUrl(url))
      .catch(() => setQrDataUrl(''));
  }, [state.pairing]);

  const handleRotateCode = async () => {
    setBusy(true);
    try {
      await rotatePairingCode();
      await onRefresh();
      onToast('One-time pairing code rotated.');
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Failed to rotate code', 'error');
    } finally {
      setBusy(false);
    }
  };

  const handleIssueOrTransfer = async (transfer: boolean) => {
    setBusy(true);
    try {
      const nextMobo = transfer
        ? `NEW-MOBO-${Math.random().toString(16).slice(2, 10).toUpperCase()}`
        : motherboardUuid;
      if (transfer) {
        setMotherboardUuid(nextMobo);
      }
      await issueOfflineLicense({
        installationId,
        motherboardUuid: nextMobo,
        systemDiskSerial,
        osMachineGuid,
        edition,
        transfer,
      });
      await onRefresh();
      setVerifyOutput(null);
      onToast(
        transfer
          ? 'License transferred to new hardware digest and re-signed with Ed25519.'
          : 'Offline .fglic license signed with Ed25519.'
      );
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'License error', 'error');
    } finally {
      setBusy(false);
    }
  };

  const handleVerify = async (tamper: boolean) => {
    setBusy(true);
    try {
      const lic = state.license.license;
      const candidate = tamper
        ? {
            ...lic,
            payload: {
              ...lic.payload,
              maxChildDevices: 99,
            },
          }
        : lic;
      const res = await verifyOfflineLicenseApi({
        license: candidate,
        expectedInstallationId: state.childPc.installationId,
        expectedHardwareFingerprint: state.childPc.hardwareFingerprint,
      });
      setVerifyOutput({ ...res, mode: tamper ? 'tampered' : 'authentic' });
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-8">
      <div className="space-y-1">
        <h1 className="text-2xl font-bold tracking-tight text-white">{t.licensing.title}</h1>
        <p className="text-sm text-[#94A3B8]">{t.licensing.subtitle}</p>
      </div>

      {/* Pairing QR & Bound Devices */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-12 items-stretch">
        <section className="xl:col-span-5 rounded-xl bg-[#111827] border border-[#1F293B] p-6 space-y-5">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <QrCode className="w-4 h-4 text-[#60A5FA]" aria-hidden="true" />
              <h2 className="text-base font-semibold text-white">{t.licensing.pairingTitle}</h2>
            </div>
            <button
              type="button"
              disabled={busy}
              onClick={handleRotateCode}
              className="inline-flex items-center gap-1.5 text-xs font-medium text-[#60A5FA] hover:text-[#93C5FD] cursor-pointer whitespace-nowrap"
            >
              <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{t.licensing.rotateCode}</span>
            </button>
          </div>

          <div className="flex flex-col sm:flex-row items-center gap-5">
            <div className="p-2 rounded-xl bg-[#F8FAFC] shrink-0">
              {qrDataUrl ? (
                <img
                  src={qrDataUrl}
                  alt="FamilyGuard Pairing QR Code"
                  width={160}
                  height={160}
                  className="rounded-lg block"
                />
              ) : (
                <div className="w-40 h-40 flex items-center justify-center text-xs text-[#0B0F17]">
                  Generating QR...
                </div>
              )}
            </div>

            <div className="space-y-2.5 text-xs w-full">
              <div>
                <div className="text-[#94A3B8]">One-Time Pairing Code</div>
                <div className="text-xl font-bold font-mono tracking-widest text-white tabular-nums mt-0.5">
                  {state.pairing.activeCode}
                </div>
              </div>
              <div className="space-y-1 text-[#CBD5E1] font-mono pt-2 border-t border-[#1F293B]">
                <div>LAN: {state.pairing.lanAddress}</div>
                <div>WG VPN: {state.pairing.wireguardAddress}</div>
                <div className="text-[#94A3B8]">Target: {state.pairing.targetDeviceId}</div>
              </div>
            </div>
          </div>
        </section>

        <section className="xl:col-span-7 rounded-xl bg-[#111827] border border-[#1F293B] overflow-hidden">
          <div className="px-6 py-4 border-b border-[#1F293B] flex items-center justify-between">
            <h2 className="text-base font-semibold text-white">{t.licensing.devicesTitle}</h2>
            <span className="text-xs font-mono text-[#94A3B8] tabular-nums">
              {state.devices.length} devices
            </span>
          </div>

          <div className="divide-y divide-[#1F293B]">
            {state.devices.map((dev) => (
              <div
                key={dev.deviceId}
                className="px-6 py-3.5 flex flex-col gap-1 sm:flex-row sm:items-center sm:justify-between"
              >
                <div className="flex items-start gap-3 min-w-0">
                  <div className="mt-0.5">
                    {dev.role === 'child_pc' ? (
                      <Monitor className="w-4 h-4 text-[#60A5FA]" aria-hidden="true" />
                    ) : (
                      <Smartphone className="w-4 h-4 text-[#22C55E]" aria-hidden="true" />
                    )}
                  </div>
                  <div className="min-w-0">
                    <div className="text-sm font-medium text-white truncate">
                      {dev.deviceName}
                    </div>
                    <div className="text-xs font-mono text-[#94A3B8] truncate">
                      ID: {dev.installationId} · HW: {dev.hardwareFingerprint.slice(0, 26)}...
                    </div>
                  </div>
                </div>
                <div className="text-xs font-mono text-[#94A3B8] whitespace-nowrap">
                  {dev.platform} · {dev.transportMode}
                </div>
              </div>
            ))}
          </div>
        </section>
      </div>

      {/* Hardware Binding & Offline Ed25519 Verification */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-12">
        <section className="xl:col-span-6 rounded-xl bg-[#111827] border border-[#1F293B] p-6 space-y-4">
          <div className="flex items-center gap-2">
            <Cpu className="w-4 h-4 text-[#60A5FA]" aria-hidden="true" />
            <h2 className="text-base font-semibold text-white">{t.licensing.fingerprintTitle}</h2>
          </div>

          <p className="text-xs text-[#94A3B8] leading-relaxed">
            Открытые серийные номера материнской платы и диска никогда не сохраняются в БД и не передаются по сети — вычисляется только необратимый двойной SHA-256 отпечаток с солью.
          </p>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="space-y-1">
              <label htmlFor="lic-inst" className="text-xs text-[#94A3B8]">
                Installation ID
              </label>
              <input
                id="lic-inst"
                type="text"
                value={installationId}
                onChange={(e) => setInstallationId(e.target.value)}
                className="w-full rounded-lg bg-[#0B0F17] border border-[#263248] px-3 py-2 text-xs font-mono text-white"
              />
            </div>
            <div className="space-y-1">
              <label htmlFor="lic-edition" className="text-xs text-[#94A3B8]">
                Edition
              </label>
              <select
                id="lic-edition"
                value={edition}
                onChange={(e) =>
                  setEdition(e.target.value as 'FamilyGuard Home' | 'FamilyGuard Family+')
                }
                className="w-full rounded-lg bg-[#0B0F17] border border-[#263248] px-3 py-2 text-xs text-white"
              >
                <option value="FamilyGuard Home">FamilyGuard Home (1 PC)</option>
                <option value="FamilyGuard Family+">FamilyGuard Family+ (3 PCs)</option>
              </select>
            </div>
            <div className="space-y-1">
              <label htmlFor="lic-mobo" className="text-xs text-[#94A3B8]">
                Motherboard UUID (hashed locally)
              </label>
              <input
                id="lic-mobo"
                type="text"
                value={motherboardUuid}
                onChange={(e) => setMotherboardUuid(e.target.value)}
                className="w-full rounded-lg bg-[#0B0F17] border border-[#263248] px-3 py-2 text-xs font-mono text-white"
              />
            </div>
            <div className="space-y-1">
              <label htmlFor="lic-disk" className="text-xs text-[#94A3B8]">
                System Disk Serial (hashed locally)
              </label>
              <input
                id="lic-disk"
                type="text"
                value={systemDiskSerial}
                onChange={(e) => setSystemDiskSerial(e.target.value)}
                className="w-full rounded-lg bg-[#0B0F17] border border-[#263248] px-3 py-2 text-xs font-mono text-white"
              />
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-3 pt-2">
            <button
              type="button"
              disabled={busy}
              onClick={() => handleIssueOrTransfer(false)}
              className="px-4 py-2 text-xs font-semibold text-white bg-[#2563EB] hover:bg-[#1D4ED8] rounded-lg transition-colors cursor-pointer"
            >
              {t.licensing.reissueLicense}
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={() => handleIssueOrTransfer(true)}
              className="px-4 py-2 text-xs font-semibold text-[#CBD5E1] bg-[#161F30] hover:bg-[#1E293B] border border-[#263248] rounded-lg transition-colors cursor-pointer"
            >
              {t.licensing.transferLicense}
            </button>
          </div>
        </section>

        <section className="xl:col-span-6 rounded-xl bg-[#111827] border border-[#1F293B] p-6 space-y-4">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <KeyRound className="w-4 h-4 text-[#22C55E]" aria-hidden="true" />
              <h2 className="text-base font-semibold text-white">{t.licensing.verifyTitle}</h2>
            </div>
            <span className="text-xs font-mono text-[#94A3B8] tabular-nums">
              Transfers: {state.license.license.payload.transferCount}
            </span>
          </div>

          <pre className="rounded-lg bg-[#0B0F17] border border-[#1F293B] p-3.5 text-[11px] font-mono text-[#CBD5E1] overflow-x-auto max-h-52">
            {JSON.stringify(state.license.license, null, 2)}
          </pre>

          <div className="flex flex-wrap items-center gap-3">
            <button
              type="button"
              disabled={busy}
              onClick={() => handleVerify(false)}
              className="px-4 py-2 text-xs font-semibold text-white bg-[#16A34A] hover:bg-[#15803D] rounded-lg transition-colors cursor-pointer"
            >
              {t.licensing.verifyValid}
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={() => handleVerify(true)}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-[#FCA5A5] bg-[#1F1218] hover:bg-[#2E1721] border border-[#4C1D24] rounded-lg transition-colors cursor-pointer"
            >
              <ShieldAlert className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{t.licensing.verifyTampered}</span>
            </button>
          </div>

          {verifyOutput && (
            <div
              className={`rounded-lg border p-3 text-xs flex items-start gap-2 ${
                verifyOutput.valid
                  ? 'bg-[#0C1F17] border-[#166534] text-[#86EFAC]'
                  : 'bg-[#1F1218] border-[#7F1D1D] text-[#FCA5A5]'
              }`}
            >
              {verifyOutput.valid ? (
                <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
              ) : (
                <XCircle className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
              )}
              <div>
                <div className="font-semibold">
                  {verifyOutput.valid ? 'Ed25519 Signature Valid' : 'Verification Rejected'}
                </div>
                <div className="mt-0.5">{verifyOutput.reason}</div>
              </div>
            </div>
          )}
        </section>
      </div>
    </div>
  );
};
