-- FamilyGuard Stage 1 Local-First SQLite / SQLCipher Schema
-- Encryption at rest: SQLCipher AES-256-CBC + PBKDF2-HMAC-SHA512 (key protected by Windows DPAPI / Android Keystore / iOS Keychain)
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
PRAGMA synchronous = FULL;

CREATE TABLE IF NOT EXISTS device_identity (
  device_id TEXT PRIMARY KEY,
  device_name TEXT NOT NULL,
  platform TEXT NOT NULL CHECK (platform IN ('windows_11', 'windows_10', 'android', 'ios')),
  role TEXT NOT NULL CHECK (role IN ('child_pc', 'parent_mobile')),
  installation_id TEXT NOT NULL UNIQUE,
  hardware_fingerprint TEXT NOT NULL,
  public_key_hex TEXT NOT NULL,
  lan_address TEXT NOT NULL,
  wireguard_address TEXT NOT NULL,
  service_running INTEGER NOT NULL DEFAULT 1,
  integrity_valid INTEGER NOT NULL DEFAULT 1,
  transport_mode TEXT NOT NULL DEFAULT 'lan_mtls',
  paired_at TEXT NOT NULL,
  last_seen_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS policy_config (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  restrictions_enabled INTEGER NOT NULL DEFAULT 1,
  daily_gaming_quota_minutes INTEGER NOT NULL DEFAULT 120,
  used_gaming_minutes_today INTEGER NOT NULL DEFAULT 0,
  repeated_attempt_threshold INTEGER NOT NULL DEFAULT 3,
  repeated_attempt_window_minutes INTEGER NOT NULL DEFAULT 15,
  weekly_schedule_json TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  version INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS app_rules (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  executable_name TEXT NOT NULL,
  executable_path TEXT NOT NULL,
  publisher TEXT NOT NULL,
  sha256_prefix TEXT NOT NULL,
  category TEXT NOT NULL CHECK (category IN ('game', 'launcher', 'browser', 'automation', 'study')),
  rule_mode TEXT NOT NULL CHECK (rule_mode IN ('whitelist', 'blacklist', 'schedule', 'automation_monitored')),
  daily_limit_minutes INTEGER NULL,
  custom_schedule_json TEXT NULL,
  temp_allow_until TEXT NULL,
  used_minutes_today INTEGER NOT NULL DEFAULT 0,
  detected_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS website_rules (
  id TEXT PRIMARY KEY,
  domain TEXT NOT NULL UNIQUE,
  category TEXT NOT NULL CHECK (category IN ('gaming', 'streaming', 'education', 'social')),
  rule_mode TEXT NOT NULL CHECK (rule_mode IN ('whitelist', 'blacklist', 'schedule')),
  browser_scope_json TEXT NOT NULL,
  created_at TEXT NOT NULL
);

-- Privacy guarantee: stores ONLY executable/domain identifier, timestamp, and decision.
-- Never stores URL paths/queries, passwords, page contents, keystrokes, audio, or screenshots.
CREATE TABLE IF NOT EXISTS guard_events (
  event_id TEXT PRIMARY KEY,
  device_id TEXT NOT NULL,
  category TEXT NOT NULL CHECK (category IN ('process', 'website', 'suspicious', 'security', 'admin')),
  target_name TEXT NOT NULL,
  target_path_or_domain TEXT NOT NULL,
  browser TEXT NULL,
  occurred_at TEXT NOT NULL,
  decision TEXT NOT NULL CHECK (decision IN ('allowed', 'blocked')),
  reason_code TEXT NOT NULL,
  reason_detail TEXT NOT NULL,
  severity TEXT NOT NULL CHECK (severity IN ('info', 'warning', 'critical')),
  sync_state TEXT NOT NULL CHECK (sync_state IN ('queued_offline', 'synced_acked')),
  acked_at TEXT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_sync_state ON guard_events(sync_state, occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_events_occurred_at ON guard_events(occurred_at DESC);

CREATE TABLE IF NOT EXISTS used_nonces (
  nonce TEXT PRIMARY KEY,
  issuer_device_id TEXT NOT NULL,
  consumed_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS notification_settings (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  settings_json TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS license_store (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  signed_license_json TEXT NOT NULL,
  issuer_public_key_hex TEXT NOT NULL,
  verified_at TEXT NOT NULL
);
