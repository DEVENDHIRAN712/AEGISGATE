-- Phase 5: Device Security Posture Verification Schema
-- Stores organization-scoped posture checks (PASS, FAIL, UNKNOWN, STALE)
-- and links every signal strictly to an enrolled device in the same org.

INSERT OR IGNORE INTO permissions (id, resource_action, scope, description, is_privileged) VALUES
  ('perm-posture-read', 'posture:read', 'administrative', 'Inspect device posture evaluations and history', 0),
  ('perm-posture-manage', 'posture:manage', 'administrative', 'Trigger device posture evaluation and dev simulation', 1);

CREATE TABLE IF NOT EXISTS device_posture_evaluations (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  device_id TEXT NOT NULL,
  provider TEXT NOT NULL CHECK (provider IN ('cloudflare_access', 'simulated_dev')),
  overall_status TEXT NOT NULL CHECK (overall_status IN ('PASS', 'FAIL', 'UNKNOWN', 'STALE')),
  reason_code TEXT NOT NULL,
  device_trust_status TEXT NOT NULL,
  evaluated_by TEXT NOT NULL REFERENCES admin_identities(id),
  observed_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  evaluated_at INTEGER NOT NULL,
  FOREIGN KEY (org_id, device_id) REFERENCES devices(org_id, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_posture_evals_org_dev_time
  ON device_posture_evaluations(org_id, device_id, evaluated_at DESC);

CREATE TABLE IF NOT EXISTS device_posture_signals (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  device_id TEXT NOT NULL,
  evaluation_id TEXT NOT NULL REFERENCES device_posture_evaluations(id) ON DELETE CASCADE,
  check_type TEXT NOT NULL CHECK (check_type IN ('warp_connected', 'disk_encryption', 'firewall', 'os_compliance')),
  result TEXT NOT NULL CHECK (result IN ('PASS', 'FAIL', 'UNKNOWN', 'STALE')),
  provider TEXT NOT NULL CHECK (provider IN ('cloudflare_access', 'simulated_dev')),
  source_detail TEXT,
  observed_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  evaluation_status TEXT NOT NULL CHECK (evaluation_status IN ('PASS', 'FAIL', 'UNKNOWN', 'STALE')),
  created_at INTEGER NOT NULL,
  FOREIGN KEY (org_id, device_id) REFERENCES devices(org_id, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_posture_signals_org_dev_time
  ON device_posture_signals(org_id, device_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_posture_signals_eval
  ON device_posture_signals(org_id, evaluation_id);
