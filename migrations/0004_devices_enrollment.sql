-- Phase 4: Device Enrollment & Cryptographic Device Identity (ECDSA P-256)
-- Strictly separates cryptographic device identity from endpoint posture (future phase)
-- and explicitly marks browser/software keys vs hardware attestation.

INSERT OR IGNORE INTO permissions (id, resource_action, scope, description, is_privileged) VALUES
  ('perm-dev-read', 'devices:read', 'administrative', 'View enrolled devices and cryptographic status', 0),
  ('perm-dev-manage', 'devices:manage', 'administrative', 'Initiate/complete device enrollment and revoke devices', 1);

CREATE TABLE IF NOT EXISTS devices (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  employee_id TEXT NOT NULL,
  device_name TEXT NOT NULL,
  platform TEXT NOT NULL CHECK (platform IN ('web_browser', 'macos', 'windows', 'linux', 'ios', 'android')),
  public_key_jwk TEXT NOT NULL,
  key_fingerprint TEXT NOT NULL,
  trust_status TEXT NOT NULL DEFAULT 'trusted' CHECK (trust_status IN ('pending', 'trusted', 'quarantined', 'revoked')),
  attestation_kind TEXT NOT NULL DEFAULT 'software_webcrypto' CHECK (attestation_kind IN ('software_webcrypto')),
  enrolled_by TEXT NOT NULL REFERENCES admin_identities(id),
  enrolled_at INTEGER NOT NULL,
  revoked_at INTEGER,
  revoked_reason TEXT,
  last_seen_at INTEGER,
  UNIQUE (org_id, id),
  UNIQUE (org_id, key_fingerprint),
  FOREIGN KEY (org_id, employee_id) REFERENCES employees(org_id, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_devices_org_emp_status
  ON devices(org_id, employee_id, trust_status);

CREATE INDEX IF NOT EXISTS idx_devices_org_fingerprint
  ON devices(org_id, key_fingerprint);

CREATE TABLE IF NOT EXISTS device_enrollment_challenges (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  employee_id TEXT NOT NULL,
  device_name TEXT NOT NULL,
  platform TEXT NOT NULL CHECK (platform IN ('web_browser', 'macos', 'windows', 'linux', 'ios', 'android')),
  challenge_nonce TEXT NOT NULL UNIQUE,
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'completed', 'expired', 'cancelled')),
  created_by TEXT NOT NULL REFERENCES admin_identities(id),
  expires_at INTEGER NOT NULL,
  used_at INTEGER,
  created_at INTEGER NOT NULL,
  FOREIGN KEY (org_id, employee_id) REFERENCES employees(org_id, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_enroll_challenges_org_status
  ON device_enrollment_challenges(org_id, status, expires_at);
