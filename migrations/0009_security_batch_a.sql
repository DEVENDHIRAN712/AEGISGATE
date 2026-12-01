-- Security Remediation Batch A Schema Updates
-- F1: External Cloudflare device and employee identity bindings
-- F5: Persistent organization-scoped security events table

ALTER TABLE devices ADD COLUMN cf_device_id TEXT;
ALTER TABLE devices ADD COLUMN cf_identity_issuer TEXT;
ALTER TABLE devices ADD COLUMN cf_identity_subject TEXT;

CREATE UNIQUE INDEX IF NOT EXISTS idx_devices_org_cf_device_id
  ON devices(org_id, cf_device_id)
  WHERE cf_device_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS employee_external_identities (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  employee_id TEXT NOT NULL,
  external_issuer TEXT NOT NULL,
  external_subject TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  UNIQUE (org_id, external_issuer, external_subject),
  UNIQUE (org_id, employee_id, external_issuer),
  FOREIGN KEY (org_id, employee_id) REFERENCES employees(org_id, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_emp_ext_identities_emp
  ON employee_external_identities(org_id, employee_id);

CREATE TABLE IF NOT EXISTS security_events (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  actor_admin_id TEXT REFERENCES admin_identities(id),
  employee_id TEXT,
  device_id TEXT,
  zone_id TEXT,
  event_type TEXT NOT NULL,
  severity TEXT NOT NULL CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
  reason_code TEXT NOT NULL,
  detail TEXT,
  decision_id TEXT,
  created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_security_events_org_time
  ON security_events(org_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_security_events_org_type
  ON security_events(org_id, event_type, created_at DESC);
