-- Phase 8 Security Remediation Batch D:
-- Durable per-organization door-access request reservation and idempotency tracking
-- while keeping lock_access_history strictly append-only.

CREATE TABLE IF NOT EXISTS lock_access_requests (
  org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  request_id TEXT NOT NULL,
  door_id TEXT NOT NULL,
  zone_id TEXT NOT NULL,
  employee_id TEXT NOT NULL,
  device_id TEXT NOT NULL,
  requested_action TEXT NOT NULL,
  request_fingerprint TEXT NOT NULL,
  actor_admin_id TEXT NOT NULL REFERENCES admin_identities(id),
  status TEXT NOT NULL CHECK (status IN ('RESERVED', 'FINALIZED', 'AMBIGUOUS')),
  decision_id TEXT,
  access_decision TEXT CHECK (access_decision IN ('ALLOW', 'DENY')),
  lock_transition TEXT,
  resulting_state TEXT CHECK (resulting_state IN ('LOCKED', 'UNLOCKED', 'LOCKDOWN', 'OFFLINE')),
  relock_at INTEGER,
  reason_code TEXT,
  http_status INTEGER,
  audit_recorded INTEGER NOT NULL DEFAULT 0 CHECK (audit_recorded IN (0, 1)),
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (org_id, request_id),
  FOREIGN KEY (org_id, door_id) REFERENCES smart_locks(org_id, id) ON DELETE CASCADE,
  FOREIGN KEY (org_id, zone_id) REFERENCES zones(org_id, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_lock_access_requests_org_status
  ON lock_access_requests(org_id, status, updated_at DESC);

