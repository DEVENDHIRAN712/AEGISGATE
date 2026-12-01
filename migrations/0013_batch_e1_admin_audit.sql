-- Phase 8 Security Remediation Batch E1:
-- Durable administrative action intents for crash-safe P8-2 audit consistency
-- while keeping lock_admin_actions append-only.

CREATE TABLE IF NOT EXISTS lock_admin_action_intents (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  actor_admin_id TEXT NOT NULL REFERENCES admin_identities(id),
  zone_id TEXT NOT NULL,
  door_id TEXT,
  action_type TEXT NOT NULL CHECK (
    action_type IN (
      'DOOR_REGISTERED',
      'DOOR_UPDATED',
      'DOOR_DEACTIVATED',
      'DOOR_MANUAL_LOCK',
      'ZONE_LOCKDOWN_ACTIVATED',
      'ZONE_LOCKDOWN_RELEASED'
    )
  ),
  reason TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('PENDING', 'DO_COMMITTED', 'FAILED', 'FINALIZED')),
  affected_doors_count INTEGER NOT NULL DEFAULT 0,
  audit_action_id TEXT,
  last_error TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_lock_admin_intents_org_status
  ON lock_admin_action_intents(org_id, status, updated_at DESC);
