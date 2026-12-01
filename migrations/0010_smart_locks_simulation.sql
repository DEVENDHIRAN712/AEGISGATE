-- Phase 8: Intelligent Smart Lock Simulation Schema
-- Organization-scoped virtual doors, immutable lock access & transition history,
-- administrative action records, and short-lived WebSocket telemetry tickets.

INSERT OR IGNORE INTO permissions (id, resource_action, scope, description, is_privileged) VALUES
  ('perm-locks-read', 'locks:read', 'administrative', 'Inspect virtual doors, live lock state, and lock access history', 0),
  ('perm-locks-manage', 'locks:manage', 'administrative', 'Register, update, relock, and deactivate virtual smart locks', 1),
  ('perm-locks-lockdown', 'locks:lockdown', 'administrative', 'Activate and release emergency zone lock lockdowns', 1),
  ('perm-locks-telemetry', 'locks:telemetry', 'administrative', 'Request read-only smart lock telemetry WebSocket tickets', 0);

CREATE TABLE IF NOT EXISTS smart_locks (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  zone_id TEXT NOT NULL,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  do_instance_key TEXT NOT NULL,
  relock_ttl_sec INTEGER NOT NULL DEFAULT 10 CHECK (relock_ttl_sec BETWEEN 1 AND 300),
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'inactive')),
  offline_mode INTEGER NOT NULL DEFAULT 0 CHECK (offline_mode IN (0, 1)),
  created_by TEXT NOT NULL REFERENCES admin_identities(id),
  updated_by TEXT NOT NULL REFERENCES admin_identities(id),
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  UNIQUE (org_id, id),
  UNIQUE (org_id, zone_id, name),
  FOREIGN KEY (org_id, zone_id) REFERENCES zones(org_id, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_smart_locks_org_zone
  ON smart_locks(org_id, zone_id, status);

CREATE TABLE IF NOT EXISTS lock_access_history (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  request_id TEXT NOT NULL,
  decision_id TEXT NOT NULL,
  actor_admin_id TEXT REFERENCES admin_identities(id),
  employee_id TEXT,
  device_id TEXT,
  door_id TEXT NOT NULL,
  zone_id TEXT NOT NULL,
  access_decision TEXT NOT NULL CHECK (access_decision IN ('ALLOW', 'DENY')),
  lock_transition TEXT NOT NULL CHECK (
    lock_transition IN (
      'NONE_DENIED',
      'NONE_LOCKDOWN',
      'NONE_OFFLINE',
      'NONE_DUPLICATE_IDEMPOTENT',
      'NONE_ALREADY_UNLOCKED',
      'NONE_DOOR_INACTIVE',
      'NONE_FAILED_SAFE',
      'LOCKED_TO_UNLOCKED'
    )
  ),
  resulting_state TEXT NOT NULL CHECK (resulting_state IN ('LOCKED', 'UNLOCKED', 'LOCKDOWN', 'OFFLINE')),
  reason_code TEXT NOT NULL,
  recorded_at INTEGER NOT NULL,
  UNIQUE (org_id, request_id)
);

CREATE INDEX IF NOT EXISTS idx_lock_history_org_door_time
  ON lock_access_history(org_id, door_id, recorded_at DESC);

CREATE INDEX IF NOT EXISTS idx_lock_history_org_zone_time
  ON lock_access_history(org_id, zone_id, recorded_at DESC);

CREATE TABLE IF NOT EXISTS lock_admin_actions (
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
  affected_doors_count INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_lock_admin_actions_org_time
  ON lock_admin_actions(org_id, created_at DESC);

CREATE TABLE IF NOT EXISTS ws_telemetry_tickets (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  admin_id TEXT NOT NULL REFERENCES admin_identities(id) ON DELETE CASCADE,
  zone_id TEXT NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  expires_at INTEGER NOT NULL,
  used_at INTEGER,
  revoked_at INTEGER,
  created_at INTEGER NOT NULL,
  FOREIGN KEY (org_id, zone_id) REFERENCES zones(org_id, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_ws_tickets_org_zone
  ON ws_telemetry_tickets(org_id, zone_id, expires_at);
