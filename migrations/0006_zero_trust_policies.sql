-- Phase 6: Zero Trust Policy Decision Engine Schema
-- Organization-scoped, versioned, prioritized, zone-specific & time-restricted policies
-- plus deterministic policy decision explanations (without risk scoring).

INSERT OR IGNORE INTO permissions (id, resource_action, scope, description, is_privileged) VALUES
  ('perm-pol-read', 'policies:read', 'administrative', 'View organization Zero Trust policies and decisions', 0),
  ('perm-pol-manage', 'policies:manage', 'administrative', 'Create, version, activate, and deactivate Zero Trust policies', 1),
  ('perm-acc-eval', 'access:evaluate', 'administrative', 'Invoke Zero Trust access evaluation PEP/PDP endpoint', 0);

CREATE TABLE IF NOT EXISTS policies (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  version INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
  zone_id TEXT,
  required_role_id TEXT,
  required_permission TEXT NOT NULL DEFAULT 'zone:enter',
  require_zone_access_grant INTEGER NOT NULL DEFAULT 1 CHECK (require_zone_access_grant IN (0, 1)),
  required_posture_checks_json TEXT NOT NULL,
  allowed_hours_json TEXT,
  priority INTEGER NOT NULL DEFAULT 100 CHECK (priority >= 1 AND priority <= 1000),
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'inactive')),
  effective_from INTEGER,
  expires_at INTEGER,
  created_by TEXT NOT NULL REFERENCES admin_identities(id),
  updated_by TEXT NOT NULL REFERENCES admin_identities(id),
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  UNIQUE (org_id, id),
  UNIQUE (org_id, name, version),
  FOREIGN KEY (org_id, zone_id) REFERENCES zones(org_id, id) ON DELETE CASCADE,
  FOREIGN KEY (org_id, required_role_id) REFERENCES roles(org_id, id) ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS idx_policies_org_zone_prio
  ON policies(org_id, status, priority, version DESC);

CREATE TABLE IF NOT EXISTS policy_decisions (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  employee_id TEXT,
  device_id TEXT,
  zone_id TEXT,
  requested_action TEXT NOT NULL,
  policy_id TEXT,
  policy_version INTEGER,
  decision TEXT NOT NULL CHECK (decision IN ('ALLOW', 'DENY')),
  reason_codes_json TEXT NOT NULL,
  conditions_json TEXT NOT NULL,
  explanation TEXT NOT NULL,
  decided_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_policy_decisions_org_time
  ON policy_decisions(org_id, decided_at DESC);
