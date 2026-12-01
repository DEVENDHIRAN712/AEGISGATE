-- Phase 3: Employee Management, Operational RBAC & Zone Access Schema
-- Enforces strict organization-scoped foreign keys and separates
-- administrative authorization from operational employee roles.

-- 1. Align administrative roles on organization_memberships with Phase 3 roles
CREATE TABLE organization_memberships_new (
  id TEXT PRIMARY KEY,
  admin_id TEXT NOT NULL REFERENCES admin_identities(id) ON DELETE CASCADE,
  org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  role TEXT NOT NULL CHECK (
    role IN (
      'organization_owner',
      'security_admin',
      'security_operator',
      'auditor',
      'read_only'
    )
  ),
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended', 'revoked')),
  is_default INTEGER NOT NULL DEFAULT 0 CHECK (is_default IN (0, 1)),
  created_at INTEGER NOT NULL,
  UNIQUE (admin_id, org_id)
);

INSERT INTO organization_memberships_new (id, admin_id, org_id, role, status, is_default, created_at)
SELECT
  id,
  admin_id,
  org_id,
  CASE role
    WHEN 'org_owner' THEN 'organization_owner'
    WHEN 'operator' THEN 'security_operator'
    ELSE role
  END,
  status,
  is_default,
  created_at
FROM organization_memberships;

DROP TABLE organization_memberships;
ALTER TABLE organization_memberships_new RENAME TO organization_memberships;

CREATE INDEX IF NOT EXISTS idx_org_memberships_admin_status
  ON organization_memberships(admin_id, status);

CREATE INDEX IF NOT EXISTS idx_org_memberships_org_status
  ON organization_memberships(org_id, status);

-- 2. Add tenant composite uniqueness and updated_at to employees
ALTER TABLE employees ADD COLUMN updated_at INTEGER;
UPDATE employees SET updated_at = created_at WHERE updated_at IS NULL;

CREATE UNIQUE INDEX IF NOT EXISTS idx_employees_org_id_unique
  ON employees(org_id, id);

-- 3. Canonical permission catalog (separates administrative vs operational permissions)
CREATE TABLE IF NOT EXISTS permissions (
  id TEXT PRIMARY KEY,
  resource_action TEXT NOT NULL UNIQUE,
  scope TEXT NOT NULL CHECK (scope IN ('operational', 'administrative')),
  description TEXT NOT NULL,
  is_privileged INTEGER NOT NULL DEFAULT 0 CHECK (is_privileged IN (0, 1))
);

-- 4. Organization-scoped operational roles
CREATE TABLE IF NOT EXISTS roles (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  description TEXT NOT NULL,
  priority INTEGER NOT NULL DEFAULT 100 CHECK (priority >= 1 AND priority <= 1000),
  is_system INTEGER NOT NULL DEFAULT 0 CHECK (is_system IN (0, 1)),
  created_at INTEGER NOT NULL,
  UNIQUE (org_id, name),
  UNIQUE (org_id, id)
);

CREATE INDEX IF NOT EXISTS idx_roles_org_priority
  ON roles(org_id, priority);

-- 5. Tenant-locked operational role-permission mappings
CREATE TABLE IF NOT EXISTS role_permissions (
  org_id TEXT NOT NULL,
  role_id TEXT NOT NULL,
  permission_id TEXT NOT NULL REFERENCES permissions(id) ON DELETE RESTRICT,
  assigned_at INTEGER NOT NULL,
  PRIMARY KEY (org_id, role_id, permission_id),
  FOREIGN KEY (org_id, role_id) REFERENCES roles(org_id, id) ON DELETE CASCADE
);

-- 6. Tenant-locked employee operational role assignments
CREATE TABLE IF NOT EXISTS employee_roles (
  org_id TEXT NOT NULL,
  employee_id TEXT NOT NULL,
  role_id TEXT NOT NULL,
  assigned_by TEXT NOT NULL REFERENCES admin_identities(id),
  expires_at INTEGER,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (org_id, employee_id, role_id),
  FOREIGN KEY (org_id, employee_id) REFERENCES employees(org_id, id) ON DELETE CASCADE,
  FOREIGN KEY (org_id, role_id) REFERENCES roles(org_id, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_employee_roles_emp
  ON employee_roles(org_id, employee_id);

-- 7. Organization-scoped physical zones
CREATE TABLE IF NOT EXISTS zones (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  facility TEXT NOT NULL,
  sensitivity_level INTEGER NOT NULL CHECK (sensitivity_level BETWEEN 1 AND 5),
  status TEXT NOT NULL DEFAULT 'normal' CHECK (status IN ('normal', 'lockdown', 'inactive')),
  created_at INTEGER NOT NULL,
  UNIQUE (org_id, name),
  UNIQUE (org_id, id)
);

CREATE INDEX IF NOT EXISTS idx_zones_org_status
  ON zones(org_id, status);

-- 8. Tenant-locked employee-zone access assignments
CREATE TABLE IF NOT EXISTS employee_zone_access (
  org_id TEXT NOT NULL,
  employee_id TEXT NOT NULL,
  zone_id TEXT NOT NULL,
  access_level TEXT NOT NULL CHECK (access_level IN ('entry', 'escort', 'restricted_override')),
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked')),
  granted_by TEXT NOT NULL REFERENCES admin_identities(id),
  expires_at INTEGER,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (org_id, employee_id, zone_id),
  FOREIGN KEY (org_id, employee_id) REFERENCES employees(org_id, id) ON DELETE CASCADE,
  FOREIGN KEY (org_id, zone_id) REFERENCES zones(org_id, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_emp_zone_access_zone
  ON employee_zone_access(org_id, zone_id, status);
