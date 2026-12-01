-- Phase 2: Identity & Authentication Schema
-- Separates operational workforce records (employees) from
-- administrator authentication identities (admin_identities)
-- and tenant-scoped access (organizations + organization_memberships).

CREATE TABLE IF NOT EXISTS organizations (
  id TEXT PRIMARY KEY,
  slug TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended', 'archived')),
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS employees (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
  email TEXT NOT NULL,
  full_name TEXT NOT NULL,
  department TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended', 'offboarded')),
  cf_user_uid TEXT,
  created_at INTEGER NOT NULL,
  UNIQUE (org_id, email)
);

CREATE TABLE IF NOT EXISTS admin_identities (
  id TEXT PRIMARY KEY,
  email TEXT NOT NULL UNIQUE,
  display_name TEXT NOT NULL,
  cf_subject TEXT UNIQUE,
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled', 'revoked')),
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS organization_memberships (
  id TEXT PRIMARY KEY,
  admin_id TEXT NOT NULL REFERENCES admin_identities(id) ON DELETE CASCADE,
  org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  role TEXT NOT NULL CHECK (role IN ('org_owner', 'security_admin', 'operator', 'auditor')),
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended', 'revoked')),
  is_default INTEGER NOT NULL DEFAULT 0 CHECK (is_default IN (0, 1)),
  created_at INTEGER NOT NULL,
  UNIQUE (admin_id, org_id)
);

CREATE INDEX IF NOT EXISTS idx_organizations_status
  ON organizations(status);

CREATE INDEX IF NOT EXISTS idx_employees_org_status
  ON employees(org_id, status);

CREATE INDEX IF NOT EXISTS idx_admin_identities_email_status
  ON admin_identities(email, status);

CREATE INDEX IF NOT EXISTS idx_org_memberships_admin_status
  ON organization_memberships(admin_id, status);

CREATE INDEX IF NOT EXISTS idx_org_memberships_org_status
  ON organization_memberships(org_id, status);
