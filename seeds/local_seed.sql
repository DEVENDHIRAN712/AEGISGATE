-- Fictional local seed data for development and test verification only.
-- Never apply this file to production databases.

INSERT OR IGNORE INTO organizations (id, slug, name, status, created_at, updated_at) VALUES
  ('org-northstar', 'northstar-labs', 'Northstar BioLabs (Demo)', 'active', 1764547200, 1764547200),
  ('org-meridian', 'meridian-grid', 'Meridian Energy Grid (Demo)', 'active', 1764547200, 1764547200),
  ('org-halcyon-suspended', 'halcyon-archive', 'Halcyon Suspended Org (Demo)', 'suspended', 1764547200, 1764547200);

INSERT OR IGNORE INTO admin_identities (id, email, display_name, cf_subject, status, created_at, updated_at) VALUES
  ('adm-alice', 'alice.vance@northstar.example', 'Alice Vance', 'cf-sub-alice-001', 'active', 1764547200, 1764547200),
  ('adm-bob-disabled', 'bob.mercer@northstar.example', 'Bob Mercer', 'cf-sub-bob-002', 'disabled', 1764547200, 1764547200),
  ('adm-carol-suspended-org', 'carol.chen@halcyon.example', 'Carol Chen', 'cf-sub-carol-003', 'active', 1764547200, 1764547200),
  ('adm-elena-single', 'elena.rostova@meridian.example', 'Elena Rostova', 'cf-sub-elena-004', 'active', 1764547200, 1764547200),
  ('adm-frank-owner', 'frank.hale@northstar.example', 'Frank Hale', 'cf-sub-frank-005', 'active', 1764547200, 1764547200),
  ('adm-grace-readonly', 'grace.lin@northstar.example', 'Grace Lin', 'cf-sub-grace-006', 'active', 1764547200, 1764547200);

INSERT OR IGNORE INTO admin_external_identities (id, admin_id, external_issuer, external_subject, created_at) VALUES
  ('ext-alice-cf', 'adm-alice', 'https://aegisgate-test.cloudflareaccess.com', 'cf-sub-alice-001', 1764547200),
  ('ext-alice-dev', 'adm-alice', 'aegisgate-dev', 'dev-sub-alice-001', 1764547200),
  ('ext-bob-cf', 'adm-bob-disabled', 'https://aegisgate-test.cloudflareaccess.com', 'cf-sub-bob-002', 1764547200),
  ('ext-carol-cf', 'adm-carol-suspended-org', 'https://aegisgate-test.cloudflareaccess.com', 'cf-sub-carol-003', 1764547200),
  ('ext-elena-cf', 'adm-elena-single', 'https://aegisgate-test.cloudflareaccess.com', 'cf-sub-elena-004', 1764547200),
  ('ext-frank-cf', 'adm-frank-owner', 'https://aegisgate-test.cloudflareaccess.com', 'cf-sub-frank-005', 1764547200),
  ('ext-grace-cf', 'adm-grace-readonly', 'https://aegisgate-test.cloudflareaccess.com', 'cf-sub-grace-006', 1764547200);

INSERT OR IGNORE INTO organization_memberships (id, admin_id, org_id, role, status, is_default, created_at) VALUES
  ('mem-alice-northstar', 'adm-alice', 'org-northstar', 'security_admin', 'active', 0, 1764547200),
  ('mem-alice-meridian', 'adm-alice', 'org-meridian', 'auditor', 'active', 0, 1764547200),
  ('mem-bob-northstar', 'adm-bob-disabled', 'org-northstar', 'security_operator', 'active', 1, 1764547200),
  ('mem-carol-halcyon', 'adm-carol-suspended-org', 'org-halcyon-suspended', 'organization_owner', 'active', 1, 1764547200),
  ('mem-elena-meridian', 'adm-elena-single', 'org-meridian', 'security_operator', 'active', 1, 1764547200),
  ('mem-frank-northstar', 'adm-frank-owner', 'org-northstar', 'organization_owner', 'active', 1, 1764547200),
  ('mem-grace-northstar', 'adm-grace-readonly', 'org-northstar', 'read_only', 'active', 1, 1764547200);

-- Operational workforce records kept separate from administrator authentication
INSERT OR IGNORE INTO employees (id, org_id, email, full_name, department, status, cf_user_uid, created_at, updated_at) VALUES
  ('emp-101', 'org-northstar', 'dana.reeves@northstar.example', 'Dana Reeves', 'Cryogenics Operations', 'active', NULL, 1764547200, 1764547200),
  ('emp-102', 'org-northstar', 'evan.kors@northstar.example', 'Evan Kors', 'Facilities Engineering', 'suspended', NULL, 1764547200, 1764547200),
  ('emp-201', 'org-meridian', 'noah.solis@meridian.example', 'Noah Solis', 'Substation Ops', 'active', NULL, 1764547200, 1764547200);

-- Canonical permissions (administrative vs operational)
INSERT OR IGNORE INTO permissions (id, resource_action, scope, description, is_privileged) VALUES
  ('perm-emp-read', 'employees:read', 'administrative', 'View organization employee records', 0),
  ('perm-emp-manage', 'employees:manage', 'administrative', 'Create, update, and deactivate employees', 1),
  ('perm-roles-read', 'roles:read', 'administrative', 'View operational roles and permissions', 0),
  ('perm-roles-manage', 'roles:manage', 'administrative', 'Create operational roles and assign permissions/roles', 1),
  ('perm-zones-read', 'zones:read', 'administrative', 'View facility zones and access lists', 0),
  ('perm-zones-manage', 'zones:manage', 'administrative', 'Create zones and grant/revoke employee zone access', 1),
  ('perm-op-entry', 'zone:enter', 'operational', 'Standard physical badge entry to authorized zones', 0),
  ('perm-op-unlock', 'zone:unlock', 'operational', 'Remote or local smart-lock unlock trigger', 0),
  ('perm-op-lockdown', 'zone:lockdown', 'operational', 'Trigger emergency zone lockdown', 1),
  ('perm-op-override', 'zone:admin_override', 'operational', 'High-privilege emergency door override', 1);

-- Operational roles scoped per organization
INSERT OR IGNORE INTO roles (id, org_id, name, description, priority, is_system, created_at) VALUES
  ('role-ns-sec', 'org-northstar', 'SECURITY_OFFICER', 'Physical security response and lockdown authority', 10, 1, 1764547200),
  ('role-ns-it', 'org-northstar', 'IT_ENGINEER', 'Server room and infrastructure access', 40, 1, 1764547200),
  ('role-ns-hr', 'org-northstar', 'HR_MANAGER', 'Standard office and HR suite access', 60, 1, 1764547200),
  ('role-ns-emp', 'org-northstar', 'EMPLOYEE', 'General campus physical access', 100, 1, 1764547200),
  ('role-md-emp', 'org-meridian', 'EMPLOYEE', 'Meridian general facility access', 100, 1, 1764547200);

INSERT OR IGNORE INTO role_permissions (org_id, role_id, permission_id, assigned_at) VALUES
  ('org-northstar', 'role-ns-sec', 'perm-op-entry', 1764547200),
  ('org-northstar', 'role-ns-sec', 'perm-op-unlock', 1764547200),
  ('org-northstar', 'role-ns-sec', 'perm-op-lockdown', 1764547200),
  ('org-northstar', 'role-ns-sec', 'perm-op-override', 1764547200),
  ('org-northstar', 'role-ns-it', 'perm-op-entry', 1764547200),
  ('org-northstar', 'role-ns-it', 'perm-op-unlock', 1764547200),
  ('org-northstar', 'role-ns-hr', 'perm-op-entry', 1764547200),
  ('org-northstar', 'role-ns-emp', 'perm-op-entry', 1764547200),
  ('org-meridian', 'role-md-emp', 'perm-op-entry', 1764547200);

INSERT OR IGNORE INTO employee_roles (org_id, employee_id, role_id, assigned_by, expires_at, created_at) VALUES
  ('org-northstar', 'emp-101', 'role-ns-it', 'adm-alice', NULL, 1764547200),
  ('org-meridian', 'emp-201', 'role-md-emp', 'adm-elena-single', NULL, 1764547200);

INSERT OR IGNORE INTO zones (id, org_id, name, facility, sensitivity_level, status, created_at) VALUES
  ('zone-ns-lobby', 'org-northstar', 'Main Lobby', 'HQ North', 1, 'normal', 1764547200),
  ('zone-ns-cryo', 'org-northstar', 'Cryogenics Vault', 'Lab B', 5, 'normal', 1764547200),
  ('zone-md-sub', 'org-meridian', 'Substation Control', 'Grid Sector 4', 4, 'normal', 1764547200);

INSERT OR IGNORE INTO employee_zone_access (org_id, employee_id, zone_id, access_level, status, granted_by, expires_at, created_at, updated_at) VALUES
  ('org-northstar', 'emp-101', 'zone-ns-cryo', 'entry', 'active', 'adm-alice', NULL, 1764547200, 1764547200),
  ('org-meridian', 'emp-201', 'zone-md-sub', 'entry', 'active', 'adm-elena-single', NULL, 1764547200, 1764547200);

INSERT OR IGNORE INTO employee_external_identities (id, org_id, employee_id, external_issuer, external_subject, created_at) VALUES
  ('empext-101-cf', 'org-northstar', 'emp-101', 'https://aegisgate-test.cloudflareaccess.com', 'cf-sub-emp-dana-101', 1764547200),
  ('empext-201-cf', 'org-meridian', 'emp-201', 'https://aegisgate-test.cloudflareaccess.com', 'cf-sub-emp-noah-201', 1764547200);
