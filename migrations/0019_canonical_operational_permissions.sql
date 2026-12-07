-- Canonical operational permissions required for RBAC roles, Zero Trust policies, and PEP/PDP evaluation.
-- Idempotent across fresh databases and existing databases regardless of whether local seed data was applied.

INSERT OR IGNORE INTO permissions (id, resource_action, scope, description, is_privileged) VALUES
  ('perm-op-entry', 'zone:enter', 'operational', 'Standard physical badge entry to authorized zones', 0),
  ('perm-op-unlock', 'zone:unlock', 'operational', 'Remote or local smart-lock unlock trigger', 0),
  ('perm-op-lockdown', 'zone:lockdown', 'operational', 'Trigger emergency zone lockdown', 1),
  ('perm-op-override', 'zone:admin_override', 'operational', 'High-privilege emergency door override', 1);
