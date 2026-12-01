-- Phase 7: Adaptive Risk Intelligence Schema
-- Adds risk:read permission, policy max_risk_score threshold,
-- risk_assessments table, and risk references on policy_decisions.

INSERT OR IGNORE INTO permissions (id, resource_action, scope, description, is_privileged) VALUES
  ('perm-risk-read', 'risk:read', 'administrative', 'View organization risk assessments and summaries', 0);

ALTER TABLE policies ADD COLUMN max_risk_score INTEGER NOT NULL DEFAULT 59 CHECK (max_risk_score BETWEEN 0 AND 100);

ALTER TABLE policy_decisions ADD COLUMN risk_assessment_id TEXT;
ALTER TABLE policy_decisions ADD COLUMN risk_score INTEGER;

CREATE TABLE IF NOT EXISTS risk_assessments (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  employee_id TEXT NOT NULL,
  device_id TEXT NOT NULL,
  zone_id TEXT,
  risk_score INTEGER NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
  classification TEXT NOT NULL CHECK (classification IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
  signals_json TEXT NOT NULL,
  reason_codes_json TEXT NOT NULL,
  algorithm_version TEXT NOT NULL,
  assessed_at INTEGER NOT NULL,
  FOREIGN KEY (org_id, employee_id) REFERENCES employees(org_id, id) ON DELETE CASCADE,
  FOREIGN KEY (org_id, device_id) REFERENCES devices(org_id, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_risk_assessments_org_time
  ON risk_assessments(org_id, assessed_at DESC);

CREATE INDEX IF NOT EXISTS idx_risk_assessments_org_emp_time
  ON risk_assessments(org_id, employee_id, assessed_at DESC);

CREATE INDEX IF NOT EXISTS idx_risk_assessments_org_dev_time
  ON risk_assessments(org_id, device_id, assessed_at DESC);
