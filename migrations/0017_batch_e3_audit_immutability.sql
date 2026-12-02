-- Phase 8 Security Remediation Batch E3 (P8-12):
-- Enforce append-only immutability on D1 audit tables (`lock_access_history` and `lock_admin_actions`).
-- Tradeoff note on ON DELETE CASCADE:
-- Both tables define `org_id REFERENCES organizations(id) ON DELETE CASCADE`. These BEFORE DELETE
-- triggers abort both direct deletes and cascading deletes triggered by removing a parent organization
-- once audit records exist, preventing accidental audit history loss.

CREATE TRIGGER IF NOT EXISTS prevent_lock_access_history_update
BEFORE UPDATE ON lock_access_history
BEGIN
  SELECT RAISE(ABORT, 'lock_access_history is append-only and cannot be updated');
END;

CREATE TRIGGER IF NOT EXISTS prevent_lock_access_history_delete
BEFORE DELETE ON lock_access_history
BEGIN
  SELECT RAISE(ABORT, 'lock_access_history is append-only and cannot be deleted');
END;

CREATE TRIGGER IF NOT EXISTS prevent_lock_admin_actions_update
BEFORE UPDATE ON lock_admin_actions
BEGIN
  SELECT RAISE(ABORT, 'lock_admin_actions is append-only and cannot be updated');
END;

CREATE TRIGGER IF NOT EXISTS prevent_lock_admin_actions_delete
BEFORE DELETE ON lock_admin_actions
BEGIN
  SELECT RAISE(ABORT, 'lock_admin_actions is append-only and cannot be deleted');
END;
