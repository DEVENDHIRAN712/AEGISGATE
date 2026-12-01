-- Phase 8 Security Remediation Batch E1.2:
-- Two-phase smart_locks synchronization state and durable intent payload storage.

ALTER TABLE smart_locks
  ADD COLUMN sync_status TEXT NOT NULL DEFAULT 'SYNCED'
  CHECK (sync_status IN ('PENDING_SYNC', 'SYNCED', 'FAILED'));

ALTER TABLE lock_admin_action_intents
  ADD COLUMN payload_json TEXT;
