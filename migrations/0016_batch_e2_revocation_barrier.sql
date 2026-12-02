-- Phase 8 Security Remediation Batch E2.2:
-- Pending DO barrier tracking and barrier-idempotent D1 revocation generation updates.

ALTER TABLE zones
  ADD COLUMN telemetry_revocation_pending INTEGER NOT NULL DEFAULT 0;

ALTER TABLE zones
  ADD COLUMN last_telemetry_barrier_gen INTEGER NOT NULL DEFAULT 0;
