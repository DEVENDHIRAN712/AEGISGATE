-- Phase 8 Security Remediation Batch D.1:
-- Add monotonic attempt generation fencing and internal diagnostic reason tracking
-- on durable door-access request reservations.

ALTER TABLE lock_access_requests
  ADD COLUMN attempt_generation INTEGER NOT NULL DEFAULT 1;

ALTER TABLE lock_access_requests
  ADD COLUMN internal_reason_code TEXT;
