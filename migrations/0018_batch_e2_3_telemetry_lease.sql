-- Phase 8 Security Remediation Batch E2.3:
-- Short-lived D1-authoritative telemetry broadcast lease to bound asymmetric DO outage windows.

ALTER TABLE zones
  ADD COLUMN telemetry_lease_until_ms INTEGER NOT NULL DEFAULT 0;
