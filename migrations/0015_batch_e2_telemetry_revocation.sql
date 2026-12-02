-- Phase 8 Security Remediation Batch E2.1:
-- Authoritative per-zone telemetry revocation generation and ticket binding in D1.

ALTER TABLE zones
  ADD COLUMN telemetry_revocation_gen INTEGER NOT NULL DEFAULT 1;

ALTER TABLE ws_telemetry_tickets
  ADD COLUMN issued_revocation_gen INTEGER NOT NULL DEFAULT 1;
