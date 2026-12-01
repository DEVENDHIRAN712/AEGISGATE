-- Phase 2.1: External Identity Mapping (Issuer + Subject Primary Key)
-- Prevents automatic administrator linking by email alone.

CREATE TABLE IF NOT EXISTS admin_external_identities (
  id TEXT PRIMARY KEY,
  admin_id TEXT NOT NULL REFERENCES admin_identities(id) ON DELETE CASCADE,
  external_issuer TEXT NOT NULL,
  external_subject TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  UNIQUE (external_issuer, external_subject)
);

CREATE INDEX IF NOT EXISTS idx_admin_ext_identities_admin
  ON admin_external_identities(admin_id);
