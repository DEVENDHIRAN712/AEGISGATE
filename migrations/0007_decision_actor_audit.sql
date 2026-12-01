-- Phase 6.1: Record administrator actor separately from operational employee subject
ALTER TABLE policy_decisions ADD COLUMN actor_admin_id TEXT;

CREATE INDEX IF NOT EXISTS idx_policy_decisions_actor
  ON policy_decisions(org_id, actor_admin_id, decided_at DESC);
