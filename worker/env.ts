import type { LockCoordinatorDO } from './do/LockCoordinatorDO';
import type { RiskWindowDO } from './do/RiskWindowDO';
import type { AuditCheckpointDO } from './do/AuditCheckpointDO';

export interface Env {
  DB: D1Database;
  ASSETS?: Fetcher;
  LOCK_COORDINATOR: DurableObjectNamespace<LockCoordinatorDO>;
  RISK_WINDOW: DurableObjectNamespace<RiskWindowDO>;
  AUDIT_CHECKPOINT: DurableObjectNamespace<AuditCheckpointDO>;
  ENVIRONMENT: string;
  APP_NAME: string;
  ALLOWED_ORIGIN?: string;
  CF_ACCESS_TEAM_DOMAIN?: string;
  CF_ACCESS_AUD?: string;
  DEV_AUTH_SECRET?: string;
  SIMULATED_POSTURE_ENABLED?: string;
}
