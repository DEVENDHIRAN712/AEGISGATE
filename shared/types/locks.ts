export type LockTwinState = 'LOCKED' | 'UNLOCKED' | 'LOCKDOWN' | 'OFFLINE';

export type SmartLockRegistryStatus = 'active' | 'inactive';

export type LockTransitionOutcome =
  | 'NONE_DENIED'
  | 'NONE_LOCKDOWN'
  | 'NONE_OFFLINE'
  | 'NONE_DUPLICATE_IDEMPOTENT'
  | 'NONE_ALREADY_UNLOCKED'
  | 'NONE_DOOR_INACTIVE'
  | 'NONE_FAILED_SAFE'
  | 'AMBIGUOUS_RECONCILIATION_REQUIRED'
  | 'LOCKED_TO_UNLOCKED';

export type LockAdminActionType =
  | 'DOOR_REGISTERED'
  | 'DOOR_UPDATED'
  | 'DOOR_DEACTIVATED'
  | 'DOOR_MANUAL_LOCK'
  | 'ZONE_LOCKDOWN_ACTIVATED'
  | 'ZONE_LOCKDOWN_RELEASED';

export interface SmartLockRecord {
  id: string;
  orgId: string;
  zoneId: string;
  name: string;
  description: string;
  doInstanceKey: string;
  relockTtlSec: number;
  status: SmartLockRegistryStatus;
  offlineMode: boolean;
  createdBy: string;
  updatedBy: string;
  createdAt: number;
  updatedAt: number;
}

export interface LockLiveStatus {
  doorId: string;
  orgId: string;
  zoneId: string;
  name: string;
  registryStatus: SmartLockRegistryStatus;
  lockState: LockTwinState;
  relockTtlSec: number;
  unlockedBy: string | null;
  unlockedDecisionId: string | null;
  unlockedAt: number | null;
  relockAt: number | null;
  lockdownReason: string | null;
  version: number;
  updatedAt: number;
}

export interface SmartLockWithStatus {
  door: SmartLockRecord;
  liveStatus: LockLiveStatus;
}

export interface LockAccessExecutionResponse {
  requestId: string;
  decisionId: string;
  decision: 'ALLOW' | 'DENY';
  orgId: string;
  doorId: string;
  zoneId: string;
  doorState: LockTwinState | 'UNKNOWN';
  lockTransition: LockTransitionOutcome;
  relockAt: number | null;
  reasonCode: string;
  recordedAt: number;
}

export interface LockAccessHistoryRecord {
  id: string;
  orgId: string;
  requestId: string;
  decisionId: string;
  actorAdminId: string | null;
  employeeId: string | null;
  deviceId: string | null;
  doorId: string;
  zoneId: string;
  accessDecision: 'ALLOW' | 'DENY';
  lockTransition: LockTransitionOutcome;
  resultingState: LockTwinState;
  reasonCode: string;
  recordedAt: number;
}

export interface LockAdminActionRecord {
  id: string;
  orgId: string;
  actorAdminId: string;
  zoneId: string;
  doorId: string | null;
  actionType: LockAdminActionType;
  reason: string;
  affectedDoorsCount: number;
  createdAt: number;
}

export interface WsTelemetryTicketResponse {
  ticket: string;
  orgId: string;
  zoneId: string;
  expiresAt: number;
  wsPath: '/ws/locks';
  readOnly: true;
}
