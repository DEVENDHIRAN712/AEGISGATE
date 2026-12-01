export type PostureStatus = 'PASS' | 'FAIL' | 'UNKNOWN' | 'STALE';

export type PostureCheckType =
  | 'warp_connected'
  | 'disk_encryption'
  | 'firewall'
  | 'os_compliance';

export type PostureProviderKind = 'cloudflare_access' | 'simulated_dev';

export interface PostureSignalRecord {
  id: string;
  checkType: PostureCheckType;
  result: PostureStatus;
  evaluationStatus: PostureStatus;
  provider: PostureProviderKind;
  sourceDetail: string | null;
  observedAt: number;
  expiresAt: number;
}

export interface PostureEvaluationResponse {
  evaluationId: string;
  orgId: string;
  deviceId: string;
  provider: PostureProviderKind;
  overallStatus: PostureStatus;
  reasonCode: string;
  deviceTrustStatus: string;
  observedAt: number;
  expiresAt: number;
  evaluatedAt: number;
  checks: PostureSignalRecord[];
}

export interface DevicePostureInspectResponse {
  orgId: string;
  deviceId: string;
  effectiveStatus: PostureStatus;
  isStale: boolean;
  latestEvaluation: PostureEvaluationResponse | null;
}

export interface SimulatedPostureInput {
  warpConnected?: boolean | null;
  diskEncrypted?: boolean | null;
  firewallEnabled?: boolean | null;
  osCompliant?: boolean | null;
  observedAt?: number;
  ttlSeconds?: number;
}
