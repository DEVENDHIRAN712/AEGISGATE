import type { PostureCheckType } from './posture';

export type PolicyStatus = 'active' | 'inactive';
export type PolicyDecisionResult = 'ALLOW' | 'DENY';

export interface AllowedHoursWindow {
  daysUtc: number[]; // 0 (Sunday) .. 6 (Saturday)
  startHourUtc: number; // 0..23
  endHourUtc: number; // 1..24 (if start < end, [start, end); if start > end, wraps midnight)
}

export interface PolicyRecord {
  id: string;
  orgId: string;
  name: string;
  version: number;
  zoneId: string | null;
  requiredRoleId: string | null;
  requiredPermission: string;
  requireZoneAccessGrant: boolean;
  requiredPostureChecks: PostureCheckType[];
  allowedHours: AllowedHoursWindow | null;
  maxRiskScore: number;
  priority: number;
  status: PolicyStatus;
  effectiveFrom: number | null;
  expiresAt: number | null;
  createdBy: string;
  updatedBy: string;
  createdAt: number;
  updatedAt: number;
}

export interface EvaluatedCondition {
  condition: string;
  passed: boolean;
  detail: string;
}

/**
 * Minimal external enforcement payload returned to PEP callers (F10).
 * Internal risk scores, policy thresholds, priorities, and condition details
 * are withheld from enforcement responses and restricted to authorized admins.
 */
export interface AccessEnforcementResponse {
  decisionId: string;
  decision: PolicyDecisionResult;
  decidedAt: number;
  orgId: string;
  zoneId: string | null;
  requestedAction: string;
  reasonCode: string;
  enforcementAction: 'NONE_PHASE_6';
}

export interface PolicyDecisionResponse {
  decisionId: string;
  decision: PolicyDecisionResult;
  decidedAt: number;
  orgId: string;
  actorAdminId: string | null;
  subjectEmployeeId: string | null;
  zoneId: string | null;
  requestedAction: string;
  policyId: string | null;
  policyVersion: number | null;
  riskAssessmentId: string | null;
  riskScore: number | null;
  evaluatedConditions: EvaluatedCondition[];
  reasonCodes: string[];
  explanation: string;
  enforcementAction: 'NONE_PHASE_6';
}
