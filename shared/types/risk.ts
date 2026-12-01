export type RiskClassification = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export interface RiskSignalContribution {
  signal: string;
  weight: number;
  scoreContribution: number;
  detail: string;
}

export interface RiskAssessmentRecord {
  id: string;
  orgId: string;
  employeeId: string;
  deviceId: string;
  zoneId: string | null;
  riskScore: number;
  classification: RiskClassification;
  signals: RiskSignalContribution[];
  reasonCodes: string[];
  algorithmVersion: string;
  assessedAt: number;
}

export interface RiskSummaryResponse {
  orgId: string;
  totalAssessments: number;
  averageScore: number;
  byClassification: Record<RiskClassification, number>;
  recentHighOrCritical: RiskAssessmentRecord[];
}
