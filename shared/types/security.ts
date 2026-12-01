export type SecurityEventSeverity = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export interface SecurityEventRecord {
  id: string;
  orgId: string;
  actorAdminId: string | null;
  employeeId: string | null;
  deviceId: string | null;
  zoneId: string | null;
  eventType: string;
  severity: SecurityEventSeverity;
  reasonCode: string;
  detail: string | null;
  decisionId: string | null;
  createdAt: number;
}
