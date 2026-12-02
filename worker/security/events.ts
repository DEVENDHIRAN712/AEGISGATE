import type {
  SecurityEventRecord,
  SecurityEventSeverity,
} from '../../shared/types/security';

export interface RecordSecurityEventInput {
  orgId: string;
  actorAdminId: string | null;
  employeeId?: string | null;
  deviceId?: string | null;
  zoneId?: string | null;
  eventType: string;
  severity: SecurityEventSeverity;
  reasonCode: string;
  detail: string | null;
  decisionId?: string | null;
  createdAtSec: number;
}

export function classifySecurityEventSeverity(
  reasonCode: string,
): SecurityEventSeverity {
  switch (reasonCode) {
    case 'invalid_device_signature':
    case 'nonce_reused':
    case 'forged_posture_header':
    case 'cross_organization_denied':
    case 'employee_device_mismatch':
      return 'HIGH';
    case 'device_revoked':
    case 'device_not_trusted':
    case 'employee_inactive':
    case 'device_identity_mismatch':
      return 'MEDIUM';
    default:
      return 'LOW';
  }
}

export function buildSecurityEventStatement(
  db: D1Database,
  input: RecordSecurityEventInput & { eventId?: string },
): { id: string; statement: D1PreparedStatement } {
  const id = input.eventId ?? `sevt-${crypto.randomUUID()}`;
  const insertVerb = input.eventId ? 'INSERT OR IGNORE INTO' : 'INSERT INTO';
  const statement = db
    .prepare(
      `${insertVerb} security_events (
         id, org_id, actor_admin_id, employee_id, device_id, zone_id,
         event_type, severity, reason_code, detail, decision_id, created_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      id,
      input.orgId,
      input.actorAdminId,
      input.employeeId ?? null,
      input.deviceId ?? null,
      input.zoneId ?? null,
      input.eventType,
      input.severity,
      input.reasonCode,
      input.detail,
      input.decisionId ?? null,
      input.createdAtSec,
    );
  return { id, statement };
}

export async function recordSecurityEvent(
  db: D1Database,
  input: RecordSecurityEventInput,
): Promise<string> {
  const { id, statement } = buildSecurityEventStatement(db, input);
  await statement.run();
  return id;
}

interface SecurityEventRow {
  id: string;
  org_id: string;
  actor_admin_id: string | null;
  employee_id: string | null;
  device_id: string | null;
  zone_id: string | null;
  event_type: string;
  severity: SecurityEventSeverity;
  reason_code: string;
  detail: string | null;
  decision_id: string | null;
  created_at: number;
}

export async function listSecurityEvents(
  db: D1Database,
  orgId: string,
  options: { eventType?: string; reasonCode?: string; limit?: number } = {},
): Promise<SecurityEventRecord[]> {
  let sql = `SELECT id, org_id, actor_admin_id, employee_id, device_id, zone_id,
                    event_type, severity, reason_code, detail, decision_id, created_at
             FROM security_events
             WHERE org_id = ?`;
  const binds: unknown[] = [orgId];

  if (options.eventType) {
    sql += ' AND event_type = ?';
    binds.push(options.eventType);
  }
  if (options.reasonCode) {
    sql += ' AND reason_code = ?';
    binds.push(options.reasonCode);
  }

  const limit = Math.min(Math.max(options.limit ?? 50, 1), 200);
  sql += ' ORDER BY created_at DESC, rowid DESC LIMIT ?';
  binds.push(limit);

  const res = await db
    .prepare(sql)
    .bind(...binds)
    .all<SecurityEventRow>();

  return (res.results ?? []).map((row) => ({
    id: row.id,
    orgId: row.org_id,
    actorAdminId: row.actor_admin_id,
    employeeId: row.employee_id,
    deviceId: row.device_id,
    zoneId: row.zone_id,
    eventType: row.event_type,
    severity: row.severity,
    reasonCode: row.reason_code,
    detail: row.detail,
    decisionId: row.decision_id,
    createdAt: row.created_at,
  }));
}
