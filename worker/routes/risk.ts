import type {
  RiskAssessmentRecord,
  RiskClassification,
  RiskSignalContribution,
  RiskSummaryResponse,
} from '../../shared/types/risk';
import { authorize } from '../auth/authorize';
import type { AuthMiddlewareOptions } from '../auth/middleware';
import type { Env } from '../env';
import { HttpError } from '../utils/http';

interface RiskRow {
  id: string;
  org_id: string;
  employee_id: string;
  device_id: string;
  zone_id: string | null;
  risk_score: number;
  classification: RiskClassification;
  signals_json: string;
  reason_codes_json: string;
  algorithm_version: string;
  assessed_at: number;
}

function mapRiskRow(row: RiskRow): RiskAssessmentRecord {
  return {
    id: row.id,
    orgId: row.org_id,
    employeeId: row.employee_id,
    deviceId: row.device_id,
    zoneId: row.zone_id,
    riskScore: row.risk_score,
    classification: row.classification,
    signals: JSON.parse(row.signals_json) as RiskSignalContribution[],
    reasonCodes: JSON.parse(row.reason_codes_json) as string[],
    algorithmVersion: row.algorithm_version,
    assessedAt: row.assessed_at,
  };
}

export async function handleListRiskAssessments(
  request: Request,
  env: Env,
  authOptions?: AuthMiddlewareOptions,
): Promise<Response> {
  const { organization } = await authorize(
    request,
    env,
    'risk:read',
    authOptions,
  );
  const url = new URL(request.url);
  const employeeId = url.searchParams.get('employeeId')?.trim();
  const deviceId = url.searchParams.get('deviceId')?.trim();
  const classification = url.searchParams.get('classification')?.trim();

  if (
    classification &&
    !['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'].includes(classification)
  ) {
    throw new HttpError(
      400,
      'validation_error',
      'Invalid risk classification filter',
    );
  }

  let sql = `SELECT * FROM risk_assessments WHERE org_id = ?`;
  const binds: unknown[] = [organization.id];
  if (employeeId) {
    sql += ' AND employee_id = ?';
    binds.push(employeeId);
  }
  if (deviceId) {
    sql += ' AND device_id = ?';
    binds.push(deviceId);
  }
  if (classification) {
    sql += ' AND classification = ?';
    binds.push(classification);
  }
  sql += ' ORDER BY assessed_at DESC, rowid DESC LIMIT 50';

  const { results } = await env.DB.prepare(sql)
    .bind(...binds)
    .all<RiskRow>();

  return Response.json({
    organizationId: organization.id,
    assessments: (results ?? []).map(mapRiskRow),
  });
}

export async function handleGetRiskAssessment(
  request: Request,
  env: Env,
  assessmentId: string,
  authOptions?: AuthMiddlewareOptions,
): Promise<Response> {
  const { organization } = await authorize(
    request,
    env,
    'risk:read',
    authOptions,
  );

  const row = await env.DB.prepare(
    'SELECT * FROM risk_assessments WHERE id = ? AND org_id = ? LIMIT 1',
  )
    .bind(assessmentId, organization.id)
    .first<RiskRow>();

  if (!row) {
    throw new HttpError(
      404,
      'risk_assessment_not_found',
      'Risk assessment not found in active organization',
    );
  }

  return Response.json({ assessment: mapRiskRow(row) });
}

export async function handleGetRiskSummary(
  request: Request,
  env: Env,
  authOptions?: AuthMiddlewareOptions,
): Promise<Response> {
  const { organization } = await authorize(
    request,
    env,
    'risk:read',
    authOptions,
  );

  const [aggRes, recentRes] = await Promise.all([
    env.DB.prepare(
      `SELECT classification, COUNT(*) AS cnt, AVG(risk_score) AS avg_score
       FROM risk_assessments
       WHERE org_id = ?
       GROUP BY classification`,
    )
      .bind(organization.id)
      .all<{
        classification: RiskClassification;
        cnt: number;
        avg_score: number | null;
      }>(),
    env.DB.prepare(
      `SELECT * FROM risk_assessments
       WHERE org_id = ? AND classification IN ('HIGH', 'CRITICAL')
       ORDER BY assessed_at DESC, rowid DESC
       LIMIT 10`,
    )
      .bind(organization.id)
      .all<RiskRow>(),
  ]);

  const byClassification: Record<RiskClassification, number> = {
    LOW: 0,
    MEDIUM: 0,
    HIGH: 0,
    CRITICAL: 0,
  };
  let totalAssessments = 0;
  let weightedSum = 0;

  for (const row of aggRes.results ?? []) {
    byClassification[row.classification] = row.cnt;
    totalAssessments += row.cnt;
    weightedSum += (row.avg_score ?? 0) * row.cnt;
  }

  const summary: RiskSummaryResponse = {
    orgId: organization.id,
    totalAssessments,
    averageScore:
      totalAssessments > 0 ? Math.round(weightedSum / totalAssessments) : 0,
    byClassification,
    recentHighOrCritical: (recentRes.results ?? []).map(mapRiskRow),
  };

  return Response.json(summary);
}
