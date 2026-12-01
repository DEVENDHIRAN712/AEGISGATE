import type {
  EvaluatedCondition,
  PolicyDecisionResponse,
  PolicyDecisionResult,
} from '../../shared/types/policy';
import { authorize } from '../auth/authorize';
import type { AuthMiddlewareOptions } from '../auth/middleware';
import type { Env } from '../env';
import { HttpError } from '../utils/http';

interface DecisionRow {
  id: string;
  org_id: string;
  actor_admin_id: string | null;
  employee_id: string | null;
  device_id: string | null;
  zone_id: string | null;
  requested_action: string;
  policy_id: string | null;
  policy_version: number | null;
  risk_assessment_id: string | null;
  risk_score: number | null;
  decision: PolicyDecisionResult;
  reason_codes_json: string;
  conditions_json: string;
  explanation: string;
  decided_at: number;
}

function mapDecisionDiagnostic(row: DecisionRow): PolicyDecisionResponse {
  return {
    decisionId: row.id,
    decision: row.decision,
    decidedAt: row.decided_at,
    orgId: row.org_id,
    actorAdminId: row.actor_admin_id,
    subjectEmployeeId: row.employee_id,
    zoneId: row.zone_id,
    requestedAction: row.requested_action,
    policyId: row.policy_id,
    policyVersion: row.policy_version,
    riskAssessmentId: row.risk_assessment_id,
    riskScore: row.risk_score,
    evaluatedConditions: JSON.parse(
      row.conditions_json,
    ) as EvaluatedCondition[],
    reasonCodes: JSON.parse(row.reason_codes_json) as string[],
    explanation: row.explanation,
    enforcementAction: 'NONE_PHASE_6',
  };
}

export async function handleListDecisionDiagnostics(
  request: Request,
  env: Env,
  authOptions?: AuthMiddlewareOptions,
): Promise<Response> {
  const { organization } = await authorize(
    request,
    env,
    'decisions:diagnostics',
    authOptions,
  );
  const url = new URL(request.url);
  const limitRaw = url.searchParams.get('limit')?.trim();
  const decisionFilter = url.searchParams.get('decision')?.trim();

  if (
    decisionFilter &&
    decisionFilter !== 'ALLOW' &&
    decisionFilter !== 'DENY'
  ) {
    throw new HttpError(400, 'validation_error', 'Invalid decision filter');
  }

  let limit = 50;
  if (limitRaw !== undefined) {
    const parsed = Number(limitRaw);
    if (!Number.isInteger(parsed) || parsed < 1 || parsed > 200) {
      throw new HttpError(
        400,
        'validation_error',
        'limit must be an integer between 1 and 200',
      );
    }
    limit = parsed;
  }

  let sql = `SELECT * FROM policy_decisions WHERE org_id = ?`;
  const binds: unknown[] = [organization.id];
  if (decisionFilter) {
    sql += ' AND decision = ?';
    binds.push(decisionFilter);
  }
  sql += ' ORDER BY decided_at DESC, rowid DESC LIMIT ?';
  binds.push(limit);

  const { results } = await env.DB.prepare(sql)
    .bind(...binds)
    .all<DecisionRow>();

  return Response.json({
    organizationId: organization.id,
    decisions: (results ?? []).map(mapDecisionDiagnostic),
  });
}

export async function handleGetDecisionDiagnostic(
  request: Request,
  env: Env,
  decisionId: string,
  authOptions?: AuthMiddlewareOptions,
): Promise<Response> {
  const { organization } = await authorize(
    request,
    env,
    'decisions:diagnostics',
    authOptions,
  );

  const row = await env.DB.prepare(
    'SELECT * FROM policy_decisions WHERE id = ? AND org_id = ? LIMIT 1',
  )
    .bind(decisionId, organization.id)
    .first<DecisionRow>();

  if (!row) {
    throw new HttpError(
      404,
      'decision_not_found',
      'Decision diagnostic record not found in active organization',
    );
  }

  return Response.json({ decision: mapDecisionDiagnostic(row) });
}
