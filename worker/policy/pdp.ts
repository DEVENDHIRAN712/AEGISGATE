import type {
  AllowedHoursWindow,
  EvaluatedCondition,
  PolicyDecisionResponse,
  PolicyDecisionResult,
} from '../../shared/types/policy';
import type { PostureCheckType } from '../../shared/types/posture';
import type { EmployeeStatus, ZoneStatus } from '../../shared/types/rbac';
import { inspectDevicePosture } from '../posture/engine';
import { assessAccessRisk } from '../risk/engine';
import type { Env } from '../env';

export interface PdpEvaluationInput {
  orgId: string;
  actorAdminId?: string | null;
  employeeId: string;
  deviceId: string;
  zoneId: string;
  requestedAction: string;
  nowMs?: number;
}

interface PolicyRow {
  id: string;
  org_id: string;
  name: string;
  version: number;
  zone_id: string | null;
  required_role_id: string | null;
  required_permission: string;
  require_zone_access_grant: number;
  required_posture_checks_json: string;
  allowed_hours_json: string | null;
  max_risk_score: number;
  priority: number;
  status: 'active' | 'inactive';
  effective_from: number | null;
  expires_at: number | null;
}

function isWithinAllowedHours(
  windowJson: string | null,
  nowMs: number,
): { passed: boolean; detail: string } {
  if (!windowJson) {
    return { passed: true, detail: 'No time restriction configured' };
  }
  let win: AllowedHoursWindow;
  try {
    win = JSON.parse(windowJson) as AllowedHoursWindow;
  } catch {
    return { passed: false, detail: 'Invalid time window configuration (fail closed)' };
  }

  const dt = new Date(nowMs);
  const dayUtc = dt.getUTCDay();
  const hourUtc = dt.getUTCHours();

  if (!Array.isArray(win.daysUtc) || !win.daysUtc.includes(dayUtc)) {
    return {
      passed: false,
      detail: `UTC day ${dayUtc} outside allowed days [${(win.daysUtc ?? []).join(',')}]`,
    };
  }

  const inHourRange =
    win.startHourUtc <= win.endHourUtc
      ? hourUtc >= win.startHourUtc && hourUtc < win.endHourUtc
      : hourUtc >= win.startHourUtc || hourUtc < win.endHourUtc;

  if (!inHourRange) {
    return {
      passed: false,
      detail: `UTC hour ${hourUtc} outside allowed window [${win.startHourUtc}, ${win.endHourUtc})`,
    };
  }

  return {
    passed: true,
    detail: `UTC day ${dayUtc} hour ${hourUtc} within allowed window`,
  };
}

async function persistDecision(
  db: D1Database,
  record: {
    decisionId: string;
    orgId: string;
    actorAdminId: string | null;
    employeeId: string | null;
    deviceId: string | null;
    zoneId: string | null;
    requestedAction: string;
    policyId: string | null;
    policyVersion: number | null;
    riskAssessmentId: string | null;
    riskScore: number | null;
    decision: PolicyDecisionResult;
    reasonCodes: string[];
    conditions: EvaluatedCondition[];
    explanation: string;
    decidedAt: number;
  },
): Promise<void> {
  await db
    .prepare(
      `INSERT INTO policy_decisions (
         id, org_id, actor_admin_id, employee_id, device_id, zone_id, requested_action,
         policy_id, policy_version, risk_assessment_id, risk_score, decision, reason_codes_json,
         conditions_json, explanation, decided_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      record.decisionId,
      record.orgId,
      record.actorAdminId,
      record.employeeId,
      record.deviceId,
      record.zoneId,
      record.requestedAction,
      record.policyId,
      record.policyVersion,
      record.riskAssessmentId,
      record.riskScore,
      record.decision,
      JSON.stringify(record.reasonCodes),
      JSON.stringify(record.conditions),
      record.explanation,
      record.decidedAt,
    )
    .run();
}

/**
 * Policy Decision Point (PDP):
 * Deterministic, fail-closed Zero Trust policy evaluator.
 * Evaluates verified identity, zone, active policy, RBAC/permissions,
 * device posture, and time restrictions. Does not perform risk scoring
 * or trigger physical/simulated door unlocks.
 */
export async function evaluateZeroTrustPolicy(
  env: Env,
  input: PdpEvaluationInput,
): Promise<PolicyDecisionResponse> {
  const nowMs = input.nowMs ?? Date.now();
  const nowSec = Math.floor(nowMs / 1000);
  const decisionId = `dec-${crypto.randomUUID()}`;
  const conditions: EvaluatedCondition[] = [];
  const reasonCodes: string[] = [];

  const actorAdminId = input.actorAdminId ?? null;

  try {
    // 1. Verify active organization, active employee, operational zone, and device ownership
    const [orgRow, empRow, zoneRow, deviceRow] = await Promise.all([
      env.DB.prepare('SELECT id, status FROM organizations WHERE id = ? LIMIT 1')
        .bind(input.orgId)
        .first<{ id: string; status: string }>(),
      env.DB.prepare(
        'SELECT id, status FROM employees WHERE id = ? AND org_id = ? LIMIT 1',
      )
        .bind(input.employeeId, input.orgId)
        .first<{ id: string; status: EmployeeStatus }>(),
      env.DB.prepare(
        'SELECT id, status, sensitivity_level FROM zones WHERE id = ? AND org_id = ? LIMIT 1',
      )
        .bind(input.zoneId, input.orgId)
        .first<{ id: string; status: ZoneStatus; sensitivity_level: number }>(),
      env.DB.prepare(
        'SELECT id, employee_id, trust_status FROM devices WHERE id = ? AND org_id = ? LIMIT 1',
      )
        .bind(input.deviceId, input.orgId)
        .first<{ id: string; employee_id: string; trust_status: string }>(),
    ]);

    if (!orgRow || orgRow.status !== 'active') {
      conditions.push({
        condition: 'organization_active',
        passed: false,
        detail: 'Organization is inactive or missing',
      });
      reasonCodes.push('inactive_organization');
      const explanation = 'Access denied: organization is not active.';
      await persistDecision(env.DB, {
        decisionId,
        orgId: input.orgId,
        actorAdminId,
        employeeId: input.employeeId,
        deviceId: input.deviceId,
        zoneId: input.zoneId,
        requestedAction: input.requestedAction,
        policyId: null,
        policyVersion: null,
        riskAssessmentId: null,
        riskScore: null,
        decision: 'DENY',
        reasonCodes,
        conditions,
        explanation,
        decidedAt: nowSec,
      });
      return {
        decisionId,
        decision: 'DENY',
        decidedAt: nowSec,
        orgId: input.orgId,
        actorAdminId,
        subjectEmployeeId: input.employeeId,
        zoneId: input.zoneId,
        requestedAction: input.requestedAction,
        policyId: null,
        policyVersion: null,
        riskAssessmentId: null,
        riskScore: null,
        evaluatedConditions: conditions,
        reasonCodes,
        explanation,
        enforcementAction: 'NONE_PHASE_6',
      };
    }
    conditions.push({
      condition: 'organization_active',
      passed: true,
      detail: 'Organization is active',
    });

    const deviceOwnedByEmployee =
      deviceRow !== null &&
      deviceRow.employee_id === input.employeeId &&
      deviceRow.trust_status === 'trusted';
    conditions.push({
      condition: 'device_employee_binding',
      passed: deviceOwnedByEmployee,
      detail: deviceOwnedByEmployee
        ? 'Trusted device ownership bound to subject employee'
        : 'Device missing, untrusted, or owned by a different employee',
    });
    if (!deviceOwnedByEmployee) {
      reasonCodes.push(
        deviceRow && deviceRow.employee_id !== input.employeeId
          ? 'employee_device_mismatch'
          : 'device_not_trusted',
      );
    }

    if (!empRow || empRow.status !== 'active') {
      conditions.push({
        condition: 'employee_active',
        passed: false,
        detail: 'Employee is missing or inactive',
      });
      reasonCodes.push('employee_inactive');
    } else {
      conditions.push({
        condition: 'employee_active',
        passed: true,
        detail: 'Employee identity is active',
      });
    }

    if (!zoneRow || zoneRow.status !== 'normal') {
      conditions.push({
        condition: 'zone_operational',
        passed: false,
        detail: !zoneRow
          ? 'Zone not found in organization'
          : `Zone status is '${zoneRow.status}'`,
      });
      reasonCodes.push(!zoneRow ? 'zone_not_found' : 'zone_unavailable');
    } else {
      conditions.push({
        condition: 'zone_operational',
        passed: true,
        detail: `Zone active (sensitivity ${zoneRow.sensitivity_level})`,
      });
    }

    // 2. Select highest-priority active, non-expired policy for zone/org
    const policiesRes = await env.DB.prepare(
      `SELECT id, org_id, name, version, zone_id, required_role_id,
              required_permission, require_zone_access_grant,
              required_posture_checks_json, allowed_hours_json,
              max_risk_score, priority, status, effective_from, expires_at
       FROM policies
       WHERE org_id = ?
         AND status = 'active'
         AND (zone_id = ? OR zone_id IS NULL)
       ORDER BY
        priority ASC,
        CASE WHEN zone_id = ? THEN 0 ELSE 1 END ASC,
        version DESC,
        created_at ASC,
        id ASC`,
    )
      .bind(input.orgId, input.zoneId, input.zoneId)
      .all<PolicyRow>();

    const activeCandidates = policiesRes.results ?? [];
    let sawExpiredOrFuturePolicy = false;
    let matchedPolicy: PolicyRow | undefined;

    for (const candidate of activeCandidates) {
      if (
        candidate.effective_from !== null &&
        nowSec < candidate.effective_from
      ) {
        sawExpiredOrFuturePolicy = true;
        continue;
      }
      if (candidate.expires_at !== null && nowSec >= candidate.expires_at) {
        sawExpiredOrFuturePolicy = true;
        continue;
      }
      matchedPolicy = candidate;
      break;
    }

    if (!matchedPolicy) {
      const code = sawExpiredOrFuturePolicy
        ? 'policy_expired'
        : 'no_active_policy';
      conditions.push({
        condition: 'active_policy_matched',
        passed: false,
        detail: sawExpiredOrFuturePolicy
          ? 'Matching policy has expired or is not yet effective'
          : 'No active policy governs the target zone',
      });
      reasonCodes.push(code);

      const explanation = `Access denied: ${reasonCodes.join(', ')}.`;
      await persistDecision(env.DB, {
        decisionId,
        orgId: input.orgId,
        actorAdminId,
        employeeId: input.employeeId,
        deviceId: input.deviceId,
        zoneId: input.zoneId,
        requestedAction: input.requestedAction,
        policyId: null,
        policyVersion: null,
        riskAssessmentId: null,
        riskScore: null,
        decision: 'DENY',
        reasonCodes,
        conditions,
        explanation,
        decidedAt: nowSec,
      });

      return {
        decisionId,
        decision: 'DENY',
        decidedAt: nowSec,
        orgId: input.orgId,
        actorAdminId,
        subjectEmployeeId: input.employeeId,
        zoneId: input.zoneId,
        requestedAction: input.requestedAction,
        policyId: null,
        policyVersion: null,
        riskAssessmentId: null,
        riskScore: null,
        evaluatedConditions: conditions,
        reasonCodes,
        explanation,
        enforcementAction: 'NONE_PHASE_6',
      };
    }

    conditions.push({
      condition: 'active_policy_matched',
      passed: true,
      detail: `Matched policy '${matchedPolicy.name}' v${matchedPolicy.version} (priority ${matchedPolicy.priority})`,
    });

    // 3. Operational Role, Permission & Zone Access evaluation
    const rolesRes = await env.DB.prepare(
      `SELECT er.role_id, p.resource_action
       FROM employee_roles er
       LEFT JOIN role_permissions rp ON rp.org_id = er.org_id AND rp.role_id = er.role_id
       LEFT JOIN permissions p ON p.id = rp.permission_id AND p.scope = 'operational'
       WHERE er.org_id = ?
         AND er.employee_id = ?
         AND (er.expires_at IS NULL OR er.expires_at > ?)`,
    )
      .bind(input.orgId, input.employeeId, nowSec)
      .all<{ role_id: string; resource_action: string | null }>();

    const heldRoleIds = new Set<string>();
    const heldPerms = new Set<string>();
    for (const r of rolesRes.results ?? []) {
      heldRoleIds.add(r.role_id);
      if (r.resource_action) heldPerms.add(r.resource_action);
    }

    if (matchedPolicy.required_role_id) {
      const hasRole = heldRoleIds.has(matchedPolicy.required_role_id);
      conditions.push({
        condition: 'operational_role_satisfied',
        passed: hasRole,
        detail: hasRole
          ? 'Employee holds required operational role'
          : 'Employee lacks required operational role',
      });
      if (!hasRole) reasonCodes.push('missing_required_role');
    }

    const hasPerm =
      heldPerms.has(matchedPolicy.required_permission) &&
      heldPerms.has(input.requestedAction);
    conditions.push({
      condition: 'operational_permission_satisfied',
      passed: hasPerm,
      detail: hasPerm
        ? `Employee holds '${input.requestedAction}' and policy requirement '${matchedPolicy.required_permission}'`
        : `Missing required operational permission ('${input.requestedAction}' / '${matchedPolicy.required_permission}')`,
    });
    if (!hasPerm) reasonCodes.push('missing_operational_permission');

    if (matchedPolicy.require_zone_access_grant === 1) {
      const zoneGrant = await env.DB.prepare(
        `SELECT status, expires_at
         FROM employee_zone_access
         WHERE org_id = ? AND employee_id = ? AND zone_id = ?
         LIMIT 1`,
      )
        .bind(input.orgId, input.employeeId, input.zoneId)
        .first<{ status: string; expires_at: number | null }>();

      const grantValid =
        zoneGrant !== null &&
        zoneGrant.status === 'active' &&
        (zoneGrant.expires_at === null || zoneGrant.expires_at > nowSec);

      conditions.push({
        condition: 'zone_access_grant',
        passed: grantValid,
        detail: grantValid
          ? 'Active employee-zone access grant verified'
          : 'No active zone access grant for employee',
      });
      if (!grantValid) reasonCodes.push('missing_zone_access');
    }

    // 4. Device Posture verification (reusing Phase 5 inspectDevicePosture)
    const postureInspect = await inspectDevicePosture(
      env.DB,
      input.orgId,
      input.deviceId,
      nowMs,
    );
    const requiredChecks = JSON.parse(
      matchedPolicy.required_posture_checks_json,
    ) as PostureCheckType[];

    if (postureInspect.latestEvaluation === null) {
      conditions.push({
        condition: 'device_posture_compliant',
        passed: false,
        detail: 'No device posture evaluation recorded',
      });
      reasonCodes.push('posture_unknown');
    } else if (postureInspect.isStale) {
      conditions.push({
        condition: 'device_posture_compliant',
        passed: false,
        detail: 'Latest device posture evaluation is stale or expired',
      });
      reasonCodes.push('posture_stale');
    } else {
      const checkMap = new Map(
        postureInspect.latestEvaluation.checks.map((c) => [
          c.checkType,
          c.evaluationStatus,
        ]),
      );
      let posturePassed = true;
      for (const reqCheck of requiredChecks) {
        const status = checkMap.get(reqCheck) ?? 'UNKNOWN';
        if (status !== 'PASS') {
          posturePassed = false;
          if (status === 'FAIL') reasonCodes.push(`posture_failed_${reqCheck}`);
          else if (status === 'STALE') reasonCodes.push(`posture_stale_${reqCheck}`);
          else reasonCodes.push(`posture_unknown_${reqCheck}`);
        }
      }
      conditions.push({
        condition: 'device_posture_compliant',
        passed: posturePassed,
        detail: posturePassed
          ? `All required posture checks passed (${requiredChecks.join(', ')})`
          : `Device posture failed/stale/unknown (effective=${postureInspect.effectiveStatus})`,
      });
    }

    // 5. Access Time Restrictions
    const timeCheck = isWithinAllowedHours(
      matchedPolicy.allowed_hours_json,
      nowMs,
    );
    conditions.push({
      condition: 'access_time_window',
      passed: timeCheck.passed,
      detail: timeCheck.detail,
    });
    if (!timeCheck.passed) reasonCodes.push('outside_allowed_hours');

    // 6. Adaptive Risk Assessment (Phase 7)
    // Risk never overrides an existing mandatory DENY; high/critical risk beyond policy threshold denies.
    const riskAssessment = await assessAccessRisk(env, {
      orgId: input.orgId,
      employeeId: input.employeeId,
      deviceId: input.deviceId,
      zoneId: input.zoneId,
      zoneSensitivity: zoneRow?.sensitivity_level ?? 3,
      deviceTrusted: deviceOwnedByEmployee,
      postureStatus: postureInspect.effectiveStatus,
      outsideAllowedHours: !timeCheck.passed,
      nowMs,
    });

    const maxRiskScore = matchedPolicy.max_risk_score ?? 59;
    const riskPassed = riskAssessment.riskScore <= maxRiskScore;
    conditions.push({
      condition: 'adaptive_risk_threshold',
      passed: riskPassed,
      detail: `Risk score ${riskAssessment.riskScore} (${riskAssessment.classification}) vs maxRiskScore ${maxRiskScore}; signals=[${riskAssessment.reasonCodes.join(',')}]`,
    });
    if (!riskPassed) {
      reasonCodes.push('risk_threshold_exceeded');
    }

    const finalDecision: PolicyDecisionResult =
      reasonCodes.length === 0 ? 'ALLOW' : 'DENY';
    if (finalDecision === 'ALLOW') {
      reasonCodes.push('policy_allow');
    }

    // Record outcome idempotently in RiskWindowDO (keyed by unique decisionId)
    try {
      const riskDoId = env.RISK_WINDOW.idFromName(
        `risk:${input.orgId}:${input.employeeId}`,
      );
      const riskStub = env.RISK_WINDOW.get(riskDoId);
      await riskStub.recordRiskEvent({
        eventId: decisionId,
        orgId: input.orgId,
        employeeId: input.employeeId,
        deviceId: input.deviceId,
        zoneId: input.zoneId,
        outcome: finalDecision === 'ALLOW' ? 'allow' : 'deny',
        nowMs,
      });
    } catch {
      // Risk event recording failure must not flip a DENY to ALLOW
    }

    const explanation =
      finalDecision === 'ALLOW'
        ? `Access allowed by policy '${matchedPolicy.name}' v${matchedPolicy.version} (risk=${riskAssessment.riskScore}/${riskAssessment.classification}).`
        : `Access denied by policy '${matchedPolicy.name}' v${matchedPolicy.version} (risk=${riskAssessment.riskScore}/${riskAssessment.classification}): ${reasonCodes.join(', ')}.`;

    await persistDecision(env.DB, {
      decisionId,
      orgId: input.orgId,
      actorAdminId,
      employeeId: input.employeeId,
      deviceId: input.deviceId,
      zoneId: input.zoneId,
      requestedAction: input.requestedAction,
      policyId: matchedPolicy.id,
      policyVersion: matchedPolicy.version,
      riskAssessmentId: riskAssessment.id,
      riskScore: riskAssessment.riskScore,
      decision: finalDecision,
      reasonCodes,
      conditions,
      explanation,
      decidedAt: nowSec,
    });

    return {
      decisionId,
      decision: finalDecision,
      decidedAt: nowSec,
      orgId: input.orgId,
      actorAdminId,
      subjectEmployeeId: input.employeeId,
      zoneId: input.zoneId,
      requestedAction: input.requestedAction,
      policyId: matchedPolicy.id,
      policyVersion: matchedPolicy.version,
      riskAssessmentId: riskAssessment.id,
      riskScore: riskAssessment.riskScore,
      evaluatedConditions: conditions,
      reasonCodes,
      explanation,
      enforcementAction: 'NONE_PHASE_6',
    };
  } catch {
    // Fail closed on any dependency/database error without leaking internal details
    return {
      decisionId,
      decision: 'DENY',
      decidedAt: nowSec,
      orgId: input.orgId,
      actorAdminId,
      subjectEmployeeId: input.employeeId,
      zoneId: input.zoneId,
      requestedAction: input.requestedAction,
      policyId: null,
      policyVersion: null,
      riskAssessmentId: null,
      riskScore: null,
      evaluatedConditions: [
        {
          condition: 'pdp_dependency_integrity',
          passed: false,
          detail: 'Policy evaluation failed closed due to a dependency error',
        },
      ],
      reasonCodes: ['pdp_dependency_error'],
      explanation: 'Access denied: security evaluation failed closed.',
      enforcementAction: 'NONE_PHASE_6',
    };
  }
}
