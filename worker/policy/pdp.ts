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
import {
  revalidatePersistedPolicyRow,
  validateAllowedHours,
} from './validation';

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
  let win: AllowedHoursWindow | null;
  try {
    const parsed = JSON.parse(windowJson) as unknown;
    win = validateAllowedHours(parsed);
  } catch {
    return {
      passed: false,
      detail: 'Invalid time window configuration (fail closed)',
    };
  }
  if (!win) {
    return {
      passed: false,
      detail: 'Invalid null time window configuration (fail closed)',
    };
  }

  const dt = new Date(nowMs);
  const dayUtc = dt.getUTCDay();
  const hourUtc = dt.getUTCHours();

  // Same-day window [startHourUtc, endHourUtc) applies on configured daysUtc.
  if (win.startHourUtc < win.endHourUtc) {
    const inSameDayWindow =
      win.daysUtc.includes(dayUtc) &&
      hourUtc >= win.startHourUtc &&
      hourUtc < win.endHourUtc;
    return inSameDayWindow
      ? {
          passed: true,
          detail: `UTC day ${dayUtc} hour ${hourUtc} within allowed window`,
        }
      : {
          passed: false,
          detail: `UTC day ${dayUtc} hour ${hourUtc} outside allowed window [${win.startHourUtc}, ${win.endHourUtc}) on [${win.daysUtc.join(',')}]`,
        };
  }

  // Overnight window (startHourUtc > endHourUtc):
  // - [startHourUtc..23] belongs to the configured start day `dayUtc`
  // - [0..endHourUtc) spills over from `prevDayUtc` (start day `(dayUtc + 6) % 7`)
  const prevDayUtc = (dayUtc + 6) % 7;
  const inEveningStartDay =
    hourUtc >= win.startHourUtc && win.daysUtc.includes(dayUtc);
  const inMorningSpillover =
    hourUtc < win.endHourUtc && win.daysUtc.includes(prevDayUtc);

  if (inEveningStartDay || inMorningSpillover) {
    return {
      passed: true,
      detail: `UTC day ${dayUtc} hour ${hourUtc} within overnight window [${win.startHourUtc}, ${win.endHourUtc})`,
    };
  }

  return {
    passed: false,
    detail: `UTC day ${dayUtc} hour ${hourUtc} outside overnight window [${win.startHourUtc}, ${win.endHourUtc}) for start days [${win.daysUtc.join(',')}]`,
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

    // 2. Load employee roles/permissions and select action-matched policies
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

    // F3: Match requestedAction strictly and prioritize zone-specific policies over org-wide defaults.
    const policiesRes = await env.DB.prepare(
      `SELECT id, org_id, name, version, zone_id, required_role_id,
              required_permission, require_zone_access_grant,
              required_posture_checks_json, allowed_hours_json,
              max_risk_score, priority, status, effective_from, expires_at
       FROM policies
       WHERE org_id = ?
         AND status = 'active'
         AND required_permission = ?
         AND (zone_id = ? OR zone_id IS NULL)
       ORDER BY
        CASE WHEN zone_id = ? THEN 0 ELSE 1 END ASC,
        priority ASC,
        version DESC,
        created_at ASC,
        id ASC`,
    )
      .bind(input.orgId, input.requestedAction, input.zoneId, input.zoneId)
      .all<PolicyRow>();

    const allMatchedCandidates = policiesRes.results ?? [];
    const zoneCandidates = allMatchedCandidates.filter(
      (p) => p.zone_id === input.zoneId,
    );
    const orgWideCandidates = allMatchedCandidates.filter(
      (p) => p.zone_id === null,
    );
    // Zone-specific tier overrides org-wide defaults; prevent expired strict zone policies
    // from silently falling through to weaker zone or org-wide defaults.
    const governingCandidates =
      zoneCandidates.length > 0 ? zoneCandidates : orgWideCandidates;

    const invalidPersisted = governingCandidates
      .map((candidate) => ({
        candidate,
        validation: revalidatePersistedPolicyRow(candidate),
      }))
      .find((item) => !item.validation.valid);

    if (invalidPersisted && !invalidPersisted.validation.valid) {
      conditions.push({
        condition: 'policy_configuration_valid',
        passed: false,
        detail: `Policy '${invalidPersisted.candidate.name}' v${invalidPersisted.candidate.version} failed revalidation: ${invalidPersisted.validation.detail}`,
      });
      reasonCodes.push('invalid_policy_configuration');

      const explanation = `Access denied: ${reasonCodes.join(', ')}.`;
      await persistDecision(env.DB, {
        decisionId,
        orgId: input.orgId,
        actorAdminId,
        employeeId: input.employeeId,
        deviceId: input.deviceId,
        zoneId: input.zoneId,
        requestedAction: input.requestedAction,
        policyId: invalidPersisted.candidate.id,
        policyVersion: invalidPersisted.candidate.version,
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
        policyId: invalidPersisted.candidate.id,
        policyVersion: invalidPersisted.candidate.version,
        riskAssessmentId: null,
        riskScore: null,
        evaluatedConditions: conditions,
        reasonCodes,
        explanation,
        enforcementAction: 'NONE_PHASE_6',
      };
    }

    const expiredOrFuturePolicy = governingCandidates.find(
      (candidate) =>
        (candidate.effective_from !== null &&
          nowSec < candidate.effective_from) ||
        (candidate.expires_at !== null && nowSec >= candidate.expires_at),
    );

    if (governingCandidates.length === 0 || expiredOrFuturePolicy) {
      if (governingCandidates.length === 0 && !heldPerms.has(input.requestedAction)) {
        conditions.push({
          condition: 'operational_permission_satisfied',
          passed: false,
          detail: `Employee lacks requested operational permission '${input.requestedAction}'`,
        });
        reasonCodes.push('missing_operational_permission');
      }

      const code = expiredOrFuturePolicy ? 'policy_expired' : 'no_active_policy';
      conditions.push({
        condition: 'active_policy_matched',
        passed: false,
        detail: expiredOrFuturePolicy
          ? `Governing policy '${expiredOrFuturePolicy.name}' v${expiredOrFuturePolicy.version} has expired or is not yet effective`
          : `No active policy governs action '${input.requestedAction}' on the target zone`,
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
        policyId: expiredOrFuturePolicy?.id ?? null,
        policyVersion: expiredOrFuturePolicy?.version ?? null,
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
        policyId: expiredOrFuturePolicy?.id ?? null,
        policyVersion: expiredOrFuturePolicy?.version ?? null,
        riskAssessmentId: null,
        riskScore: null,
        evaluatedConditions: conditions,
        reasonCodes,
        explanation,
        enforcementAction: 'NONE_PHASE_6',
      };
    }

    // 3. Shared RBAC grant, posture, and per-policy evaluation (explicit deny-overrides)
    const zoneGrantRow = await env.DB.prepare(
      `SELECT status, expires_at
       FROM employee_zone_access
       WHERE org_id = ? AND employee_id = ? AND zone_id = ?
       LIMIT 1`,
    )
      .bind(input.orgId, input.employeeId, input.zoneId)
      .first<{ status: string; expires_at: number | null }>();

    const postureInspect = await inspectDevicePosture(
      env.DB,
      input.orgId,
      input.deviceId,
      nowMs,
    );

    interface EvaluatedCandidate {
      policy: PolicyRow;
      conditions: EvaluatedCondition[];
      reasons: string[];
      outsideAllowedHours: boolean;
    }

    const evaluatedCandidates: EvaluatedCandidate[] = governingCandidates.map(
      (candidate) => {
        const polConditions: EvaluatedCondition[] = [
          {
            condition: 'active_policy_matched',
            passed: true,
            detail: `Matched policy '${candidate.name}' v${candidate.version} (priority ${candidate.priority}, scope ${candidate.zone_id ? 'zone' : 'org'})`,
          },
        ];
        const polReasons: string[] = [];

        if (candidate.required_role_id) {
          const hasRole = heldRoleIds.has(candidate.required_role_id);
          polConditions.push({
            condition: 'operational_role_satisfied',
            passed: hasRole,
            detail: hasRole
              ? 'Employee holds required operational role'
              : 'Employee lacks required operational role',
          });
          if (!hasRole) polReasons.push('missing_required_role');
        }

        const hasPerm =
          heldPerms.has(candidate.required_permission) &&
          heldPerms.has(input.requestedAction);
        polConditions.push({
          condition: 'operational_permission_satisfied',
          passed: hasPerm,
          detail: hasPerm
            ? `Employee holds '${input.requestedAction}' and policy requirement '${candidate.required_permission}'`
            : `Missing required operational permission ('${input.requestedAction}' / '${candidate.required_permission}')`,
        });
        if (!hasPerm) polReasons.push('missing_operational_permission');

        if (candidate.require_zone_access_grant === 1) {
          const grantValid =
            zoneGrantRow !== null &&
            zoneGrantRow.status === 'active' &&
            (zoneGrantRow.expires_at === null ||
              zoneGrantRow.expires_at > nowSec);

          polConditions.push({
            condition: 'zone_access_grant',
            passed: grantValid,
            detail: grantValid
              ? 'Active employee-zone access grant verified'
              : 'No active zone access grant for employee',
          });
          if (!grantValid) polReasons.push('missing_zone_access');
        }

        const requiredChecks = JSON.parse(
          candidate.required_posture_checks_json,
        ) as PostureCheckType[];

        if (postureInspect.latestEvaluation === null) {
          polConditions.push({
            condition: 'device_posture_compliant',
            passed: false,
            detail: 'No device posture evaluation recorded',
          });
          polReasons.push('posture_unknown');
        } else if (postureInspect.isStale) {
          polConditions.push({
            condition: 'device_posture_compliant',
            passed: false,
            detail: 'Latest device posture evaluation is stale or expired',
          });
          polReasons.push('posture_stale');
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
              if (status === 'FAIL') {
                polReasons.push(`posture_failed_${reqCheck}`);
              } else if (status === 'STALE') {
                polReasons.push(`posture_stale_${reqCheck}`);
              } else {
                polReasons.push(`posture_unknown_${reqCheck}`);
              }
            }
          }
          polConditions.push({
            condition: 'device_posture_compliant',
            passed: posturePassed,
            detail: posturePassed
              ? `All required posture checks passed (${requiredChecks.join(', ')})`
              : `Device posture failed/stale/unknown (effective=${postureInspect.effectiveStatus})`,
          });
        }

        const timeCheck = isWithinAllowedHours(
          candidate.allowed_hours_json,
          nowMs,
        );
        polConditions.push({
          condition: 'access_time_window',
          passed: timeCheck.passed,
          detail: timeCheck.detail,
        });
        if (!timeCheck.passed) polReasons.push('outside_allowed_hours');

        return {
          policy: candidate,
          conditions: polConditions,
          reasons: polReasons,
          outsideAllowedHours: !timeCheck.passed,
        };
      },
    );

    const anyOutsideAllowedHours = evaluatedCandidates.some(
      (c) => c.outsideAllowedHours,
    );

    // 6. Adaptive Risk Assessment (Phase 7 + Batch A F2 fail-closed & F4 atomic reserve)
    const riskAssessment = await assessAccessRisk(env, {
      attemptEventId: decisionId,
      orgId: input.orgId,
      employeeId: input.employeeId,
      deviceId: input.deviceId,
      zoneId: input.zoneId,
      zoneSensitivity: zoneRow?.sensitivity_level ?? 3,
      deviceTrusted: deviceOwnedByEmployee,
      postureStatus: postureInspect.effectiveStatus,
      outsideAllowedHours: anyOutsideAllowedHours,
      nowMs,
    });

    const riskDependencyError =
      riskAssessment.reasonCodes.includes('risk_dependency_error');

    for (const ev of evaluatedCandidates) {
      const maxRiskScore = ev.policy.max_risk_score ?? 59;
      const riskPassed =
        !riskDependencyError && riskAssessment.riskScore <= maxRiskScore;
      ev.conditions.push({
        condition: 'adaptive_risk_threshold',
        passed: riskPassed,
        detail: riskDependencyError
          ? `Risk dependency error triggered mandatory fail-closed denial (${riskAssessment.reasonCodes.join(',')})`
          : `Risk score ${riskAssessment.riskScore} (${riskAssessment.classification}) vs maxRiskScore ${maxRiskScore}; signals=[${riskAssessment.reasonCodes.join(',')}]`,
      });
      if (riskDependencyError) {
        ev.reasons.push('risk_dependency_error');
      }
      if (riskAssessment.riskScore > maxRiskScore) {
        ev.reasons.push('risk_threshold_exceeded');
      }
    }

    // Explicit deny-overrides across all applicable governing policies
    const denyingCandidates = evaluatedCandidates.filter(
      (c) => c.reasons.length > 0 || reasonCodes.length > 0,
    );
    const denyingByPolicyOnly = evaluatedCandidates.filter(
      (c) => c.reasons.length > 0,
    );
    const primaryEval =
      denyingByPolicyOnly[0] ?? denyingCandidates[0] ?? evaluatedCandidates[0];
    const matchedPolicy = primaryEval.policy;

    for (const c of primaryEval.conditions) {
      conditions.push(c);
    }
    for (const ev of evaluatedCandidates) {
      for (const r of ev.reasons) {
        if (!reasonCodes.includes(r)) {
          reasonCodes.push(r);
        }
      }
    }

    const finalDecision: PolicyDecisionResult =
      reasonCodes.length === 0 ? 'ALLOW' : 'DENY';
    if (finalDecision === 'ALLOW') {
      reasonCodes.push('policy_allow');
    }

    // Finalize atomic risk attempt with its ALLOW/DENY outcome
    try {
      const riskDoId = env.RISK_WINDOW.idFromName(
        `risk:${input.orgId}:${input.employeeId}`,
      );
      const riskStub = env.RISK_WINDOW.get(riskDoId);
      await riskStub.finalizeRiskEvent({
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
