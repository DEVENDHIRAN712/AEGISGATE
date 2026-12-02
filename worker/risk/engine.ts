import type { PostureStatus } from '../../shared/types/posture';
import type {
  RiskAssessmentRecord,
  RiskClassification,
  RiskSignalContribution,
} from '../../shared/types/risk';
import { getRiskWindowStub } from '../do/keys';
import type { RiskWindowSnapshot } from '../do/RiskWindowDO';
import type { Env } from '../env';

export const RISK_ALGORITHM_VERSION = 'v1.0.0-deterministic';

export function classifyRiskScore(score: number): RiskClassification {
  if (score >= 80) return 'CRITICAL';
  if (score >= 60) return 'HIGH';
  if (score >= 30) return 'MEDIUM';
  return 'LOW';
}

export interface AssessRiskInput {
  attemptEventId?: string;
  orgId: string;
  employeeId: string;
  deviceId: string;
  zoneId: string;
  zoneSensitivity: number;
  deviceTrusted: boolean;
  postureStatus: PostureStatus;
  outsideAllowedHours: boolean;
  nowMs?: number;
}

export async function assessAccessRisk(
  env: Env,
  input: AssessRiskInput,
): Promise<RiskAssessmentRecord> {
  const nowMs = input.nowMs ?? Date.now();
  const nowSec = Math.floor(nowMs / 1000);
  const assessmentId = `risk-${crypto.randomUUID()}`;

  const signals: RiskSignalContribution[] = [];
  const reasonCodes: string[] = [];

  let windowSnapshot: RiskWindowSnapshot | null = null;
  let dependencyFailed = false;

  try {
    // Separate DO namespace ("risk:...") from replay nonces and rate-limit counters
    const riskStub = getRiskWindowStub(
      env,
      'risk',
      input.orgId,
      input.employeeId,
    );
    if (input.attemptEventId) {
      const reserved = await riskStub.reserveRiskAttempt({
        eventId: input.attemptEventId,
        orgId: input.orgId,
        employeeId: input.employeeId,
        deviceId: input.deviceId,
        zoneId: input.zoneId,
        nowMs,
      });
      if (reserved.rejected || !reserved.snapshot) {
        dependencyFailed = true;
      } else {
        windowSnapshot = reserved.snapshot;
      }
    } else {
      const snap = await riskStub.getRiskWindowSnapshot(
        input.orgId,
        input.employeeId,
        nowMs,
      );
      if (snap.rejected) {
        dependencyFailed = true;
      } else {
        windowSnapshot = snap;
      }
    }
  } catch {
    dependencyFailed = true;
  }

  if (dependencyFailed || !windowSnapshot) {
    // Fail safely when risk dependency fails
    signals.push({
      signal: 'risk_dependency_unavailable',
      weight: 100,
      scoreContribution: 100,
      detail: 'RiskWindowDO unavailable; failing closed with maximum risk score',
    });
    reasonCodes.push('risk_dependency_error');

    const record: RiskAssessmentRecord = {
      id: assessmentId,
      orgId: input.orgId,
      employeeId: input.employeeId,
      deviceId: input.deviceId,
      zoneId: input.zoneId,
      riskScore: 100,
      classification: 'CRITICAL',
      signals,
      reasonCodes,
      algorithmVersion: RISK_ALGORITHM_VERSION,
      assessedAt: nowSec,
    };

    try {
      await persistRiskAssessment(env.DB, record);
    } catch {
      // Do not mask fail-closed risk result if persistence also fails
    }

    return record;
  }

  // 1. Repeated access failures (10 pts per failure in 5 min, cap 35)
  const failureScore = Math.min(35, windowSnapshot.recentFailuresCount * 10);
  if (failureScore > 0) {
    signals.push({
      signal: 'repeated_access_failures',
      weight: 35,
      scoreContribution: failureScore,
      detail: `${windowSnapshot.recentFailuresCount} denied attempt(s) in last 5 minutes`,
    });
    reasonCodes.push('repeated_access_failures');
  }

  // 2. Excessive request frequency (5 pts per request above 4 in 5 min, cap 25)
  const excessRequests = Math.max(0, windowSnapshot.recentRequestCount - 4);
  const frequencyScore = Math.min(25, excessRequests * 5);
  if (frequencyScore > 0) {
    signals.push({
      signal: 'excessive_request_frequency',
      weight: 25,
      scoreContribution: frequencyScore,
      detail: `${windowSnapshot.recentRequestCount} request(s) in last 5 minutes`,
    });
    reasonCodes.push('excessive_request_frequency');
  }

  // 3. Device posture deficit & downgrade detection (cap 35)
  // Detects PASS -> FAIL, PASS -> STALE, PASS -> UNKNOWN, and keeps posture_downgrade
  // active across consecutive non-PASS evaluations until a valid PASS recovery is recorded.
  let postureBase = 0;
  if (input.postureStatus === 'FAIL') postureBase = 25;
  else if (input.postureStatus === 'STALE') postureBase = 20;
  else if (input.postureStatus === 'UNKNOWN') postureBase = 15;

  let downgradeBonus = 0;
  let consecutiveNonPass = 0;
  if (input.postureStatus !== 'PASS') {
    const historyRes = await env.DB.prepare(
      `SELECT overall_status FROM device_posture_evaluations
       WHERE org_id = ? AND device_id = ?
       ORDER BY evaluated_at DESC, rowid DESC
       LIMIT 50`,
    )
      .bind(input.orgId, input.deviceId)
      .all<{ overall_status: PostureStatus }>();

    const rows = historyRes.results ?? [];
    let foundPriorPass = false;
    for (const r of rows) {
      if (r.overall_status === 'PASS') {
        foundPriorPass = true;
        break;
      }
      consecutiveNonPass += 1;
    }

    if (!foundPriorPass && rows.length === 50) {
      const olderPass = await env.DB.prepare(
        `SELECT 1 AS found FROM device_posture_evaluations
         WHERE org_id = ? AND device_id = ? AND overall_status = 'PASS'
         LIMIT 1`,
      )
        .bind(input.orgId, input.deviceId)
        .first<{ found: number }>();
      foundPriorPass = olderPass !== null;
    }

    if (foundPriorPass) {
      downgradeBonus = 10;
    }
  }

  const postureScore = Math.min(35, postureBase + downgradeBonus);
  if (postureScore > 0) {
    signals.push({
      signal: downgradeBonus > 0 ? 'posture_downgrade' : 'posture_deficit',
      weight: 35,
      scoreContribution: postureScore,
      detail:
        downgradeBonus > 0
          ? `Device posture downgraded from PASS to ${input.postureStatus}${consecutiveNonPass > 1 ? ` (${consecutiveNonPass} consecutive non-PASS evaluations)` : ''}`
          : `Device posture status is ${input.postureStatus}`,
    });
    reasonCodes.push(
      downgradeBonus > 0 ? 'posture_downgrade' : 'posture_deficit',
    );
  }

  // 4. Unusual access timing (cap 20)
  const hourUtc = new Date(nowMs).getUTCHours();
  let timingScore = 0;
  if (input.outsideAllowedHours) {
    timingScore = 20;
  } else if (input.zoneSensitivity >= 4 && (hourUtc < 6 || hourUtc >= 22)) {
    timingScore = 10;
  }
  if (timingScore > 0) {
    signals.push({
      signal: 'unusual_access_timing',
      weight: 20,
      scoreContribution: timingScore,
      detail: input.outsideAllowedHours
        ? 'Access outside policy allowed hours'
        : `Off-hours UTC (${hourUtc}:00) on sensitivity-${input.zoneSensitivity} zone`,
    });
    reasonCodes.push('unusual_access_timing');
  }

  // 5. Suspicious device activity (multi-zone / multi-device / untrusted, cap 25)
  let deviceRaw = 0;
  const details: string[] = [];
  if (windowSnapshot.distinctZonesCount >= 3) {
    deviceRaw += 15;
    details.push(`${windowSnapshot.distinctZonesCount} distinct zones in 15m`);
  }
  if (windowSnapshot.distinctDevicesCount >= 2) {
    deviceRaw += 15;
    details.push(`${windowSnapshot.distinctDevicesCount} distinct devices in 15m`);
  }
  if (!input.deviceTrusted) {
    deviceRaw += 25;
    details.push('Device is not in trusted state');
  }
  const suspiciousDeviceScore = Math.min(25, deviceRaw);
  if (suspiciousDeviceScore > 0) {
    signals.push({
      signal: 'suspicious_device_activity',
      weight: 25,
      scoreContribution: suspiciousDeviceScore,
      detail: details.join('; '),
    });
    reasonCodes.push('suspicious_device_activity');
  }

  const totalScore = Math.min(
    100,
    failureScore +
      frequencyScore +
      postureScore +
      timingScore +
      suspiciousDeviceScore,
  );
  const classification = classifyRiskScore(totalScore);
  if (reasonCodes.length === 0) {
    reasonCodes.push('normal_access_activity');
  }

  const record: RiskAssessmentRecord = {
    id: assessmentId,
    orgId: input.orgId,
    employeeId: input.employeeId,
    deviceId: input.deviceId,
    zoneId: input.zoneId,
    riskScore: totalScore,
    classification,
    signals,
    reasonCodes,
    algorithmVersion: RISK_ALGORITHM_VERSION,
    assessedAt: nowSec,
  };

  await persistRiskAssessment(env.DB, record);
  return record;
}

async function persistRiskAssessment(
  db: D1Database,
  record: RiskAssessmentRecord,
): Promise<void> {
  await db
    .prepare(
      `INSERT INTO risk_assessments (
         id, org_id, employee_id, device_id, zone_id, risk_score,
         classification, signals_json, reason_codes_json, algorithm_version, assessed_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      record.id,
      record.orgId,
      record.employeeId,
      record.deviceId,
      record.zoneId,
      record.riskScore,
      record.classification,
      JSON.stringify(record.signals),
      JSON.stringify(record.reasonCodes),
      record.algorithmVersion,
      record.assessedAt,
    )
    .run();
}
