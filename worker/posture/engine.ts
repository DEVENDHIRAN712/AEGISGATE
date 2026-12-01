import type {
  DeviceTrustStatus,
} from '../../shared/types/devices';
import type {
  DevicePostureInspectResponse,
  PostureCheckType,
  PostureEvaluationResponse,
  PostureProviderKind,
  PostureSignalRecord,
  PostureStatus,
  SimulatedPostureInput,
} from '../../shared/types/posture';
import type { EmployeeStatus } from '../../shared/types/rbac';
import type { ResolvedAdminContext } from '../auth/identity';
import { AuthError } from '../auth/jwt';
import type { Env } from '../env';
import { HttpError } from '../utils/http';
import { CloudflareAccessPostureProvider } from './cfAccessProvider';
import { SimulatedPostureProvider } from './simulatedProvider';
import {
  DEFAULT_POSTURE_TTL_SEC,
  FORGED_POSTURE_HEADER_NAMES,
  type PostureProvider,
} from './types';

interface DeviceEmployeeRow {
  id: string;
  org_id: string;
  employee_id: string;
  trust_status: DeviceTrustStatus;
  cf_device_id: string | null;
  cf_identity_issuer: string | null;
  cf_identity_subject: string | null;
  employee_status: EmployeeStatus;
  employee_email: string;
}

interface EvalRow {
  id: string;
  org_id: string;
  device_id: string;
  provider: PostureProviderKind;
  overall_status: PostureStatus;
  reason_code: string;
  device_trust_status: string;
  observed_at: number;
  expires_at: number;
  evaluated_at: number;
}

interface SignalRow {
  id: string;
  check_type: PostureCheckType;
  result: PostureStatus;
  evaluation_status: PostureStatus;
  provider: PostureProviderKind;
  source_detail: string | null;
  observed_at: number;
  expires_at: number;
}

export function assertNoForgedPostureHeaders(request: Request): void {
  for (const headerName of FORGED_POSTURE_HEADER_NAMES) {
    if (request.headers.has(headerName)) {
      throw new AuthError(
        403,
        'forged_posture_header',
        `Client-supplied posture header '${headerName}' is forbidden`,
      );
    }
  }
}

function selectProvider(
  env: Env,
  authMethod: 'cloudflare_access' | 'development_token',
  requestedProvider: PostureProviderKind | undefined,
): PostureProvider {
  if (requestedProvider === 'simulated_dev') {
    if (
      env.ENVIRONMENT !== 'development' ||
      env.SIMULATED_POSTURE_ENABLED !== 'true'
    ) {
      throw new AuthError(
        403,
        'simulated_posture_forbidden',
        'Simulated device posture is disabled outside local development mode',
      );
    }
    return new SimulatedPostureProvider();
  }

  if (authMethod === 'cloudflare_access') {
    return new CloudflareAccessPostureProvider();
  }

  // Development token without explicit provider uses SimulatedPostureProvider if enabled
  if (
    env.ENVIRONMENT === 'development' &&
    env.SIMULATED_POSTURE_ENABLED === 'true'
  ) {
    return new SimulatedPostureProvider();
  }

  throw new AuthError(
    403,
    'posture_provider_unavailable',
    'No trusted posture provider available for current session',
  );
}

const REQUIRED_POSTURE_CHECK_TYPES: readonly PostureCheckType[] = [
  'warp_connected',
  'disk_encryption',
  'firewall',
  'os_compliance',
];
const MAX_POSTURE_FUTURE_SKEW_SEC = 60;

function validatePostureChecksSet(
  checks: readonly {
    checkType: PostureCheckType;
    observedAt: number;
    expiresAt: number;
  }[],
  nowSec: number,
  options: { rejectOnViolation: boolean },
): boolean {
  const seen = new Set<PostureCheckType>();
  for (const check of checks) {
    if (!REQUIRED_POSTURE_CHECK_TYPES.includes(check.checkType)) {
      if (options.rejectOnViolation) {
        throw new HttpError(
          400,
          'posture_invalid_check_type',
          `Unsupported posture check type '${check.checkType}'`,
        );
      }
      return false;
    }
    if (seen.has(check.checkType)) {
      if (options.rejectOnViolation) {
        throw new HttpError(
          400,
          'posture_duplicate_check_type',
          `Duplicate posture check type '${check.checkType}'`,
        );
      }
      return false;
    }
    seen.add(check.checkType);

    if (
      !Number.isInteger(check.observedAt) ||
      !Number.isInteger(check.expiresAt) ||
      check.observedAt < 0 ||
      check.expiresAt < check.observedAt
    ) {
      if (options.rejectOnViolation) {
        throw new HttpError(
          400,
          'posture_invalid_timestamp',
          `Invalid timestamps on posture check '${check.checkType}'`,
        );
      }
      return false;
    }
    if (check.observedAt > nowSec + MAX_POSTURE_FUTURE_SKEW_SEC) {
      if (options.rejectOnViolation) {
        throw new HttpError(
          400,
          'posture_future_timestamp',
          `Posture check '${check.checkType}' timestamp exceeds allowed 60s future skew`,
        );
      }
      return false;
    }
  }

  for (const requiredType of REQUIRED_POSTURE_CHECK_TYPES) {
    if (!seen.has(requiredType)) {
      if (options.rejectOnViolation) {
        throw new HttpError(
          400,
          'posture_incomplete_checks',
          `Missing required posture check type '${requiredType}'`,
        );
      }
      return false;
    }
  }

  return true;
}

function computeCheckEvaluationStatus(
  rawResult: PostureStatus,
  observedAt: number,
  expiresAt: number,
  nowSec: number,
  maxAgeSec = DEFAULT_POSTURE_TTL_SEC,
): PostureStatus {
  if (rawResult === 'FAIL') {
    return 'FAIL';
  }
  if (
    !Number.isInteger(observedAt) ||
    !Number.isInteger(expiresAt) ||
    observedAt < 0 ||
    observedAt > nowSec + MAX_POSTURE_FUTURE_SKEW_SEC ||
    expiresAt < observedAt
  ) {
    return 'UNKNOWN';
  }
  if (nowSec > expiresAt || nowSec - observedAt > maxAgeSec) {
    return 'STALE';
  }
  if (rawResult === 'UNKNOWN' || rawResult === 'STALE') {
    return rawResult;
  }
  return 'PASS';
}

function aggregateOverallStatus(
  checks: readonly { checkType: PostureCheckType; evaluationStatus: PostureStatus }[],
): {
  overallStatus: PostureStatus;
  reasonCode: string;
} {
  const statuses = checks.map((c) => c.evaluationStatus);
  const distinctTypes = new Set(checks.map((c) => c.checkType));
  const hasDuplicates = distinctTypes.size !== checks.length;
  const hasAllFour = REQUIRED_POSTURE_CHECK_TYPES.every((t) =>
    distinctTypes.has(t),
  );

  if (statuses.includes('FAIL')) {
    return { overallStatus: 'FAIL', reasonCode: 'posture_check_failed' };
  }
  if (statuses.includes('STALE')) {
    return { overallStatus: 'STALE', reasonCode: 'posture_signal_stale' };
  }
  if (
    statuses.includes('UNKNOWN') ||
    hasDuplicates ||
    !hasAllFour ||
    statuses.some((s) => s !== 'PASS')
  ) {
    return { overallStatus: 'UNKNOWN', reasonCode: 'posture_signal_unknown' };
  }
  return { overallStatus: 'PASS', reasonCode: 'all_checks_passed' };
}

export async function evaluateAndPersistDevicePosture(params: {
  request: Request;
  env: Env;
  adminContext: ResolvedAdminContext;
  orgId: string;
  deviceId: string;
  requestedProvider?: PostureProviderKind;
  deviceAccessJwt?: string;
  simulatedInput?: SimulatedPostureInput;
  fetcher?: typeof fetch;
  nowMs?: number;
}): Promise<PostureEvaluationResponse> {
  assertNoForgedPostureHeaders(params.request);

  const device = await params.env.DB.prepare(
    `SELECT d.id, d.org_id, d.employee_id, d.trust_status,
            d.cf_device_id, d.cf_identity_issuer, d.cf_identity_subject,
            e.status AS employee_status, e.email AS employee_email
     FROM devices d
     INNER JOIN employees e ON e.org_id = d.org_id AND e.id = d.employee_id
     WHERE d.id = ? AND d.org_id = ?
     LIMIT 1`,
  )
    .bind(params.deviceId, params.orgId)
    .first<DeviceEmployeeRow>();

  if (!device) {
    throw new HttpError(
      404,
      'device_not_found',
      'Device not found in active organization',
    );
  }

  if (device.trust_status === 'revoked') {
    throw new AuthError(
      403,
      'device_revoked',
      'Cannot evaluate posture as trusted for a revoked device',
    );
  }
  if (device.trust_status !== 'trusted') {
    throw new AuthError(
      403,
      'device_not_trusted',
      `Device trust status '${device.trust_status}' is not trusted`,
    );
  }
  if (device.employee_status !== 'active') {
    throw new AuthError(
      403,
      'employee_inactive',
      'Device owner employee is suspended or offboarded',
    );
  }

  const extRows = await params.env.DB.prepare(
    `SELECT external_issuer, external_subject
     FROM employee_external_identities
     WHERE org_id = ? AND employee_id = ?`,
  )
    .bind(params.orgId, device.employee_id)
    .all<{ external_issuer: string; external_subject: string }>();

  const provider = selectProvider(
    params.env,
    params.adminContext.authMethod,
    params.requestedProvider,
  );

  const collected = await provider.collectPosture({
    request: params.request,
    env: params.env,
    orgId: params.orgId,
    deviceId: params.deviceId,
    authenticatedEmail: params.adminContext.administrator.email,
    callerIdentity: params.adminContext.externalIdentity,
    authMethod: params.adminContext.authMethod,
    deviceBinding: {
      employeeId: device.employee_id,
      employeeEmail: device.employee_email,
      employeeExternalIdentities: (extRows.results ?? []).map((row) => ({
        issuer: row.external_issuer,
        subject: row.external_subject,
      })),
      cfDeviceId: device.cf_device_id,
      cfIdentityIssuer: device.cf_identity_issuer,
      cfIdentitySubject: device.cf_identity_subject,
    },
    deviceAccessJwt: params.deviceAccessJwt,
    simulatedInput: params.simulatedInput,
    fetcher: params.fetcher,
    nowMs: params.nowMs,
  });

  const nowSec = Math.floor((params.nowMs ?? Date.now()) / 1000);
  validatePostureChecksSet(collected.checks, nowSec, {
    rejectOnViolation: true,
  });
  const evaluationId = `peval-${crypto.randomUUID()}`;

  const evaluatedChecks: PostureSignalRecord[] = collected.checks.map((c) => {
    const evaluationStatus = computeCheckEvaluationStatus(
      c.result,
      c.observedAt,
      c.expiresAt,
      nowSec,
    );
    return {
      id: `psig-${crypto.randomUUID()}`,
      checkType: c.checkType,
      result: c.result,
      evaluationStatus,
      provider: collected.provider,
      sourceDetail: c.sourceDetail,
      observedAt: c.observedAt,
      expiresAt: c.expiresAt,
    };
  });

  const aggregated = aggregateOverallStatus(evaluatedChecks);
  const overallStatus = aggregated.overallStatus;
  const reasonCode =
    overallStatus === 'UNKNOWN' && collected.overrideReasonCode
      ? collected.overrideReasonCode
      : aggregated.reasonCode;

  const statements: D1PreparedStatement[] = [
    params.env.DB.prepare(
      `INSERT INTO device_posture_evaluations (
         id, org_id, device_id, provider, overall_status, reason_code,
         device_trust_status, evaluated_by, observed_at, expires_at, evaluated_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).bind(
      evaluationId,
      params.orgId,
      params.deviceId,
      collected.provider,
      overallStatus,
      reasonCode,
      device.trust_status,
      params.adminContext.administrator.id,
      collected.observedAt,
      collected.expiresAt,
      nowSec,
    ),
  ];

  for (const sig of evaluatedChecks) {
    statements.push(
      params.env.DB.prepare(
        `INSERT INTO device_posture_signals (
           id, org_id, device_id, evaluation_id, check_type, result,
           provider, source_detail, observed_at, expires_at, evaluation_status, created_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      ).bind(
        sig.id,
        params.orgId,
        params.deviceId,
        evaluationId,
        sig.checkType,
        sig.result,
        sig.provider,
        sig.sourceDetail,
        sig.observedAt,
        sig.expiresAt,
        sig.evaluationStatus,
        nowSec,
      ),
    );
  }

  await params.env.DB.batch(statements);

  return {
    evaluationId,
    orgId: params.orgId,
    deviceId: params.deviceId,
    provider: collected.provider,
    overallStatus,
    reasonCode,
    deviceTrustStatus: device.trust_status,
    observedAt: collected.observedAt,
    expiresAt: collected.expiresAt,
    evaluatedAt: nowSec,
    checks: evaluatedChecks,
  };
}

export async function inspectDevicePosture(
  db: D1Database,
  orgId: string,
  deviceId: string,
  nowMs = Date.now(),
): Promise<DevicePostureInspectResponse> {
  const device = await db
    .prepare(
      'SELECT id, trust_status FROM devices WHERE id = ? AND org_id = ? LIMIT 1',
    )
    .bind(deviceId, orgId)
    .first<{ id: string; trust_status: DeviceTrustStatus }>();

  if (!device) {
    throw new HttpError(
      404,
      'device_not_found',
      'Device not found in active organization',
    );
  }

  const latest = await db
    .prepare(
      `SELECT id, org_id, device_id, provider, overall_status, reason_code,
              device_trust_status, observed_at, expires_at, evaluated_at
       FROM device_posture_evaluations
       WHERE org_id = ? AND device_id = ?
       ORDER BY evaluated_at DESC, rowid DESC
       LIMIT 1`,
    )
    .bind(orgId, deviceId)
    .first<EvalRow>();

  if (!latest) {
    return {
      orgId,
      deviceId,
      effectiveStatus: device.trust_status === 'revoked' ? 'FAIL' : 'UNKNOWN',
      isStale: false,
      latestEvaluation: null,
    };
  }

  const sigRes = await db
    .prepare(
      `SELECT id, check_type, result, evaluation_status, provider,
              source_detail, observed_at, expires_at
       FROM device_posture_signals
       WHERE org_id = ? AND evaluation_id = ?
       ORDER BY check_type ASC`,
    )
    .bind(orgId, latest.id)
    .all<SignalRow>();

  const nowSec = Math.floor(nowMs / 1000);
  const checks: PostureSignalRecord[] = (sigRes.results ?? []).map((s) => ({
    id: s.id,
    checkType: s.check_type,
    result: s.result,
    evaluationStatus: computeCheckEvaluationStatus(
      s.result,
      s.observed_at,
      s.expires_at,
      nowSec,
    ),
    provider: s.provider,
    sourceDetail: s.source_detail,
    observedAt: s.observed_at,
    expiresAt: s.expires_at,
  }));

  const isStale =
    nowSec > latest.expires_at ||
    nowSec - latest.observed_at > DEFAULT_POSTURE_TTL_SEC;
  const checksValid = validatePostureChecksSet(checks, nowSec, {
    rejectOnViolation: false,
  });

  let effectiveStatus: PostureStatus;
  if (device.trust_status !== 'trusted') {
    effectiveStatus = 'FAIL';
  } else if (!checksValid) {
    const agg = aggregateOverallStatus(checks);
    effectiveStatus = agg.overallStatus === 'FAIL' ? 'FAIL' : 'UNKNOWN';
  } else {
    effectiveStatus = aggregateOverallStatus(checks).overallStatus;
    if (isStale && effectiveStatus === 'PASS') {
      effectiveStatus = 'STALE';
    }
  }

  return {
    orgId,
    deviceId,
    effectiveStatus,
    isStale,
    latestEvaluation: {
      evaluationId: latest.id,
      orgId: latest.org_id,
      deviceId: latest.device_id,
      provider: latest.provider,
      overallStatus: latest.overall_status,
      reasonCode: latest.reason_code,
      deviceTrustStatus: latest.device_trust_status,
      observedAt: latest.observed_at,
      expiresAt: latest.expires_at,
      evaluatedAt: latest.evaluated_at,
      checks,
    },
  };
}

export async function getDevicePostureHistory(
  db: D1Database,
  orgId: string,
  deviceId: string,
): Promise<PostureEvaluationResponse[]> {
  const device = await db
    .prepare('SELECT id FROM devices WHERE id = ? AND org_id = ? LIMIT 1')
    .bind(deviceId, orgId)
    .first<{ id: string }>();

  if (!device) {
    throw new HttpError(
      404,
      'device_not_found',
      'Device not found in active organization',
    );
  }

  const evalRes = await db
    .prepare(
      `SELECT id, org_id, device_id, provider, overall_status, reason_code,
              device_trust_status, observed_at, expires_at, evaluated_at
       FROM device_posture_evaluations
       WHERE org_id = ? AND device_id = ?
       ORDER BY evaluated_at DESC, rowid DESC
       LIMIT 25`,
    )
    .bind(orgId, deviceId)
    .all<EvalRow>();

  const evals = evalRes.results ?? [];
  if (evals.length === 0) return [];

  const evalIds = evals.map((e) => e.id);
  const placeholders = evalIds.map(() => '?').join(', ');
  const sigRes = await db
    .prepare(
      `SELECT evaluation_id, id, check_type, result, evaluation_status,
              provider, source_detail, observed_at, expires_at
       FROM device_posture_signals
       WHERE org_id = ? AND evaluation_id IN (${placeholders})
       ORDER BY check_type ASC`,
    )
    .bind(orgId, ...evalIds)
    .all<SignalRow & { evaluation_id: string }>();

  const byEval = new Map<string, PostureSignalRecord[]>();
  for (const s of sigRes.results ?? []) {
    const list = byEval.get(s.evaluation_id) ?? [];
    list.push({
      id: s.id,
      checkType: s.check_type,
      result: s.result,
      evaluationStatus: s.evaluation_status,
      provider: s.provider,
      sourceDetail: s.source_detail,
      observedAt: s.observed_at,
      expiresAt: s.expires_at,
    });
    byEval.set(s.evaluation_id, list);
  }

  return evals.map((e) => ({
    evaluationId: e.id,
    orgId: e.org_id,
    deviceId: e.device_id,
    provider: e.provider,
    overallStatus: e.overall_status,
    reasonCode: e.reason_code,
    deviceTrustStatus: e.device_trust_status,
    observedAt: e.observed_at,
    expiresAt: e.expires_at,
    evaluatedAt: e.evaluated_at,
    checks: byEval.get(e.id) ?? [],
  }));
}
