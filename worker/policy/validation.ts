import type { AllowedHoursWindow } from '../../shared/types/policy';
import type { PostureCheckType } from '../../shared/types/posture';
import { HttpError, optionalString } from '../utils/http';

export const VALID_POLICY_POSTURE_CHECKS: readonly PostureCheckType[] = [
  'warp_connected',
  'disk_encryption',
  'firewall',
  'os_compliance',
];

const ALLOWED_HOURS_KEYS = new Set(['daysUtc', 'startHourUtc', 'endHourUtc']);

export function validateRequiredPostureChecks(
  raw: unknown,
  defaultChecks?: readonly PostureCheckType[],
): PostureCheckType[] {
  if (raw === undefined) {
    if (defaultChecks) {
      return [...defaultChecks];
    }
    throw new HttpError(
      400,
      'validation_error',
      'requiredPostureChecks must be a non-empty array of valid posture check types',
    );
  }
  if (
    !Array.isArray(raw) ||
    raw.length === 0 ||
    raw.some(
      (c) =>
        typeof c !== 'string' ||
        !VALID_POLICY_POSTURE_CHECKS.includes(c as PostureCheckType),
    )
  ) {
    throw new HttpError(
      400,
      'validation_error',
      'requiredPostureChecks must be a non-empty array of valid posture check types',
    );
  }
  const unique = new Set(raw as PostureCheckType[]);
  if (unique.size !== raw.length) {
    throw new HttpError(
      400,
      'validation_error',
      'requiredPostureChecks must not contain duplicate check types',
    );
  }
  return [...unique];
}

export function validateAllowedHours(raw: unknown): AllowedHoursWindow | null {
  if (raw === undefined || raw === null) return null;
  if (typeof raw !== 'object' || Array.isArray(raw)) {
    throw new HttpError(
      400,
      'validation_error',
      'allowedHours must be an object or null',
    );
  }
  const obj = raw as Record<string, unknown>;
  for (const key of Object.keys(obj)) {
    if (!ALLOWED_HOURS_KEYS.has(key)) {
      throw new HttpError(
        400,
        'validation_error',
        `Unsupported allowedHours field '${key}'`,
      );
    }
  }
  if (
    !Array.isArray(obj.daysUtc) ||
    obj.daysUtc.length === 0 ||
    obj.daysUtc.some(
      (d) => typeof d !== 'number' || !Number.isInteger(d) || d < 0 || d > 6,
    )
  ) {
    throw new HttpError(
      400,
      'validation_error',
      'allowedHours.daysUtc must contain integers 0..6',
    );
  }
  const uniqueDays = new Set(obj.daysUtc as number[]);
  if (uniqueDays.size !== obj.daysUtc.length) {
    throw new HttpError(
      400,
      'validation_error',
      'allowedHours.daysUtc must not contain duplicate weekday entries',
    );
  }

  if (
    typeof obj.startHourUtc !== 'number' ||
    !Number.isInteger(obj.startHourUtc) ||
    obj.startHourUtc < 0 ||
    obj.startHourUtc > 23 ||
    typeof obj.endHourUtc !== 'number' ||
    !Number.isInteger(obj.endHourUtc) ||
    obj.endHourUtc < 1 ||
    obj.endHourUtc > 24
  ) {
    throw new HttpError(
      400,
      'validation_error',
      'allowedHours startHourUtc (0..23) and endHourUtc (1..24) must be valid integers',
    );
  }

  // Reject equal start/end hours as ambiguous (0..24 covers an explicit full-day window).
  if (obj.startHourUtc === obj.endHourUtc) {
    throw new HttpError(
      400,
      'validation_error',
      'allowedHours startHourUtc and endHourUtc cannot be equal; use startHourUtc=0 and endHourUtc=24 for all-day access',
    );
  }

  return {
    daysUtc: [...uniqueDays],
    startHourUtc: obj.startHourUtc,
    endHourUtc: obj.endHourUtc,
  };
}

export function resolveNullableStringField(
  body: Record<string, unknown>,
  field: string,
  fallback: string | null,
  maxLength = 128,
): string | null {
  const val = body[field];
  if (val === undefined) return fallback;
  if (val === null) return null;
  return optionalString(body, field, maxLength) ?? null;
}

export function validateTimestampField(
  val: unknown,
  field: string,
): number | null {
  if (val === null) return null;
  if (typeof val !== 'number' || !Number.isInteger(val) || val < 0) {
    throw new HttpError(
      400,
      'validation_error',
      `${field} must be a non-negative integer Unix timestamp or null`,
    );
  }
  return val;
}

export interface ValidatedPolicyFields {
  zoneId: string | null;
  requiredRoleId: string | null;
  requiredPermission: string;
  requireZoneAccessGrant: boolean;
  priority: number;
  maxRiskScore: number;
  requiredPostureChecks: PostureCheckType[];
  allowedHours: AllowedHoursWindow | null;
  effectiveFrom: number | null;
  expiresAt: number | null;
}

export interface PolicyFieldDefaults {
  zoneId: string | null;
  requiredRoleId: string | null;
  requiredPermission: string;
  requireZoneAccessGrant: boolean;
  priority: number;
  maxRiskScore: number;
  requiredPostureChecks: readonly PostureCheckType[];
  allowedHours: AllowedHoursWindow | null;
  effectiveFrom: number | null;
  expiresAt: number | null;
}

/**
 * Shared strict policy input validator used identically by POST /api/policies
 * and PATCH /api/policies/:id.
 */
export function validatePolicyFields(
  body: Record<string, unknown>,
  defaults: PolicyFieldDefaults,
): ValidatedPolicyFields {
  const zoneId = resolveNullableStringField(body, 'zoneId', defaults.zoneId, 128);
  const requiredRoleId = resolveNullableStringField(
    body,
    'requiredRoleId',
    defaults.requiredRoleId,
    128,
  );
  const requiredPermission =
    optionalString(body, 'requiredPermission', 64) ??
    defaults.requiredPermission;

  let requireZoneAccessGrant: boolean;
  if (body.requireZoneAccessGrant === undefined) {
    requireZoneAccessGrant = defaults.requireZoneAccessGrant;
  } else if (typeof body.requireZoneAccessGrant === 'boolean') {
    requireZoneAccessGrant = body.requireZoneAccessGrant;
  } else {
    throw new HttpError(
      400,
      'validation_error',
      'requireZoneAccessGrant must be a boolean',
    );
  }

  const priority =
    body.priority === undefined ? defaults.priority : body.priority;
  if (
    typeof priority !== 'number' ||
    !Number.isInteger(priority) ||
    priority < 1 ||
    priority > 1000
  ) {
    throw new HttpError(
      400,
      'validation_error',
      'priority must be an integer between 1 and 1000',
    );
  }

  const maxRiskScore =
    body.maxRiskScore === undefined ? defaults.maxRiskScore : body.maxRiskScore;
  if (
    typeof maxRiskScore !== 'number' ||
    !Number.isInteger(maxRiskScore) ||
    maxRiskScore < 0 ||
    maxRiskScore > 100
  ) {
    throw new HttpError(
      400,
      'validation_error',
      'maxRiskScore must be an integer between 0 and 100',
    );
  }

  const requiredPostureChecks =
    body.requiredPostureChecks === undefined
      ? [...defaults.requiredPostureChecks]
      : validateRequiredPostureChecks(body.requiredPostureChecks);

  const allowedHours =
    body.allowedHours === undefined
      ? defaults.allowedHours
        ? validateAllowedHours(defaults.allowedHours)
        : null
      : validateAllowedHours(body.allowedHours);

  const effectiveFrom =
    body.effectiveFrom === undefined
      ? defaults.effectiveFrom
      : validateTimestampField(body.effectiveFrom, 'effectiveFrom');
  const expiresAt =
    body.expiresAt === undefined
      ? defaults.expiresAt
      : validateTimestampField(body.expiresAt, 'expiresAt');

  if (
    effectiveFrom !== null &&
    expiresAt !== null &&
    effectiveFrom >= expiresAt
  ) {
    throw new HttpError(
      400,
      'validation_error',
      'effectiveFrom must be strictly earlier than expiresAt',
    );
  }

  return {
    zoneId,
    requiredRoleId,
    requiredPermission,
    requireZoneAccessGrant,
    priority,
    maxRiskScore,
    requiredPostureChecks,
    allowedHours,
    effectiveFrom,
    expiresAt,
  };
}

export interface PersistedPolicyValidationShape {
  priority: number;
  max_risk_score: number;
  require_zone_access_grant: number;
  required_posture_checks_json: string;
  allowed_hours_json: string | null;
  effective_from: number | null;
  expires_at: number | null;
}

/**
 * Revalidates persisted D1 policy fields before making an access decision.
 * Rejects tampered, corrupted, or legacy invalid policy configurations fail-closed.
 */
export function revalidatePersistedPolicyRow(
  row: PersistedPolicyValidationShape,
): { valid: true } | { valid: false; detail: string } {
  try {
    if (
      typeof row.priority !== 'number' ||
      !Number.isInteger(row.priority) ||
      row.priority < 1 ||
      row.priority > 1000
    ) {
      return { valid: false, detail: 'Persisted policy priority is invalid' };
    }
    if (
      typeof row.max_risk_score !== 'number' ||
      !Number.isInteger(row.max_risk_score) ||
      row.max_risk_score < 0 ||
      row.max_risk_score > 100
    ) {
      return { valid: false, detail: 'Persisted policy max_risk_score is invalid' };
    }
    if (
      row.require_zone_access_grant !== 0 &&
      row.require_zone_access_grant !== 1
    ) {
      return {
        valid: false,
        detail: 'Persisted require_zone_access_grant flag is invalid',
      };
    }
    if (row.effective_from !== null) {
      validateTimestampField(row.effective_from, 'effective_from');
    }
    if (row.expires_at !== null) {
      validateTimestampField(row.expires_at, 'expires_at');
    }
    if (
      row.effective_from !== null &&
      row.expires_at !== null &&
      row.effective_from >= row.expires_at
    ) {
      return {
        valid: false,
        detail: 'Persisted policy effective_from must be less than expires_at',
      };
    }
    const parsedChecks = JSON.parse(row.required_posture_checks_json) as unknown;
    validateRequiredPostureChecks(parsedChecks);
    if (row.allowed_hours_json !== null) {
      const parsedHours = JSON.parse(row.allowed_hours_json) as unknown;
      if (parsedHours === null) {
        return {
          valid: false,
          detail: 'Persisted allowed_hours_json cannot be null JSON',
        };
      }
      validateAllowedHours(parsedHours);
    }
    return { valid: true };
  } catch (err) {
    return {
      valid: false,
      detail:
        err instanceof Error
          ? err.message
          : 'Persisted policy configuration failed validation',
    };
  }
}
