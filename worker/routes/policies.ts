import type {
  AllowedHoursWindow,
  PolicyRecord,
  PolicyStatus,
} from '../../shared/types/policy';
import type { PostureCheckType } from '../../shared/types/posture';
import { authorize } from '../auth/authorize';
import { AuthError } from '../auth/jwt';
import type { AuthMiddlewareOptions } from '../auth/middleware';
import type { Env } from '../env';
import {
  HttpError,
  optionalString,
  parseJsonBody,
  requireNonEmptyString,
} from '../utils/http';

const VALID_POSTURE_CHECKS: PostureCheckType[] = [
  'warp_connected',
  'disk_encryption',
  'firewall',
  'os_compliance',
];

const PRIVILEGED_OP_PERMISSIONS = new Set([
  'zone:lockdown',
  'zone:admin_override',
]);

interface PolicyDbRow {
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
  status: PolicyStatus;
  effective_from: number | null;
  expires_at: number | null;
  created_by: string;
  updated_by: string;
  created_at: number;
  updated_at: number;
}

function mapPolicy(row: PolicyDbRow): PolicyRecord {
  return {
    id: row.id,
    orgId: row.org_id,
    name: row.name,
    version: row.version,
    zoneId: row.zone_id,
    requiredRoleId: row.required_role_id,
    requiredPermission: row.required_permission,
    requireZoneAccessGrant: row.require_zone_access_grant === 1,
    requiredPostureChecks: JSON.parse(
      row.required_posture_checks_json,
    ) as PostureCheckType[],
    allowedHours: row.allowed_hours_json
      ? (JSON.parse(row.allowed_hours_json) as AllowedHoursWindow)
      : null,
    maxRiskScore: row.max_risk_score ?? 59,
    priority: row.priority,
    status: row.status,
    effectiveFrom: row.effective_from,
    expiresAt: row.expires_at,
    createdBy: row.created_by,
    updatedBy: row.updated_by,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function parseRequiredPostureChecks(raw: unknown): PostureCheckType[] {
  if (raw === undefined) {
    return [...VALID_POSTURE_CHECKS];
  }
  if (
    !Array.isArray(raw) ||
    raw.length === 0 ||
    raw.some(
      (c) =>
        typeof c !== 'string' ||
        !VALID_POSTURE_CHECKS.includes(c as PostureCheckType),
    )
  ) {
    throw new HttpError(
      400,
      'validation_error',
      'requiredPostureChecks must be a non-empty array of valid posture check types',
    );
  }
  return [...new Set(raw as PostureCheckType[])];
}

function parseAllowedHours(raw: unknown): AllowedHoursWindow | null {
  if (raw === undefined || raw === null) return null;
  if (typeof raw !== 'object' || Array.isArray(raw)) {
    throw new HttpError(
      400,
      'validation_error',
      'allowedHours must be an object or null',
    );
  }
  const obj = raw as Record<string, unknown>;
  if (
    !Array.isArray(obj.daysUtc) ||
    obj.daysUtc.length === 0 ||
    obj.daysUtc.some((d) => typeof d !== 'number' || !Number.isInteger(d) || d < 0 || d > 6)
  ) {
    throw new HttpError(
      400,
      'validation_error',
      'allowedHours.daysUtc must contain integers 0..6',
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
  return {
    daysUtc: [...new Set(obj.daysUtc as number[])],
    startHourUtc: obj.startHourUtc,
    endHourUtc: obj.endHourUtc,
  };
}

async function validatePolicyReferencesAndAuthority(
  env: Env,
  params: {
    orgId: string;
    adminRole: string;
    zoneId: string | null;
    requiredRoleId: string | null;
    requiredPermission: string;
    requireZoneAccessGrant: boolean;
    priority: number;
  },
): Promise<void> {
  // Verify requiredPermission is an operational permission (never administrative)
  const perm = await env.DB.prepare(
    'SELECT resource_action, scope, is_privileged FROM permissions WHERE resource_action = ? LIMIT 1',
  )
    .bind(params.requiredPermission)
    .first<{ resource_action: string; scope: string; is_privileged: number }>();

  if (!perm || perm.scope !== 'operational') {
    throw new AuthError(
      403,
      'privilege_escalation_denied',
      'Policies may only require valid operational permissions',
    );
  }

  let zoneSensitivity = 1;
  if (params.zoneId) {
    const zone = await env.DB.prepare(
      'SELECT id, sensitivity_level FROM zones WHERE id = ? AND org_id = ? LIMIT 1',
    )
      .bind(params.zoneId, params.orgId)
      .first<{ id: string; sensitivity_level: number }>();

    if (!zone) {
      throw new HttpError(
        404,
        'zone_not_found',
        'Target zone not found in active organization',
      );
    }
    zoneSensitivity = zone.sensitivity_level;
  }

  if (params.requiredRoleId) {
    const role = await env.DB.prepare(
      'SELECT id FROM roles WHERE id = ? AND org_id = ? LIMIT 1',
    )
      .bind(params.requiredRoleId, params.orgId)
      .first<{ id: string }>();

    if (!role) {
      throw new HttpError(
        404,
        'role_not_found',
        'Required operational role not found in active organization',
      );
    }
  }

  // Prevent policy privilege escalation by non-owners
  const isPrivilegedPolicy =
    params.priority < 20 ||
    PRIVILEGED_OP_PERMISSIONS.has(params.requiredPermission) ||
    (!params.requireZoneAccessGrant && zoneSensitivity >= 4);

  if (isPrivilegedPolicy && params.adminRole !== 'organization_owner') {
    throw new AuthError(
      403,
      'privilege_escalation_denied',
      'Only organization_owner may manage privileged, priority<20, or grant-bypassing policies',
    );
  }
}

export async function handleListPolicies(
  request: Request,
  env: Env,
  authOptions?: AuthMiddlewareOptions,
): Promise<Response> {
  const { organization } = await authorize(
    request,
    env,
    'policies:read',
    authOptions,
  );
  const url = new URL(request.url);
  const zoneId = url.searchParams.get('zoneId')?.trim();
  const status = url.searchParams.get('status')?.trim();

  if (status && status !== 'active' && status !== 'inactive') {
    throw new HttpError(400, 'validation_error', 'Invalid status filter');
  }

  let sql = `SELECT * FROM policies WHERE org_id = ?`;
  const binds: unknown[] = [organization.id];
  if (zoneId) {
    sql += ' AND zone_id = ?';
    binds.push(zoneId);
  }
  if (status) {
    sql += ' AND status = ?';
    binds.push(status);
  }
  sql += ' ORDER BY priority ASC, name ASC, version DESC';

  const { results } = await env.DB.prepare(sql)
    .bind(...binds)
    .all<PolicyDbRow>();

  return Response.json({
    organizationId: organization.id,
    policies: (results ?? []).map(mapPolicy),
  });
}

export async function handleGetPolicy(
  request: Request,
  env: Env,
  policyId: string,
  authOptions?: AuthMiddlewareOptions,
): Promise<Response> {
  const { organization } = await authorize(
    request,
    env,
    'policies:read',
    authOptions,
  );
  const row = await env.DB.prepare(
    'SELECT * FROM policies WHERE id = ? AND org_id = ? LIMIT 1',
  )
    .bind(policyId, organization.id)
    .first<PolicyDbRow>();

  if (!row) {
    throw new HttpError(
      404,
      'policy_not_found',
      'Policy not found in active organization',
    );
  }

  return Response.json({ policy: mapPolicy(row) });
}

export async function handleCreatePolicy(
  request: Request,
  env: Env,
  authOptions?: AuthMiddlewareOptions,
): Promise<Response> {
  const { adminContext, organization } = await authorize(
    request,
    env,
    'policies:manage',
    authOptions,
  );
  const body = await parseJsonBody(request);
  const name = requireNonEmptyString(body, 'name', 100);
  const zoneId = optionalString(body, 'zoneId', 128) ?? null;
  const requiredRoleId = optionalString(body, 'requiredRoleId', 128) ?? null;
  const requiredPermission =
    optionalString(body, 'requiredPermission', 64) ?? 'zone:enter';
  const requireZoneAccessGrant =
    body.requireZoneAccessGrant === undefined
      ? true
      : Boolean(body.requireZoneAccessGrant);

  if (
    body.requireZoneAccessGrant !== undefined &&
    typeof body.requireZoneAccessGrant !== 'boolean'
  ) {
    throw new HttpError(
      400,
      'validation_error',
      'requireZoneAccessGrant must be a boolean',
    );
  }

  const priority =
    body.priority === undefined ? 100 : (body.priority as number);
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
    body.maxRiskScore === undefined ? 59 : (body.maxRiskScore as number);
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

  const requiredPostureChecks = parseRequiredPostureChecks(
    body.requiredPostureChecks,
  );
  const allowedHours = parseAllowedHours(body.allowedHours);

  const effectiveFrom =
    body.effectiveFrom === undefined || body.effectiveFrom === null
      ? null
      : (body.effectiveFrom as number);
  const expiresAt =
    body.expiresAt === undefined || body.expiresAt === null
      ? null
      : (body.expiresAt as number);

  if (
    (effectiveFrom !== null &&
      (typeof effectiveFrom !== 'number' || !Number.isInteger(effectiveFrom))) ||
    (expiresAt !== null &&
      (typeof expiresAt !== 'number' || !Number.isInteger(expiresAt)))
  ) {
    throw new HttpError(
      400,
      'validation_error',
      'effectiveFrom and expiresAt must be integer Unix timestamps',
    );
  }

  await validatePolicyReferencesAndAuthority(env, {
    orgId: organization.id,
    adminRole: organization.role,
    zoneId,
    requiredRoleId,
    requiredPermission,
    requireZoneAccessGrant,
    priority,
  });

  const existingName = await env.DB.prepare(
    'SELECT id FROM policies WHERE org_id = ? AND name = ? LIMIT 1',
  )
    .bind(organization.id, name)
    .first<{ id: string }>();

  if (existingName) {
    throw new HttpError(
      409,
      'policy_exists',
      'A policy with this name already exists; use PATCH to create a new version',
    );
  }

  const id = `pol-${crypto.randomUUID()}`;
  const nowSec = Math.floor((authOptions?.nowMs ?? Date.now()) / 1000);
  const adminId = adminContext.administrator.id;

  await env.DB.prepare(
    `INSERT INTO policies (
       id, org_id, name, version, zone_id, required_role_id, required_permission,
       require_zone_access_grant, required_posture_checks_json, allowed_hours_json,
       max_risk_score, priority, status, effective_from, expires_at, created_by, updated_by, created_at, updated_at
     ) VALUES (?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, ?, ?, ?)`,
  )
    .bind(
      id,
      organization.id,
      name,
      zoneId,
      requiredRoleId,
      requiredPermission,
      requireZoneAccessGrant ? 1 : 0,
      JSON.stringify(requiredPostureChecks),
      allowedHours ? JSON.stringify(allowedHours) : null,
      maxRiskScore,
      priority,
      effectiveFrom,
      expiresAt,
      adminId,
      adminId,
      nowSec,
      nowSec,
    )
    .run();

  const createdRow = await env.DB.prepare(
    'SELECT * FROM policies WHERE id = ? AND org_id = ? LIMIT 1',
  )
    .bind(id, organization.id)
    .first<PolicyDbRow>();

  return Response.json({ policy: mapPolicy(createdRow!) }, { status: 201 });
}

export async function handleUpdatePolicyVersion(
  request: Request,
  env: Env,
  policyId: string,
  authOptions?: AuthMiddlewareOptions,
): Promise<Response> {
  const { adminContext, organization } = await authorize(
    request,
    env,
    'policies:manage',
    authOptions,
  );
  const body = await parseJsonBody(request);

  const existing = await env.DB.prepare(
    'SELECT * FROM policies WHERE id = ? AND org_id = ? LIMIT 1',
  )
    .bind(policyId, organization.id)
    .first<PolicyDbRow>();

  if (!existing) {
    throw new HttpError(
      404,
      'policy_not_found',
      'Policy not found in active organization',
    );
  }

  const maxVerRow = await env.DB.prepare(
    'SELECT MAX(version) AS max_ver FROM policies WHERE org_id = ? AND name = ?',
  )
    .bind(organization.id, existing.name)
    .first<{ max_ver: number }>();
  const nextVersion = (maxVerRow?.max_ver ?? existing.version) + 1;

  const zoneId =
    body.zoneId === null
      ? null
      : (optionalString(body, 'zoneId', 128) ?? existing.zone_id);
  const requiredRoleId =
    body.requiredRoleId === null
      ? null
      : (optionalString(body, 'requiredRoleId', 128) ??
        existing.required_role_id);
  const requiredPermission =
    optionalString(body, 'requiredPermission', 64) ??
    existing.required_permission;
  const requireZoneAccessGrant =
    body.requireZoneAccessGrant === undefined
      ? existing.require_zone_access_grant === 1
      : Boolean(body.requireZoneAccessGrant);

  const priority =
    body.priority === undefined ? existing.priority : (body.priority as number);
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
    body.maxRiskScore === undefined
      ? (existing.max_risk_score ?? 59)
      : (body.maxRiskScore as number);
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
      ? (JSON.parse(existing.required_posture_checks_json) as PostureCheckType[])
      : parseRequiredPostureChecks(body.requiredPostureChecks);

  const allowedHours =
    body.allowedHours === undefined
      ? existing.allowed_hours_json
        ? (JSON.parse(existing.allowed_hours_json) as AllowedHoursWindow)
        : null
      : parseAllowedHours(body.allowedHours);

  const effectiveFrom =
    body.effectiveFrom === undefined
      ? existing.effective_from
      : (body.effectiveFrom as number | null);
  const expiresAt =
    body.expiresAt === undefined
      ? existing.expires_at
      : (body.expiresAt as number | null);

  await validatePolicyReferencesAndAuthority(env, {
    orgId: organization.id,
    adminRole: organization.role,
    zoneId,
    requiredRoleId,
    requiredPermission,
    requireZoneAccessGrant,
    priority,
  });

  const newId = `pol-${crypto.randomUUID()}`;
  const nowSec = Math.floor((authOptions?.nowMs ?? Date.now()) / 1000);
  const adminId = adminContext.administrator.id;

  await env.DB.batch([
    env.DB.prepare(
      `UPDATE policies SET status = 'inactive', updated_by = ?, updated_at = ?
       WHERE org_id = ? AND name = ? AND status = 'active'`,
    ).bind(adminId, nowSec, organization.id, existing.name),
    env.DB.prepare(
      `INSERT INTO policies (
         id, org_id, name, version, zone_id, required_role_id, required_permission,
         require_zone_access_grant, required_posture_checks_json, allowed_hours_json,
         max_risk_score, priority, status, effective_from, expires_at, created_by, updated_by, created_at, updated_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, ?, ?, ?)`,
    ).bind(
      newId,
      organization.id,
      existing.name,
      nextVersion,
      zoneId,
      requiredRoleId,
      requiredPermission,
      requireZoneAccessGrant ? 1 : 0,
      JSON.stringify(requiredPostureChecks),
      allowedHours ? JSON.stringify(allowedHours) : null,
      maxRiskScore,
      priority,
      effectiveFrom,
      expiresAt,
      existing.created_by,
      adminId,
      nowSec,
      nowSec,
    ),
  ]);

  const createdRow = await env.DB.prepare(
    'SELECT * FROM policies WHERE id = ? AND org_id = ? LIMIT 1',
  )
    .bind(newId, organization.id)
    .first<PolicyDbRow>();

  return Response.json({ policy: mapPolicy(createdRow!) }, { status: 200 });
}

export async function handleSetPolicyStatus(
  request: Request,
  env: Env,
  policyId: string,
  targetStatus: PolicyStatus,
  authOptions?: AuthMiddlewareOptions,
): Promise<Response> {
  const { adminContext, organization } = await authorize(
    request,
    env,
    'policies:manage',
    authOptions,
  );
  const existing = await env.DB.prepare(
    'SELECT * FROM policies WHERE id = ? AND org_id = ? LIMIT 1',
  )
    .bind(policyId, organization.id)
    .first<PolicyDbRow>();

  if (!existing) {
    throw new HttpError(
      404,
      'policy_not_found',
      'Policy not found in active organization',
    );
  }

  const nowSec = Math.floor((authOptions?.nowMs ?? Date.now()) / 1000);
  if (
    targetStatus === 'active' &&
    existing.expires_at !== null &&
    nowSec >= existing.expires_at
  ) {
    throw new HttpError(
      409,
      'policy_expired',
      'Cannot activate an expired policy',
    );
  }

  await env.DB.prepare(
    `UPDATE policies SET status = ?, updated_by = ?, updated_at = ?
     WHERE id = ? AND org_id = ?`,
  )
    .bind(
      targetStatus,
      adminContext.administrator.id,
      nowSec,
      policyId,
      organization.id,
    )
    .run();

  return handleGetPolicy(request, env, policyId, authOptions);
}
