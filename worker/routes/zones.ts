import type {
  EmployeeStatus,
  EmployeeZoneAccessRecord,
  ZoneAccessLevel,
  ZoneAccessStatus,
  ZoneRecord,
  ZoneStatus,
} from '../../shared/types/rbac';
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

const VALID_ACCESS_LEVELS: ZoneAccessLevel[] = [
  'entry',
  'escort',
  'restricted_override',
];

interface ZoneRow {
  id: string;
  org_id: string;
  name: string;
  facility: string;
  sensitivity_level: number;
  status: ZoneStatus;
  created_at: number;
}

function mapZone(row: ZoneRow): ZoneRecord {
  return {
    id: row.id,
    orgId: row.org_id,
    name: row.name,
    facility: row.facility,
    sensitivityLevel: row.sensitivity_level,
    status: row.status,
    createdAt: row.created_at,
  };
}

export async function handleListZones(
  request: Request,
  env: Env,
  authOptions?: AuthMiddlewareOptions,
): Promise<Response> {
  const { organization } = await authorize(
    request,
    env,
    'zones:read',
    authOptions,
  );

  const { results } = await env.DB.prepare(
    `SELECT id, org_id, name, facility, sensitivity_level, status, created_at
     FROM zones
     WHERE org_id = ?
     ORDER BY sensitivity_level DESC, name ASC`,
  )
    .bind(organization.id)
    .all<ZoneRow>();

  return Response.json({
    organizationId: organization.id,
    zones: (results ?? []).map(mapZone),
  });
}

export async function handleCreateZone(
  request: Request,
  env: Env,
  authOptions?: AuthMiddlewareOptions,
): Promise<Response> {
  const { organization } = await authorize(
    request,
    env,
    'zones:manage',
    authOptions,
  );
  const body = await parseJsonBody(request);
  const name = requireNonEmptyString(body, 'name', 100);
  const facility = requireNonEmptyString(body, 'facility', 100);

  const sensitivityLevel = body.sensitivityLevel;
  if (
    typeof sensitivityLevel !== 'number' ||
    !Number.isInteger(sensitivityLevel) ||
    sensitivityLevel < 1 ||
    sensitivityLevel > 5
  ) {
    throw new HttpError(
      400,
      'validation_error',
      'sensitivityLevel must be an integer between 1 and 5',
    );
  }

  // Only security_admin or organization_owner can create sensitivity level 5 zones
  if (
    sensitivityLevel === 5 &&
    organization.role !== 'organization_owner' &&
    organization.role !== 'security_admin'
  ) {
    throw new AuthError(
      403,
      'privilege_escalation_denied',
      'Only security_admin or organization_owner may create sensitivity level 5 zones',
    );
  }

  const existing = await env.DB.prepare(
    'SELECT id FROM zones WHERE org_id = ? AND name = ? LIMIT 1',
  )
    .bind(organization.id, name)
    .first<{ id: string }>();

  if (existing) {
    throw new HttpError(
      409,
      'zone_exists',
      'Zone with this name already exists in the organization',
    );
  }

  const id = `zone-${crypto.randomUUID()}`;
  const nowSec = Math.floor(Date.now() / 1000);

  await env.DB.prepare(
    `INSERT INTO zones (id, org_id, name, facility, sensitivity_level, status, created_at)
     VALUES (?, ?, ?, ?, ?, 'normal', ?)`,
  )
    .bind(id, organization.id, name, facility, sensitivityLevel, nowSec)
    .run();

  return Response.json(
    {
      zone: {
        id,
        orgId: organization.id,
        name,
        facility,
        sensitivityLevel,
        status: 'normal',
        createdAt: nowSec,
      } satisfies ZoneRecord,
    },
    { status: 201 },
  );
}

export async function handleListZoneAccess(
  request: Request,
  env: Env,
  zoneId: string,
  authOptions?: AuthMiddlewareOptions,
): Promise<Response> {
  const { organization } = await authorize(
    request,
    env,
    'zones:read',
    authOptions,
  );

  const zone = await env.DB.prepare(
    'SELECT id FROM zones WHERE id = ? AND org_id = ? LIMIT 1',
  )
    .bind(zoneId, organization.id)
    .first<{ id: string }>();

  if (!zone) {
    throw new HttpError(
      404,
      'zone_not_found',
      'Zone not found in active organization',
    );
  }

  const { results } = await env.DB.prepare(
    `SELECT
       eza.org_id, eza.employee_id, eza.zone_id, eza.access_level, eza.status,
       eza.granted_by, eza.expires_at, eza.created_at, eza.updated_at
     FROM employee_zone_access eza
     WHERE eza.org_id = ? AND eza.zone_id = ?
     ORDER BY eza.created_at DESC`,
  )
    .bind(organization.id, zoneId)
    .all<{
      org_id: string;
      employee_id: string;
      zone_id: string;
      access_level: ZoneAccessLevel;
      status: ZoneAccessStatus;
      granted_by: string;
      expires_at: number | null;
      created_at: number;
      updated_at: number;
    }>();

  const assignments: EmployeeZoneAccessRecord[] = (results ?? []).map((r) => ({
    orgId: r.org_id,
    employeeId: r.employee_id,
    zoneId: r.zone_id,
    accessLevel: r.access_level,
    status: r.status,
    grantedBy: r.granted_by,
    expiresAt: r.expires_at,
    createdAt: r.created_at,
    updatedAt: r.updated_at,
  }));

  return Response.json({ zoneId, assignments });
}

export async function handleGrantZoneAccess(
  request: Request,
  env: Env,
  zoneId: string,
  authOptions?: AuthMiddlewareOptions,
): Promise<Response> {
  const { adminContext, organization } = await authorize(
    request,
    env,
    'zones:manage',
    authOptions,
  );
  const body = await parseJsonBody(request);
  const employeeId = requireNonEmptyString(body, 'employeeId', 128);
  const accessLevel = (optionalString(body, 'accessLevel', 32) ??
    'entry') as ZoneAccessLevel;

  if (!VALID_ACCESS_LEVELS.includes(accessLevel)) {
    throw new HttpError(400, 'validation_error', 'Invalid accessLevel');
  }

  if (
    accessLevel === 'restricted_override' &&
    organization.role !== 'organization_owner' &&
    organization.role !== 'security_admin'
  ) {
    throw new AuthError(
      403,
      'privilege_escalation_denied',
      'Only security_admin or organization_owner may grant restricted_override zone access',
    );
  }

  let expiresAt: number | null = null;
  if (body.expiresAt !== undefined && body.expiresAt !== null) {
    if (
      typeof body.expiresAt !== 'number' ||
      !Number.isInteger(body.expiresAt) ||
      body.expiresAt <= Math.floor(Date.now() / 1000)
    ) {
      throw new HttpError(
        400,
        'validation_error',
        'expiresAt must be a future Unix epoch timestamp in seconds',
      );
    }
    expiresAt = body.expiresAt;
  }

  const [zone, employee] = await Promise.all([
    env.DB.prepare(
      'SELECT id, status FROM zones WHERE id = ? AND org_id = ? LIMIT 1',
    )
      .bind(zoneId, organization.id)
      .first<{ id: string; status: ZoneStatus }>(),
    env.DB.prepare(
      'SELECT id, status FROM employees WHERE id = ? AND org_id = ? LIMIT 1',
    )
      .bind(employeeId, organization.id)
      .first<{ id: string; status: EmployeeStatus }>(),
  ]);

  if (!zone) {
    throw new HttpError(
      404,
      'zone_not_found',
      'Zone not found in active organization',
    );
  }
  if (zone.status === 'inactive') {
    throw new HttpError(
      409,
      'zone_inactive',
      'Cannot grant access to an inactive zone',
    );
  }
  if (!employee) {
    throw new HttpError(
      404,
      'employee_not_found',
      'Employee not found in active organization',
    );
  }
  if (employee.status !== 'active') {
    throw new AuthError(
      403,
      'employee_inactive',
      'Cannot grant zone access to a suspended or offboarded employee',
    );
  }

  const nowSec = Math.floor(Date.now() / 1000);
  await env.DB.prepare(
    `INSERT INTO employee_zone_access (
       org_id, employee_id, zone_id, access_level, status, granted_by, expires_at, created_at, updated_at
     ) VALUES (?, ?, ?, ?, 'active', ?, ?, ?, ?)
     ON CONFLICT (org_id, employee_id, zone_id)
     DO UPDATE SET
       access_level = excluded.access_level,
       status = 'active',
       granted_by = excluded.granted_by,
       expires_at = excluded.expires_at,
       updated_at = excluded.updated_at`,
  )
    .bind(
      organization.id,
      employeeId,
      zoneId,
      accessLevel,
      adminContext.administrator.id,
      expiresAt,
      nowSec,
      nowSec,
    )
    .run();

  const assignment: EmployeeZoneAccessRecord = {
    orgId: organization.id,
    employeeId,
    zoneId,
    accessLevel,
    status: 'active',
    grantedBy: adminContext.administrator.id,
    expiresAt,
    createdAt: nowSec,
    updatedAt: nowSec,
  };

  return Response.json({ assignment }, { status: 201 });
}

export async function handleRevokeZoneAccess(
  request: Request,
  env: Env,
  zoneId: string,
  employeeIdParam: string | undefined,
  authOptions?: AuthMiddlewareOptions,
): Promise<Response> {
  const { organization } = await authorize(
    request,
    env,
    'zones:manage',
    authOptions,
  );

  let employeeId = employeeIdParam;
  if (!employeeId) {
    const body = await parseJsonBody(request);
    employeeId = requireNonEmptyString(body, 'employeeId', 128);
  }

  const nowSec = Math.floor(Date.now() / 1000);
  const res = await env.DB.prepare(
    `UPDATE employee_zone_access
     SET status = 'revoked', updated_at = ?
     WHERE org_id = ? AND zone_id = ? AND employee_id = ? AND status = 'active'`,
  )
    .bind(nowSec, organization.id, zoneId, employeeId)
    .run();

  if ((res.meta?.changes ?? 0) === 0) {
    throw new HttpError(
      404,
      'zone_access_not_found',
      'Active employee-zone access grant not found in organization',
    );
  }

  return Response.json({
    revoked: true,
    orgId: organization.id,
    zoneId,
    employeeId,
  });
}
