import type {
  EmployeeDetailResponse,
  EmployeeRecord,
  EmployeeStatus,
  EmployeeZoneAccessRecord,
  ZoneAccessLevel,
  ZoneAccessStatus,
} from '../../shared/types/rbac';
import {
  assertCanAssignOperationalRole,
  authorize,
} from '../auth/authorize';
import { verifyCloudflareAccessJwt } from '../auth/cfAccess';
import { AuthError } from '../auth/jwt';
import type { AuthMiddlewareOptions } from '../auth/middleware';
import type { Env } from '../env';
import {
  HttpError,
  optionalString,
  parseJsonBody,
  readBoundedBodyText,
  requireNonEmptyString,
} from '../utils/http';

const VALID_EMPLOYEE_STATUSES: EmployeeStatus[] = [
  'active',
  'suspended',
  'offboarded',
];

interface EmployeeRow {
  id: string;
  org_id: string;
  email: string;
  full_name: string;
  department: string;
  status: EmployeeStatus;
  created_at: number;
  updated_at: number | null;
}

function mapEmployee(row: EmployeeRow): EmployeeRecord {
  return {
    id: row.id,
    orgId: row.org_id,
    email: row.email,
    fullName: row.full_name,
    department: row.department,
    status: row.status,
    createdAt: row.created_at,
    updatedAt: row.updated_at ?? row.created_at,
  };
}

export async function handleListEmployees(
  request: Request,
  env: Env,
  authOptions?: AuthMiddlewareOptions,
): Promise<Response> {
  const { organization } = await authorize(
    request,
    env,
    'employees:read',
    authOptions,
  );
  const url = new URL(request.url);
  const statusFilter = url.searchParams.get('status')?.trim();
  const deptFilter = url.searchParams.get('department')?.trim();

  if (
    statusFilter &&
    !VALID_EMPLOYEE_STATUSES.includes(statusFilter as EmployeeStatus)
  ) {
    throw new HttpError(400, 'validation_error', 'Invalid status filter');
  }

  let sql = `SELECT id, org_id, email, full_name, department, status, created_at, updated_at
             FROM employees
             WHERE org_id = ?`;
  const binds: unknown[] = [organization.id];

  if (statusFilter) {
    sql += ' AND status = ?';
    binds.push(statusFilter);
  }
  if (deptFilter) {
    sql += ' AND department = ?';
    binds.push(deptFilter);
  }
  sql += ' ORDER BY full_name ASC';

  const { results } = await env.DB.prepare(sql)
    .bind(...binds)
    .all<EmployeeRow>();

  return Response.json({
    organizationId: organization.id,
    employees: (results ?? []).map(mapEmployee),
  });
}

export async function handleCreateEmployee(
  request: Request,
  env: Env,
  authOptions?: AuthMiddlewareOptions,
): Promise<Response> {
  const { organization } = await authorize(
    request,
    env,
    'employees:manage',
    authOptions,
  );
  const body = await parseJsonBody(request);
  const email = requireNonEmptyString(body, 'email', 160).toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    throw new HttpError(400, 'validation_error', 'Invalid email address');
  }
  const fullName = requireNonEmptyString(body, 'fullName', 120);
  const department = requireNonEmptyString(body, 'department', 80);
  const statusRaw = optionalString(body, 'status', 32) ?? 'active';
  if (!VALID_EMPLOYEE_STATUSES.includes(statusRaw as EmployeeStatus)) {
    throw new HttpError(400, 'validation_error', 'Invalid employee status');
  }

  const existing = await env.DB.prepare(
    'SELECT id FROM employees WHERE org_id = ? AND lower(email) = ? LIMIT 1',
  )
    .bind(organization.id, email)
    .first<{ id: string }>();

  if (existing) {
    throw new HttpError(
      409,
      'employee_exists',
      'Employee with this email already exists in the organization',
    );
  }

  const id = `emp-${crypto.randomUUID()}`;
  const nowSec = Math.floor(Date.now() / 1000);

  await env.DB.prepare(
    `INSERT INTO employees (id, org_id, email, full_name, department, status, cf_user_uid, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, NULL, ?, ?)`,
  )
    .bind(id, organization.id, email, fullName, department, statusRaw, nowSec, nowSec)
    .run();

  const employee: EmployeeRecord = {
    id,
    orgId: organization.id,
    email,
    fullName,
    department,
    status: statusRaw as EmployeeStatus,
    createdAt: nowSec,
    updatedAt: nowSec,
  };

  return Response.json({ employee }, { status: 201 });
}

export async function handleGetEmployee(
  request: Request,
  env: Env,
  employeeId: string,
  authOptions?: AuthMiddlewareOptions,
): Promise<Response> {
  const { organization } = await authorize(
    request,
    env,
    'employees:read',
    authOptions,
  );

  const row = await env.DB.prepare(
    `SELECT id, org_id, email, full_name, department, status, created_at, updated_at
     FROM employees
     WHERE id = ? AND org_id = ?
     LIMIT 1`,
  )
    .bind(employeeId, organization.id)
    .first<EmployeeRow>();

  if (!row) {
    throw new HttpError(
      404,
      'employee_not_found',
      'Employee not found in active organization',
    );
  }

  const nowSec = Math.floor(Date.now() / 1000);

  const rolesRes = await env.DB.prepare(
    `SELECT r.id AS role_id, r.name AS role_name, r.priority AS priority, er.expires_at AS expires_at
     FROM employee_roles er
     INNER JOIN roles r ON r.org_id = er.org_id AND r.id = er.role_id
     WHERE er.org_id = ? AND er.employee_id = ?
     ORDER BY r.priority ASC`,
  )
    .bind(organization.id, employeeId)
    .all<{
      role_id: string;
      role_name: string;
      priority: number;
      expires_at: number | null;
    }>();

  let effectivePermissions: string[] = [];
  if (row.status === 'active') {
    const permsRes = await env.DB.prepare(
      `SELECT DISTINCT p.resource_action
       FROM employee_roles er
       INNER JOIN role_permissions rp ON rp.org_id = er.org_id AND rp.role_id = er.role_id
       INNER JOIN permissions p ON p.id = rp.permission_id
       WHERE er.org_id = ?
         AND er.employee_id = ?
         AND (er.expires_at IS NULL OR er.expires_at > ?)
         AND p.scope = 'operational'
       ORDER BY p.resource_action ASC`,
    )
      .bind(organization.id, employeeId, nowSec)
      .all<{ resource_action: string }>();

    effectivePermissions = (permsRes.results ?? []).map(
      (p) => p.resource_action,
    );
  }

  const zonesRes = await env.DB.prepare(
    `SELECT
       eza.org_id, eza.employee_id, eza.zone_id, z.name AS zone_name,
       eza.access_level, eza.status, eza.granted_by, eza.expires_at,
       eza.created_at, eza.updated_at
     FROM employee_zone_access eza
     INNER JOIN zones z ON z.org_id = eza.org_id AND z.id = eza.zone_id
     WHERE eza.org_id = ? AND eza.employee_id = ?
     ORDER BY z.name ASC`,
  )
    .bind(organization.id, employeeId)
    .all<{
      org_id: string;
      employee_id: string;
      zone_id: string;
      zone_name: string;
      access_level: ZoneAccessLevel;
      status: ZoneAccessStatus;
      granted_by: string;
      expires_at: number | null;
      created_at: number;
      updated_at: number;
    }>();

  const zoneAccess: EmployeeZoneAccessRecord[] = (zonesRes.results ?? []).map(
    (z) => ({
      orgId: z.org_id,
      employeeId: z.employee_id,
      zoneId: z.zone_id,
      zoneName: z.zone_name,
      accessLevel: z.access_level,
      status: z.status,
      grantedBy: z.granted_by,
      expiresAt: z.expires_at,
      createdAt: z.created_at,
      updatedAt: z.updated_at,
    }),
  );

  const extRes = await env.DB.prepare(
    `SELECT id, external_issuer, external_subject, created_at
     FROM employee_external_identities
     WHERE org_id = ? AND employee_id = ?
     ORDER BY created_at DESC`,
  )
    .bind(organization.id, employeeId)
    .all<{
      id: string;
      external_issuer: string;
      external_subject: string;
      created_at: number;
    }>();

  const detail: EmployeeDetailResponse = {
    employee: mapEmployee(row),
    roles: (rolesRes.results ?? []).map((r) => ({
      roleId: r.role_id,
      roleName: r.role_name,
      priority: r.priority,
      expiresAt: r.expires_at,
    })),
    effectiveOperationalPermissions: effectivePermissions,
    zoneAccess,
    externalIdentities: (extRes.results ?? []).map((ext) => ({
      id: ext.id,
      externalIssuer: ext.external_issuer,
      externalSubject: ext.external_subject,
      createdAt: ext.created_at,
    })),
  };

  return Response.json(detail, { status: 200 });
}

export async function handleUpdateEmployee(
  request: Request,
  env: Env,
  employeeId: string,
  authOptions?: AuthMiddlewareOptions,
): Promise<Response> {
  const { organization } = await authorize(
    request,
    env,
    'employees:manage',
    authOptions,
  );
  const body = await parseJsonBody(request);
  const fullName = optionalString(body, 'fullName', 120);
  const department = optionalString(body, 'department', 80);
  const status = optionalString(body, 'status', 32);

  if (!fullName && !department && !status) {
    throw new HttpError(
      400,
      'validation_error',
      'Provide at least one field to update (fullName, department, status)',
    );
  }
  if (status && !VALID_EMPLOYEE_STATUSES.includes(status as EmployeeStatus)) {
    throw new HttpError(400, 'validation_error', 'Invalid employee status');
  }

  const existing = await env.DB.prepare(
    `SELECT id, org_id, email, full_name, department, status, created_at, updated_at
     FROM employees WHERE id = ? AND org_id = ? LIMIT 1`,
  )
    .bind(employeeId, organization.id)
    .first<EmployeeRow>();

  if (!existing) {
    throw new HttpError(
      404,
      'employee_not_found',
      'Employee not found in active organization',
    );
  }

  const nowSec = Math.floor(Date.now() / 1000);
  const nextName = fullName ?? existing.full_name;
  const nextDept = department ?? existing.department;
  const nextStatus = (status as EmployeeStatus | undefined) ?? existing.status;

  await env.DB.prepare(
    `UPDATE employees
     SET full_name = ?, department = ?, status = ?, updated_at = ?
     WHERE id = ? AND org_id = ?`,
  )
    .bind(nextName, nextDept, nextStatus, nowSec, employeeId, organization.id)
    .run();

  return Response.json({
    employee: {
      id: existing.id,
      orgId: existing.org_id,
      email: existing.email,
      fullName: nextName,
      department: nextDept,
      status: nextStatus,
      createdAt: existing.created_at,
      updatedAt: nowSec,
    },
  });
}

export async function handleDeactivateEmployee(
  request: Request,
  env: Env,
  employeeId: string,
  authOptions?: AuthMiddlewareOptions,
): Promise<Response> {
  const { organization } = await authorize(
    request,
    env,
    'employees:manage',
    authOptions,
  );

  const existing = await env.DB.prepare(
    `SELECT id, org_id, email, full_name, department, status, created_at, updated_at
     FROM employees WHERE id = ? AND org_id = ? LIMIT 1`,
  )
    .bind(employeeId, organization.id)
    .first<EmployeeRow>();

  if (!existing) {
    throw new HttpError(
      404,
      'employee_not_found',
      'Employee not found in active organization',
    );
  }

  const nowSec = Math.floor(Date.now() / 1000);
  await env.DB.batch([
    env.DB.prepare(
      `UPDATE employees SET status = 'offboarded', updated_at = ?
       WHERE id = ? AND org_id = ?`,
    ).bind(nowSec, employeeId, organization.id),
    env.DB.prepare(
      `UPDATE employee_zone_access SET status = 'revoked', updated_at = ?
       WHERE org_id = ? AND employee_id = ? AND status = 'active'`,
    ).bind(nowSec, organization.id, employeeId),
  ]);

  return Response.json({
    employee: {
      ...mapEmployee(existing),
      status: 'offboarded',
      updatedAt: nowSec,
    },
    revokedActiveZoneAccess: true,
  });
}

export async function handleAssignEmployeeRole(
  request: Request,
  env: Env,
  employeeId: string,
  authOptions?: AuthMiddlewareOptions,
): Promise<Response> {
  const { adminContext, organization } = await authorize(
    request,
    env,
    'roles:manage',
    authOptions,
  );
  const body = await parseJsonBody(request);
  const roleId = requireNonEmptyString(body, 'roleId', 128);
  const expiresAtRaw = body.expiresAt;
  let expiresAt: number | null = null;
  if (expiresAtRaw !== undefined && expiresAtRaw !== null) {
    if (
      typeof expiresAtRaw !== 'number' ||
      !Number.isInteger(expiresAtRaw) ||
      expiresAtRaw <= Math.floor(Date.now() / 1000)
    ) {
      throw new HttpError(
        400,
        'validation_error',
        'expiresAt must be a future Unix epoch timestamp in seconds',
      );
    }
    expiresAt = expiresAtRaw;
  }

  const employee = await env.DB.prepare(
    'SELECT id, status FROM employees WHERE id = ? AND org_id = ? LIMIT 1',
  )
    .bind(employeeId, organization.id)
    .first<{ id: string; status: EmployeeStatus }>();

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
      'Cannot assign roles to a suspended or offboarded employee',
    );
  }

  const role = await env.DB.prepare(
    `SELECT r.id, r.name, r.priority,
       EXISTS (
         SELECT 1 FROM role_permissions rp
         INNER JOIN permissions p ON p.id = rp.permission_id
         WHERE rp.org_id = r.org_id AND rp.role_id = r.id AND p.is_privileged = 1
       ) AS has_privileged
     FROM roles r
     WHERE r.id = ? AND r.org_id = ?
     LIMIT 1`,
  )
    .bind(roleId, organization.id)
    .first<{
      id: string;
      name: string;
      priority: number;
      has_privileged: number;
    }>();

  if (!role) {
    throw new HttpError(
      404,
      'role_not_found',
      'Operational role not found in active organization',
    );
  }

  assertCanAssignOperationalRole(
    organization.role,
    role.priority,
    role.has_privileged === 1,
  );

  const nowSec = Math.floor(Date.now() / 1000);
  await env.DB.prepare(
    `INSERT INTO employee_roles (org_id, employee_id, role_id, assigned_by, expires_at, created_at)
     VALUES (?, ?, ?, ?, ?, ?)
     ON CONFLICT (org_id, employee_id, role_id)
     DO UPDATE SET assigned_by = excluded.assigned_by, expires_at = excluded.expires_at`,
  )
    .bind(
      organization.id,
      employeeId,
      roleId,
      adminContext.administrator.id,
      expiresAt,
      nowSec,
    )
    .run();

  return Response.json(
    {
      assignment: {
        orgId: organization.id,
        employeeId,
        roleId,
        roleName: role.name,
        assignedBy: adminContext.administrator.id,
        expiresAt,
      },
    },
    { status: 201 },
  );
}

export async function handleRevokeEmployeeRole(
  request: Request,
  env: Env,
  employeeId: string,
  roleId: string,
  authOptions?: AuthMiddlewareOptions,
): Promise<Response> {
  const { organization } = await authorize(
    request,
    env,
    'roles:manage',
    authOptions,
  );

  const res = await env.DB.prepare(
    'DELETE FROM employee_roles WHERE org_id = ? AND employee_id = ? AND role_id = ?',
  )
    .bind(organization.id, employeeId, roleId)
    .run();

  if ((res.meta?.changes ?? 0) === 0) {
    throw new HttpError(
      404,
      'assignment_not_found',
      'Role assignment not found in active organization',
    );
  }

  return Response.json({ revoked: true, employeeId, roleId });
}

export async function handleBindEmployeeIdentity(
  request: Request,
  env: Env,
  employeeId: string,
  authOptions?: AuthMiddlewareOptions,
): Promise<Response> {
  const { organization } = await authorize(
    request,
    env,
    'employees:manage',
    authOptions,
  );
  if (organization.role !== 'organization_owner') {
    throw new AuthError(
      403,
      'privilege_escalation_denied',
      'Only organization_owner may bind Cloudflare Access identities to employees',
    );
  }

  const cfAssertion = request.headers.get('Cf-Access-Jwt-Assertion')?.trim();
  if (!cfAssertion) {
    throw new AuthError(
      401,
      'missing_token',
      'Server-injected Cf-Access-Jwt-Assertion header is required',
    );
  }

  const claims = await verifyCloudflareAccessJwt(cfAssertion, {
    teamDomain: env.CF_ACCESS_TEAM_DOMAIN,
    audience: env.CF_ACCESS_AUD,
    fetcher: authOptions?.fetcher,
    nowMs: authOptions?.nowMs,
  });

  let body: Record<string, unknown> = {};
  const rawBody = await readBoundedBodyText(request);
  if (rawBody.trim().length > 0) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(rawBody);
    } catch {
      throw new HttpError(400, 'invalid_json', 'Request body must be valid JSON');
    }
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
      throw new HttpError(
        400,
        'validation_error',
        'Request body must be a JSON object',
      );
    }
    body = parsed as Record<string, unknown>;
  }

  if (
    body.externalIssuer !== undefined ||
    body.externalSubject !== undefined ||
    body.issuer !== undefined ||
    body.subject !== undefined
  ) {
    throw new HttpError(
      400,
      'validation_error',
      'Client-supplied issuer or subject values are not permitted; identity claims are derived strictly from verified Cloudflare Access JWTs',
    );
  }

  let confirmEmailMismatch = false;
  if (body.confirmEmailMismatch !== undefined) {
    if (typeof body.confirmEmailMismatch !== 'boolean') {
      throw new HttpError(
        400,
        'validation_error',
        'confirmEmailMismatch must be a boolean',
      );
    }
    confirmEmailMismatch = body.confirmEmailMismatch;
  }

  const emp = await env.DB.prepare(
    'SELECT id, email, status FROM employees WHERE id = ? AND org_id = ? LIMIT 1',
  )
    .bind(employeeId, organization.id)
    .first<{ id: string; email: string; status: EmployeeStatus }>();

  if (!emp) {
    throw new HttpError(
      404,
      'employee_not_found',
      'Employee not found in active organization',
    );
  }
  if (emp.status !== 'active') {
    throw new AuthError(
      403,
      'employee_inactive',
      'Cannot bind Cloudflare Access identity to an inactive employee',
    );
  }

  const cloudflareEmail = claims.email;
  const employeeEmail = emp.email.trim().toLowerCase();
  const emailMatched = cloudflareEmail === employeeEmail;

  if (!emailMatched && !confirmEmailMismatch) {
    return Response.json(
      {
        error:
          'Verified Cloudflare Access email differs from employee directory email; explicit owner confirmation is required',
        code: 'email_mismatch_confirmation_required',
        cloudflareEmail,
        employeeEmail,
      },
      { status: 409 },
    );
  }

  const externalIssuer = claims.iss;
  const externalSubject = claims.sub;

  const conflicting = await env.DB.prepare(
    `SELECT employee_id FROM employee_external_identities
     WHERE org_id = ? AND external_issuer = ? AND external_subject = ? AND employee_id != ?
     LIMIT 1`,
  )
    .bind(organization.id, externalIssuer, externalSubject, employeeId)
    .first<{ employee_id: string }>();

  if (conflicting) {
    throw new HttpError(
      409,
      'external_identity_conflict',
      'Verified Cloudflare Access identity is already bound to another employee in the organization',
    );
  }

  const nowSec = Math.floor((authOptions?.nowMs ?? Date.now()) / 1000);
  const id = `empext-${crypto.randomUUID()}`;
  await env.DB.prepare(
    `INSERT INTO employee_external_identities (id, org_id, employee_id, external_issuer, external_subject, created_at)
     VALUES (?, ?, ?, ?, ?, ?)
     ON CONFLICT (org_id, employee_id, external_issuer)
     DO UPDATE SET external_subject = excluded.external_subject`,
  )
    .bind(id, organization.id, employeeId, externalIssuer, externalSubject, nowSec)
    .run();

  return Response.json(
    {
      bound: true,
      orgId: organization.id,
      employeeId,
      externalIssuer,
      externalSubject,
      verifiedEmail: cloudflareEmail,
      employeeEmail,
      emailMatched,
    },
    { status: 200 },
  );
}
