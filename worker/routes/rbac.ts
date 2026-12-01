import type { PermissionRecord, RoleRecord } from '../../shared/types/rbac';
import {
  assertCanAssignOperationalRole,
  authorize,
} from '../auth/authorize';
import { AuthError } from '../auth/jwt';
import type { AuthMiddlewareOptions } from '../auth/middleware';
import type { Env } from '../env';
import {
  HttpError,
  optionalString,
  parseJsonBody,
  requireNonEmptyString,
} from '../utils/http';

interface PermissionRow {
  id: string;
  resource_action: string;
  scope: 'operational' | 'administrative';
  description: string;
  is_privileged: number;
}

function mapPermission(row: PermissionRow): PermissionRecord {
  return {
    id: row.id,
    resourceAction: row.resource_action,
    scope: row.scope,
    description: row.description,
    isPrivileged: row.is_privileged === 1,
  };
}

async function loadPermissionsByIds(
  db: D1Database,
  permissionIds: string[],
): Promise<PermissionRow[]> {
  if (permissionIds.length === 0) return [];
  const placeholders = permissionIds.map(() => '?').join(', ');
  const { results } = await db
    .prepare(
      `SELECT id, resource_action, scope, description, is_privileged
       FROM permissions
       WHERE id IN (${placeholders})`,
    )
    .bind(...permissionIds)
    .all<PermissionRow>();
  return results ?? [];
}

function validateOperationalPermissionGrant(
  adminRole: string,
  rolePriority: number,
  requestedPerms: PermissionRow[],
  requestedIds: string[],
): void {
  if (requestedPerms.length !== requestedIds.length) {
    throw new HttpError(
      400,
      'unknown_permission',
      'One or more requested permissions do not exist',
    );
  }

  // Operational roles may NEVER receive administrative permissions
  if (requestedPerms.some((p) => p.scope !== 'operational')) {
    throw new AuthError(
      403,
      'privilege_escalation_denied',
      'Operational roles cannot be granted administrative permissions',
    );
  }

  const hasPrivileged = requestedPerms.some((p) => p.is_privileged === 1);
  assertCanAssignOperationalRole(
    adminRole as Parameters<typeof assertCanAssignOperationalRole>[0],
    rolePriority,
    hasPrivileged,
  );
}

export async function handleListRoles(
  request: Request,
  env: Env,
  authOptions?: AuthMiddlewareOptions,
): Promise<Response> {
  const { organization, permissions: adminPermissions } = await authorize(
    request,
    env,
    'roles:read',
    authOptions,
  );

  const rolesRes = await env.DB.prepare(
    `SELECT id, org_id, name, description, priority, is_system
     FROM roles
     WHERE org_id = ?
     ORDER BY priority ASC, name ASC`,
  )
    .bind(organization.id)
    .all<{
      id: string;
      org_id: string;
      name: string;
      description: string;
      priority: number;
      is_system: number;
    }>();

  const permsRes = await env.DB.prepare(
    `SELECT rp.role_id, p.id, p.resource_action, p.scope, p.description, p.is_privileged
     FROM role_permissions rp
     INNER JOIN permissions p ON p.id = rp.permission_id
     WHERE rp.org_id = ?
     ORDER BY p.resource_action ASC`,
  )
    .bind(organization.id)
    .all<PermissionRow & { role_id: string }>();

  const permsByRole = new Map<string, PermissionRecord[]>();
  for (const row of permsRes.results ?? []) {
    const list = permsByRole.get(row.role_id) ?? [];
    list.push(mapPermission(row));
    permsByRole.set(row.role_id, list);
  }

  const roles: RoleRecord[] = (rolesRes.results ?? []).map((r) => ({
    id: r.id,
    orgId: r.org_id,
    name: r.name,
    description: r.description,
    priority: r.priority,
    isSystem: r.is_system === 1,
    permissions: permsByRole.get(r.id) ?? [],
  }));

  return Response.json({
    organizationId: organization.id,
    adminContext: {
      role: organization.role,
      permissions: adminPermissions,
    },
    roles,
  });
}

export async function handleCreateRole(
  request: Request,
  env: Env,
  authOptions?: AuthMiddlewareOptions,
): Promise<Response> {
  const { organization } = await authorize(
    request,
    env,
    'roles:manage',
    authOptions,
  );
  const body = await parseJsonBody(request);
  const name = requireNonEmptyString(body, 'name', 64).toUpperCase();
  if (!/^[A-Z][A-Z0-9_]{1,63}$/.test(name)) {
    throw new HttpError(
      400,
      'validation_error',
      'Role name must match ^[A-Z][A-Z0-9_]{1,63}$',
    );
  }
  const description =
    optionalString(body, 'description', 200) ?? `${name} operational role`;

  let priority = 100;
  if (body.priority !== undefined) {
    if (
      typeof body.priority !== 'number' ||
      !Number.isInteger(body.priority) ||
      body.priority < 1 ||
      body.priority > 1000
    ) {
      throw new HttpError(
        400,
        'validation_error',
        'Role priority must be an integer between 1 and 1000',
      );
    }
    priority = body.priority;
  }

  let permissionIds: string[] = [];
  if (body.permissionIds !== undefined) {
    if (
      !Array.isArray(body.permissionIds) ||
      body.permissionIds.some((id) => typeof id !== 'string' || !id.trim())
    ) {
      throw new HttpError(
        400,
        'validation_error',
        'permissionIds must be an array of non-empty strings',
      );
    }
    permissionIds = [...new Set(body.permissionIds.map((id) => id.trim()))];
  }

  const perms = await loadPermissionsByIds(env.DB, permissionIds);
  validateOperationalPermissionGrant(
    organization.role,
    priority,
    perms,
    permissionIds,
  );

  const duplicate = await env.DB.prepare(
    'SELECT id FROM roles WHERE org_id = ? AND name = ? LIMIT 1',
  )
    .bind(organization.id, name)
    .first<{ id: string }>();

  if (duplicate) {
    throw new HttpError(
      409,
      'role_exists',
      'An operational role with this name already exists in the organization',
    );
  }

  const id = `role-${crypto.randomUUID()}`;
  const nowSec = Math.floor(Date.now() / 1000);

  const statements: D1PreparedStatement[] = [
    env.DB.prepare(
      `INSERT INTO roles (id, org_id, name, description, priority, is_system, created_at)
       VALUES (?, ?, ?, ?, ?, 0, ?)`,
    ).bind(id, organization.id, name, description, priority, nowSec),
  ];

  for (const permId of permissionIds) {
    statements.push(
      env.DB.prepare(
        `INSERT INTO role_permissions (org_id, role_id, permission_id, assigned_at)
         VALUES (?, ?, ?, ?)`,
      ).bind(organization.id, id, permId, nowSec),
    );
  }

  await env.DB.batch(statements);

  const role: RoleRecord = {
    id,
    orgId: organization.id,
    name,
    description,
    priority,
    isSystem: false,
    permissions: perms.map(mapPermission),
  };

  return Response.json({ role }, { status: 201 });
}

export async function handleAssignRolePermissions(
  request: Request,
  env: Env,
  roleId: string,
  authOptions?: AuthMiddlewareOptions,
): Promise<Response> {
  const { organization } = await authorize(
    request,
    env,
    'roles:manage',
    authOptions,
  );
  const body = await parseJsonBody(request);
  if (
    !Array.isArray(body.permissionIds) ||
    body.permissionIds.length === 0 ||
    body.permissionIds.some((id) => typeof id !== 'string' || !id.trim())
  ) {
    throw new HttpError(
      400,
      'validation_error',
      'permissionIds must be a non-empty array of permission IDs',
    );
  }
  const permissionIds = [...new Set(body.permissionIds.map((id) => id.trim()))];

  const role = await env.DB.prepare(
    `SELECT id, org_id, name, description, priority, is_system
     FROM roles WHERE id = ? AND org_id = ? LIMIT 1`,
  )
    .bind(roleId, organization.id)
    .first<{
      id: string;
      org_id: string;
      name: string;
      description: string;
      priority: number;
      is_system: number;
    }>();

  if (!role) {
    throw new HttpError(
      404,
      'role_not_found',
      'Operational role not found in active organization',
    );
  }

  const perms = await loadPermissionsByIds(env.DB, permissionIds);
  validateOperationalPermissionGrant(
    organization.role,
    role.priority,
    perms,
    permissionIds,
  );

  const nowSec = Math.floor(Date.now() / 1000);
  const statements = permissionIds.map((permId) =>
    env.DB.prepare(
      `INSERT OR IGNORE INTO role_permissions (org_id, role_id, permission_id, assigned_at)
       VALUES (?, ?, ?, ?)`,
    ).bind(organization.id, roleId, permId, nowSec),
  );
  await env.DB.batch(statements);

  return Response.json({
    roleId,
    orgId: organization.id,
    assignedPermissions: perms.map(mapPermission),
  });
}

export async function handleListPermissions(
  request: Request,
  env: Env,
  authOptions?: AuthMiddlewareOptions,
): Promise<Response> {
  await authorize(request, env, 'roles:read', authOptions);

  const { results } = await env.DB.prepare(
    `SELECT id, resource_action, scope, description, is_privileged
     FROM permissions
     ORDER BY scope ASC, resource_action ASC`,
  ).all<PermissionRow>();

  return Response.json({
    permissions: (results ?? []).map(mapPermission),
  });
}
