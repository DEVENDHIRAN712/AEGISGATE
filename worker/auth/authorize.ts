import type {
  AuthorizedOrganization,
  MembershipRole,
} from '../../shared/types/auth';
import type { AdminPermission } from '../../shared/types/rbac';
import type { Env } from '../env';
import {
  requireActiveOrganization,
  type ResolvedAdminContext,
} from './identity';
import { AuthError } from './jwt';
import {
  authenticateRequest,
  type AuthMiddlewareOptions,
} from './middleware';

const ADMIN_ROLE_PERMISSIONS: Record<MembershipRole, AdminPermission[]> = {
  organization_owner: [
    'employees:read',
    'employees:manage',
    'roles:read',
    'roles:manage',
    'zones:read',
    'zones:manage',
    'devices:read',
    'devices:manage',
    'posture:read',
    'posture:manage',
    'policies:read',
    'policies:manage',
    'access:evaluate',
    'decisions:diagnostics',
    'locks:read',
    'locks:manage',
    'locks:lockdown',
    'locks:telemetry',
    'risk:read',
  ],
  security_admin: [
    'employees:read',
    'employees:manage',
    'roles:read',
    'roles:manage',
    'zones:read',
    'zones:manage',
    'devices:read',
    'devices:manage',
    'posture:read',
    'posture:manage',
    'policies:read',
    'policies:manage',
    'access:evaluate',
    'decisions:diagnostics',
    'locks:read',
    'locks:manage',
    'locks:lockdown',
    'locks:telemetry',
    'risk:read',
  ],
  security_operator: [
    'employees:read',
    'roles:read',
    'zones:read',
    'zones:manage',
    'devices:read',
    'posture:read',
    'posture:manage',
    'policies:read',
    'access:evaluate',
    'locks:read',
    'locks:telemetry',
    'risk:read',
  ],
  auditor: [
    'employees:read',
    'roles:read',
    'zones:read',
    'devices:read',
    'posture:read',
    'policies:read',
    'locks:read',
    'locks:telemetry',
    'risk:read',
  ],
  read_only: [
    'employees:read',
    'roles:read',
    'zones:read',
    'devices:read',
    'posture:read',
    'policies:read',
    'locks:read',
    'risk:read',
  ],
};

export interface AuthorizedAdminSession {
  adminContext: ResolvedAdminContext;
  organization: AuthorizedOrganization;
  permissions: readonly AdminPermission[];
}

export function getAdminPermissions(
  role: MembershipRole,
): readonly AdminPermission[] {
  return ADMIN_ROLE_PERMISSIONS[role] ?? [];
}

export async function authorize(
  request: Request,
  env: Env,
  requiredPermission: AdminPermission,
  options?: AuthMiddlewareOptions,
): Promise<AuthorizedAdminSession> {
  const adminContext = await authenticateRequest(request, env, options);
  const organization = requireActiveOrganization(adminContext);
  const permissions = getAdminPermissions(organization.role);

  if (!permissions.includes(requiredPermission)) {
    throw new AuthError(
      403,
      'insufficient_permissions',
      `Role '${organization.role}' lacks permission '${requiredPermission}'`,
    );
  }

  return {
    adminContext,
    organization,
    permissions,
  };
}

export function assertCanAssignOperationalRole(
  adminRole: MembershipRole,
  targetRolePriority: number,
  targetRoleHasPrivilegedPerms: boolean,
): void {
  if (adminRole === 'organization_owner') {
    return;
  }
  if (
    adminRole === 'security_admin' &&
    targetRolePriority >= 20 &&
    !targetRoleHasPrivilegedPerms
  ) {
    return;
  }
  throw new AuthError(
    403,
    'privilege_escalation_denied',
    'Insufficient administrative authority to assign or modify a privileged operational role',
  );
}
