import type {
  AdminStatus,
  AuthMethod,
  AuthorizedOrganization,
  MembershipRole,
  OrganizationStatus,
} from '../../shared/types/auth';
import { AuthError } from './jwt';

export interface ResolvedAdminContext {
  authMethod: AuthMethod;
  externalIdentity: {
    issuer: string;
    subject: string;
  };
  administrator: {
    id: string;
    email: string;
    displayName: string;
    status: AdminStatus;
  };
  organizationSelectionRequired: boolean;
  activeOrganization: AuthorizedOrganization | null;
  organizations: AuthorizedOrganization[];
}

interface AdminIdentityRow {
  id: string;
  email: string;
  display_name: string;
  status: AdminStatus;
}

interface MembershipRow {
  org_id: string;
  org_slug: string;
  org_name: string;
  org_status: OrganizationStatus;
  role: MembershipRole;
  membership_status: 'active' | 'suspended' | 'revoked';
  is_default: number;
}

export async function resolveAdministratorContext(
  db: D1Database,
  identity: {
    issuer: string;
    subject: string;
    email: string;
    authMethod: AuthMethod;
    requestedOrgId?: string;
  },
): Promise<ResolvedAdminContext> {
  const issuer = identity.issuer.trim();
  const subject = identity.subject.trim();
  const verifiedEmail = identity.email.trim().toLowerCase();

  if (!issuer || !subject) {
    throw new AuthError(
      401,
      'invalid_token',
      'Missing issuer or subject identity claim',
    );
  }

  // Primary external identity lookup strictly by (external_issuer, external_subject).
  // Never automatically link administrators using email alone.
  const admin = await db
    .prepare(
      `SELECT a.id, a.email, a.display_name, a.status
       FROM admin_external_identities ext
       INNER JOIN admin_identities a ON a.id = ext.admin_id
       WHERE ext.external_issuer = ? AND ext.external_subject = ?
       LIMIT 1`,
    )
    .bind(issuer, subject)
    .first<AdminIdentityRow>();

  if (!admin) {
    throw new AuthError(
      403,
      'unknown_administrator',
      'External identity is not mapped to a registered administrator',
    );
  }

  if (admin.status !== 'active') {
    throw new AuthError(
      403,
      'disabled_administrator',
      'Administrator identity is disabled or revoked',
    );
  }

  const { results } = await db
    .prepare(
      `SELECT
         o.id AS org_id,
         o.slug AS org_slug,
         o.name AS org_name,
         o.status AS org_status,
         m.role AS role,
         m.status AS membership_status,
         m.is_default AS is_default
       FROM organization_memberships m
       INNER JOIN organizations o ON o.id = m.org_id
       WHERE m.admin_id = ?
       ORDER BY o.name ASC`,
    )
    .bind(admin.id)
    .all<MembershipRow>();

  const rows = results ?? [];
  const activeOrgs: AuthorizedOrganization[] = rows
    .filter(
      (r) => r.membership_status === 'active' && r.org_status === 'active',
    )
    .map((r) => ({
      id: r.org_id,
      slug: r.org_slug,
      name: r.org_name,
      role: r.role,
      status: r.org_status,
      isDefault: r.is_default === 1,
    }));

  const requestedOrgId = identity.requestedOrgId?.trim();
  let activeOrganization: AuthorizedOrganization | null = null;
  let organizationSelectionRequired = false;

  if (requestedOrgId) {
    const matchedRow = rows.find((r) => r.org_id === requestedOrgId);
    if (!matchedRow || matchedRow.membership_status !== 'active') {
      throw new AuthError(
        403,
        'unauthorized_organization',
        'Administrator is not an active member of the requested organization',
      );
    }
    if (matchedRow.org_status !== 'active') {
      throw new AuthError(
        403,
        'inactive_organization',
        'Requested organization is suspended or archived',
      );
    }
    activeOrganization = activeOrgs.find((o) => o.id === requestedOrgId) ?? null;
  } else if (activeOrgs.length === 0) {
    const hasInactiveOrgOnly = rows.some(
      (r) => r.membership_status === 'active' && r.org_status !== 'active',
    );
    throw new AuthError(
      403,
      hasInactiveOrgOnly ? 'inactive_organization' : 'no_active_organization',
      hasInactiveOrgOnly
        ? 'Authorized organization is inactive'
        : 'Administrator has no active organization memberships',
    );
  } else if (activeOrgs.length === 1) {
    activeOrganization = activeOrgs[0];
  } else {
    // Multiple active organizations: never silently pick one; require explicit selection
    organizationSelectionRequired = true;
  }

  return {
    authMethod: identity.authMethod,
    externalIdentity: {
      issuer,
      subject,
    },
    administrator: {
      id: admin.id,
      email: verifiedEmail,
      displayName: admin.display_name,
      status: admin.status,
    },
    organizationSelectionRequired,
    activeOrganization,
    organizations: activeOrgs,
  };
}

export function requireActiveOrganization(
  context: ResolvedAdminContext,
): AuthorizedOrganization {
  if (!context.activeOrganization) {
    throw new AuthError(
      403,
      'organization_selection_required',
      'Explicit organization selection is required when multiple organizations are authorized',
    );
  }
  return context.activeOrganization;
}
