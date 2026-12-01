export type AuthMethod = 'cloudflare_access' | 'development_token';

export type AdminStatus = 'active' | 'disabled' | 'revoked';
export type OrganizationStatus = 'active' | 'suspended' | 'archived';
export type MembershipRole =
  | 'organization_owner'
  | 'security_admin'
  | 'security_operator'
  | 'auditor'
  | 'read_only';

export interface AuthorizedOrganization {
  id: string;
  slug: string;
  name: string;
  role: MembershipRole;
  status: OrganizationStatus;
  isDefault: boolean;
}

export interface AuthMeResponse {
  authenticated: true;
  authMethod: AuthMethod;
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

export interface AuthErrorResponse {
  error: string;
  code: string;
}
