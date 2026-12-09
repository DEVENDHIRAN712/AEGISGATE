export type EmployeeStatus = 'active' | 'suspended' | 'offboarded';
export type ZoneStatus = 'normal' | 'lockdown' | 'inactive';
export type ZoneAccessLevel = 'entry' | 'escort' | 'restricted_override';
export type ZoneAccessStatus = 'active' | 'revoked';

export type AdminPermission =
  | 'employees:read'
  | 'employees:manage'
  | 'roles:read'
  | 'roles:manage'
  | 'zones:read'
  | 'zones:manage'
  | 'devices:read'
  | 'devices:manage'
  | 'posture:read'
  | 'posture:manage'
  | 'policies:read'
  | 'policies:manage'
  | 'access:evaluate'
  | 'decisions:diagnostics'
  | 'locks:read'
  | 'locks:manage'
  | 'locks:lockdown'
  | 'locks:telemetry'
  | 'risk:read';

export interface EmployeeRecord {
  id: string;
  orgId: string;
  email: string;
  fullName: string;
  department: string;
  status: EmployeeStatus;
  createdAt: number;
  updatedAt: number;
}

export interface RoleRecord {
  id: string;
  orgId: string;
  name: string;
  description: string;
  priority: number;
  isSystem: boolean;
  permissions: PermissionRecord[];
}

export interface PermissionRecord {
  id: string;
  resourceAction: string;
  scope: 'operational' | 'administrative';
  description: string;
  isPrivileged: boolean;
}

export interface ZoneRecord {
  id: string;
  orgId: string;
  name: string;
  facility: string;
  sensitivityLevel: number;
  status: ZoneStatus;
  createdAt: number;
}

export interface EmployeeZoneAccessRecord {
  orgId: string;
  employeeId: string;
  zoneId: string;
  zoneName?: string;
  accessLevel: ZoneAccessLevel;
  status: ZoneAccessStatus;
  grantedBy: string;
  expiresAt: number | null;
  createdAt: number;
  updatedAt: number;
}

export interface EmployeeExternalIdentityRecord {
  id: string;
  externalIssuer: string;
  externalSubject: string;
  createdAt: number;
}

export interface EmployeeDetailResponse {
  employee: EmployeeRecord;
  roles: {
    roleId: string;
    roleName: string;
    priority: number;
    expiresAt: number | null;
  }[];
  effectiveOperationalPermissions: string[];
  zoneAccess: EmployeeZoneAccessRecord[];
  externalIdentities?: EmployeeExternalIdentityRecord[];
}
