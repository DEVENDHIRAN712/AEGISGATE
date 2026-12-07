import type { MembershipRole } from '../../shared/types/auth';
import type { AllowedHoursWindow } from '../../shared/types/policy';
import type { PostureCheckType } from '../../shared/types/posture';
import type {
  EmployeeStatus,
  PermissionRecord,
  RoleRecord,
  ZoneAccessLevel,
  ZoneRecord,
} from '../../shared/types/rbac';
import {
  ApiError,
  type AssignEmployeeRoleInput,
  type CreateEmployeeInput,
  type CreatePolicyInput,
  type CreateRoleInput,
  type CreateZoneInput,
  type GrantZoneAccessInput,
  type RegisterLockInput,
} from '../api/client';

export type ValidationResult<T> =
  | { ok: true; payload: T }
  | { ok: false; fieldErrors: Record<string, string>; summary: string };

export interface AdminCapabilitySummary {
  canManageEmployees: boolean;
  canManageZones: boolean;
  canCreateLevel5Zone: boolean;
  canAssignRestrictedZoneOverride: boolean;
  canManageRoles: boolean;
  canAssignPrivilegedRoles: boolean;
  canManagePolicies: boolean;
  canManagePrivilegedPolicies: boolean;
  canManageLocks: boolean;
}

export const PRIVILEGED_OPERATIONAL_PERMISSIONS = new Set<string>([
  'zone:lockdown',
  'zone:admin_override',
]);

export const POLICY_POSTURE_CHECKS: readonly {
  id: PostureCheckType;
  label: string;
}[] = [
  { id: 'warp_connected', label: 'Cloudflare WARP Connected' },
  { id: 'disk_encryption', label: 'Disk Encryption' },
  { id: 'firewall', label: 'Host Firewall' },
  { id: 'os_compliance', label: 'OS Patch Compliance' },
];

export const UTC_DAYS_OPTIONS: readonly { value: number; label: string }[] = [
  { value: 1, label: 'Mon' },
  { value: 2, label: 'Tue' },
  { value: 3, label: 'Wed' },
  { value: 4, label: 'Thu' },
  { value: 5, label: 'Fri' },
  { value: 6, label: 'Sat' },
  { value: 0, label: 'Sun' },
];

export function getAdminCapabilities(
  role: MembershipRole,
): AdminCapabilitySummary {
  const isOwner = role === 'organization_owner';
  const isOwnerOrAdmin = isOwner || role === 'security_admin';
  const isOperatorOrAbove = isOwnerOrAdmin || role === 'security_operator';
  return {
    canManageEmployees: isOwnerOrAdmin,
    canManageZones: isOperatorOrAbove,
    canCreateLevel5Zone: isOwnerOrAdmin,
    canAssignRestrictedZoneOverride: isOwnerOrAdmin,
    canManageRoles: isOwnerOrAdmin,
    canAssignPrivilegedRoles: isOwner,
    canManagePolicies: isOwnerOrAdmin,
    canManagePrivilegedPolicies: isOwner,
    canManageLocks: isOwnerOrAdmin,
  };
}

export function formatCreateErrorMessage(err: unknown): {
  title: string;
  detail: string;
  requiresRefresh?: boolean;
} {
  if (err instanceof ApiError) {
    if (err.status === 401) {
      return {
        title: 'Session expired or unauthenticated (401)',
        detail: `${err.message} (${err.code}). Refresh your Cloudflare Access session.`,
      };
    }
    if (err.status === 403) {
      return {
        title: 'Insufficient administrative authority (403)',
        detail: `${err.message} (${err.code}).`,
      };
    }
    if (err.status === 409) {
      return {
        title: 'Duplicate resource conflict (409)',
        detail: `${err.message} (${err.code}).`,
      };
    }
    if (err.status === 503 && err.code === 'audit_persistence_pending') {
      return {
        title: 'Coordinator synchronized, audit reconciliation pending (503)',
        detail: `${err.message} (${err.code}). The registry and reconciliation feed have been refreshed.`,
        requiresRefresh: true,
      };
    }
    return {
      title: `Request rejected (${err.status})`,
      detail: `${err.message} (${err.code}).`,
    };
  }
  return {
    title: 'Network or client error',
    detail:
      err instanceof Error ? err.message : 'Unable to reach AEGISGATE backend.',
  };
}

// =========================================================================
// 1. Employee Create Validation (POST /api/employees)
// =========================================================================

export interface EmployeeFormDraft {
  email: string;
  fullName: string;
  department: string;
  status: EmployeeStatus;
}

export function validateEmployeeForm(
  draft: EmployeeFormDraft,
): ValidationResult<CreateEmployeeInput> {
  const fieldErrors: Record<string, string> = {};
  const email = draft.email.trim().toLowerCase();
  const fullName = draft.fullName.trim();
  const department = draft.department.trim();

  if (!email) {
    fieldErrors.email = 'Corporate email is required.';
  } else if (email.length > 160 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    fieldErrors.email = 'Enter a valid email address (max 160 characters).';
  }

  if (!fullName) {
    fieldErrors.fullName = 'Full name is required.';
  } else if (fullName.length > 120) {
    fieldErrors.fullName = 'Full name must be 120 characters or fewer.';
  }

  if (!department) {
    fieldErrors.department = 'Department is required.';
  } else if (department.length > 80) {
    fieldErrors.department = 'Department must be 80 characters or fewer.';
  }

  if (draft.status !== 'active' && draft.status !== 'suspended') {
    fieldErrors.status = 'Status must be active or suspended.';
  }

  if (Object.keys(fieldErrors).length > 0) {
    return {
      ok: false,
      fieldErrors,
      summary: Object.values(fieldErrors)[0]!,
    };
  }

  return {
    ok: true,
    payload: {
      email,
      fullName,
      department,
      status: draft.status,
    },
  };
}

// =========================================================================
// 2. Facility Zone Create Validation (POST /api/zones)
// =========================================================================

export interface ZoneFormDraft {
  name: string;
  facility: string;
  sensitivityLevel: string;
}

export function validateZoneForm(
  draft: ZoneFormDraft,
  adminRole?: MembershipRole,
): ValidationResult<CreateZoneInput> {
  const fieldErrors: Record<string, string> = {};
  const name = draft.name.trim();
  const facility = draft.facility.trim();
  const parsedLevel = Number(draft.sensitivityLevel);

  if (!name) {
    fieldErrors.name = 'Zone name is required.';
  } else if (name.length > 100) {
    fieldErrors.name = 'Zone name must be 100 characters or fewer.';
  }

  if (!facility) {
    fieldErrors.facility = 'Facility identifier or building is required.';
  } else if (facility.length > 100) {
    fieldErrors.facility = 'Facility must be 100 characters or fewer.';
  }

  if (
    !Number.isInteger(parsedLevel) ||
    parsedLevel < 1 ||
    parsedLevel > 5
  ) {
    fieldErrors.sensitivityLevel =
      'Sensitivity level must be an integer between 1 and 5.';
  } else if (
    parsedLevel === 5 &&
    adminRole &&
    adminRole !== 'organization_owner' &&
    adminRole !== 'security_admin'
  ) {
    fieldErrors.sensitivityLevel =
      'Sensitivity Level 5 zones require organization_owner or security_admin authority.';
  }

  if (Object.keys(fieldErrors).length > 0) {
    return {
      ok: false,
      fieldErrors,
      summary: Object.values(fieldErrors)[0]!,
    };
  }

  return {
    ok: true,
    payload: {
      name,
      facility,
      sensitivityLevel: parsedLevel,
    },
  };
}

// =========================================================================
// 3. Operational Role Create Validation (POST /api/roles)
// =========================================================================

export interface RoleFormDraft {
  name: string;
  description: string;
  priority: string;
  permissionIds: string[];
}

export function validateRoleForm(
  draft: RoleFormDraft,
  permissionsCatalog: readonly PermissionRecord[],
  adminRole?: MembershipRole,
): ValidationResult<CreateRoleInput> {
  const fieldErrors: Record<string, string> = {};
  const normalizedName = draft.name.trim().toUpperCase();
  const description = draft.description.trim();
  const priorityTrimmed = draft.priority.trim();
  const priority =
    priorityTrimmed === '' ? 100 : Number(priorityTrimmed);

  if (!normalizedName) {
    fieldErrors.name = 'Role name is required.';
  } else if (!/^[A-Z][A-Z0-9_]{1,63}$/.test(normalizedName)) {
    fieldErrors.name =
      'Use 2-64 uppercase letters, digits, or underscores starting with a letter (e.g. LAB_OPERATOR).';
  }

  if (description.length > 200) {
    fieldErrors.description = 'Description must be 200 characters or fewer.';
  }

  if (
    !Number.isInteger(priority) ||
    priority < 1 ||
    priority > 1000
  ) {
    fieldErrors.priority = 'Priority must be an integer between 1 and 1000.';
  }

  const catalogById = new Map(permissionsCatalog.map((p) => [p.id, p]));
  const uniquePermIds = Array.from(new Set(draft.permissionIds));
  let hasPrivilegedPerm = false;
  for (const permId of uniquePermIds) {
    const perm = catalogById.get(permId);
    if (!perm) {
      fieldErrors.permissionIds = `Unknown permission selected (${permId}).`;
      break;
    }
    if (perm.scope !== 'operational') {
      fieldErrors.permissionIds = `Administrative permission '${perm.resourceAction}' cannot be assigned to operational roles.`;
      break;
    }
    if (PRIVILEGED_OPERATIONAL_PERMISSIONS.has(perm.resourceAction)) {
      hasPrivilegedPerm = true;
    }
  }

  if (
    adminRole &&
    adminRole !== 'organization_owner' &&
    ((Number.isInteger(priority) && priority < 20) || hasPrivilegedPerm)
  ) {
    fieldErrors.authority =
      'Only organization_owner may create roles with priority < 20 or privileged permissions (zone:lockdown / zone:admin_override).';
  }

  if (Object.keys(fieldErrors).length > 0) {
    return {
      ok: false,
      fieldErrors,
      summary: Object.values(fieldErrors)[0]!,
    };
  }

  return {
    ok: true,
    payload: {
      name: normalizedName,
      description: description || `${normalizedName} operational role`,
      priority,
      permissionIds: uniquePermIds,
    },
  };
}

// =========================================================================
// 4. Zero Trust Policy Create Validation (POST /api/policies)
// =========================================================================

export interface PolicyFormDraft {
  name: string;
  zoneId: string;
  requiredRoleId: string;
  requiredPermission: string;
  requireZoneAccessGrant: boolean;
  requiredPostureChecks: PostureCheckType[];
  enableAllowedHours: boolean;
  daysUtc: number[];
  startHourUtc: string;
  endHourUtc: string;
  maxRiskScore: string;
  priority: string;
  effectiveFromIso: string;
  expiresAtIso: string;
}

function parseOptionalUtcTimestamp(
  rawIso: string,
  fieldLabel: string,
): { value: number | null; error?: string } {
  const trimmed = rawIso.trim();
  if (!trimmed) return { value: null };
  const parsedMs = Date.parse(trimmed);
  if (!Number.isFinite(parsedMs)) {
    return {
      value: null,
      error: `${fieldLabel} must be a valid date/time.`,
    };
  }
  const sec = Math.floor(parsedMs / 1000);
  if (sec <= 0) {
    return {
      value: null,
      error: `${fieldLabel} must be after 1970-01-01T00:00:00Z.`,
    };
  }
  return { value: sec };
}

export function validatePolicyForm(
  draft: PolicyFormDraft,
  zones: readonly ZoneRecord[],
  adminRole?: MembershipRole,
): ValidationResult<CreatePolicyInput> {
  const fieldErrors: Record<string, string> = {};
  const name = draft.name.trim();
  const zoneId = draft.zoneId.trim() || null;
  const requiredRoleId = draft.requiredRoleId.trim() || null;
  const requiredPermission = draft.requiredPermission.trim() || 'zone:enter';
  const maxRiskScore =
    draft.maxRiskScore.trim() === '' ? 59 : Number(draft.maxRiskScore);
  const priority = draft.priority.trim() === '' ? 100 : Number(draft.priority);

  if (!name) {
    fieldErrors.name = 'Policy name is required.';
  } else if (name.length > 100) {
    fieldErrors.name = 'Policy name must be 100 characters or fewer.';
  }

  if (requiredPermission.length > 64) {
    fieldErrors.requiredPermission =
      'Required permission must be 64 characters or fewer.';
  }

  if (
    !Number.isInteger(maxRiskScore) ||
    maxRiskScore < 0 ||
    maxRiskScore > 100
  ) {
    fieldErrors.maxRiskScore =
      'Max risk score must be an integer between 0 and 100.';
  }

  if (!Number.isInteger(priority) || priority < 1 || priority > 1000) {
    fieldErrors.priority = 'Priority must be an integer between 1 and 1000.';
  }

  const uniquePosture = Array.from(new Set(draft.requiredPostureChecks));
  if (uniquePosture.length === 0) {
    fieldErrors.requiredPostureChecks =
      'Select at least one required device posture check.';
  }

  let allowedHours: AllowedHoursWindow | null = null;
  if (draft.enableAllowedHours) {
    const startHourUtc = Number(draft.startHourUtc);
    const endHourUtc = Number(draft.endHourUtc);
    const uniqueDays = Array.from(new Set(draft.daysUtc)).sort((a, b) => a - b);

    if (uniqueDays.length === 0) {
      fieldErrors.allowedHours =
        'Select at least one UTC day when restricting allowed hours.';
    } else if (
      !Number.isInteger(startHourUtc) ||
      startHourUtc < 0 ||
      startHourUtc > 23 ||
      !Number.isInteger(endHourUtc) ||
      endHourUtc < 1 ||
      endHourUtc > 24 ||
      startHourUtc === endHourUtc
    ) {
      fieldErrors.allowedHours =
        'Allowed hours must specify integer startHourUtc (0-23) and different endHourUtc (1-24).';
    } else {
      allowedHours = {
        daysUtc: uniqueDays,
        startHourUtc,
        endHourUtc,
      };
    }
  }

  const parsedStart = parseOptionalUtcTimestamp(
    draft.effectiveFromIso,
    'Effective from',
  );
  if (parsedStart.error) fieldErrors.effectiveFrom = parsedStart.error;

  const parsedEnd = parseOptionalUtcTimestamp(draft.expiresAtIso, 'Expires at');
  if (parsedEnd.error) fieldErrors.expiresAt = parsedEnd.error;

  if (
    parsedStart.value !== null &&
    parsedEnd.value !== null &&
    parsedStart.value >= parsedEnd.value
  ) {
    fieldErrors.expiresAt =
      'Expires at must be strictly later than Effective from.';
  }

  const targetZone = zoneId ? zones.find((z) => z.id === zoneId) : undefined;
  const zoneSensitivity = targetZone ? targetZone.sensitivityLevel : 5;
  const isPrivilegedPolicy =
    (Number.isInteger(priority) && priority < 20) ||
    PRIVILEGED_OPERATIONAL_PERMISSIONS.has(requiredPermission) ||
    (!draft.requireZoneAccessGrant && zoneSensitivity >= 4);

  if (adminRole && adminRole !== 'organization_owner' && isPrivilegedPolicy) {
    fieldErrors.authority =
      'Only organization_owner may create priority < 20, privileged permission, or grant-bypassing policies on high-sensitivity / global zones.';
  }

  if (Object.keys(fieldErrors).length > 0) {
    return {
      ok: false,
      fieldErrors,
      summary: Object.values(fieldErrors)[0]!,
    };
  }

  return {
    ok: true,
    payload: {
      name,
      zoneId,
      requiredRoleId,
      requiredPermission,
      requireZoneAccessGrant: draft.requireZoneAccessGrant,
      requiredPostureChecks: uniquePosture,
      allowedHours,
      maxRiskScore,
      priority,
      effectiveFrom: parsedStart.value,
      expiresAt: parsedEnd.value,
    },
  };
}

// =========================================================================
// 5. Smart Lock Registration Validation (POST /api/locks)
// =========================================================================

export interface LockFormDraft {
  zoneId: string;
  name: string;
  description: string;
  relockTtlSec: string;
  offlineMode: boolean;
}

export function validateLockForm(
  draft: LockFormDraft,
): ValidationResult<RegisterLockInput> {
  const fieldErrors: Record<string, string> = {};
  const zoneId = draft.zoneId.trim();
  const name = draft.name.trim();
  const description = draft.description.trim();
  const relockTtlSec =
    draft.relockTtlSec.trim() === '' ? 10 : Number(draft.relockTtlSec);

  if (!zoneId) {
    fieldErrors.zoneId = 'Target facility zone is required.';
  }

  if (!name) {
    fieldErrors.name = 'Smart lock name is required.';
  } else if (name.length > 100) {
    fieldErrors.name = 'Smart lock name must be 100 characters or fewer.';
  }

  if (description.length > 240) {
    fieldErrors.description = 'Description must be 240 characters or fewer.';
  }

  if (
    !Number.isInteger(relockTtlSec) ||
    relockTtlSec < 1 ||
    relockTtlSec > 300
  ) {
    fieldErrors.relockTtlSec =
      'Auto-relock TTL must be an integer between 1 and 300 seconds.';
  }

  if (Object.keys(fieldErrors).length > 0) {
    return {
      ok: false,
      fieldErrors,
      summary: Object.values(fieldErrors)[0]!,
    };
  }

  return {
    ok: true,
    payload: {
      zoneId,
      name,
      description,
      relockTtlSec,
      offlineMode: draft.offlineMode,
    },
  };
}

// =========================================================================
// 6. Employee Role Assignment & Zone Access Grant Validation
// =========================================================================

export function isPrivilegedOperationalRole(role: RoleRecord): boolean {
  return (
    role.priority < 20 ||
    role.permissions.some(
      (p) =>
        p.isPrivileged ||
        PRIVILEGED_OPERATIONAL_PERMISSIONS.has(p.resourceAction),
    )
  );
}

function parseOptionalFutureExpiry(
  rawIso: string,
  nowSec = Math.floor(Date.now() / 1000),
): { value: number | null; error?: string } {
  const trimmed = rawIso.trim();
  if (!trimmed) return { value: null };
  const parsedMs = Date.parse(trimmed);
  if (!Number.isFinite(parsedMs)) {
    return {
      value: null,
      error: 'Expiration must be a valid date and time.',
    };
  }
  const sec = Math.floor(parsedMs / 1000);
  if (sec <= nowSec) {
    return {
      value: null,
      error: 'Expiration must be strictly in the future.',
    };
  }
  return { value: sec };
}

export interface AssignEmployeeRoleFormDraft {
  roleId: string;
  expiresAtIso: string;
}

export function validateAssignEmployeeRoleForm(
  draft: AssignEmployeeRoleFormDraft,
  availableRoles: readonly RoleRecord[],
  employeeStatus: EmployeeStatus,
  adminRole?: MembershipRole,
  nowSec?: number,
): ValidationResult<AssignEmployeeRoleInput> {
  const fieldErrors: Record<string, string> = {};
  const roleId = draft.roleId.trim();

  if (employeeStatus !== 'active') {
    fieldErrors.employeeStatus =
      'Cannot assign operational roles to a suspended or offboarded employee.';
  }

  if (!roleId) {
    fieldErrors.roleId = 'Select an operational role to assign.';
  } else {
    const targetRole = availableRoles.find((r) => r.id === roleId);
    if (!targetRole) {
      fieldErrors.roleId =
        'Selected operational role was not found in the active organization.';
    } else if (
      adminRole &&
      adminRole !== 'organization_owner' &&
      isPrivilegedOperationalRole(targetRole)
    ) {
      fieldErrors.authority =
        'Only organization_owner may assign priority < 20 or privileged operational roles.';
    }
  }

  const parsedExpiry = parseOptionalFutureExpiry(draft.expiresAtIso, nowSec);
  if (parsedExpiry.error) {
    fieldErrors.expiresAt = parsedExpiry.error;
  }

  if (Object.keys(fieldErrors).length > 0) {
    return {
      ok: false,
      fieldErrors,
      summary: Object.values(fieldErrors)[0]!,
    };
  }

  return {
    ok: true,
    payload: {
      roleId,
      expiresAt: parsedExpiry.value,
    },
  };
}

export interface GrantZoneAccessFormDraft {
  employeeId: string;
  zoneId: string;
  accessLevel: ZoneAccessLevel;
  expiresAtIso: string;
}

export function validateGrantZoneAccessForm(
  draft: GrantZoneAccessFormDraft,
  availableZones: readonly ZoneRecord[],
  employeeStatus: EmployeeStatus,
  adminRole?: MembershipRole,
  nowSec?: number,
): ValidationResult<{ zoneId: string; input: GrantZoneAccessInput }> {
  const fieldErrors: Record<string, string> = {};
  const zoneId = draft.zoneId.trim();
  const employeeId = draft.employeeId.trim();

  if (employeeStatus !== 'active') {
    fieldErrors.employeeStatus =
      'Cannot grant zone access to a suspended or offboarded employee.';
  }

  if (!employeeId) {
    fieldErrors.employeeId = 'Select an active employee.';
  }

  if (!zoneId) {
    fieldErrors.zoneId = 'Select a target security zone.';
  } else {
    const targetZone = availableZones.find((z) => z.id === zoneId);
    if (!targetZone) {
      fieldErrors.zoneId =
        'Selected zone was not found in the active organization.';
    } else if (targetZone.status === 'inactive') {
      fieldErrors.zoneId = 'Cannot grant access to an inactive zone.';
    }
  }

  if (
    draft.accessLevel !== 'entry' &&
    draft.accessLevel !== 'escort' &&
    draft.accessLevel !== 'restricted_override'
  ) {
    fieldErrors.accessLevel =
      'Access level must be entry, escort, or restricted_override.';
  } else if (
    draft.accessLevel === 'restricted_override' &&
    adminRole &&
    adminRole !== 'organization_owner' &&
    adminRole !== 'security_admin'
  ) {
    fieldErrors.accessLevel =
      'Only security_admin or organization_owner may grant restricted_override zone access.';
  }

  const parsedExpiry = parseOptionalFutureExpiry(draft.expiresAtIso, nowSec);
  if (parsedExpiry.error) {
    fieldErrors.expiresAt = parsedExpiry.error;
  }

  if (Object.keys(fieldErrors).length > 0) {
    return {
      ok: false,
      fieldErrors,
      summary: Object.values(fieldErrors)[0]!,
    };
  }

  return {
    ok: true,
    payload: {
      zoneId,
      input: {
        employeeId,
        accessLevel: draft.accessLevel,
        expiresAt: parsedExpiry.value,
      },
    },
  };
}
