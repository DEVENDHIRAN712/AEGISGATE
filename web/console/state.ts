import type { AuthMeResponse, MembershipRole } from '../../shared/types/auth';
import { ApiError } from '../api/client';

export type ConsoleModuleId =
  | 'overview'
  | 'employees'
  | 'zones'
  | 'roles'
  | 'policies'
  | 'devices'
  | 'locks'
  | 'risk'
  | 'health';

export interface ConsoleModuleMeta {
  id: ConsoleModuleId;
  label: string;
  subtitle: string;
}

export const CONSOLE_MODULES: readonly ConsoleModuleMeta[] = [
  {
    id: 'overview',
    label: 'Overview',
    subtitle: 'Organization posture, access activity, and platform status',
  },
  {
    id: 'employees',
    label: 'Employees',
    subtitle: 'Workforce directory, operational roles, and zone grants',
  },
  {
    id: 'zones',
    label: 'Zones & Facility Access',
    subtitle: 'Security zones, sensitivity levels, and employee access lists',
  },
  {
    id: 'roles',
    label: 'Roles & Permissions',
    subtitle: 'Administrative authority and operational RBAC definitions',
  },
  {
    id: 'policies',
    label: 'Zero Trust Policies',
    subtitle: 'Versioned access rules, posture gates, and decision audits',
  },
  {
    id: 'devices',
    label: 'Device Management',
    subtitle: 'Enrolled ECDSA devices, WARP bindings, and endpoint posture',
  },
  {
    id: 'locks',
    label: 'Smart Locks',
    subtitle: 'Virtual door states, access history, and admin audit actions',
  },
  {
    id: 'risk',
    label: 'Risk & Security Events',
    subtitle: 'Adaptive risk assessments and PEP/telemetry security events',
  },
  {
    id: 'health',
    label: 'Infrastructure Health',
    subtitle: 'Cloudflare Worker edge status, D1, and Durable Objects',
  },
] as const;

export type StartupSessionState =
  | { status: 'loading' }
  | { status: 'unauthenticated'; code: string; message: string }
  | { status: 'forbidden'; code: string; message: string }
  | { status: 'org_selection_required'; auth: AuthMeResponse }
  | { status: 'error'; code: string; message: string }
  | { status: 'authenticated'; auth: AuthMeResponse };

export function deriveStartupSessionFromError(
  err: unknown,
): StartupSessionState {
  if (err instanceof ApiError) {
    if (err.status === 401) {
      return {
        status: 'unauthenticated',
        code: err.code,
        message: err.message,
      };
    }
    if (err.status === 403) {
      return {
        status: 'forbidden',
        code: err.code,
        message: err.message,
      };
    }
    return {
      status: 'error',
      code: err.code,
      message: err.message,
    };
  }
  return {
    status: 'error',
    code: 'network_error',
    message:
      err instanceof Error ? err.message : 'Unable to reach AEGISGATE backend',
  };
}

export function deriveStartupSessionFromAuth(
  auth: AuthMeResponse,
): StartupSessionState {
  if (auth.organizationSelectionRequired || !auth.activeOrganization) {
    return {
      status: 'org_selection_required',
      auth,
    };
  }
  return {
    status: 'authenticated',
    auth,
  };
}

export function formatRoleLabel(role: MembershipRole): string {
  switch (role) {
    case 'organization_owner':
      return 'Organization Owner';
    case 'security_admin':
      return 'Security Admin';
    case 'security_operator':
      return 'Security Operator';
    case 'auditor':
      return 'Auditor';
    case 'read_only':
      return 'Read Only';
  }
}

export function formatRoleCapabilitySummary(role: MembershipRole): string {
  switch (role) {
    case 'organization_owner':
      return 'Full org management (privileged roles, policies & locks)';
    case 'security_admin':
      return 'Operational provisioning (employees, zones L1–L5, locks)';
    case 'security_operator':
      return 'Zone access & posture management (L1–L4)';
    case 'auditor':
      return 'Audit, risk & compliance inspection';
    case 'read_only':
      return 'Read-only inspection access';
  }
}

export function formatEpochTimestamp(
  value: number | string | null | undefined,
): string {
  if (value === null || value === undefined || value === '') return '—';
  if (typeof value === 'string') {
    const parsed = Date.parse(value);
    if (!Number.isFinite(parsed)) return value;
    return new Date(parsed).toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
  }
  if (!Number.isFinite(value) || value <= 0) return '—';
  const ms = value >= 1_000_000_000_000 ? value : value * 1000;
  return new Date(ms).toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
}

export function formatAssignmentExpirationLabel(
  expiresAt: number | null | undefined,
  nowSec = Math.floor(Date.now() / 1000),
): { text: string; isExpired: boolean } {
  if (expiresAt === null || expiresAt === undefined) {
    return { text: 'No expiration', isExpired: false };
  }
  if (expiresAt <= nowSec) {
    return {
      text: `Expired ${formatEpochTimestamp(expiresAt)}`,
      isExpired: true,
    };
  }
  return {
    text: `Expires ${formatEpochTimestamp(expiresAt)}`,
    isExpired: false,
  };
}

export function truncateMiddle(
  value: string | null | undefined,
  head = 8,
  tail = 6,
): string {
  if (!value) return '—';
  if (value.length <= head + tail + 3) return value;
  return `${value.slice(0, head)}...${value.slice(-tail)}`;
}
