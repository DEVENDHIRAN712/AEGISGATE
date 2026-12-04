import type { AuthErrorResponse, AuthMeResponse } from '../../shared/types/auth';
import type {
  DeviceRecord,
  DeviceTrustStatus,
} from '../../shared/types/devices';
import type { HealthResponse, ReadyResponse } from '../../shared/types/health';
import type {
  LockAccessHistoryRecord,
  LockAdminActionRecord,
  LockLiveStatus,
  SmartLockRecord,
  SmartLockRegistryStatus,
  SmartLockWithStatus,
} from '../../shared/types/locks';
import type {
  AllowedHoursWindow,
  PolicyDecisionResponse,
  PolicyDecisionResult,
  PolicyRecord,
  PolicyStatus,
} from '../../shared/types/policy';
import type {
  DevicePostureInspectResponse,
  PostureCheckType,
  PostureEvaluationResponse,
} from '../../shared/types/posture';
import type {
  AdminPermission,
  EmployeeDetailResponse,
  EmployeeRecord,
  EmployeeStatus,
  EmployeeZoneAccessRecord,
  PermissionRecord,
  RoleRecord,
  ZoneAccessLevel,
  ZoneRecord,
} from '../../shared/types/rbac';
import type {
  RiskAssessmentRecord,
  RiskClassification,
  RiskSummaryResponse,
} from '../../shared/types/risk';
import type { SecurityEventRecord } from '../../shared/types/security';
import type { MembershipRole } from '../../shared/types/auth';

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
  }
}

export interface ApiClientOptions {
  orgId?: string | null;
  fetcher?: typeof globalThis.fetch;
  baseUrl?: string;
}

export interface RolesListResponse {
  organizationId: string;
  adminContext: {
    role: MembershipRole;
    permissions: AdminPermission[];
  };
  roles: RoleRecord[];
}

export interface CreateEmployeeInput {
  email: string;
  fullName: string;
  department: string;
  status?: EmployeeStatus;
}

export interface CreateZoneInput {
  name: string;
  facility: string;
  sensitivityLevel: number;
}

export interface CreateRoleInput {
  name: string;
  description?: string;
  priority?: number;
  permissionIds?: string[];
}

export interface CreatePolicyInput {
  name: string;
  zoneId?: string | null;
  requiredRoleId?: string | null;
  requiredPermission?: string;
  requireZoneAccessGrant?: boolean;
  requiredPostureChecks?: PostureCheckType[];
  allowedHours?: AllowedHoursWindow | null;
  maxRiskScore?: number;
  priority?: number;
  effectiveFrom?: number | null;
  expiresAt?: number | null;
}

export interface RegisterLockInput {
  zoneId: string;
  name: string;
  description?: string;
  relockTtlSec?: number;
  offlineMode?: boolean;
}

export interface AssignEmployeeRoleInput {
  roleId: string;
  expiresAt?: number | null;
}

export interface EmployeeRoleAssignmentResponse {
  assignment: {
    orgId: string;
    employeeId: string;
    roleId: string;
    roleName: string;
    assignedBy: string;
    expiresAt: number | null;
  };
}

export interface GrantZoneAccessInput {
  employeeId: string;
  accessLevel?: ZoneAccessLevel;
  expiresAt?: number | null;
}

function buildQuery(params: Record<string, string | number | undefined>): string {
  const qs = new URLSearchParams();
  for (const [key, val] of Object.entries(params)) {
    if (val !== undefined && String(val).trim() !== '') {
      qs.set(key, String(val).trim());
    }
  }
  const encoded = qs.toString();
  return encoded ? `?${encoded}` : '';
}

export class AegisApiClient {
  private orgId: string | null;
  private readonly fetcher: typeof globalThis.fetch;
  private readonly baseUrl: string;

  constructor(options: ApiClientOptions = {}) {
    this.orgId = options.orgId?.trim() || null;
    this.fetcher =
      options.fetcher ?? ((input, init) => globalThis.fetch(input, init));
    this.baseUrl = (options.baseUrl ?? '').replace(/\/+$/, '');
  }

  getOrganizationId(): string | null {
    return this.orgId;
  }

  setOrganizationId(orgId: string | null): void {
    this.orgId = orgId?.trim() || null;
  }

  private async requestJson<T>(
    path: string,
    options: {
      method?: 'GET' | 'POST';
      body?: unknown;
      orgId?: string | null;
      allowDegraded503?: boolean;
    } = {},
  ): Promise<T> {
    const method = options.method ?? 'GET';
    const headers = new Headers();
    headers.set('Accept', 'application/json');

    const effectiveOrgId =
      options.orgId !== undefined ? options.orgId?.trim() || null : this.orgId;
    if (effectiveOrgId) {
      headers.set('X-Org-Id', effectiveOrgId);
    }

    const requestInit: Record<string, unknown> = {
      method,
      credentials: 'same-origin',
      headers,
    };

    if (options.body !== undefined) {
      headers.set('Content-Type', 'application/json');
      requestInit.body = JSON.stringify(options.body);
    }

    const res = await this.fetcher(
      `${this.baseUrl}${path}`,
      requestInit as Parameters<typeof globalThis.fetch>[1],
    );

    const text = await res.text();
    let parsed: unknown = null;
    if (text) {
      try {
        parsed = JSON.parse(text);
      } catch {
        parsed = null;
      }
    }

    if (
      options.allowDegraded503 &&
      res.status === 503 &&
      parsed !== null &&
      typeof parsed === 'object' &&
      'checks' in parsed
    ) {
      return parsed as T;
    }

    if (!res.ok) {
      const errBody =
        parsed !== null && typeof parsed === 'object'
          ? (parsed as Partial<AuthErrorResponse>)
          : null;
      const code =
        typeof errBody?.code === 'string' && errBody.code
          ? errBody.code
          : `http_${res.status}`;
      const message =
        typeof errBody?.error === 'string' && errBody.error
          ? errBody.error
          : `Request failed with status ${res.status}`;
      throw new ApiError(res.status, code, message);
    }

    if (parsed === null) {
      throw new ApiError(
        res.status,
        'invalid_response',
        'Expected JSON response from backend',
      );
    }

    return parsed as T;
  }

  getAuthMe(overrideOrgId?: string | null): Promise<AuthMeResponse> {
    return this.requestJson<AuthMeResponse>('/api/auth/me', {
      orgId: overrideOrgId,
    });
  }

  getHealth(): Promise<HealthResponse> {
    return this.requestJson<HealthResponse>('/api/health');
  }

  getReady(): Promise<ReadyResponse> {
    return this.requestJson<ReadyResponse>('/api/ready', {
      allowDegraded503: true,
    });
  }

  listEmployees(filters?: {
    status?: EmployeeStatus;
    department?: string;
  }): Promise<{ organizationId: string; employees: EmployeeRecord[] }> {
    const q = buildQuery({
      status: filters?.status,
      department: filters?.department,
    });
    return this.requestJson(`/api/employees${q}`);
  }

  getEmployeeDetail(employeeId: string): Promise<EmployeeDetailResponse> {
    return this.requestJson(
      `/api/employees/${encodeURIComponent(employeeId)}`,
    );
  }

  createEmployee(
    input: CreateEmployeeInput,
  ): Promise<{ employee: EmployeeRecord }> {
    return this.requestJson('/api/employees', {
      method: 'POST',
      body: input,
    });
  }

  assignEmployeeRole(
    employeeId: string,
    input: AssignEmployeeRoleInput,
  ): Promise<EmployeeRoleAssignmentResponse> {
    return this.requestJson(
      `/api/employees/${encodeURIComponent(employeeId)}/roles`,
      {
        method: 'POST',
        body: input,
      },
    );
  }

  listZones(): Promise<{ organizationId: string; zones: ZoneRecord[] }> {
    return this.requestJson('/api/zones');
  }

  createZone(input: CreateZoneInput): Promise<{ zone: ZoneRecord }> {
    return this.requestJson('/api/zones', {
      method: 'POST',
      body: input,
    });
  }

  listZoneAccess(
    zoneId: string,
  ): Promise<{ zoneId: string; assignments: EmployeeZoneAccessRecord[] }> {
    return this.requestJson(
      `/api/zones/${encodeURIComponent(zoneId)}/access`,
    );
  }

  grantZoneAccess(
    zoneId: string,
    input: GrantZoneAccessInput,
  ): Promise<{ assignment: EmployeeZoneAccessRecord }> {
    return this.requestJson(
      `/api/zones/${encodeURIComponent(zoneId)}/access`,
      {
        method: 'POST',
        body: input,
      },
    );
  }

  listRoles(): Promise<RolesListResponse> {
    return this.requestJson('/api/roles');
  }

  createRole(input: CreateRoleInput): Promise<{ role: RoleRecord }> {
    return this.requestJson('/api/roles', {
      method: 'POST',
      body: input,
    });
  }

  listPermissions(): Promise<{ permissions: PermissionRecord[] }> {
    return this.requestJson('/api/permissions');
  }

  listPolicies(filters?: {
    zoneId?: string;
    status?: PolicyStatus;
  }): Promise<{ organizationId: string; policies: PolicyRecord[] }> {
    const q = buildQuery({
      zoneId: filters?.zoneId,
      status: filters?.status,
    });
    return this.requestJson(`/api/policies${q}`);
  }

  createPolicy(input: CreatePolicyInput): Promise<{ policy: PolicyRecord }> {
    return this.requestJson('/api/policies', {
      method: 'POST',
      body: input,
    });
  }

  listDecisions(filters?: {
    decision?: PolicyDecisionResult;
    limit?: number;
  }): Promise<{ organizationId: string; decisions: PolicyDecisionResponse[] }> {
    const q = buildQuery({
      decision: filters?.decision,
      limit: filters?.limit,
    });
    return this.requestJson(`/api/decisions${q}`);
  }

  listDevices(filters?: {
    employeeId?: string;
    status?: DeviceTrustStatus;
  }): Promise<{ organizationId: string; devices: DeviceRecord[] }> {
    const q = buildQuery({
      employeeId: filters?.employeeId,
      status: filters?.status,
    });
    return this.requestJson(`/api/devices${q}`);
  }

  inspectDevicePosture(
    deviceId: string,
  ): Promise<DevicePostureInspectResponse> {
    return this.requestJson(
      `/api/devices/${encodeURIComponent(deviceId)}/posture`,
    );
  }

  getDevicePostureHistory(deviceId: string): Promise<{
    orgId: string;
    deviceId: string;
    history: PostureEvaluationResponse[];
  }> {
    return this.requestJson(
      `/api/devices/${encodeURIComponent(deviceId)}/posture/history`,
    );
  }

  listLocks(filters?: {
    zoneId?: string;
    status?: SmartLockRegistryStatus;
  }): Promise<{ organizationId: string; locks: SmartLockWithStatus[] }> {
    const q = buildQuery({
      zoneId: filters?.zoneId,
      status: filters?.status,
    });
    return this.requestJson(`/api/locks${q}`);
  }

  registerLock(
    input: RegisterLockInput,
  ): Promise<{ door: SmartLockRecord; liveStatus: LockLiveStatus }> {
    return this.requestJson('/api/locks', {
      method: 'POST',
      body: input,
    });
  }

  listLockHistory(filters?: {
    zoneId?: string;
    decision?: 'ALLOW' | 'DENY';
  }): Promise<{ organizationId: string; history: LockAccessHistoryRecord[] }> {
    const q = buildQuery({
      zoneId: filters?.zoneId,
      decision: filters?.decision,
    });
    return this.requestJson(`/api/locks/history${q}`);
  }

  listLockAdminActions(filters?: {
    zoneId?: string;
  }): Promise<{ organizationId: string; actions: LockAdminActionRecord[] }> {
    const q = buildQuery({
      zoneId: filters?.zoneId,
    });
    return this.requestJson(`/api/locks/admin-actions${q}`);
  }

  getRiskSummary(): Promise<RiskSummaryResponse> {
    return this.requestJson('/api/risk/summary');
  }

  listRiskAssessments(filters?: {
    employeeId?: string;
    deviceId?: string;
    classification?: RiskClassification;
  }): Promise<{
    organizationId: string;
    assessments: RiskAssessmentRecord[];
  }> {
    const q = buildQuery({
      employeeId: filters?.employeeId,
      deviceId: filters?.deviceId,
      classification: filters?.classification,
    });
    return this.requestJson(`/api/risk/assessments${q}`);
  }

  listSecurityEvents(filters?: {
    eventType?: string;
    reasonCode?: string;
    limit?: number;
  }): Promise<{ organizationId: string; events: SecurityEventRecord[] }> {
    const q = buildQuery({
      eventType: filters?.eventType,
      reasonCode: filters?.reasonCode,
      limit: filters?.limit,
    });
    return this.requestJson(`/api/security/events${q}`);
  }
}

export function createApiClient(options?: ApiClientOptions): AegisApiClient {
  return new AegisApiClient(options);
}
