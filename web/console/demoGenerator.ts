import type { MembershipRole } from '../../shared/types/auth';
import type { AllowedHoursWindow } from '../../shared/types/policy';
import type { PostureCheckType } from '../../shared/types/posture';
import type {
  EmployeeRecord,
  PermissionRecord,
  RoleRecord,
  ZoneAccessLevel,
  ZoneRecord,
} from '../../shared/types/rbac';
import { ApiError, type AegisApiClient } from '../api/client';

export const STAGING_DEMO_HOSTNAME = 'aegisgate-staging.deva-cse.workers.dev';

export type DemoCategoryKey =
  | 'zones'
  | 'roles'
  | 'employees'
  | 'policies'
  | 'locks'
  | 'employeeRoles'
  | 'zoneAccess';

export type DemoCategoryStatus =
  | 'pending'
  | 'running'
  | 'completed'
  | 'partial_failure';

export interface DemoCategoryPlan {
  key: DemoCategoryKey;
  label: string;
  description: string;
  plannedCount: number;
}

export interface DemoCategoryProgress {
  key: DemoCategoryKey;
  label: string;
  planned: number;
  processed: number;
  created: number;
  skipped: number;
  failed: number;
  status: DemoCategoryStatus;
  errors: string[];
}

export interface DemoRunReport {
  status: 'idle' | 'running' | 'completed' | 'partial_failure' | 'error';
  categories: Record<DemoCategoryKey, DemoCategoryProgress>;
  totals: {
    planned: number;
    created: number;
    skipped: number;
    failed: number;
  };
  fatalError: string | null;
  startedAt: number | null;
  finishedAt: number | null;
}

interface DemoEmployeeSpec {
  email: string;
  fullName: string;
  department: string;
  roleNames: string[];
  zoneGrants: { zoneName: string; accessLevel: ZoneAccessLevel }[];
}

interface DemoZoneSpec {
  name: string;
  facility: string;
  sensitivityLevel: number;
}

interface DemoRoleSpec {
  name: string;
  description: string;
  priority: number;
  permissionActions: string[];
}

interface DemoPolicySpec {
  name: string;
  zoneName: string;
  requiredRoleName: string;
  requiredPermission: string;
  requireZoneAccessGrant: boolean;
  requiredPostureChecks: PostureCheckType[];
  allowedHours: AllowedHoursWindow | null;
  maxRiskScore: number;
  priority: number;
}

interface DemoLockSpec {
  name: string;
  zoneName: string;
  description: string;
  relockTtlSec: number;
  offlineMode: boolean;
}

export const DEMO_ZONES: readonly DemoZoneSpec[] = [
  {
    name: 'North Atrium Lobby',
    facility: 'HQ North Campus',
    sensitivityLevel: 1,
  },
  {
    name: 'Operations & Engineering Wing',
    facility: 'HQ North Campus',
    sensitivityLevel: 2,
  },
  {
    name: 'Primary Server Hall',
    facility: 'Data Center Annex',
    sensitivityLevel: 3,
  },
  {
    name: 'Zero Trust Network Core',
    facility: 'Data Center Annex',
    sensitivityLevel: 4,
  },
  {
    name: 'Executive & Cryo Vault',
    facility: 'Secure Vault Wing',
    sensitivityLevel: 5,
  },
];

export const DEMO_ROLES: readonly DemoRoleSpec[] = [
  {
    name: 'DEMO_VISITOR_ESCORT',
    description: 'Escorted lobby and reception physical badge privileges',
    priority: 95,
    permissionActions: ['zone:enter'],
  },
  {
    name: 'DEMO_FACILITY_STAFF',
    description: 'Standard campus and operations wing workforce access',
    priority: 70,
    permissionActions: ['zone:enter'],
  },
  {
    name: 'DEMO_SYSTEMS_ENGINEER',
    description: 'Infrastructure and network core smart-lock unlock authority',
    priority: 45,
    permissionActions: ['zone:enter', 'zone:unlock'],
  },
  {
    name: 'DEMO_SECURITY_RESPONDER',
    description: 'Physical security response, lockdown, and emergency override',
    priority: 15,
    permissionActions: [
      'zone:enter',
      'zone:unlock',
      'zone:lockdown',
      'zone:admin_override',
    ],
  },
];

export const DEMO_EMPLOYEES: readonly DemoEmployeeSpec[] = [
  {
    email: 'maya.lin@example.com',
    fullName: 'Maya Lin',
    department: 'Security Operations',
    roleNames: ['DEMO_SECURITY_RESPONDER'],
    zoneGrants: [
      { zoneName: 'North Atrium Lobby', accessLevel: 'entry' },
      { zoneName: 'Operations & Engineering Wing', accessLevel: 'entry' },
      { zoneName: 'Primary Server Hall', accessLevel: 'entry' },
      { zoneName: 'Zero Trust Network Core', accessLevel: 'entry' },
      { zoneName: 'Executive & Cryo Vault', accessLevel: 'restricted_override' },
    ],
  },
  {
    email: 'noah.okafor@example.com',
    fullName: 'Noah Okafor',
    department: 'Security Operations',
    roleNames: ['DEMO_SECURITY_RESPONDER'],
    zoneGrants: [
      { zoneName: 'North Atrium Lobby', accessLevel: 'entry' },
      { zoneName: 'Operations & Engineering Wing', accessLevel: 'entry' },
      { zoneName: 'Primary Server Hall', accessLevel: 'entry' },
      { zoneName: 'Zero Trust Network Core', accessLevel: 'entry' },
      { zoneName: 'Executive & Cryo Vault', accessLevel: 'restricted_override' },
    ],
  },
  {
    email: 'elena.marquez@example.com',
    fullName: 'Elena Marquez',
    department: 'Site Reliability',
    roleNames: ['DEMO_SYSTEMS_ENGINEER'],
    zoneGrants: [
      { zoneName: 'North Atrium Lobby', accessLevel: 'entry' },
      { zoneName: 'Operations & Engineering Wing', accessLevel: 'entry' },
      { zoneName: 'Primary Server Hall', accessLevel: 'entry' },
      { zoneName: 'Zero Trust Network Core', accessLevel: 'entry' },
    ],
  },
  {
    email: 'david.keller@example.com',
    fullName: 'David Keller',
    department: 'Infrastructure Engineering',
    roleNames: ['DEMO_SYSTEMS_ENGINEER'],
    zoneGrants: [
      { zoneName: 'North Atrium Lobby', accessLevel: 'entry' },
      { zoneName: 'Operations & Engineering Wing', accessLevel: 'entry' },
      { zoneName: 'Primary Server Hall', accessLevel: 'entry' },
      { zoneName: 'Zero Trust Network Core', accessLevel: 'escort' },
    ],
  },
  {
    email: 'priya.nair@example.com',
    fullName: 'Priya Nair',
    department: 'Hardware Systems',
    roleNames: ['DEMO_SYSTEMS_ENGINEER', 'DEMO_FACILITY_STAFF'],
    zoneGrants: [
      { zoneName: 'North Atrium Lobby', accessLevel: 'entry' },
      { zoneName: 'Operations & Engineering Wing', accessLevel: 'entry' },
      { zoneName: 'Primary Server Hall', accessLevel: 'entry' },
    ],
  },
  {
    email: 'samir.haddad@example.com',
    fullName: 'Samir Haddad',
    department: 'Facility Operations',
    roleNames: ['DEMO_FACILITY_STAFF'],
    zoneGrants: [
      { zoneName: 'North Atrium Lobby', accessLevel: 'entry' },
      { zoneName: 'Operations & Engineering Wing', accessLevel: 'entry' },
    ],
  },
  {
    email: 'claire.dubois@example.com',
    fullName: 'Claire Dubois',
    department: 'Cryogenics Research',
    roleNames: ['DEMO_FACILITY_STAFF'],
    zoneGrants: [
      { zoneName: 'North Atrium Lobby', accessLevel: 'entry' },
      { zoneName: 'Operations & Engineering Wing', accessLevel: 'entry' },
    ],
  },
  {
    email: 'kenji.takahashi@example.com',
    fullName: 'Kenji Takahashi',
    department: 'Systems QA',
    roleNames: ['DEMO_FACILITY_STAFF'],
    zoneGrants: [
      { zoneName: 'North Atrium Lobby', accessLevel: 'entry' },
      { zoneName: 'Operations & Engineering Wing', accessLevel: 'entry' },
    ],
  },
  {
    email: 'hanna.bergstrom@example.com',
    fullName: 'Hanna Bergstrom',
    department: 'Compliance Assurance',
    roleNames: ['DEMO_VISITOR_ESCORT'],
    zoneGrants: [{ zoneName: 'North Atrium Lobby', accessLevel: 'entry' }],
  },
  {
    email: 'omar.farooq@example.com',
    fullName: 'Omar Farooq',
    department: 'Campus Reception',
    roleNames: ['DEMO_VISITOR_ESCORT'],
    zoneGrants: [{ zoneName: 'North Atrium Lobby', accessLevel: 'escort' }],
  },
];

export const DEMO_POLICIES: readonly DemoPolicySpec[] = [
  {
    name: 'Demo L1 Atrium Baseline',
    zoneName: 'North Atrium Lobby',
    requiredRoleName: 'DEMO_FACILITY_STAFF',
    requiredPermission: 'zone:enter',
    requireZoneAccessGrant: true,
    requiredPostureChecks: ['warp_connected'],
    allowedHours: null,
    maxRiskScore: 70,
    priority: 90,
  },
  {
    name: 'Demo L2 Operations Workhours',
    zoneName: 'Operations & Engineering Wing',
    requiredRoleName: 'DEMO_FACILITY_STAFF',
    requiredPermission: 'zone:enter',
    requireZoneAccessGrant: true,
    requiredPostureChecks: ['warp_connected', 'firewall'],
    allowedHours: { daysUtc: [1, 2, 3, 4, 5], startHourUtc: 6, endHourUtc: 20 },
    maxRiskScore: 60,
    priority: 75,
  },
  {
    name: 'Demo L3 Server Hall Unlock',
    zoneName: 'Primary Server Hall',
    requiredRoleName: 'DEMO_SYSTEMS_ENGINEER',
    requiredPermission: 'zone:unlock',
    requireZoneAccessGrant: true,
    requiredPostureChecks: ['warp_connected', 'disk_encryption', 'firewall'],
    allowedHours: null,
    maxRiskScore: 45,
    priority: 50,
  },
  {
    name: 'Demo L4 Network Core Strict Gate',
    zoneName: 'Zero Trust Network Core',
    requiredRoleName: 'DEMO_SYSTEMS_ENGINEER',
    requiredPermission: 'zone:unlock',
    requireZoneAccessGrant: true,
    requiredPostureChecks: [
      'warp_connected',
      'disk_encryption',
      'firewall',
      'os_compliance',
    ],
    allowedHours: null,
    maxRiskScore: 30,
    priority: 30,
  },
  {
    name: 'Demo L5 Vault Emergency Protocol',
    zoneName: 'Executive & Cryo Vault',
    requiredRoleName: 'DEMO_SECURITY_RESPONDER',
    requiredPermission: 'zone:lockdown',
    requireZoneAccessGrant: true,
    requiredPostureChecks: [
      'warp_connected',
      'disk_encryption',
      'firewall',
      'os_compliance',
    ],
    allowedHours: null,
    maxRiskScore: 20,
    priority: 15,
  },
];

export const DEMO_LOCKS: readonly DemoLockSpec[] = [
  {
    name: 'Atrium Turnstile 01',
    zoneName: 'North Atrium Lobby',
    description: 'Main campus reception badge gate',
    relockTtlSec: 15,
    offlineMode: false,
  },
  {
    name: 'Engineering Wing Badge Door',
    zoneName: 'Operations & Engineering Wing',
    description: 'North corridor engineering entrance',
    relockTtlSec: 12,
    offlineMode: false,
  },
  {
    name: 'Server Hall Mantrap North',
    zoneName: 'Primary Server Hall',
    description: 'Dual-door mantrap leading to compute racks',
    relockTtlSec: 10,
    offlineMode: false,
  },
  {
    name: 'Network Core Airlock Door',
    zoneName: 'Zero Trust Network Core',
    description: 'BGP backbone and HSM cage entry door',
    relockTtlSec: 8,
    offlineMode: false,
  },
  {
    name: 'Cryo Vault Primary Seal',
    zoneName: 'Executive & Cryo Vault',
    description: 'Level-5 vault electromechanical lock',
    relockTtlSec: 5,
    offlineMode: false,
  },
];

const TOTAL_ROLE_ASSIGNMENTS = DEMO_EMPLOYEES.reduce(
  (acc, emp) => acc + emp.roleNames.length,
  0,
);
const TOTAL_ZONE_GRANTS = DEMO_EMPLOYEES.reduce(
  (acc, emp) => acc + emp.zoneGrants.length,
  0,
);

export const DEMO_DATASET_PLAN: readonly DemoCategoryPlan[] = [
  {
    key: 'zones',
    label: 'Facility Zones',
    description: 'Sensitivity levels 1–5 across campus buildings',
    plannedCount: DEMO_ZONES.length,
  },
  {
    key: 'roles',
    label: 'Operational Roles',
    description: 'Scoped RBAC roles mapped to operational permissions',
    plannedCount: DEMO_ROLES.length,
  },
  {
    key: 'employees',
    label: 'Fictional Employees',
    description: 'Reserved @example.com identities preserving existing staff',
    plannedCount: DEMO_EMPLOYEES.length,
  },
  {
    key: 'policies',
    label: 'Zero Trust Policies',
    description: 'Zone-linked PDP policies with posture & risk gates',
    plannedCount: DEMO_POLICIES.length,
  },
  {
    key: 'locks',
    label: 'Virtual Smart Locks',
    description: 'LockCoordinatorDO-synchronized doors per facility zone',
    plannedCount: DEMO_LOCKS.length,
  },
  {
    key: 'employeeRoles',
    label: 'Employee Role Assignments',
    description: 'Bind demo staff to operational RBAC roles',
    plannedCount: TOTAL_ROLE_ASSIGNMENTS,
  },
  {
    key: 'zoneAccess',
    label: 'Employee Zone Access Grants',
    description: 'Per-zone physical clearance grants for demo staff',
    plannedCount: TOTAL_ZONE_GRANTS,
  },
];

export function isStagingDemoEligible(
  hostname: string | null | undefined,
  role: MembershipRole,
): boolean {
  return (
    typeof hostname === 'string' &&
    hostname.trim().toLowerCase() === STAGING_DEMO_HOSTNAME &&
    role === 'organization_owner'
  );
}

export function createInitialDemoReport(): DemoRunReport {
  const categories = {} as Record<DemoCategoryKey, DemoCategoryProgress>;
  let plannedTotal = 0;

  for (const plan of DEMO_DATASET_PLAN) {
    plannedTotal += plan.plannedCount;
    categories[plan.key] = {
      key: plan.key,
      label: plan.label,
      planned: plan.plannedCount,
      processed: 0,
      created: 0,
      skipped: 0,
      failed: 0,
      status: 'pending',
      errors: [],
    };
  }

  return {
    status: 'idle',
    categories,
    totals: {
      planned: plannedTotal,
      created: 0,
      skipped: 0,
      failed: 0,
    },
    fatalError: null,
    startedAt: null,
    finishedAt: null,
  };
}

function cloneReport(report: DemoRunReport): DemoRunReport {
  const categories = {} as Record<DemoCategoryKey, DemoCategoryProgress>;
  let created = 0;
  let skipped = 0;
  let failed = 0;

  for (const plan of DEMO_DATASET_PLAN) {
    const src = report.categories[plan.key];
    categories[plan.key] = { ...src, errors: [...src.errors] };
    created += src.created;
    skipped += src.skipped;
    failed += src.failed;
  }

  return {
    ...report,
    categories,
    totals: {
      planned: report.totals.planned,
      created,
      skipped,
      failed,
    },
  };
}

function formatStepError(label: string, err: unknown): string {
  if (err instanceof ApiError) {
    return `${label}: ${err.message} (${err.code}, HTTP ${err.status})`;
  }
  return `${label}: ${err instanceof Error ? err.message : 'Unexpected failure'}`;
}

export async function runDemoDatasetGeneration(
  client: AegisApiClient,
  options: {
    hostname: string | null | undefined;
    role: MembershipRole;
    onProgress?: (report: DemoRunReport) => void;
  },
): Promise<DemoRunReport> {
  if (!isStagingDemoEligible(options.hostname, options.role)) {
    throw new Error(
      `Demo Data Generator is restricted to ${STAGING_DEMO_HOSTNAME} and organization_owner role.`,
    );
  }

  const report = createInitialDemoReport();
  report.status = 'running';
  report.startedAt = Date.now();
  const emit = () => options.onProgress?.(cloneReport(report));
  emit();

  const recordOutcome = (
    key: DemoCategoryKey,
    outcome: 'created' | 'skipped' | 'failed',
    errorMsg?: string,
  ) => {
    const cat = report.categories[key];
    cat.processed += 1;
    cat[outcome] += 1;
    if (errorMsg) cat.errors.push(errorMsg);
    emit();
  };

  const finishCategory = (key: DemoCategoryKey) => {
    const cat = report.categories[key];
    cat.status = cat.failed > 0 ? 'partial_failure' : 'completed';
    emit();
  };

  try {
    // ------------------------------------------------------------------
    // 1. Facility Zones
    // ------------------------------------------------------------------
    report.categories.zones.status = 'running';
    emit();

    const zonesRes = await client.listZones();
    const zoneByName = new Map<string, ZoneRecord>();
    for (const z of zonesRes.zones) {
      zoneByName.set(z.name.trim().toLowerCase(), z);
    }

    for (const spec of DEMO_ZONES) {
      const existing = zoneByName.get(spec.name.toLowerCase());
      if (existing) {
        recordOutcome('zones', 'skipped');
        continue;
      }
      try {
        const res = await client.createZone(spec);
        zoneByName.set(res.zone.name.trim().toLowerCase(), res.zone);
        recordOutcome('zones', 'created');
      } catch (err) {
        recordOutcome('zones', 'failed', formatStepError(spec.name, err));
      }
    }
    finishCategory('zones');

    // ------------------------------------------------------------------
    // 2. Operational Roles (resolved against real permissions catalog)
    // ------------------------------------------------------------------
    report.categories.roles.status = 'running';
    emit();

    const [rolesRes, permsRes] = await Promise.all([
      client.listRoles(),
      client.listPermissions(),
    ]);
    const roleByName = new Map<string, RoleRecord>();
    for (const r of rolesRes.roles) {
      roleByName.set(r.name.trim().toUpperCase(), r);
    }
    const opPermIdByAction = new Map<string, PermissionRecord>();
    for (const p of permsRes.permissions) {
      if (p.scope === 'operational') {
        opPermIdByAction.set(p.resourceAction, p);
      }
    }

    for (const spec of DEMO_ROLES) {
      const existing = roleByName.get(spec.name.toUpperCase());
      if (existing) {
        recordOutcome('roles', 'skipped');
        continue;
      }
      const permissionIds: string[] = [];
      let missingPerm: string | null = null;
      for (const action of spec.permissionActions) {
        const perm = opPermIdByAction.get(action);
        if (!perm) {
          missingPerm = action;
          break;
        }
        permissionIds.push(perm.id);
      }
      if (missingPerm) {
        recordOutcome(
          'roles',
          'failed',
          `${spec.name}: Missing operational permission '${missingPerm}' in catalog`,
        );
        continue;
      }
      try {
        const res = await client.createRole({
          name: spec.name,
          description: spec.description,
          priority: spec.priority,
          permissionIds,
        });
        roleByName.set(res.role.name.trim().toUpperCase(), res.role);
        recordOutcome('roles', 'created');
      } catch (err) {
        recordOutcome('roles', 'failed', formatStepError(spec.name, err));
      }
    }
    finishCategory('roles');

    // ------------------------------------------------------------------
    // 3. Employees (preserving existing employee records)
    // ------------------------------------------------------------------
    report.categories.employees.status = 'running';
    emit();

    const employeesRes = await client.listEmployees();
    const employeeByEmail = new Map<string, EmployeeRecord>();
    for (const emp of employeesRes.employees) {
      employeeByEmail.set(emp.email.trim().toLowerCase(), emp);
    }

    for (const spec of DEMO_EMPLOYEES) {
      const existing = employeeByEmail.get(spec.email.toLowerCase());
      if (existing) {
        recordOutcome('employees', 'skipped');
        continue;
      }
      try {
        const res = await client.createEmployee({
          email: spec.email,
          fullName: spec.fullName,
          department: spec.department,
          status: 'active',
        });
        employeeByEmail.set(
          res.employee.email.trim().toLowerCase(),
          res.employee,
        );
        recordOutcome('employees', 'created');
      } catch (err) {
        recordOutcome('employees', 'failed', formatStepError(spec.email, err));
      }
    }
    finishCategory('employees');

    // ------------------------------------------------------------------
    // 4. Zero Trust Policies (linked by created/resolved zoneId & roleId)
    // ------------------------------------------------------------------
    report.categories.policies.status = 'running';
    emit();

    const policiesRes = await client.listPolicies();
    const existingPolicyNames = new Set(
      policiesRes.policies.map((p) => p.name.trim().toLowerCase()),
    );

    for (const spec of DEMO_POLICIES) {
      if (existingPolicyNames.has(spec.name.toLowerCase())) {
        recordOutcome('policies', 'skipped');
        continue;
      }
      const zone = zoneByName.get(spec.zoneName.toLowerCase());
      const role = roleByName.get(spec.requiredRoleName.toUpperCase());
      if (!zone || !role) {
        recordOutcome(
          'policies',
          'failed',
          `${spec.name}: Missing prerequisite ${!zone ? `zone '${spec.zoneName}'` : `role '${spec.requiredRoleName}'`}`,
        );
        continue;
      }
      try {
        await client.createPolicy({
          name: spec.name,
          zoneId: zone.id,
          requiredRoleId: role.id,
          requiredPermission: spec.requiredPermission,
          requireZoneAccessGrant: spec.requireZoneAccessGrant,
          requiredPostureChecks: spec.requiredPostureChecks,
          allowedHours: spec.allowedHours,
          maxRiskScore: spec.maxRiskScore,
          priority: spec.priority,
        });
        existingPolicyNames.add(spec.name.toLowerCase());
        recordOutcome('policies', 'created');
      } catch (err) {
        recordOutcome('policies', 'failed', formatStepError(spec.name, err));
      }
    }
    finishCategory('policies');

    // ------------------------------------------------------------------
    // 5. Virtual Smart Locks (DO-synchronized via POST /api/locks)
    // ------------------------------------------------------------------
    report.categories.locks.status = 'running';
    emit();

    const locksRes = await client.listLocks();
    const existingLockKeys = new Set(
      locksRes.locks.map(
        (l) => `${l.door.zoneId}::${l.door.name.trim().toLowerCase()}`,
      ),
    );

    for (const spec of DEMO_LOCKS) {
      const zone = zoneByName.get(spec.zoneName.toLowerCase());
      if (!zone) {
        recordOutcome(
          'locks',
          'failed',
          `${spec.name}: Missing prerequisite zone '${spec.zoneName}'`,
        );
        continue;
      }
      const key = `${zone.id}::${spec.name.toLowerCase()}`;
      if (existingLockKeys.has(key)) {
        recordOutcome('locks', 'skipped');
        continue;
      }
      try {
        await client.registerLock({
          zoneId: zone.id,
          name: spec.name,
          description: spec.description,
          relockTtlSec: spec.relockTtlSec,
          offlineMode: spec.offlineMode,
        });
        existingLockKeys.add(key);
        recordOutcome('locks', 'created');
      } catch (err) {
        recordOutcome('locks', 'failed', formatStepError(spec.name, err));
      }
    }
    finishCategory('locks');

    // ------------------------------------------------------------------
    // 6. Employee-Role Assignments
    // ------------------------------------------------------------------
    report.categories.employeeRoles.status = 'running';
    emit();

    for (const empSpec of DEMO_EMPLOYEES) {
      const emp = employeeByEmail.get(empSpec.email.toLowerCase());
      if (!emp) {
        for (const roleName of empSpec.roleNames) {
          recordOutcome(
            'employeeRoles',
            'failed',
            `${empSpec.email} -> ${roleName}: Employee record unavailable`,
          );
        }
        continue;
      }

      let existingRoleIds: Set<string>;
      let empStatus = emp.status;
      try {
        const detail = await client.getEmployeeDetail(emp.id);
        empStatus = detail.employee.status;
        existingRoleIds = new Set(detail.roles.map((r) => r.roleId));
      } catch (err) {
        for (const roleName of empSpec.roleNames) {
          recordOutcome(
            'employeeRoles',
            'failed',
            formatStepError(`${empSpec.email} -> ${roleName}`, err),
          );
        }
        continue;
      }

      for (const roleName of empSpec.roleNames) {
        const role = roleByName.get(roleName.toUpperCase());
        if (!role) {
          recordOutcome(
            'employeeRoles',
            'failed',
            `${empSpec.email} -> ${roleName}: Role record unavailable`,
          );
          continue;
        }
        if (existingRoleIds.has(role.id)) {
          recordOutcome('employeeRoles', 'skipped');
          continue;
        }
        if (empStatus !== 'active') {
          recordOutcome('employeeRoles', 'skipped');
          continue;
        }
        try {
          await client.assignEmployeeRole(emp.id, { roleId: role.id });
          existingRoleIds.add(role.id);
          recordOutcome('employeeRoles', 'created');
        } catch (err) {
          recordOutcome(
            'employeeRoles',
            'failed',
            formatStepError(`${empSpec.email} -> ${roleName}`, err),
          );
        }
      }
    }
    finishCategory('employeeRoles');

    // ------------------------------------------------------------------
    // 7. Employee-Zone Access Grants
    // ------------------------------------------------------------------
    report.categories.zoneAccess.status = 'running';
    emit();

    const zoneGrantsByZoneId = new Map<string, Set<string>>();
    for (const zoneSpec of DEMO_ZONES) {
      const zone = zoneByName.get(zoneSpec.name.toLowerCase());
      if (!zone) continue;
      try {
        const accessRes = await client.listZoneAccess(zone.id);
        zoneGrantsByZoneId.set(
          zone.id,
          new Set(accessRes.assignments.map((a) => a.employeeId)),
        );
      } catch {
        // Leave missing; individual grant attempts below will report exact error
      }
    }

    for (const empSpec of DEMO_EMPLOYEES) {
      const emp = employeeByEmail.get(empSpec.email.toLowerCase());
      for (const grant of empSpec.zoneGrants) {
        const zone = zoneByName.get(grant.zoneName.toLowerCase());
        if (!emp || !zone) {
          recordOutcome(
            'zoneAccess',
            'failed',
            `${empSpec.email} -> ${grant.zoneName}: Missing prerequisite ${!emp ? 'employee' : 'zone'}`,
          );
          continue;
        }
        const existingEmpIds = zoneGrantsByZoneId.get(zone.id);
        if (existingEmpIds?.has(emp.id)) {
          recordOutcome('zoneAccess', 'skipped');
          continue;
        }
        if (emp.status !== 'active' || zone.status === 'inactive') {
          recordOutcome('zoneAccess', 'skipped');
          continue;
        }
        try {
          await client.grantZoneAccess(zone.id, {
            employeeId: emp.id,
            accessLevel: grant.accessLevel,
          });
          if (existingEmpIds) {
            existingEmpIds.add(emp.id);
          } else {
            zoneGrantsByZoneId.set(zone.id, new Set([emp.id]));
          }
          recordOutcome('zoneAccess', 'created');
        } catch (err) {
          recordOutcome(
            'zoneAccess',
            'failed',
            formatStepError(`${empSpec.email} -> ${grant.zoneName}`, err),
          );
        }
      }
    }
    finishCategory('zoneAccess');

    const finalReport = cloneReport(report);
    finalReport.finishedAt = Date.now();
    finalReport.status =
      finalReport.totals.failed > 0 ? 'partial_failure' : 'completed';
    options.onProgress?.(cloneReport(finalReport));
    return finalReport;
  } catch (err) {
    const failedReport = cloneReport(report);
    failedReport.status = 'error';
    failedReport.fatalError = formatStepError('Generator aborted', err);
    failedReport.finishedAt = Date.now();
    options.onProgress?.(cloneReport(failedReport));
    return failedReport;
  }
}
