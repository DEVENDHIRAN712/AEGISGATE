import { beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { env } from 'cloudflare:test';
import seedSql from '../../seeds/local_seed.sql?raw';
import { clearJwksCache } from '../../worker/auth/cfAccess';
import { encodeBytesToBase64Url } from '../../worker/auth/jwt';
import type { Env } from '../../worker/env';
import { handleWorkerFetch } from '../../worker/index';
import { AegisApiClient, ApiError, createApiClient } from '../../web/api/client';
import {
  formatCreateErrorMessage,
  getAdminCapabilities,
  validateEmployeeForm,
  validateLockForm,
  validatePolicyForm,
  validateRoleForm,
  validateZoneForm,
} from '../../web/console/forms';

const migrationModules = (
  import.meta as unknown as {
    glob: (
      pattern: string,
      opts: { query: string; import: string; eager: boolean },
    ) => Record<string, string>;
  }
).glob('../../migrations/*.sql', {
  query: '?raw',
  import: 'default',
  eager: true,
});

const ORDERED_MIGRATIONS = Object.entries(migrationModules)
  .map(([path, sql]) => ({
    name: path.split('/').pop() ?? path,
    sql,
  }))
  .sort((a, b) => a.name.localeCompare(b.name));

const TEST_TEAM_DOMAIN = 'https://aegisgate-test.cloudflareaccess.com';
const TEST_AUD = 'aegisgate-test-aud-tag-001';

function stripSqlComments(sql: string): string {
  return sql
    .split('\n')
    .filter((line) => !line.trimStart().startsWith('--'))
    .join('\n');
}

async function applySqlScript(db: D1Database, rawSql: string): Promise<void> {
  const cleaned = stripSqlComments(rawSql);
  const statements = cleaned
    .split(';')
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
  for (const stmt of statements) {
    await db.prepare(stmt).run();
  }
}

async function applyMigrationSql(
  db: D1Database,
  migrationName: string,
  rawSql: string,
): Promise<void> {
  if (migrationName.startsWith('0017_')) {
    const cleaned = stripSqlComments(rawSql)
      .replace(/\r?\n/g, ' ')
      .trim();
    if (cleaned.length > 0) {
      await db.exec(cleaned);
    }
    return;
  }
  await applySqlScript(db, rawSql);
}

async function generateRsaSigningPair(kid: string) {
  const keyPair = (await crypto.subtle.generateKey(
    {
      name: 'RSASSA-PKCS1-v1_5',
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-256',
    },
    true,
    ['sign', 'verify'],
  )) as CryptoKeyPair;
  const publicJwk = (await crypto.subtle.exportKey(
    'jwk',
    keyPair.publicKey,
  )) as JsonWebKey;
  return {
    kid,
    privateKey: keyPair.privateKey,
    publicJwk: { ...publicJwk, kid, alg: 'RS256', use: 'sig' },
  };
}

async function signRs256Jwt(
  payload: Record<string, unknown>,
  privateKey: CryptoKey,
  kid: string,
): Promise<string> {
  const headerB64 = encodeBytesToBase64Url(
    new TextEncoder().encode(JSON.stringify({ alg: 'RS256', kid, typ: 'JWT' })),
  );
  const payloadB64 = encodeBytesToBase64Url(
    new TextEncoder().encode(JSON.stringify(payload)),
  );
  const signingInput = `${headerB64}.${payloadB64}`;
  const sig = new Uint8Array(
    await crypto.subtle.sign(
      'RSASSA-PKCS1-v1_5',
      privateKey,
      new TextEncoder().encode(signingInput),
    ),
  );
  return `${signingInput}.${encodeBytesToBase64Url(sig)}`;
}

describe('Phase 10: Operational Management Create Workflows', () => {
  let signingKey: Awaited<ReturnType<typeof generateRsaSigningPair>>;
  const typedEnv = env as unknown as Env;

  function makeTestEnv(overrides: Partial<Env> = {}): Env {
    return {
      ...typedEnv,
      ENVIRONMENT: 'production',
      SIMULATED_POSTURE_ENABLED: 'false',
      CF_ACCESS_TEAM_DOMAIN: TEST_TEAM_DOMAIN,
      CF_ACCESS_AUD: TEST_AUD,
      ALLOWED_ORIGIN: 'https://console.aegisgate.example',
      ...overrides,
    };
  }

  const mockJwksFetcher: typeof fetch = async (input) => {
    const url =
      typeof input === 'string'
        ? input
        : input instanceof URL
          ? input.toString()
          : input.url;
    if (url === `${TEST_TEAM_DOMAIN}/cdn-cgi/access/certs`) {
      return Response.json({ keys: [signingKey.publicJwk] });
    }
    return new Response('Not Found', { status: 404 });
  };

  async function issueCfJwt(
    email: string,
    sub: string,
    nowMs = Date.now(),
  ): Promise<string> {
    const nowSec = Math.floor(nowMs / 1000);
    return signRs256Jwt(
      {
        aud: [TEST_AUD],
        email,
        sub,
        iss: TEST_TEAM_DOMAIN,
        iat: nowSec - 60,
        exp: nowSec + 3600,
      },
      signingKey.privateKey,
      signingKey.kid,
    );
  }

  function createWorkerClient(options: {
    token?: string;
    orgId?: string | null;
    envOverrides?: Partial<Env>;
    nowMs?: number;
  }): AegisApiClient {
    const fetcher: typeof fetch = async (input, init) => {
      const headers = new Headers(init?.headers);
      if (options.token) {
        headers.set('Cf-Access-Jwt-Assertion', options.token);
      }
      const reqUrl =
        typeof input === 'string' && input.startsWith('/')
          ? `https://console.aegisgate.example${input}`
          : String(input);
      const req = new Request(reqUrl, {
        method: init?.method ?? 'GET',
        headers,
        body: init?.body,
      });
      return handleWorkerFetch(req, makeTestEnv(options.envOverrides), {
        fetcher: mockJwksFetcher,
        nowMs: options.nowMs ?? Date.now(),
      });
    };
    return createApiClient({
      orgId: options.orgId,
      fetcher,
    });
  }

  beforeAll(async () => {
    for (const mig of ORDERED_MIGRATIONS) {
      await applyMigrationSql(typedEnv.DB, mig.name, mig.sql);
    }
    await applySqlScript(typedEnv.DB, seedSql);
    signingKey = await generateRsaSigningPair('phase10-key-1');
  });

  beforeEach(() => {
    clearJwksCache();
  });

  it('validates form drafts and maps admin role capabilities consistently with backend rules', () => {
    expect(getAdminCapabilities('organization_owner')).toEqual({
      canManageEmployees: true,
      canManageZones: true,
      canCreateLevel5Zone: true,
      canAssignRestrictedZoneOverride: true,
      canManageRoles: true,
      canAssignPrivilegedRoles: true,
      canManagePolicies: true,
      canManagePrivilegedPolicies: true,
      canManageLocks: true,
    });
    expect(getAdminCapabilities('security_operator')).toEqual({
      canManageEmployees: false,
      canManageZones: true,
      canCreateLevel5Zone: false,
      canAssignRestrictedZoneOverride: false,
      canManageRoles: false,
      canAssignPrivilegedRoles: false,
      canManagePolicies: false,
      canManagePrivilegedPolicies: false,
      canManageLocks: false,
    });
    expect(getAdminCapabilities('read_only').canManageZones).toBe(false);

    const badEmp = validateEmployeeForm({
      email: 'not-an-email',
      fullName: ' ',
      department: '',
      status: 'active',
    });
    expect(badEmp.ok).toBe(false);

    const goodEmp = validateEmployeeForm({
      email: '  New.User@NorthStar.Example ',
      fullName: '  New User ',
      department: ' Ops ',
      status: 'active',
    });
    expect(goodEmp).toEqual({
      ok: true,
      payload: {
        email: 'new.user@northstar.example',
        fullName: 'New User',
        department: 'Ops',
        status: 'active',
      },
    });

    expect(
      validateZoneForm(
        { name: 'Vault 5', facility: 'HQ', sensitivityLevel: '5' },
        'security_operator',
      ).ok,
    ).toBe(false);
    expect(
      validateZoneForm(
        { name: 'Vault 5', facility: 'HQ', sensitivityLevel: '5' },
        'security_admin',
      ).ok,
    ).toBe(true);

    const samplePerms = [
      {
        id: 'perm-op-entry',
        resourceAction: 'zone:enter',
        scope: 'operational' as const,
        description: 'Entry',
        isPrivileged: false,
      },
      {
        id: 'perm-op-lockdown',
        resourceAction: 'zone:lockdown',
        scope: 'operational' as const,
        description: 'Lockdown',
        isPrivileged: true,
      },
      {
        id: 'perm-emp-manage',
        resourceAction: 'employees:manage',
        scope: 'administrative' as const,
        description: 'Admin',
        isPrivileged: true,
      },
    ];
    expect(
      validateRoleForm(
        {
          name: 'bad-role-name',
          description: '',
          priority: '50',
          permissionIds: ['perm-op-entry'],
        },
        samplePerms,
        'organization_owner',
      ).ok,
    ).toBe(false);
    expect(
      validateRoleForm(
        {
          name: 'ADMIN_LEAK',
          description: '',
          priority: '50',
          permissionIds: ['perm-emp-manage'],
        },
        samplePerms,
        'organization_owner',
      ).ok,
    ).toBe(false);
    expect(
      validateRoleForm(
        {
          name: 'SEC_ESCALATION',
          description: '',
          priority: '10',
          permissionIds: ['perm-op-entry'],
        },
        samplePerms,
        'security_admin',
      ).ok,
    ).toBe(false);
    expect(
      validateRoleForm(
        {
          name: 'LOCKDOWN_OPS',
          description: '',
          priority: '30',
          permissionIds: ['perm-op-lockdown'],
        },
        samplePerms,
        'security_admin',
      ).ok,
    ).toBe(false);

    expect(
      validatePolicyForm(
        {
          name: 'No Posture',
          zoneId: '',
          requiredRoleId: '',
          requiredPermission: 'zone:enter',
          requireZoneAccessGrant: true,
          requiredPostureChecks: [],
          enableAllowedHours: false,
          daysUtc: [1],
          startHourUtc: '8',
          endHourUtc: '18',
          maxRiskScore: '59',
          priority: '100',
          effectiveFromIso: '',
          expiresAtIso: '',
        },
        [],
        'organization_owner',
      ).ok,
    ).toBe(false);

    expect(
      validatePolicyForm(
        {
          name: 'Inverted Time Window',
          zoneId: '',
          requiredRoleId: '',
          requiredPermission: 'zone:enter',
          requireZoneAccessGrant: true,
          requiredPostureChecks: ['warp_connected'],
          enableAllowedHours: false,
          daysUtc: [1],
          startHourUtc: '8',
          endHourUtc: '18',
          maxRiskScore: '59',
          priority: '100',
          effectiveFromIso: '2026-12-03T12:00:00Z',
          expiresAtIso: '2026-12-03T11:00:00Z',
        },
        [],
        'organization_owner',
      ).ok,
    ).toBe(false);

    expect(
      validateLockForm({
        zoneId: '',
        name: 'Door 1',
        description: '',
        relockTtlSec: '10',
        offlineMode: false,
      }).ok,
    ).toBe(false);

    const err503 = formatCreateErrorMessage(
      new ApiError(
        503,
        'audit_persistence_pending',
        'Door registered in coordinator, but audit log persistence is pending reconciliation',
      ),
    );
    expect(err503.requiresRefresh).toBe(true);
  });

  it('creates organization-scoped employees, enforces duplicates, and blocks unauthorized roles', async () => {
    const adminJwt = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
    );
    const readOnlyJwt = await issueCfJwt(
      'grace.lin@northstar.example',
      'cf-sub-grace-006',
    );
    const operatorJwt = await issueCfJwt(
      'elena.rostova@meridian.example',
      'cf-sub-elena-004',
    );

    const aliceClient = createWorkerClient({
      token: adminJwt,
      orgId: 'org-northstar',
    });
    const created = await aliceClient.createEmployee({
      email: 'phase10.engineer@northstar.example',
      fullName: 'Linus Torvalds',
      department: 'Kernel Infrastructure',
    });
    expect(created.employee.orgId).toBe('org-northstar');
    expect(created.employee.status).toBe('active');

    const listedNorthstar = await aliceClient.listEmployees();
    expect(
      listedNorthstar.employees.some((e) => e.id === created.employee.id),
    ).toBe(true);

    // Org isolation: Meridian operator does not see Northstar's newly created employee
    const elenaClient = createWorkerClient({
      token: operatorJwt,
      orgId: 'org-meridian',
    });
    const listedMeridian = await elenaClient.listEmployees();
    expect(
      listedMeridian.employees.some((e) => e.id === created.employee.id),
    ).toBe(false);

    // Duplicate email rejected with 409
    await expect(
      aliceClient.createEmployee({
        email: 'phase10.engineer@northstar.example',
        fullName: 'Duplicate Name',
        department: 'Ops',
      }),
    ).rejects.toMatchObject({ status: 409, code: 'employee_exists' });

    // Unauthorized (401) & insufficient permission (403)
    const anonClient = createWorkerClient({ orgId: 'org-northstar' });
    await expect(
      anonClient.createEmployee({
        email: 'anon@northstar.example',
        fullName: 'Anon',
        department: 'Ops',
      }),
    ).rejects.toMatchObject({ status: 401 });

    const graceClient = createWorkerClient({
      token: readOnlyJwt,
      orgId: 'org-northstar',
    });
    await expect(
      graceClient.createEmployee({
        email: 'ro@northstar.example',
        fullName: 'Read Only Attempt',
        department: 'Ops',
      }),
    ).rejects.toMatchObject({ status: 403 });

    await expect(
      elenaClient.createEmployee({
        email: 'op@meridian.example',
        fullName: 'Operator Attempt',
        department: 'Grid',
      }),
    ).rejects.toMatchObject({ status: 403 });
  });

  it('creates facility zones and enforces L5 authority and duplicates', async () => {
    const adminJwt = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
    );
    const operatorJwt = await issueCfJwt(
      'elena.rostova@meridian.example',
      'cf-sub-elena-004',
    );
    const readOnlyJwt = await issueCfJwt(
      'grace.lin@northstar.example',
      'cf-sub-grace-006',
    );

    const aliceClient = createWorkerClient({
      token: adminJwt,
      orgId: 'org-northstar',
    });
    const zoneRes = await aliceClient.createZone({
      name: 'Cleanroom Phase10',
      facility: 'Northstar Campus C',
      sensitivityLevel: 5,
    });
    expect(zoneRes.zone.orgId).toBe('org-northstar');
    expect(zoneRes.zone.sensitivityLevel).toBe(5);

    const zonesList = await aliceClient.listZones();
    expect(zonesList.zones.some((z) => z.id === zoneRes.zone.id)).toBe(true);

    await expect(
      aliceClient.createZone({
        name: 'Cleanroom Phase10',
        facility: 'Northstar Campus C',
        sensitivityLevel: 3,
      }),
    ).rejects.toMatchObject({ status: 409, code: 'zone_exists' });

    const elenaClient = createWorkerClient({
      token: operatorJwt,
      orgId: 'org-meridian',
    });
    const opZone = await elenaClient.createZone({
      name: 'Operator L2 Bay',
      facility: 'Grid Depot',
      sensitivityLevel: 2,
    });
    expect(opZone.zone.sensitivityLevel).toBe(2);

    await expect(
      elenaClient.createZone({
        name: 'Operator L5 Attempt',
        facility: 'Grid Depot',
        sensitivityLevel: 5,
      }),
    ).rejects.toMatchObject({ status: 403 });

    const graceClient = createWorkerClient({
      token: readOnlyJwt,
      orgId: 'org-northstar',
    });
    await expect(
      graceClient.createZone({
        name: 'ReadOnly Zone',
        facility: 'HQ',
        sensitivityLevel: 1,
      }),
    ).rejects.toMatchObject({ status: 403 });
  });

  it('creates operational roles from the permissions catalog and blocks privilege escalation', async () => {
    const adminJwt = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
    );
    const ownerJwt = await issueCfJwt(
      'frank.hale@northstar.example',
      'cf-sub-frank-005',
    );
    const readOnlyJwt = await issueCfJwt(
      'grace.lin@northstar.example',
      'cf-sub-grace-006',
    );

    const aliceClient = createWorkerClient({
      token: adminJwt,
      orgId: 'org-northstar',
    });
    const perms = await aliceClient.listPermissions();
    const opEntry = perms.permissions.find(
      (p) => p.scope === 'operational' && p.resourceAction === 'zone:enter',
    )!;
    const opLockdown = perms.permissions.find(
      (p) => p.scope === 'operational' && p.resourceAction === 'zone:lockdown',
    )!;

    const created = await aliceClient.createRole({
      name: 'LAB_SPECIALIST',
      description: 'Lab entry access role',
      priority: 55,
      permissionIds: [opEntry.id],
    });
    expect(created.role.name).toBe('LAB_SPECIALIST');
    expect(created.role.permissions.map((p) => p.resourceAction)).toEqual([
      'zone:enter',
    ]);

    // security_admin blocked from privileged permission or priority < 20
    await expect(
      aliceClient.createRole({
        name: 'PRIVILEGED_BY_ADMIN',
        priority: 50,
        permissionIds: [opLockdown.id],
      }),
    ).rejects.toMatchObject({ status: 403, code: 'privilege_escalation_denied' });

    await expect(
      aliceClient.createRole({
        name: 'LOW_PRIO_BY_ADMIN',
        priority: 10,
        permissionIds: [opEntry.id],
      }),
    ).rejects.toMatchObject({ status: 403, code: 'privilege_escalation_denied' });

    // organization_owner succeeds with priority < 20 + privileged permission
    const ownerClient = createWorkerClient({
      token: ownerJwt,
      orgId: 'org-northstar',
    });
    const ownerRole = await ownerClient.createRole({
      name: 'INCIDENT_COMMANDER',
      description: 'Emergency responder',
      priority: 12,
      permissionIds: [opEntry.id, opLockdown.id],
    });
    expect(ownerRole.role.priority).toBe(12);
    expect(ownerRole.role.permissions.length).toBe(2);

    const graceClient = createWorkerClient({
      token: readOnlyJwt,
      orgId: 'org-northstar',
    });
    await expect(
      graceClient.createRole({
        name: 'RO_ROLE',
        priority: 80,
        permissionIds: [opEntry.id],
      }),
    ).rejects.toMatchObject({ status: 403 });
  });

  it('creates Zero Trust policies and virtual smart locks with DO synchronization and RBAC checks', async () => {
    const adminJwt = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
    );
    const ownerJwt = await issueCfJwt(
      'frank.hale@northstar.example',
      'cf-sub-frank-005',
    );
    const readOnlyJwt = await issueCfJwt(
      'grace.lin@northstar.example',
      'cf-sub-grace-006',
    );

    const aliceClient = createWorkerClient({
      token: adminJwt,
      orgId: 'org-northstar',
    });
    const ownerClient = createWorkerClient({
      token: ownerJwt,
      orgId: 'org-northstar',
    });
    const graceClient = createWorkerClient({
      token: readOnlyJwt,
      orgId: 'org-northstar',
    });

    // Standard policy referencing existing zone & role
    const polRes = await aliceClient.createPolicy({
      name: 'Lobby Workday Policy',
      zoneId: 'zone-ns-lobby',
      requiredRoleId: 'role-ns-emp',
      requiredPermission: 'zone:enter',
      requireZoneAccessGrant: true,
      requiredPostureChecks: ['warp_connected', 'firewall'],
      allowedHours: { daysUtc: [1, 2, 3, 4, 5], startHourUtc: 7, endHourUtc: 19 },
      maxRiskScore: 45,
      priority: 80,
    });
    expect(polRes.policy.name).toBe('Lobby Workday Policy');
    expect(polRes.policy.maxRiskScore).toBe(45);

    const policiesList = await aliceClient.listPolicies();
    expect(policiesList.policies.some((p) => p.id === polRes.policy.id)).toBe(
      true,
    );

    // security_admin blocked from privileged policy
    await expect(
      aliceClient.createPolicy({
        name: 'Admin Priority Escalation',
        priority: 5,
        requiredPostureChecks: ['warp_connected'],
      }),
    ).rejects.toMatchObject({ status: 403, code: 'privilege_escalation_denied' });

    // organization_owner allowed privileged policy
    const ownerPol = await ownerClient.createPolicy({
      name: 'Owner Emergency Override Policy',
      priority: 5,
      requiredPermission: 'zone:admin_override',
      requireZoneAccessGrant: false,
      requiredPostureChecks: ['warp_connected', 'disk_encryption'],
      maxRiskScore: 20,
    });
    expect(ownerPol.policy.priority).toBe(5);

    // read_only blocked from policy creation
    await expect(
      graceClient.createPolicy({
        name: 'RO Policy',
        requiredPostureChecks: ['warp_connected'],
      }),
    ).rejects.toMatchObject({ status: 403 });

    // Smart lock registration against existing org zone with LockCoordinatorDO sync
    const lockRes = await aliceClient.registerLock({
      zoneId: 'zone-ns-lobby',
      name: 'Lobby Turnstile Alpha',
      description: 'Main badge entry',
      relockTtlSec: 12,
      offlineMode: false,
    });
    expect(lockRes.door.status).toBe('active');
    expect(lockRes.door.relockTtlSec).toBe(12);
    expect(lockRes.liveStatus.lockState).toBe('LOCKED');

    const locksList = await aliceClient.listLocks({ zoneId: 'zone-ns-lobby' });
    expect(locksList.locks.some((l) => l.door.id === lockRes.door.id)).toBe(
      true,
    );

    const actions = await aliceClient.listLockAdminActions({
      zoneId: 'zone-ns-lobby',
    });
    expect(
      actions.actions.some(
        (a) =>
          a.doorId === lockRes.door.id && a.actionType === 'DOOR_REGISTERED',
      ),
    ).toBe(true);

    // Duplicate door rejected (409) and cross-org zone rejected (404)
    await expect(
      aliceClient.registerLock({
        zoneId: 'zone-ns-lobby',
        name: 'Lobby Turnstile Alpha',
        relockTtlSec: 10,
      }),
    ).rejects.toMatchObject({ status: 409, code: 'door_exists' });

    await expect(
      aliceClient.registerLock({
        zoneId: 'zone-md-sub',
        name: 'Cross Org Door',
        relockTtlSec: 10,
      }),
    ).rejects.toMatchObject({ status: 404, code: 'zone_not_found' });

    await expect(
      graceClient.registerLock({
        zoneId: 'zone-ns-lobby',
        name: 'ReadOnly Door',
        relockTtlSec: 10,
      }),
    ).rejects.toMatchObject({ status: 403 });
  });
});
