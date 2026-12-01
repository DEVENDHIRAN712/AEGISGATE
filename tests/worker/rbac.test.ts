import { beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { env } from 'cloudflare:test';
import migration0001 from '../../migrations/0001_identity_auth.sql?raw';
import migration0002 from '../../migrations/0002_external_identity_mappings.sql?raw';
import migration0003 from '../../migrations/0003_rbac_zones.sql?raw';
import migration0004 from '../../migrations/0004_devices_enrollment.sql?raw';
import migration0005 from '../../migrations/0005_device_posture.sql?raw';
import migration0006 from '../../migrations/0006_zero_trust_policies.sql?raw';
import migration0007 from '../../migrations/0007_decision_actor_audit.sql?raw';
import migration0008 from '../../migrations/0008_adaptive_risk.sql?raw';
import migration0009 from '../../migrations/0009_security_batch_a.sql?raw';
import seedSql from '../../seeds/local_seed.sql?raw';
import type { AuthErrorResponse } from '../../shared/types/auth';
import type {
  EmployeeDetailResponse,
  EmployeeRecord,
  PermissionRecord,
  RoleRecord,
  ZoneRecord,
} from '../../shared/types/rbac';
import { clearJwksCache } from '../../worker/auth/cfAccess';
import { encodeBytesToBase64Url } from '../../worker/auth/jwt';
import type { Env } from '../../worker/env';
import { handleWorkerFetch } from '../../worker/index';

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

describe('Phase 3: Employee Management, RBAC & Zone Tenant Security', () => {
  let signingKey: Awaited<ReturnType<typeof generateRsaSigningPair>>;
  const typedEnv = env as unknown as Env;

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

  function makeTestEnv(): Env {
    return {
      ...typedEnv,
      ENVIRONMENT: 'production',
      CF_ACCESS_TEAM_DOMAIN: TEST_TEAM_DOMAIN,
      CF_ACCESS_AUD: TEST_AUD,
    };
  }

  async function adminToken(email: string, sub: string): Promise<string> {
    const now = Math.floor(Date.now() / 1000);
    return signRs256Jwt(
      {
        iss: TEST_TEAM_DOMAIN,
        aud: TEST_AUD,
        email,
        sub,
        nbf: now - 5,
        exp: now + 300,
      },
      signingKey.privateKey,
      signingKey.kid,
    );
  }

  async function callApi(
    method: string,
    path: string,
    token: string,
    options: { orgId?: string; body?: unknown } = {},
  ): Promise<Response> {
    const headers: Record<string, string> = {
      'Cf-Access-Jwt-Assertion': token,
    };
    if (options.orgId) headers['X-Org-Id'] = options.orgId;
    if (options.body !== undefined) headers['Content-Type'] = 'application/json';

    return handleWorkerFetch(
      new Request(`https://aegisgate.example${path}`, {
        method,
        headers,
        body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
      }),
      makeTestEnv(),
      { fetcher: mockJwksFetcher },
    );
  }

  beforeAll(async () => {
    await applySqlScript(typedEnv.DB, migration0001);
    await applySqlScript(typedEnv.DB, migration0002);
    await applySqlScript(typedEnv.DB, migration0003);
    await applySqlScript(typedEnv.DB, migration0004);
    await applySqlScript(typedEnv.DB, migration0005);
    await applySqlScript(typedEnv.DB, migration0006);
    await applySqlScript(typedEnv.DB, migration0007);
    await applySqlScript(typedEnv.DB, migration0008);
    await applySqlScript(typedEnv.DB, migration0009);
    await applySqlScript(typedEnv.DB, seedSql);
    signingKey = await generateRsaSigningPair('rbac-key-1');
  });

  beforeEach(() => {
    clearJwksCache();
  });

  it('supports organization-scoped Employee CRUD and deactivation revoking zone access', async () => {
    const alice = await adminToken(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
    );

    // List employees in org-northstar only (never leaks emp-201 from org-meridian)
    const listRes = await callApi('GET', '/api/employees', alice, {
      orgId: 'org-northstar',
    });
    expect(listRes.status).toBe(200);
    const listData = (await listRes.json()) as { employees: EmployeeRecord[] };
    expect(listData.employees.every((e) => e.orgId === 'org-northstar')).toBe(
      true,
    );
    expect(listData.employees.some((e) => e.id === 'emp-201')).toBe(false);

    // Create employee
    const createRes = await callApi('POST', '/api/employees', alice, {
      orgId: 'org-northstar',
      body: {
        email: 'maya.lin@northstar.example',
        fullName: 'Maya Lin',
        department: 'BioSecurity',
      },
    });
    expect(createRes.status).toBe(201);
    const created = ((await createRes.json()) as { employee: EmployeeRecord })
      .employee;
    expect(created.orgId).toBe('org-northstar');
    expect(created.status).toBe('active');

    // Update employee
    const patchRes = await callApi('PATCH', `/api/employees/${created.id}`, alice, {
      orgId: 'org-northstar',
      body: { department: 'Applied Robotics' },
    });
    expect(patchRes.status).toBe(200);
    const patched = ((await patchRes.json()) as { employee: EmployeeRecord })
      .employee;
    expect(patched.department).toBe('Applied Robotics');

    // Grant zone access, assign role, inspect details
    const roleRes = await callApi(
      'POST',
      `/api/employees/${created.id}/roles`,
      alice,
      {
        orgId: 'org-northstar',
        body: { roleId: 'role-ns-it' },
      },
    );
    expect(roleRes.status).toBe(201);

    const grantRes = await callApi(
      'POST',
      '/api/zones/zone-ns-lobby/access',
      alice,
      {
        orgId: 'org-northstar',
        body: { employeeId: created.id, accessLevel: 'entry' },
      },
    );
    expect(grantRes.status).toBe(201);

    const detailBefore = (await (
      await callApi('GET', `/api/employees/${created.id}`, alice, {
        orgId: 'org-northstar',
      })
    ).json()) as EmployeeDetailResponse;
    expect(detailBefore.effectiveOperationalPermissions).toContain(
      'zone:unlock',
    );
    expect(detailBefore.zoneAccess[0]?.status).toBe('active');

    // Deactivate employee -> offboarded + revokes zone access + clears effective operational permissions
    const deactivateRes = await callApi(
      'POST',
      `/api/employees/${created.id}/deactivate`,
      alice,
      { orgId: 'org-northstar' },
    );
    expect(deactivateRes.status).toBe(200);

    const detailAfter = (await (
      await callApi('GET', `/api/employees/${created.id}`, alice, {
        orgId: 'org-northstar',
      })
    ).json()) as EmployeeDetailResponse;
    expect(detailAfter.employee.status).toBe('offboarded');
    expect(detailAfter.effectiveOperationalPermissions).toEqual([]);
    expect(detailAfter.zoneAccess[0]?.status).toBe('revoked');
  });

  it('enforces administrative RBAC permissions and blocks unauthorized administration', async () => {
    const graceReadOnly = await adminToken(
      'grace.lin@northstar.example',
      'cf-sub-grace-006',
    );
    const elenaOperator = await adminToken(
      'elena.rostova@meridian.example',
      'cf-sub-elena-004',
    );

    // read_only can read employees/roles/zones
    expect((await callApi('GET', '/api/employees', graceReadOnly)).status).toBe(
      200,
    );
    expect((await callApi('GET', '/api/roles', graceReadOnly)).status).toBe(200);
    expect((await callApi('GET', '/api/zones', graceReadOnly)).status).toBe(200);

    // read_only cannot mutate employees, roles, or zones
    const empWrite = await callApi('POST', '/api/employees', graceReadOnly, {
      body: {
        email: 'x@northstar.example',
        fullName: 'X',
        department: 'IT',
      },
    });
    expect(empWrite.status).toBe(403);
    expect(((await empWrite.json()) as AuthErrorResponse).code).toBe(
      'insufficient_permissions',
    );

    const roleWrite = await callApi('POST', '/api/roles', graceReadOnly, {
      body: { name: 'CONTRACTOR' },
    });
    expect(roleWrite.status).toBe(403);

    const zoneWrite = await callApi('POST', '/api/zones', graceReadOnly, {
      body: { name: 'Lab X', facility: 'HQ', sensitivityLevel: 2 },
    });
    expect(zoneWrite.status).toBe(403);

    // security_operator (elena) can manage standard zones/access, but NOT employees or roles
    const opEmpWrite = await callApi('POST', '/api/employees', elenaOperator, {
      body: {
        email: 'y@meridian.example',
        fullName: 'Y',
        department: 'Grid',
      },
    });
    expect(opEmpWrite.status).toBe(403);
    expect(((await opEmpWrite.json()) as AuthErrorResponse).code).toBe(
      'insufficient_permissions',
    );

    const opZoneCreate = await callApi('POST', '/api/zones', elenaOperator, {
      body: { name: 'Relay Yard', facility: 'Sector 2', sensitivityLevel: 3 },
    });
    expect(opZoneCreate.status).toBe(201);
  });

  it('prevents cross-tenant employee, role, and zone access', async () => {
    const aliceNorthstar = await adminToken(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
    );

    // Querying org-meridian employee (emp-201) while scoped to org-northstar fails 404
    const getCrossEmp = await callApi('GET', '/api/employees/emp-201', aliceNorthstar, {
      orgId: 'org-northstar',
    });
    expect(getCrossEmp.status).toBe(404);

    // Assigning org-meridian role (role-md-emp) to org-northstar employee (emp-101) fails 404
    const crossRoleAssign = await callApi(
      'POST',
      '/api/employees/emp-101/roles',
      aliceNorthstar,
      {
        orgId: 'org-northstar',
        body: { roleId: 'role-md-emp' },
      },
    );
    expect(crossRoleAssign.status).toBe(404);

    // Granting org-meridian employee access to org-northstar zone fails 404
    const crossZoneGrant = await callApi(
      'POST',
      '/api/zones/zone-ns-lobby/access',
      aliceNorthstar,
      {
        orgId: 'org-northstar',
        body: { employeeId: 'emp-201', accessLevel: 'entry' },
      },
    );
    expect(crossZoneGrant.status).toBe(404);

    // Alice in org-meridian has 'auditor' role only -> cannot mutate org-meridian employees
    const auditorMutate = await callApi(
      'POST',
      '/api/employees',
      aliceNorthstar,
      {
        orgId: 'org-meridian',
        body: {
          email: 'z@meridian.example',
          fullName: 'Z',
          department: 'Grid',
        },
      },
    );
    expect(auditorMutate.status).toBe(403);
    expect(((await auditorMutate.json()) as AuthErrorResponse).code).toBe(
      'insufficient_permissions',
    );
  });

  it('prevents privilege escalation across administrative and operational boundaries', async () => {
    const aliceSecAdmin = await adminToken(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
    );
    const frankOwner = await adminToken(
      'frank.hale@northstar.example',
      'cf-sub-frank-005',
    );
    const elenaOperator = await adminToken(
      'elena.rostova@meridian.example',
      'cf-sub-elena-004',
    );

    // 1. Even organization_owner cannot assign administrative permissions to an operational role
    const adminPermEscalation = await callApi('POST', '/api/roles', frankOwner, {
      orgId: 'org-northstar',
      body: {
        name: 'BACKDOOR_ADMIN_OP',
        priority: 50,
        permissionIds: ['perm-roles-manage'],
      },
    });
    expect(adminPermEscalation.status).toBe(403);
    expect(((await adminPermEscalation.json()) as AuthErrorResponse).code).toBe(
      'privilege_escalation_denied',
    );

    // 2. security_admin cannot assign privileged operational role (SECURITY_OFFICER priority=10)
    const secAdminEsc = await callApi(
      'POST',
      '/api/employees/emp-101/roles',
      aliceSecAdmin,
      {
        orgId: 'org-northstar',
        body: { roleId: 'role-ns-sec' },
      },
    );
    expect(secAdminEsc.status).toBe(403);
    expect(((await secAdminEsc.json()) as AuthErrorResponse).code).toBe(
      'privilege_escalation_denied',
    );

    // 3. organization_owner CAN create standard/privileged operational roles with operational perms
    const ownerCreateRole = await callApi('POST', '/api/roles', frankOwner, {
      orgId: 'org-northstar',
      body: {
        name: 'CRYO_LEAD',
        priority: 30,
        permissionIds: ['perm-op-entry', 'perm-op-unlock'],
      },
    });
    expect(ownerCreateRole.status).toBe(201);
    const createdRole = ((await ownerCreateRole.json()) as { role: RoleRecord })
      .role;
    expect(createdRole.permissions).toHaveLength(2);

    // 4. security_operator cannot create sensitivity-5 zone or grant restricted_override
    const opLevel5 = await callApi('POST', '/api/zones', elenaOperator, {
      body: { name: 'Core Vault', facility: 'HQ', sensitivityLevel: 5 },
    });
    expect(opLevel5.status).toBe(403);
    expect(((await opLevel5.json()) as AuthErrorResponse).code).toBe(
      'privilege_escalation_denied',
    );

    const opOverride = await callApi(
      'POST',
      '/api/zones/zone-md-sub/access',
      elenaOperator,
      {
        body: { employeeId: 'emp-201', accessLevel: 'restricted_override' },
      },
    );
    expect(opOverride.status).toBe(403);
    expect(((await opOverride.json()) as AuthErrorResponse).code).toBe(
      'privilege_escalation_denied',
    );

    // Permissions catalog endpoint returns administrative & operational entries
    const permsRes = await callApi('GET', '/api/permissions', frankOwner);
    expect(permsRes.status).toBe(200);
    const permsBody = (await permsRes.json()) as {
      permissions: PermissionRecord[];
    };
    expect(permsBody.permissions.some((p) => p.scope === 'operational')).toBe(
      true,
    );
  });

  it('rejects role and zone assignments for disabled employees and inactive organizations', async () => {
    const aliceSecAdmin = await adminToken(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
    );
    const carolSuspendedOrg = await adminToken(
      'carol.chen@halcyon.example',
      'cf-sub-carol-003',
    );

    // emp-102 is suspended -> role assignment and zone grant must fail closed
    const suspendedRoleRes = await callApi(
      'POST',
      '/api/employees/emp-102/roles',
      aliceSecAdmin,
      {
        orgId: 'org-northstar',
        body: { roleId: 'role-ns-emp' },
      },
    );
    expect(suspendedRoleRes.status).toBe(403);
    expect(((await suspendedRoleRes.json()) as AuthErrorResponse).code).toBe(
      'employee_inactive',
    );

    const suspendedZoneRes = await callApi(
      'POST',
      '/api/zones/zone-ns-lobby/access',
      aliceSecAdmin,
      {
        orgId: 'org-northstar',
        body: { employeeId: 'emp-102', accessLevel: 'entry' },
      },
    );
    expect(suspendedZoneRes.status).toBe(403);
    expect(((await suspendedZoneRes.json()) as AuthErrorResponse).code).toBe(
      'employee_inactive',
    );

    // Inactive organization admin (carol) rejected on all Phase 3 endpoints
    const inactiveOrgList = await callApi(
      'GET',
      '/api/zones',
      carolSuspendedOrg,
    );
    expect(inactiveOrgList.status).toBe(403);
    expect(((await inactiveOrgList.json()) as AuthErrorResponse).code).toBe(
      'inactive_organization',
    );

    // Zone creation & revocation flow works for active admin + active employee
    const zoneCreateRes = await callApi('POST', '/api/zones', aliceSecAdmin, {
      orgId: 'org-northstar',
      body: { name: 'Cleanroom 3', facility: 'Lab A', sensitivityLevel: 3 },
    });
    expect(zoneCreateRes.status).toBe(201);
    const zone = ((await zoneCreateRes.json()) as { zone: ZoneRecord }).zone;

    const grantRes = await callApi(
      'POST',
      `/api/zones/${zone.id}/access`,
      aliceSecAdmin,
      {
        orgId: 'org-northstar',
        body: { employeeId: 'emp-101', accessLevel: 'escort' },
      },
    );
    expect(grantRes.status).toBe(201);

    const revokeRes = await callApi(
      'POST',
      `/api/zones/${zone.id}/access/revoke`,
      aliceSecAdmin,
      {
        orgId: 'org-northstar',
        body: { employeeId: 'emp-101' },
      },
    );
    expect(revokeRes.status).toBe(200);
  });
});
