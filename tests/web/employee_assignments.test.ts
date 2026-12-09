import { beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { env } from 'cloudflare:test';
import seedSql from '../../seeds/local_seed.sql?raw';
import { clearJwksCache } from '../../worker/auth/cfAccess';
import { encodeBytesToBase64Url } from '../../worker/auth/jwt';
import type { Env } from '../../worker/env';
import { handleWorkerFetch } from '../../worker/index';
import { AegisApiClient, createApiClient } from '../../web/api/client';
import {
  getAdminCapabilities,
  isPrivilegedOperationalRole,
  validateAssignEmployeeRoleForm,
  validateGrantZoneAccessForm,
} from '../../web/console/forms';
import { formatAssignmentExpirationLabel } from '../../web/console/state';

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

describe('Employee Role Assignment & Zone Access Grant Workflows', () => {
  let signingKey: Awaited<ReturnType<typeof generateRsaSigningPair>>;
  const typedEnv = env as unknown as Env;

  function makeTestEnv(): Env {
    return {
      ...typedEnv,
      ENVIRONMENT: 'production',
      SIMULATED_POSTURE_ENABLED: 'false',
      CF_ACCESS_TEAM_DOMAIN: TEST_TEAM_DOMAIN,
      CF_ACCESS_AUD: TEST_AUD,
      ALLOWED_ORIGIN: 'https://console.aegisgate.example',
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

  async function issueCfJwt(email: string, sub: string): Promise<string> {
    const nowSec = Math.floor(Date.now() / 1000);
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
    token: string;
    orgId: string;
  }): AegisApiClient {
    const fetcher: typeof fetch = async (input, init) => {
      const headers = new Headers(init?.headers);
      headers.set('Cf-Access-Jwt-Assertion', options.token);
      const reqUrl =
        typeof input === 'string' && input.startsWith('/')
          ? `https://console.aegisgate.example${input}`
          : String(input);
      const req = new Request(reqUrl, {
        method: init?.method ?? 'GET',
        headers,
        body: init?.body,
      });
      return handleWorkerFetch(req, makeTestEnv(), {
        fetcher: mockJwksFetcher,
        nowMs: Date.now(),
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
    signingKey = await generateRsaSigningPair('emp-assign-key-1');
  });

  beforeEach(() => {
    clearJwksCache();
  });

  it('enforces capability gating and client validation for role assignments and zone grants', async () => {
    // Capability checks match backend permissions strictly
    expect(getAdminCapabilities('organization_owner')).toMatchObject({
      canManageRoles: true,
      canAssignPrivilegedRoles: true,
      canManageZones: true,
      canAssignRestrictedZoneOverride: true,
    });
    expect(getAdminCapabilities('security_admin')).toMatchObject({
      canManageRoles: true,
      canAssignPrivilegedRoles: false,
      canManageZones: true,
      canAssignRestrictedZoneOverride: true,
    });
    expect(getAdminCapabilities('security_operator')).toMatchObject({
      canManageRoles: false,
      canAssignPrivilegedRoles: false,
      canManageZones: true,
      canAssignRestrictedZoneOverride: false,
    });
    expect(getAdminCapabilities('auditor')).toMatchObject({
      canManageRoles: false,
      canManageZones: false,
    });
    expect(getAdminCapabilities('read_only')).toMatchObject({
      canManageRoles: false,
      canManageZones: false,
    });

    const ownerJwt = await issueCfJwt(
      'frank.hale@northstar.example',
      'cf-sub-frank-005',
    );
    const ownerClient = createWorkerClient({
      token: ownerJwt,
      orgId: 'org-northstar',
    });

    const roles = (await ownerClient.listRoles()).roles;
    const zones = (await ownerClient.listZones()).zones;

    const privRole = roles.find((r) => r.id === 'role-ns-sec')!;
    const stdRole = roles.find((r) => r.id === 'role-ns-emp')!;
    expect(isPrivilegedOperationalRole(privRole)).toBe(true);
    expect(isPrivilegedOperationalRole(stdRole)).toBe(false);

    // Inactive employee blocked for both role assignment & zone grants
    expect(
      validateAssignEmployeeRoleForm(
        { roleId: stdRole.id, expiresAtIso: '' },
        roles,
        'suspended',
        'organization_owner',
      ).ok,
    ).toBe(false);
    expect(
      validateGrantZoneAccessForm(
        {
          employeeId: 'emp-102',
          zoneId: 'zone-ns-lobby',
          accessLevel: 'entry',
          expiresAtIso: '',
        },
        zones,
        'suspended',
        'organization_owner',
      ).ok,
    ).toBe(false);

    // security_admin blocked from assigning privileged roles
    expect(
      validateAssignEmployeeRoleForm(
        { roleId: privRole.id, expiresAtIso: '' },
        roles,
        'active',
        'security_admin',
      ).ok,
    ).toBe(false);

    // security_operator blocked from restricted_override zone grants
    expect(
      validateGrantZoneAccessForm(
        {
          employeeId: 'emp-101',
          zoneId: 'zone-ns-lobby',
          accessLevel: 'restricted_override',
          expiresAtIso: '',
        },
        zones,
        'active',
        'security_operator',
      ).ok,
    ).toBe(false);

    // Past expiry date rejected cleanly
    const nowSec = Math.floor(Date.now() / 1000);
    expect(
      validateAssignEmployeeRoleForm(
        { roleId: stdRole.id, expiresAtIso: '2020-01-01T00:00:00Z' },
        roles,
        'active',
        'security_admin',
        nowSec,
      ).ok,
    ).toBe(false);
    expect(
      validateGrantZoneAccessForm(
        {
          employeeId: 'emp-101',
          zoneId: 'zone-ns-lobby',
          accessLevel: 'entry',
          expiresAtIso: '2020-01-01T00:00:00Z',
        },
        zones,
        'active',
        'security_admin',
        nowSec,
      ).ok,
    ).toBe(false);
  });

  it('assigns operational roles and grants zone access via existing APIs and refreshes employee details', async () => {
    const adminJwt = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
    );
    const aliceClient = createWorkerClient({
      token: adminJwt,
      orgId: 'org-northstar',
    });

    // Create a clean active employee with no roles or zone grants initially
    const empRes = await aliceClient.createEmployee({
      email: 'assign.target@northstar.example',
      fullName: 'Assign Target',
      department: 'Field Security',
    });
    const employeeId = empRes.employee.id;

    const beforeDetail = await aliceClient.getEmployeeDetail(employeeId);
    expect(beforeDetail.roles).toHaveLength(0);
    expect(beforeDetail.effectiveOperationalPermissions).toHaveLength(0);
    expect(beforeDetail.zoneAccess).toHaveLength(0);

    // Load catalog lists just like EmployeesModule
    const availableRoles = (await aliceClient.listRoles()).roles;
    const availableZones = (await aliceClient.listZones()).zones;

    // 1. Validate & assign non-privileged role (role-ns-it) with future expiry
    const futureIso = new Date(Date.now() + 7200 * 1000).toISOString();
    const roleCheck = validateAssignEmployeeRoleForm(
      { roleId: 'role-ns-it', expiresAtIso: futureIso },
      availableRoles,
      beforeDetail.employee.status,
      'security_admin',
    );
    expect(roleCheck.ok).toBe(true);
    if (!roleCheck.ok) return;

    const assignRes = await aliceClient.assignEmployeeRole(
      employeeId,
      roleCheck.payload,
    );
    expect(assignRes.assignment.roleId).toBe('role-ns-it');
    expect(assignRes.assignment.roleName).toBe('IT_ENGINEER');
    expect(assignRes.assignment.expiresAt).toBe(roleCheck.payload.expiresAt);

    // Refresh employee details and assert assigned role & operational permissions updated
    const afterRoleDetail = await aliceClient.getEmployeeDetail(employeeId);
    expect(afterRoleDetail.roles.map((r) => r.roleId)).toContain('role-ns-it');
    expect(
      afterRoleDetail.roles.find((r) => r.roleId === 'role-ns-it')?.expiresAt,
    ).toBe(roleCheck.payload.expiresAt);
    expect(afterRoleDetail.effectiveOperationalPermissions).toContain(
      'zone:enter',
    );
    expect(afterRoleDetail.effectiveOperationalPermissions).toContain(
      'zone:unlock',
    );

    // 2. Validate & grant zone access (default 'entry') with optional expiry
    const zoneCheck = validateGrantZoneAccessForm(
      {
        employeeId,
        zoneId: 'zone-ns-lobby',
        accessLevel: 'entry',
        expiresAtIso: futureIso,
      },
      availableZones,
      afterRoleDetail.employee.status,
      'security_admin',
    );
    expect(zoneCheck.ok).toBe(true);
    if (!zoneCheck.ok) return;

    const grantRes = await aliceClient.grantZoneAccess(
      zoneCheck.payload.zoneId,
      zoneCheck.payload.input,
    );
    expect(grantRes.assignment.zoneId).toBe('zone-ns-lobby');
    expect(grantRes.assignment.accessLevel).toBe('entry');
    expect(grantRes.assignment.status).toBe('active');
    expect(grantRes.assignment.expiresAt).toBe(zoneCheck.payload.input.expiresAt);

    // Refresh employee details and assert new zone grant appears
    const afterGrantDetail = await aliceClient.getEmployeeDetail(employeeId);
    expect(afterGrantDetail.zoneAccess).toHaveLength(1);
    expect(afterGrantDetail.zoneAccess[0]).toMatchObject({
      zoneId: 'zone-ns-lobby',
      zoneName: 'Main Lobby',
      accessLevel: 'entry',
      status: 'active',
      expiresAt: zoneCheck.payload.input.expiresAt,
    });
  });

  it('surfaces backend API failures and authorization restrictions cleanly', async () => {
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
    const elenaClient = createWorkerClient({
      token: operatorJwt,
      orgId: 'org-meridian',
    });
    const graceClient = createWorkerClient({
      token: readOnlyJwt,
      orgId: 'org-northstar',
    });

    // Missing role/zone returns 404
    await expect(
      aliceClient.assignEmployeeRole('emp-101', { roleId: 'role-does-not-exist' }),
    ).rejects.toMatchObject({ status: 404, code: 'role_not_found' });
    await expect(
      aliceClient.grantZoneAccess('zone-does-not-exist', {
        employeeId: 'emp-101',
        accessLevel: 'entry',
      }),
    ).rejects.toMatchObject({ status: 404, code: 'zone_not_found' });

    // Inactive employee emp-102 rejected by backend with 403 employee_inactive
    await expect(
      aliceClient.assignEmployeeRole('emp-102', { roleId: 'role-ns-emp' }),
    ).rejects.toMatchObject({ status: 403, code: 'employee_inactive' });
    await expect(
      aliceClient.grantZoneAccess('zone-ns-lobby', {
        employeeId: 'emp-102',
        accessLevel: 'entry',
      }),
    ).rejects.toMatchObject({ status: 403, code: 'employee_inactive' });

    // security_admin cannot assign privileged role-ns-sec
    await expect(
      aliceClient.assignEmployeeRole('emp-101', { roleId: 'role-ns-sec' }),
    ).rejects.toMatchObject({
      status: 403,
      code: 'privilege_escalation_denied',
    });

    // security_operator cannot assign roles or grant restricted_override
    await expect(
      elenaClient.assignEmployeeRole('emp-201', { roleId: 'role-md-emp' }),
    ).rejects.toMatchObject({ status: 403 });
    await expect(
      elenaClient.grantZoneAccess('zone-md-sub', {
        employeeId: 'emp-201',
        accessLevel: 'restricted_override',
      }),
    ).rejects.toMatchObject({
      status: 403,
      code: 'privilege_escalation_denied',
    });

    // read_only blocked from both endpoints
    await expect(
      graceClient.assignEmployeeRole('emp-101', { roleId: 'role-ns-emp' }),
    ).rejects.toMatchObject({ status: 403 });
    await expect(
      graceClient.grantZoneAccess('zone-ns-lobby', {
        employeeId: 'emp-101',
        accessLevel: 'entry',
      }),
    ).rejects.toMatchObject({ status: 403 });
  });

  it('handles no-expiration assignments, clears previous expirations on update, validates future/expired dates, and formats display labels accurately', async () => {
    const adminJwt = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
    );
    const aliceClient = createWorkerClient({
      token: adminJwt,
      orgId: 'org-northstar',
    });

    const empRes = await aliceClient.createEmployee({
      email: 'expiry.audit@northstar.example',
      fullName: 'Expiry Audit User',
      department: 'Facilities',
    });
    const employeeId = empRes.employee.id;
    const availableRoles = (await aliceClient.listRoles()).roles;

    // 1. Display formatting: null -> "No expiration", future -> "Expires ... UTC", past -> "Expired ... UTC"
    const fixedNowSec = 1796787379;
    expect(formatAssignmentExpirationLabel(null, fixedNowSec)).toEqual({
      text: 'No expiration',
      isExpired: false,
    });
    expect(
      formatAssignmentExpirationLabel(1796755860, fixedNowSec),
    ).toEqual({
      text: 'Expired 2026-12-08 18:51:00 UTC',
      isExpired: true,
    });
    expect(
      formatAssignmentExpirationLabel(1893456000, fixedNowSec),
    ).toEqual({
      text: 'Expires 2030-01-01 00:00:00 UTC',
      isExpired: false,
    });

    // 2. New assignment with empty expiration field produces expiresAt: null and persists NULL
    const noExpiryCheck = validateAssignEmployeeRoleForm(
      { roleId: 'role-ns-emp', expiresAtIso: '' },
      availableRoles,
      'active',
      'security_admin',
    );
    expect(noExpiryCheck).toEqual({
      ok: true,
      payload: { roleId: 'role-ns-emp', expiresAt: null },
    });
    if (!noExpiryCheck.ok) return;

    const noExpiryRes = await aliceClient.assignEmployeeRole(
      employeeId,
      noExpiryCheck.payload,
    );
    expect(noExpiryRes.assignment.expiresAt).toBeNull();

    const detailNoExpiry = await aliceClient.getEmployeeDetail(employeeId);
    expect(detailNoExpiry.roles[0]).toMatchObject({
      roleId: 'role-ns-emp',
      expiresAt: null,
    });
    expect(detailNoExpiry.effectiveOperationalPermissions).toContain(
      'zone:enter',
    );

    // 3. Future expiration conversion converts ISO/datetime string strictly into UTC Unix seconds
    const futureDateIso = '2030-06-15T14:45:00Z';
    const expectedFutureSec = Math.floor(Date.parse(futureDateIso) / 1000);
    const futureCheck = validateAssignEmployeeRoleForm(
      { roleId: 'role-ns-emp', expiresAtIso: futureDateIso },
      availableRoles,
      'active',
      'security_admin',
    );
    expect(futureCheck).toEqual({
      ok: true,
      payload: { roleId: 'role-ns-emp', expiresAt: expectedFutureSec },
    });
    if (!futureCheck.ok) return;

    const futureRes = await aliceClient.assignEmployeeRole(
      employeeId,
      futureCheck.payload,
    );
    expect(futureRes.assignment.expiresAt).toBe(expectedFutureSec);

    const detailWithExpiry = await aliceClient.getEmployeeDetail(employeeId);
    expect(detailWithExpiry.roles[0]?.expiresAt).toBe(expectedFutureSec);

    // 4. Updating existing assignment with empty expiration clears previous expiration (expiresAt = null)
    const clearCheck = validateAssignEmployeeRoleForm(
      { roleId: 'role-ns-emp', expiresAtIso: '   ' },
      availableRoles,
      'active',
      'security_admin',
    );
    expect(clearCheck).toEqual({
      ok: true,
      payload: { roleId: 'role-ns-emp', expiresAt: null },
    });
    if (!clearCheck.ok) return;

    const clearedRes = await aliceClient.assignEmployeeRole(
      employeeId,
      clearCheck.payload,
    );
    expect(clearedRes.assignment.expiresAt).toBeNull();

    const detailCleared = await aliceClient.getEmployeeDetail(employeeId);
    expect(detailCleared.roles[0]).toMatchObject({
      roleId: 'role-ns-emp',
      expiresAt: null,
    });
    expect(
      formatAssignmentExpirationLabel(detailCleared.roles[0]!.expiresAt).text,
    ).toBe('No expiration');

    // 5. Expired dates are rejected on both frontend validator and backend API
    const pastSec = Math.floor(Date.now() / 1000) - 3600;
    expect(
      validateAssignEmployeeRoleForm(
        {
          roleId: 'role-ns-emp',
          expiresAtIso: new Date(pastSec * 1000).toISOString(),
        },
        availableRoles,
        'active',
        'security_admin',
      ).ok,
    ).toBe(false);

    await expect(
      aliceClient.assignEmployeeRole(employeeId, {
        roleId: 'role-ns-emp',
        expiresAt: pastSec,
      }),
    ).rejects.toMatchObject({ status: 400, code: 'validation_error' });
  });
});
