import { beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { env } from 'cloudflare:test';
import seedSql from '../../seeds/local_seed.sql?raw';
import { clearJwksCache } from '../../worker/auth/cfAccess';
import { encodeBytesToBase64Url } from '../../worker/auth/jwt';
import type { Env } from '../../worker/env';
import { handleWorkerFetch } from '../../worker/index';
import { AegisApiClient, createApiClient } from '../../web/api/client';
import {
  DEMO_DATASET_PLAN,
  DEMO_EMPLOYEES,
  DEMO_LOCKS,
  DEMO_POLICIES,
  DEMO_ROLES,
  DEMO_ZONES,
  isStagingDemoEligible,
  runDemoDatasetGeneration,
  STAGING_DEMO_HOSTNAME,
} from '../../web/console/demoGenerator';
import { formatRoleCapabilitySummary } from '../../web/console/state';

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

describe('Staging-Only Automated Demo Data Generator', () => {
  let signingKey: Awaited<ReturnType<typeof generateRsaSigningPair>>;
  const typedEnv = env as unknown as Env;

  function makeTestEnv(overrides: Partial<Env> = {}): Env {
    return {
      ...typedEnv,
      ENVIRONMENT: 'production',
      SIMULATED_POSTURE_ENABLED: 'false',
      CF_ACCESS_TEAM_DOMAIN: TEST_TEAM_DOMAIN,
      CF_ACCESS_AUD: TEST_AUD,
      ALLOWED_ORIGIN: `https://${STAGING_DEMO_HOSTNAME}`,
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
    interceptFetch?: (
      input: RequestInfo | URL,
      init?: RequestInit,
    ) => Response | null;
  }): AegisApiClient {
    const fetcher: typeof fetch = async (input, init) => {
      if (options.interceptFetch) {
        const intercepted = options.interceptFetch(input, init);
        if (intercepted) return intercepted;
      }
      const headers = new Headers(init?.headers);
      if (options.token) {
        headers.set('Cf-Access-Jwt-Assertion', options.token);
      }
      const reqUrl =
        typeof input === 'string' && input.startsWith('/')
          ? `https://${STAGING_DEMO_HOSTNAME}${input}`
          : String(input);
      const req = new Request(reqUrl, {
        method: init?.method ?? 'GET',
        headers,
        body: init?.body,
      });
      return handleWorkerFetch(req, makeTestEnv(options.envOverrides), {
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
    signingKey = await generateRsaSigningPair('demo-gen-key-1');
  });

  beforeEach(() => {
    clearJwksCache();
  });

  it('restricts generator visibility to exact staging hostname + organization_owner and provides role-aware capability labels', async () => {
    expect(
      isStagingDemoEligible('aegisgate-staging.deva-cse.workers.dev', 'organization_owner'),
    ).toBe(true);
    expect(
      isStagingDemoEligible('localhost', 'organization_owner'),
    ).toBe(false);
    expect(
      isStagingDemoEligible('127.0.0.1', 'organization_owner'),
    ).toBe(false);
    expect(
      isStagingDemoEligible('aegisgate.example', 'organization_owner'),
    ).toBe(false);
    expect(
      isStagingDemoEligible(
        'evil-aegisgate-staging.deva-cse.workers.dev',
        'organization_owner',
      ),
    ).toBe(false);
    expect(
      isStagingDemoEligible(
        'aegisgate-staging.deva-cse.workers.dev.evil.com',
        'organization_owner',
      ),
    ).toBe(false);

    expect(
      isStagingDemoEligible('aegisgate-staging.deva-cse.workers.dev', 'security_admin'),
    ).toBe(false);
    expect(
      isStagingDemoEligible('aegisgate-staging.deva-cse.workers.dev', 'security_operator'),
    ).toBe(false);
    expect(
      isStagingDemoEligible('aegisgate-staging.deva-cse.workers.dev', 'auditor'),
    ).toBe(false);
    expect(
      isStagingDemoEligible('aegisgate-staging.deva-cse.workers.dev', 'read_only'),
    ).toBe(false);

    const ownerJwt = await issueCfJwt(
      'frank.hale@northstar.example',
      'cf-sub-frank-005',
    );
    const ownerClient = createWorkerClient({
      token: ownerJwt,
      orgId: 'org-northstar',
    });

    await expect(
      runDemoDatasetGeneration(ownerClient, {
        hostname: 'aegisgate.example',
        role: 'organization_owner',
      }),
    ).rejects.toThrow(/restricted/i);

    await expect(
      runDemoDatasetGeneration(ownerClient, {
        hostname: STAGING_DEMO_HOSTNAME,
        role: 'security_admin',
      }),
    ).rejects.toThrow(/restricted/i);

    // Backend RBAC remains authoritative if a security_admin attempts owner-only demo mutations directly
    const adminJwt = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
    );
    const adminClient = createWorkerClient({
      token: adminJwt,
      orgId: 'org-northstar',
    });
    await expect(
      adminClient.createRole({
        name: 'PRIV_ATTEMPT',
        priority: 15,
        permissionIds: ['perm-op-lockdown'],
      }),
    ).rejects.toMatchObject({ status: 403, code: 'privilege_escalation_denied' });

    // Role-aware footer summaries replace outdated read-only copy accurately
    expect(formatRoleCapabilitySummary('organization_owner')).toContain('Full org management');
    expect(formatRoleCapabilitySummary('security_admin')).toContain('Operational provisioning');
    expect(formatRoleCapabilitySummary('read_only')).toContain('Read-only');
  });

  it('generates the coherent demo dataset idempotently, preserves existing records, isolates tenants, and avoids fake posture/devices', async () => {
    const ownerJwt = await issueCfJwt(
      'frank.hale@northstar.example',
      'cf-sub-frank-005',
    );
    const ownerClient = createWorkerClient({
      token: ownerJwt,
      orgId: 'org-northstar',
    });

    const preExistingDevices = await ownerClient.listDevices();
    const preExistingDana = await ownerClient.getEmployeeDetail('emp-101');
    const preExistingAuth = await ownerClient.getAuthMe();

    const expectedTotal = DEMO_DATASET_PLAN.reduce(
      (sum, p) => sum + p.plannedCount,
      0,
    );
    expect(expectedTotal).toBe(69);

    const progressStates: string[] = [];
    const firstReport = await runDemoDatasetGeneration(ownerClient, {
      hostname: STAGING_DEMO_HOSTNAME,
      role: 'organization_owner',
      onProgress: (r) => {
        progressStates.push(r.status);
      },
    });

    expect(progressStates[0]).toBe('running');
    expect(firstReport.status).toBe('completed');
    expect(firstReport.totals).toEqual({
      planned: 69,
      created: 69,
      skipped: 0,
      failed: 0,
    });

    expect(firstReport.categories.zones.created).toBe(5);
    expect(firstReport.categories.roles.created).toBe(4);
    expect(firstReport.categories.employees.created).toBe(10);
    expect(firstReport.categories.policies.created).toBe(5);
    expect(firstReport.categories.locks.created).toBe(5);
    expect(firstReport.categories.employeeRoles.created).toBe(11);
    expect(firstReport.categories.zoneAccess.created).toBe(29);

    // Existing admin & employee records preserved intact; no devices fabricated
    const postAuth = await ownerClient.getAuthMe();
    expect(postAuth.administrator).toEqual(preExistingAuth.administrator);
    const postDana = await ownerClient.getEmployeeDetail('emp-101');
    expect(postDana.employee).toEqual(preExistingDana.employee);
    expect(postDana.roles).toEqual(preExistingDana.roles);
    const postDevices = await ownerClient.listDevices();
    expect(postDevices.devices.length).toBe(preExistingDevices.devices.length);

    // Every @example.com demo employee exists with real role + zone grants
    const employees = (await ownerClient.listEmployees()).employees;
    for (const spec of DEMO_EMPLOYEES) {
      const emp = employees.find((e) => e.email === spec.email);
      expect(emp).toBeDefined();
      expect(spec.email.endsWith('@example.com')).toBe(true);
      const detail = await ownerClient.getEmployeeDetail(emp!.id);
      expect(detail.roles.map((r) => r.roleName).sort()).toEqual(
        [...spec.roleNames].sort(),
      );
      expect(detail.zoneAccess.length).toBe(spec.zoneGrants.length);
    }

    // Locks are synced in LockCoordinatorDO and active
    const locks = (await ownerClient.listLocks()).locks;
    for (const lockSpec of DEMO_LOCKS) {
      const found = locks.find((l) => l.door.name === lockSpec.name);
      expect(found).toBeDefined();
      expect(found!.door.status).toBe('active');
      expect(found!.liveStatus.lockState).toBe('LOCKED');
    }

    // Policies reference real created zoneId & roleId
    const zones = (await ownerClient.listZones()).zones;
    const roles = (await ownerClient.listRoles()).roles;
    const policies = (await ownerClient.listPolicies()).policies;
    for (const polSpec of DEMO_POLICIES) {
      const pol = policies.find((p) => p.name === polSpec.name);
      const z = zones.find((zone) => zone.name === polSpec.zoneName);
      const r = roles.find((role) => role.name === polSpec.requiredRoleName);
      expect(pol).toBeDefined();
      expect(pol!.zoneId).toBe(z!.id);
      expect(pol!.requiredRoleId).toBe(r!.id);
    }

    // Tenant isolation: org-meridian has zero Northstar demo entities
    const meridianJwt = await issueCfJwt(
      'elena.rostova@meridian.example',
      'cf-sub-elena-004',
    );
    const meridianClient = createWorkerClient({
      token: meridianJwt,
      orgId: 'org-meridian',
    });
    const meridianZones = (await meridianClient.listZones()).zones;
    expect(
      meridianZones.some((z) => DEMO_ZONES.some((dz) => dz.name === z.name)),
    ).toBe(false);
    const meridianEmployees = (await meridianClient.listEmployees()).employees;
    expect(
      meridianEmployees.some((e) =>
        DEMO_EMPLOYEES.some((de) => de.email === e.email),
      ),
    ).toBe(false);
    const meridianRoles = (await meridianClient.listRoles()).roles;
    expect(
      meridianRoles.some((r) => DEMO_ROLES.some((dr) => dr.name === r.name)),
    ).toBe(false);

    // Second run is 100% idempotent (all 69 operations skipped cleanly, 0 created/failed)
    const secondReport = await runDemoDatasetGeneration(ownerClient, {
      hostname: STAGING_DEMO_HOSTNAME,
      role: 'organization_owner',
    });
    expect(secondReport.status).toBe('completed');
    expect(secondReport.totals).toEqual({
      planned: 69,
      created: 0,
      skipped: 69,
      failed: 0,
    });
    expect((await ownerClient.listPolicies()).policies.length).toBe(
      policies.length,
    );
  }, 15_000);

  it('supports clean partial-failure recovery and resume without duplicating existing records', async () => {
    // Provision an organization-level owner in org-meridian to test clean partial failure + resume from empty demo state
    const nowSec = Math.floor(Date.now() / 1000);
    await typedEnv.DB.prepare(
      `INSERT OR IGNORE INTO admin_identities (id, email, display_name, cf_subject, status, created_at, updated_at)
       VALUES ('adm-meridian-owner', 'owner.meridian@northstar.example', 'Meridian Owner', 'cf-sub-meridian-owner', 'active', ?, ?)`,
    )
      .bind(nowSec, nowSec)
      .run();
    await typedEnv.DB.prepare(
      `INSERT OR IGNORE INTO admin_external_identities (id, admin_id, external_issuer, external_subject, created_at)
       VALUES ('ext-meridian-owner', 'adm-meridian-owner', ?, 'cf-sub-meridian-owner', ?)`,
    )
      .bind(TEST_TEAM_DOMAIN, nowSec)
      .run();
    await typedEnv.DB.prepare(
      `INSERT OR IGNORE INTO organization_memberships (id, admin_id, org_id, role, status, is_default, created_at)
       VALUES ('mem-meridian-owner', 'adm-meridian-owner', 'org-meridian', 'organization_owner', 'active', 1, ?)`,
    )
      .bind(nowSec)
      .run();

    const meridianOwnerJwt = await issueCfJwt(
      'owner.meridian@northstar.example',
      'cf-sub-meridian-owner',
    );

    let failInjected = true;
    const flakyClient = createWorkerClient({
      token: meridianOwnerJwt,
      orgId: 'org-meridian',
      interceptFetch: (input, init) => {
        if (!failInjected || init?.method !== 'POST') return null;
        const url = String(input);
        const body = typeof init.body === 'string' ? init.body : '';
        if (url.endsWith('/api/employees') && body.includes('noah.okafor@example.com')) {
          return Response.json(
            { code: 'injected_transient_error', error: 'Simulated transient employee failure' },
            { status: 503 },
          );
        }
        if (url.endsWith('/api/locks') && body.includes('Server Hall Mantrap North')) {
          return Response.json(
            { code: 'injected_lock_error', error: 'Simulated transient lock registration failure' },
            { status: 503 },
          );
        }
        return null;
      },
    });

    const partialReport = await runDemoDatasetGeneration(flakyClient, {
      hostname: STAGING_DEMO_HOSTNAME,
      role: 'organization_owner',
    });

    expect(partialReport.status).toBe('partial_failure');
    expect(partialReport.categories.zones.created).toBe(5);
    expect(partialReport.categories.roles.created).toBe(4);
    expect(partialReport.categories.employees.created).toBe(9);
    expect(partialReport.categories.employees.failed).toBe(1);
    expect(partialReport.categories.locks.created).toBe(4);
    expect(partialReport.categories.locks.failed).toBe(1);
    // noah.okafor has 1 role assignment and 5 zone grants that also fail cleanly due to missing employee
    expect(partialReport.categories.employeeRoles.failed).toBe(1);
    expect(partialReport.categories.zoneAccess.failed).toBe(5);
    expect(partialReport.totals.failed).toBe(8);
    expect(partialReport.totals.created).toBe(61);

    // Disable fault injection and resume
    failInjected = false;
    const resumedReport = await runDemoDatasetGeneration(flakyClient, {
      hostname: STAGING_DEMO_HOSTNAME,
      role: 'organization_owner',
    });

    expect(resumedReport.status).toBe('completed');
    expect(resumedReport.totals).toEqual({
      planned: 69,
      created: 8,
      skipped: 61,
      failed: 0,
    });
    expect(resumedReport.categories.employees.created).toBe(1);
    expect(resumedReport.categories.employees.skipped).toBe(9);
    expect(resumedReport.categories.locks.created).toBe(1);
    expect(resumedReport.categories.locks.skipped).toBe(4);
    expect(resumedReport.categories.employeeRoles.created).toBe(1);
    expect(resumedReport.categories.zoneAccess.created).toBe(5);
    expect((await flakyClient.listLocks()).locks.length).toBe(5);
    expect((await flakyClient.listRoles()).roles.length).toBe(4 + 1); // 4 demo + 1 seeded EMPLOYEE role
  }, 15_000);
});
