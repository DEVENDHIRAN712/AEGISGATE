import { beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { env } from 'cloudflare:test';
import seedSql from '../../seeds/local_seed.sql?raw';
import { clearJwksCache } from '../../worker/auth/cfAccess';
import { encodeBytesToBase64Url } from '../../worker/auth/jwt';
import type { Env } from '../../worker/env';
import { handleWorkerFetch } from '../../worker/index';
import {
  AegisApiClient,
  ApiError,
  createApiClient,
} from '../../web/api/client';
import {
  CONSOLE_MODULES,
  deriveStartupSessionFromAuth,
  deriveStartupSessionFromError,
  formatEpochTimestamp,
  formatRoleLabel,
  truncateMiddle,
} from '../../web/console/state';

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

describe('Frontend Admin Console: API Client, Auth States, Modules & Cleanup', () => {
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
    signingKey = await generateRsaSigningPair('web-console-key-1');
  });

  beforeEach(() => {
    clearJwksCache();
  });

  it('defines all 9 admin console modules and derives startup auth/error states accurately', () => {
    expect(CONSOLE_MODULES.map((m) => m.id)).toEqual([
      'overview',
      'employees',
      'zones',
      'roles',
      'policies',
      'devices',
      'locks',
      'risk',
      'health',
    ]);

    expect(
      deriveStartupSessionFromError(
        new ApiError(401, 'missing_token', 'Missing authentication credentials'),
      ),
    ).toEqual({
      status: 'unauthenticated',
      code: 'missing_token',
      message: 'Missing authentication credentials',
    });

    expect(
      deriveStartupSessionFromError(
        new ApiError(403, 'forbidden', 'Access denied'),
      ),
    ).toEqual({
      status: 'forbidden',
      code: 'forbidden',
      message: 'Access denied',
    });

    const orgSelection = deriveStartupSessionFromAuth({
      authenticated: true,
      authMethod: 'cloudflare_access',
      administrator: {
        id: 'adm-alice',
        email: 'alice.vance@northstar.example',
        displayName: 'Alice Vance',
        status: 'active',
      },
      organizationSelectionRequired: true,
      activeOrganization: null,
      organizations: [],
    });
    expect(orgSelection.status).toBe('org_selection_required');

    expect(formatRoleLabel('organization_owner')).toBe('Organization Owner');
    expect(formatRoleLabel('security_admin')).toBe('Security Admin');
    expect(formatEpochTimestamp(1764547200)).toContain('2025-12-01');
    expect(truncateMiddle('0123456789abcdef0123456789abcdef', 6, 4)).toBe(
      '012345...cdef',
    );
  });

  it('handles 401/403 auth responses cleanly, supports credentials without token persistence, and parses 503 degraded readiness', async () => {
    const unauthClient = createWorkerClient({});
    await expect(unauthClient.getAuthMe()).rejects.toMatchObject({
      name: 'ApiError',
      status: 401,
      code: 'missing_token',
    });

    const unknownToken = await issueCfJwt(
      'stranger@unknown.example',
      'cf-sub-stranger-999',
    );
    const unknownClient = createWorkerClient({ token: unknownToken });
    await expect(unknownClient.getAuthMe()).rejects.toMatchObject({
      name: 'ApiError',
      status: 403,
      code: 'unknown_administrator',
    });

    // Disabled/degraded readiness (HTTP 503 with checks JSON) resolves cleanly to ReadyResponse
    const degradedDb = {
      prepare: () => ({
        first: async () => {
          throw new Error('D1 temporarily down');
        },
      }),
    } as unknown as D1Database;
    const degradedClient = createWorkerClient({
      envOverrides: { DB: degradedDb },
    });
    const ready = await degradedClient.getReady();
    expect(ready.status).toBe('degraded');
    expect(ready.checks.d1.status).toBe('error');

    // Verify API client uses credentials: 'same-origin', X-Org-Id header, and does not store tokens
    const capturedRequests: Array<Record<string, unknown>> = [];
    const headerCaptureClient = createApiClient({
      orgId: 'org-northstar',
      fetcher: async (_input, init) => {
        capturedRequests.push((init ?? {}) as Record<string, unknown>);
        return Response.json({
          organizationId: 'org-northstar',
          zones: [],
        });
      },
    });
    await headerCaptureClient.listZones();
    expect(capturedRequests[0]?.credentials).toBe('same-origin');
    const hdrs = new Headers(
      capturedRequests[0]?.headers as ConstructorParameters<typeof Headers>[0],
    );
    expect(hdrs.get('X-Org-Id')).toBe('org-northstar');
    expect(hdrs.get('Authorization')).toBeNull();
  });

  it('integrates all 9 console GET API modules with organization-scoped isolation and 403 permission handling', async () => {
    const nowMs = Date.now();
    const aliceToken = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      nowMs,
    );

    // 1. Multi-org admin starts with organizationSelectionRequired: true until X-Org-Id selected
    const client = createWorkerClient({ token: aliceToken, nowMs });
    const initialMe = await client.getAuthMe();
    expect(initialMe.organizationSelectionRequired).toBe(true);
    expect(initialMe.organizations.length).toBe(2);

    // 2. Select org-northstar (Alice = security_admin)
    client.setOrganizationId('org-northstar');
    const northstarMe = await client.getAuthMe();
    expect(northstarMe.activeOrganization?.id).toBe('org-northstar');
    expect(northstarMe.activeOrganization?.role).toBe('security_admin');

    const [
      employeesRes,
      empDetail,
      zonesRes,
      zoneAccessRes,
      rolesRes,
      permsRes,
      policiesRes,
      decisionsRes,
      devicesRes,
      locksRes,
      lockHistRes,
      lockActionsRes,
      riskSummary,
      riskAssessments,
      secEvents,
      health,
      ready,
    ] = await Promise.all([
      client.listEmployees(),
      client.getEmployeeDetail('emp-101'),
      client.listZones(),
      client.listZoneAccess('zone-ns-cryo'),
      client.listRoles(),
      client.listPermissions(),
      client.listPolicies(),
      client.listDecisions(),
      client.listDevices(),
      client.listLocks(),
      client.listLockHistory(),
      client.listLockAdminActions(),
      client.getRiskSummary(),
      client.listRiskAssessments(),
      client.listSecurityEvents(),
      client.getHealth(),
      client.getReady(),
    ]);

    expect(employeesRes.employees.some((e) => e.id === 'emp-101')).toBe(true);
    expect(employeesRes.employees.some((e) => e.id === 'emp-201')).toBe(false);
    expect(empDetail.employee.id).toBe('emp-101');
    expect(zonesRes.zones.some((z) => z.id === 'zone-ns-cryo')).toBe(true);
    expect(zoneAccessRes.assignments.length).toBeGreaterThanOrEqual(1);
    expect(rolesRes.adminContext.role).toBe('security_admin');
    expect(permsRes.permissions.length).toBeGreaterThan(0);
    expect(Array.isArray(policiesRes.policies)).toBe(true);
    expect(Array.isArray(decisionsRes.decisions)).toBe(true);
    expect(Array.isArray(devicesRes.devices)).toBe(true);
    expect(Array.isArray(locksRes.locks)).toBe(true);
    expect(Array.isArray(lockHistRes.history)).toBe(true);
    expect(Array.isArray(lockActionsRes.actions)).toBe(true);
    expect(riskSummary.orgId).toBe('org-northstar');
    expect(Array.isArray(riskAssessments.assessments)).toBe(true);
    expect(Array.isArray(secEvents.events)).toBe(true);
    expect(health.status).toBe('ok');
    expect(ready.status).toBe('ready');

    // 3. Switch to org-meridian (Alice = auditor) -> tenant isolation & 403 on restricted diagnostics
    client.setOrganizationId('org-meridian');
    const meridianMe = await client.getAuthMe();
    expect(meridianMe.activeOrganization?.id).toBe('org-meridian');
    expect(meridianMe.activeOrganization?.role).toBe('auditor');

    const meridianEmployees = await client.listEmployees();
    expect(meridianEmployees.employees.some((e) => e.id === 'emp-201')).toBe(
      true,
    );
    expect(meridianEmployees.employees.some((e) => e.id === 'emp-101')).toBe(
      false,
    );

    // Auditor does not hold decisions:diagnostics -> receives 403
    await expect(client.listDecisions()).rejects.toMatchObject({
      name: 'ApiError',
      status: 403,
      code: 'insufficient_permissions',
    });
  });

  it('confirms temporary /api/_internal/identity-diagnostic endpoint has been completely removed (404)', async () => {
    const aliceToken = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
    );
    const req = new Request(
      'https://console.aegisgate.example/api/_internal/identity-diagnostic',
      {
        method: 'GET',
        headers: {
          'Cf-Access-Jwt-Assertion': aliceToken,
        },
      },
    );
    const res = await handleWorkerFetch(
      req,
      makeTestEnv({
        IDENTITY_DIAGNOSTICS_ENABLED: 'true',
        IDENTITY_DIAGNOSTICS_EMAIL: 'alice.vance@northstar.example',
      } as Partial<Env>),
      { fetcher: mockJwksFetcher },
    );
    expect(res.status).toBe(404);
  });
});
