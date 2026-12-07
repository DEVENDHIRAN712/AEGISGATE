import { beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { env } from 'cloudflare:test';
import { clearJwksCache } from '../../worker/auth/cfAccess';
import { encodeBytesToBase64Url } from '../../worker/auth/jwt';
import type { Env } from '../../worker/env';
import { handleWorkerFetch } from '../../worker/index';
import { createApiClient, type AegisApiClient } from '../../web/api/client';
import {
  DEMO_EMPLOYEES,
  DEMO_POLICIES,
  DEMO_ROLES,
  runDemoDatasetGeneration,
  STAGING_DEMO_HOSTNAME,
} from '../../web/console/demoGenerator';

// Intentionally does NOT import seeds/local_seed.sql — tests clean D1 migrations 0001..0019 directly.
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

interface PermissionDbRow {
  id: string;
  resource_action: string;
  scope: 'operational' | 'administrative';
  description: string;
  is_privileged: number;
}

const EXPECTED_CANONICAL_OPERATIONAL_PERMS: PermissionDbRow[] = [
  {
    id: 'perm-op-override',
    resource_action: 'zone:admin_override',
    scope: 'operational',
    description: 'High-privilege emergency door override',
    is_privileged: 1,
  },
  {
    id: 'perm-op-entry',
    resource_action: 'zone:enter',
    scope: 'operational',
    description: 'Standard physical badge entry to authorized zones',
    is_privileged: 0,
  },
  {
    id: 'perm-op-lockdown',
    resource_action: 'zone:lockdown',
    scope: 'operational',
    description: 'Trigger emergency zone lockdown',
    is_privileged: 1,
  },
  {
    id: 'perm-op-unlock',
    resource_action: 'zone:unlock',
    scope: 'operational',
    description: 'Remote or local smart-lock unlock trigger',
    is_privileged: 0,
  },
];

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

describe('Migration 0019: Canonical Operational Permissions (No Local Seed)', () => {
  let signingKey: Awaited<ReturnType<typeof generateRsaSigningPair>>;
  const typedEnv = env as unknown as Env;

  function makeTestEnv(): Env {
    return {
      ...typedEnv,
      ENVIRONMENT: 'production',
      SIMULATED_POSTURE_ENABLED: 'false',
      CF_ACCESS_TEAM_DOMAIN: TEST_TEAM_DOMAIN,
      CF_ACCESS_AUD: TEST_AUD,
      ALLOWED_ORIGIN: `https://${STAGING_DEMO_HOSTNAME}`,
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

  function createWorkerClient(token: string, orgId: string): AegisApiClient {
    const fetcher: typeof fetch = async (input, init) => {
      const headers = new Headers(init?.headers);
      headers.set('Cf-Access-Jwt-Assertion', token);
      const reqUrl =
        typeof input === 'string' && input.startsWith('/')
          ? `https://${STAGING_DEMO_HOSTNAME}${input}`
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
    return createApiClient({ orgId, fetcher });
  }

  async function callApi(
    method: string,
    path: string,
    token: string,
    body?: unknown,
  ): Promise<Response> {
    const headers = new Headers({
      'Cf-Access-Jwt-Assertion': token,
      'X-Org-Id': 'org-staging-demo',
    });
    if (body !== undefined) {
      headers.set('Content-Type', 'application/json');
    }
    const req = new Request(`https://${STAGING_DEMO_HOSTNAME}${path}`, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    return handleWorkerFetch(req, makeTestEnv(), {
      fetcher: mockJwksFetcher,
      nowMs: Date.now(),
    });
  }

  let initialTableCount = -1;
  let adminPermsBefore0019: PermissionDbRow[] = [];

  beforeAll(async () => {
    const preTables = await typedEnv.DB.prepare(
      `SELECT name FROM sqlite_master WHERE type IN ('table', 'trigger') AND name NOT LIKE 'sqlite_%'`,
    ).all<{ name: string }>();
    initialTableCount = preTables.results.length;

    // Apply 0001..0018 ONLY (matching pre-0019 staging state, with zero local_seed.sql)
    expect(ORDERED_MIGRATIONS).toHaveLength(19);
    for (const mig of ORDERED_MIGRATIONS.slice(0, 18)) {
      await applyMigrationSql(typedEnv.DB, mig.name, mig.sql);
    }

    // Minimal staging-like org + organization_owner bootstrap (no permissions table writes)
    const nowSec = 1765000000;
    await typedEnv.DB.batch([
      typedEnv.DB.prepare(
        `INSERT INTO organizations (id, slug, name, status, created_at, updated_at)
         VALUES ('org-staging-demo', 'staging-demo', 'Staging Demo Org', 'active', ?, ?)`,
      ).bind(nowSec, nowSec),
      typedEnv.DB.prepare(
        `INSERT INTO admin_identities (id, email, display_name, cf_subject, status, created_at, updated_at)
         VALUES ('adm-staging-owner', 'owner@staging.example', 'Staging Owner', 'cf-sub-staging-owner', 'active', ?, ?)`,
      ).bind(nowSec, nowSec),
      typedEnv.DB.prepare(
        `INSERT INTO admin_external_identities (id, admin_id, external_issuer, external_subject, created_at)
         VALUES ('ext-staging-owner', 'adm-staging-owner', ?, 'cf-sub-staging-owner', ?)`,
      ).bind(TEST_TEAM_DOMAIN, nowSec),
      typedEnv.DB.prepare(
        `INSERT INTO organization_memberships (id, admin_id, org_id, role, status, is_default, created_at)
         VALUES ('mem-staging-owner', 'adm-staging-owner', 'org-staging-demo', 'organization_owner', 'active', 1, ?)`,
      ).bind(nowSec),
    ]);

    signingKey = await generateRsaSigningPair('mig-0019-key-1');
  });

  beforeEach(() => {
    clearJwksCache();
  });

  it('reproduces pre-0019 staging failure, applies 0019 idempotently preserving all 12 admin permissions, and resumes Demo Generator cleanly', async () => {
    expect(initialTableCount).toBe(0);

    // Confirm 0001..0018 created strictly 12 administrative permissions and 0 operational permissions
    const preRows = await typedEnv.DB.prepare(
      `SELECT id, resource_action, scope, description, is_privileged
       FROM permissions
       ORDER BY scope ASC, resource_action ASC`,
    ).all<PermissionDbRow>();
    adminPermsBefore0019 = preRows.results;
    expect(adminPermsBefore0019).toHaveLength(12);
    expect(
      adminPermsBefore0019.every((p) => p.scope === 'administrative'),
    ).toBe(true);

    const ownerJwt = await issueCfJwt(
      'owner@staging.example',
      'cf-sub-staging-owner',
    );
    const client = createWorkerClient(ownerJwt, 'org-staging-demo');

    // Run 1 BEFORE migration 0019: reproduces exact staging partial failure (49 created, 20 failed)
    const preMigrationReport = await runDemoDatasetGeneration(client, {
      hostname: STAGING_DEMO_HOSTNAME,
      role: 'organization_owner',
    });
    expect(preMigrationReport.status).toBe('partial_failure');
    expect(preMigrationReport.totals).toEqual({
      planned: 69,
      created: 49,
      skipped: 0,
      failed: 20,
    });
    expect(preMigrationReport.categories.roles.failed).toBe(4);
    expect(preMigrationReport.categories.policies.failed).toBe(5);
    expect(preMigrationReport.categories.employeeRoles.failed).toBe(11);
    expect(preMigrationReport.categories.roles.errors[0]).toContain(
      "Missing operational permission 'zone:enter' in catalog",
    );

    // Apply migration 0019 twice (upgrade + idempotency verification)
    const mig0019 = ORDERED_MIGRATIONS[18]!;
    expect(mig0019.name).toBe('0019_canonical_operational_permissions.sql');
    await applyMigrationSql(typedEnv.DB, mig0019.name, mig0019.sql);
    await applyMigrationSql(typedEnv.DB, mig0019.name, mig0019.sql);

    // Verify all 4 canonical operational permissions exist and all 12 admin rows are untouched
    const postRows = await typedEnv.DB.prepare(
      `SELECT id, resource_action, scope, description, is_privileged
       FROM permissions
       ORDER BY scope ASC, resource_action ASC`,
    ).all<PermissionDbRow>();
    expect(postRows.results).toHaveLength(16);

    const postAdmin = postRows.results.filter(
      (r) => r.scope === 'administrative',
    );
    const postOperational = postRows.results.filter(
      (r) => r.scope === 'operational',
    );
    expect(postAdmin).toEqual(adminPermsBefore0019);
    expect(postOperational).toEqual(EXPECTED_CANONICAL_OPERATIONAL_PERMS);

    // Resume Demo Generator after migration 0019:
    // 49 existing resources preserved & skipped, missing 4 roles + 5 policies + 11 assignments created cleanly
    const resumedReport = await runDemoDatasetGeneration(client, {
      hostname: STAGING_DEMO_HOSTNAME,
      role: 'organization_owner',
    });
    expect(resumedReport.status).toBe('completed');
    expect(resumedReport.totals).toEqual({
      planned: 69,
      created: 20,
      skipped: 49,
      failed: 0,
    });
    expect(resumedReport.categories.zones.skipped).toBe(5);
    expect(resumedReport.categories.employees.skipped).toBe(10);
    expect(resumedReport.categories.locks.skipped).toBe(5);
    expect(resumedReport.categories.zoneAccess.skipped).toBe(29);
    expect(resumedReport.categories.roles.created).toBe(4);
    expect(resumedReport.categories.policies.created).toBe(5);
    expect(resumedReport.categories.employeeRoles.created).toBe(11);

    // Verify real role IDs, policy role bindings, and employee-role assignments in API responses
    const roles = (await client.listRoles()).roles;
    const roleIdsByName = new Map(roles.map((r) => [r.name, r.id]));
    for (const roleSpec of DEMO_ROLES) {
      expect(roleIdsByName.has(roleSpec.name)).toBe(true);
    }

    const policies = (await client.listPolicies()).policies;
    for (const polSpec of DEMO_POLICIES) {
      const pol = policies.find((p) => p.name === polSpec.name);
      expect(pol).toBeDefined();
      expect(pol!.requiredRoleId).toBe(
        roleIdsByName.get(polSpec.requiredRoleName),
      );
      expect(pol!.requiredPermission).toBe(polSpec.requiredPermission);
    }

    const employees = (await client.listEmployees()).employees;
    for (const empSpec of DEMO_EMPLOYEES) {
      const emp = employees.find((e) => e.email === empSpec.email)!;
      const detail = await client.getEmployeeDetail(emp.id);
      expect(detail.roles.map((r) => r.roleId).sort()).toEqual(
        empSpec.roleNames.map((n) => roleIdsByName.get(n)!).sort(),
      );
    }

    // Re-running once more preserves all 69 resources idempotently
    const idempotentReport = await runDemoDatasetGeneration(client, {
      hostname: STAGING_DEMO_HOSTNAME,
      role: 'organization_owner',
    });
    expect(idempotentReport.status).toBe('completed');
    expect(idempotentReport.totals).toEqual({
      planned: 69,
      created: 0,
      skipped: 69,
      failed: 0,
    });
  }, 15_000);

  it('enforces RBAC scope rules for roles and policies on migrated databases without local seed', async () => {
    const ownerJwt = await issueCfJwt(
      'owner@staging.example',
      'cf-sub-staging-owner',
    );

    // Operational role accepts valid migrated operational permissions
    const validRoleRes = await callApi('POST', '/api/roles', ownerJwt, {
      name: 'AUDITED_BADGE_USER',
      description: 'Valid operational role using migrated permission',
      priority: 65,
      permissionIds: ['perm-op-entry', 'perm-op-unlock'],
    });
    expect(validRoleRes.status).toBe(201);

    // Operational role still rejects administrative permissions with 403 privilege_escalation_denied
    const adminPermRoleRes = await callApi('POST', '/api/roles', ownerJwt, {
      name: 'ESCALATED_ADMIN_PERM_ROLE',
      priority: 65,
      permissionIds: ['perm-acc-eval'],
    });
    expect(adminPermRoleRes.status).toBe(403);
    const adminPermErr = (await adminPermRoleRes.json()) as { code: string };
    expect(adminPermErr.code).toBe('privilege_escalation_denied');

    // Unknown permission IDs still rejected with 400
    const unknownPermRoleRes = await callApi('POST', '/api/roles', ownerJwt, {
      name: 'UNKNOWN_PERM_ROLE',
      priority: 65,
      permissionIds: ['perm-does-not-exist'],
    });
    expect(unknownPermRoleRes.status).toBe(400);

    // Policy accepts valid operational permission reference
    const validPolicyRes = await callApi('POST', '/api/policies', ownerJwt, {
      name: 'Migrated Operational Policy',
      requiredPermission: 'zone:enter',
      requiredPostureChecks: ['warp_connected'],
      maxRiskScore: 55,
      priority: 85,
    });
    expect(validPolicyRes.status).toBe(201);

    // Policies cannot require missing or administrative permissions
    const missingPermPolicyRes = await callApi(
      'POST',
      '/api/policies',
      ownerJwt,
      {
        name: 'Missing Permission Policy',
        requiredPermission: 'zone:nonexistent',
        requiredPostureChecks: ['warp_connected'],
      },
    );
    expect(missingPermPolicyRes.status).toBe(403);
    expect(
      ((await missingPermPolicyRes.json()) as { code: string }).code,
    ).toBe('privilege_escalation_denied');

    const adminPermPolicyRes = await callApi(
      'POST',
      '/api/policies',
      ownerJwt,
      {
        name: 'Administrative Permission Policy',
        requiredPermission: 'access:evaluate',
        requiredPostureChecks: ['warp_connected'],
      },
    );
    expect(adminPermPolicyRes.status).toBe(403);
    expect(
      ((await adminPermPolicyRes.json()) as { code: string }).code,
    ).toBe('privilege_escalation_denied');
  });
});
