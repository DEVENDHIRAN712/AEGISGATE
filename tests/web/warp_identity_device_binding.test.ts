import { beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { env } from 'cloudflare:test';
import seedSql from '../../seeds/local_seed.sql?raw';
import { clearJwksCache } from '../../worker/auth/cfAccess';
import { encodeBytesToBase64Url } from '../../worker/auth/jwt';
import type { Env } from '../../worker/env';
import { handleWorkerFetch } from '../../worker/index';
import { createApiClient, type AegisApiClient } from '../../web/api/client';
import { STAGING_DEMO_HOSTNAME } from '../../web/console/demoGenerator';
import {
  bindDeviceCloudflareWarpId,
  bindEmployeeCurrentCloudflareIdentity,
  enrollStagingBrowserDevice,
  validateCfWarpDeviceId,
  type DeviceKeyStoreAdapter,
  type StoredDeviceKeyLike,
} from '../../web/console/deviceWorkflows';
import type { EcP256PublicJwk } from '../../shared/types/devices';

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
const REAL_WARP_DEVICE_ID = '01a2591e-ff31-1985-877a-7d2214be199a';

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

function createInMemoryKeyStore(): DeviceKeyStoreAdapter {
  const records = new Map<string, StoredDeviceKeyLike>();
  return {
    async generateAndStoreDeviceKeyPair(keyId = 'local-device-key') {
      const pair = (await crypto.subtle.generateKey(
        { name: 'ECDSA', namedCurve: 'P-256' },
        false,
        ['sign', 'verify'],
      )) as CryptoKeyPair;
      const exportedPub = (await crypto.subtle.exportKey(
        'jwk',
        pair.publicKey,
      )) as JsonWebKey;
      const publicKeyJwk: EcP256PublicJwk = {
        kty: 'EC',
        crv: 'P-256',
        x: exportedPub.x!,
        y: exportedPub.y!,
        ext: true,
        key_ops: ['verify'],
      };
      const canonical = JSON.stringify({
        crv: publicKeyJwk.crv,
        kty: publicKeyJwk.kty,
        x: publicKeyJwk.x,
        y: publicKeyJwk.y,
      });
      const digest = await crypto.subtle.digest(
        'SHA-256',
        new TextEncoder().encode(canonical),
      );
      const keyFingerprint = Array.from(new Uint8Array(digest))
        .map((b) => b.toString(16).padStart(2, '0'))
        .join('');
      const record: StoredDeviceKeyLike = {
        keyId,
        deviceId: null,
        privateKey: pair.privateKey,
        publicKeyJwk,
        keyFingerprint,
        createdAt: Date.now(),
      };
      records.set(keyId, record);
      return record;
    },
    async getStoredDeviceKey(keyId = 'local-device-key') {
      return records.get(keyId) ?? null;
    },
    async bindStoredDeviceId(keyId, deviceId) {
      const existing = records.get(keyId);
      if (!existing) throw new Error('Key missing');
      records.set(keyId, { ...existing, deviceId });
    },
    async signEnrollmentChallenge(privateKey, params) {
      const payload = [
        'AEGISGATE-ENROLL-V1',
        params.challengeId,
        params.orgId,
        params.employeeId,
        params.challengeNonce,
        params.keyFingerprint,
      ].join('\n');
      const sig = await crypto.subtle.sign(
        { name: 'ECDSA', hash: 'SHA-256' },
        privateKey,
        new TextEncoder().encode(payload),
      );
      return encodeBytesToBase64Url(new Uint8Array(sig));
    },
  };
}

describe('Cloudflare Access Identity & WARP Device Binding Workflows', () => {
  let signingKey: Awaited<ReturnType<typeof generateRsaSigningPair>>;
  let rogueKey: Awaited<ReturnType<typeof generateRsaSigningPair>>;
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

  async function issueCfJwt(
    email: string,
    sub: string,
    opts?: {
      iss?: string;
      aud?: string[];
      expOffsetSec?: number;
      key?: Awaited<ReturnType<typeof generateRsaSigningPair>>;
    },
  ): Promise<string> {
    const nowSec = Math.floor(Date.now() / 1000);
    const k = opts?.key ?? signingKey;
    return signRs256Jwt(
      {
        aud: opts?.aud ?? [TEST_AUD],
        email,
        sub,
        iss: opts?.iss ?? TEST_TEAM_DOMAIN,
        iat: nowSec - 60,
        exp: nowSec + (opts?.expOffsetSec ?? 3600),
      },
      k.privateKey,
      k.kid,
    );
  }

  function createWorkerClient(options: {
    token?: string;
    orgId: string;
  }): AegisApiClient {
    const fetcher: typeof fetch = async (input, init) => {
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
      return handleWorkerFetch(req, makeTestEnv(), {
        fetcher: mockJwksFetcher,
        nowMs: Date.now(),
      });
    };
    return createApiClient({ orgId: options.orgId, fetcher });
  }

  async function rawApiCall(
    method: string,
    path: string,
    headers: Record<string, string>,
    body?: unknown,
  ): Promise<Response> {
    const req = new Request(`https://${STAGING_DEMO_HOSTNAME}${path}`, {
      method,
      headers: new Headers({
        'X-Org-Id': 'org-northstar',
        ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
        ...headers,
      }),
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    return handleWorkerFetch(req, makeTestEnv(), {
      fetcher: mockJwksFetcher,
      nowMs: Date.now(),
    });
  }

  beforeAll(async () => {
    for (const mig of ORDERED_MIGRATIONS) {
      await applyMigrationSql(typedEnv.DB, mig.name, mig.sql);
    }
    await applySqlScript(typedEnv.DB, seedSql);
    signingKey = await generateRsaSigningPair('warp-bind-key-1');
    rogueKey = await generateRsaSigningPair('warp-bind-key-1');

    // Provision a dedicated owner matching staging scenario:
    // Cloudflare Access email devendhiranofficial@gmail.com (sub cf-sub-deva-owner)
    const nowSec = Math.floor(Date.now() / 1000);
    await typedEnv.DB.batch([
      typedEnv.DB.prepare(
        `INSERT OR IGNORE INTO admin_identities (id, email, display_name, cf_subject, status, created_at, updated_at)
         VALUES ('adm-deva-owner', 'devendhiranofficial@gmail.com', 'Devendhiran', 'cf-sub-deva-owner', 'active', ?, ?)`,
      ).bind(nowSec, nowSec),
      typedEnv.DB.prepare(
        `INSERT OR IGNORE INTO admin_external_identities (id, admin_id, external_issuer, external_subject, created_at)
         VALUES ('ext-deva-owner', 'adm-deva-owner', ?, 'cf-sub-deva-owner', ?)`,
      ).bind(TEST_TEAM_DOMAIN, nowSec),
      typedEnv.DB.prepare(
        `INSERT OR IGNORE INTO organization_memberships (id, admin_id, org_id, role, status, is_default, created_at)
         VALUES ('mem-deva-owner', 'adm-deva-owner', 'org-northstar', 'organization_owner', 'active', 1, ?)`,
      ).bind(nowSec),
    ]);
  });

  beforeEach(() => {
    clearJwksCache();
  });

  it('binds current verified Cloudflare Access identity with email-mismatch confirmation, rejects spoofed input/invalid JWTs, and enforces uniqueness', async () => {
    const devaOwnerJwt = await issueCfJwt(
      'devendhiranofficial@gmail.com',
      'cf-sub-deva-owner',
    );
    const ownerClient = createWorkerClient({
      token: devaOwnerJwt,
      orgId: 'org-northstar',
    });

    // Create Devendhiran employee with intentional directory email mismatch (deva@gmail.com)
    const devaEmpRes = await ownerClient.createEmployee({
      email: 'deva@gmail.com',
      fullName: 'Devendhiran',
      department: 'Engineering',
    });
    const devaEmpId = devaEmpRes.employee.id;

    // 1. Rejects client-supplied arbitrary externalIssuer / externalSubject
    const spoofRes = await rawApiCall(
      'POST',
      `/api/employees/${devaEmpId}/identity`,
      { 'Cf-Access-Jwt-Assertion': devaOwnerJwt },
      { externalIssuer: 'https://evil.example', externalSubject: 'forged-sub' },
    );
    expect(spoofRes.status).toBe(400);

    // 2. Rejects invalid JWT signature, wrong issuer, wrong audience, and expired JWT
    const badSigJwt = await issueCfJwt(
      'devendhiranofficial@gmail.com',
      'cf-sub-deva-owner',
      { key: rogueKey },
    );
    expect(
      (
        await rawApiCall(
          'POST',
          `/api/employees/${devaEmpId}/identity`,
          { 'Cf-Access-Jwt-Assertion': badSigJwt },
          {},
        )
      ).status,
    ).toBe(401);

    const badIssJwt = await issueCfJwt(
      'devendhiranofficial@gmail.com',
      'cf-sub-deva-owner',
      { iss: 'https://wrong-team.cloudflareaccess.com' },
    );
    expect(
      (
        await rawApiCall(
          'POST',
          `/api/employees/${devaEmpId}/identity`,
          { 'Cf-Access-Jwt-Assertion': badIssJwt },
          {},
        )
      ).status,
    ).toBe(401);

    const badAudJwt = await issueCfJwt(
      'devendhiranofficial@gmail.com',
      'cf-sub-deva-owner',
      { aud: ['wrong-audience'] },
    );
    expect(
      (
        await rawApiCall(
          'POST',
          `/api/employees/${devaEmpId}/identity`,
          { 'Cf-Access-Jwt-Assertion': badAudJwt },
          {},
        )
      ).status,
    ).toBe(401);

    const expiredJwt = await issueCfJwt(
      'devendhiranofficial@gmail.com',
      'cf-sub-deva-owner',
      { expOffsetSec: -120 },
    );
    expect(
      (
        await rawApiCall(
          'POST',
          `/api/employees/${devaEmpId}/identity`,
          { 'Cf-Access-Jwt-Assertion': expiredJwt },
          {},
        )
      ).status,
    ).toBe(401);

    // 3. Email mismatch without explicit confirmation returns confirmation_required and does NOT bind
    const mismatchFirst = await bindEmployeeCurrentCloudflareIdentity(
      ownerClient,
      {
        hostname: STAGING_DEMO_HOSTNAME,
        role: 'organization_owner',
        employeeId: devaEmpId,
        confirmEmailMismatch: false,
      },
    );
    expect(mismatchFirst).toMatchObject({
      status: 'confirmation_required',
      cloudflareEmail: 'devendhiranofficial@gmail.com',
      employeeEmail: 'deva@gmail.com',
    });
    expect(
      (await ownerClient.getEmployeeDetail(devaEmpId)).externalIdentities,
    ).toHaveLength(0);

    // 4. With explicit owner confirmation, binds verified (iss, sub) cleanly
    const boundRes = await bindEmployeeCurrentCloudflareIdentity(ownerClient, {
      hostname: STAGING_DEMO_HOSTNAME,
      role: 'organization_owner',
      employeeId: devaEmpId,
      confirmEmailMismatch: true,
    });
    expect(boundRes).toMatchObject({
      status: 'bound',
      bound: true,
      employeeId: devaEmpId,
      externalIssuer: TEST_TEAM_DOMAIN,
      externalSubject: 'cf-sub-deva-owner',
      verifiedEmail: 'devendhiranofficial@gmail.com',
      employeeEmail: 'deva@gmail.com',
      emailMatched: false,
    });

    const refreshedDetail = await ownerClient.getEmployeeDetail(devaEmpId);
    expect(refreshedDetail.externalIdentities).toHaveLength(1);
    expect(refreshedDetail.externalIdentities![0]).toMatchObject({
      externalIssuer: TEST_TEAM_DOMAIN,
      externalSubject: 'cf-sub-deva-owner',
    });

    // 5. Matching email binds without requiring mismatch confirmation
    const frankEmpRes = await ownerClient.createEmployee({
      email: 'frank.hale@northstar.example',
      fullName: 'Frank Employee',
      department: 'Security',
    });
    const frankJwt = await issueCfJwt(
      'frank.hale@northstar.example',
      'cf-sub-frank-005',
    );
    const frankClient = createWorkerClient({
      token: frankJwt,
      orgId: 'org-northstar',
    });
    const matchedBind = await bindEmployeeCurrentCloudflareIdentity(
      frankClient,
      {
        hostname: STAGING_DEMO_HOSTNAME,
        role: 'organization_owner',
        employeeId: frankEmpRes.employee.id,
        confirmEmailMismatch: false,
      },
    );
    expect(matchedBind).toMatchObject({
      status: 'bound',
      emailMatched: true,
      verifiedEmail: 'frank.hale@northstar.example',
    });

    // 6. Same (issuer, subject) identity cannot be bound to a second employee (409 conflict)
    await expect(
      bindEmployeeCurrentCloudflareIdentity(ownerClient, {
        hostname: STAGING_DEMO_HOSTNAME,
        role: 'organization_owner',
        employeeId: frankEmpRes.employee.id,
        confirmEmailMismatch: true,
      }),
    ).rejects.toMatchObject({
      status: 409,
      code: 'external_identity_conflict',
    });
  });

  it('binds real WARP Device ID when employee identity matches, enforces conflicts/revocation/idempotency, and restricts non-owners & non-staging hosts', async () => {
    const devaOwnerJwt = await issueCfJwt(
      'devendhiranofficial@gmail.com',
      'cf-sub-deva-owner',
    );
    const ownerClient = createWorkerClient({
      token: devaOwnerJwt,
      orgId: 'org-northstar',
    });
    const keyStore = createInMemoryKeyStore();

    // Ensure Devendhiran (bound above) & unmapped employee emp-103 exist
    const employees = (await ownerClient.listEmployees()).employees;
    const devaEmp = employees.find((e) => e.email === 'deva@gmail.com')!;

    const unmappedEmpRes = await ownerClient.createEmployee({
      email: 'unmapped.warp@northstar.example',
      fullName: 'Unmapped Employee',
      department: 'Ops',
    });

    // Enroll Deva-Chrome-Staging for Devendhiran and a second device for unmapped employee
    const { device: devaDevice } = await enrollStagingBrowserDevice(
      ownerClient,
      keyStore,
      {
        hostname: STAGING_DEMO_HOSTNAME,
        role: 'organization_owner',
        orgId: 'org-northstar',
        employeeId: devaEmp.id,
        deviceName: 'Deva-Chrome-Staging',
        existingDevices: [],
      },
    );
    expect(devaDevice.cfDeviceId).toBeNull();

    const { device: unmappedDevice } = await enrollStagingBrowserDevice(
      ownerClient,
      keyStore,
      {
        hostname: STAGING_DEMO_HOSTNAME,
        role: 'organization_owner',
        orgId: 'org-northstar',
        employeeId: unmappedEmpRes.employee.id,
        deviceName: 'Unmapped-Browser-Staging',
        existingDevices: [devaDevice],
      },
    );

    // 1. Device whose employee has no mapped Cloudflare identity MUST reject WARP binding (403)
    await expect(
      bindDeviceCloudflareWarpId(ownerClient, {
        hostname: STAGING_DEMO_HOSTNAME,
        role: 'organization_owner',
        device: unmappedDevice,
        cfDeviceId: 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee',
      }),
    ).rejects.toMatchObject({
      status: 403,
      code: 'device_employee_identity_mismatch',
    });

    // 2. Rejects client-supplied deviceAccessJwt or spoofed issuer/subject in body
    const spoofDevBind = await rawApiCall(
      'POST',
      `/api/devices/${devaDevice.id}/cloudflare-binding`,
      { 'Cf-Access-Jwt-Assertion': devaOwnerJwt },
      { cfDeviceId: REAL_WARP_DEVICE_ID, deviceAccessJwt: devaOwnerJwt },
    );
    expect(spoofDevBind.status).toBe(400);

    // 3. Rejects invalid cfDeviceId formats
    expect(() => validateCfWarpDeviceId('bad id with spaces')).toThrow();
    expect(
      (
        await rawApiCall(
          'POST',
          `/api/devices/${devaDevice.id}/cloudflare-binding`,
          { 'Cf-Access-Jwt-Assertion': devaOwnerJwt },
          { cfDeviceId: 'bad id' },
        )
      ).status,
    ).toBe(400);

    // 4. Successful WARP binding for Deva-Chrome-Staging using verified Cf-Access-Jwt-Assertion
    const bound = await bindDeviceCloudflareWarpId(ownerClient, {
      hostname: STAGING_DEMO_HOSTNAME,
      role: 'organization_owner',
      device: devaDevice,
      cfDeviceId: REAL_WARP_DEVICE_ID,
    });
    expect(bound.device.cfDeviceId).toBe(REAL_WARP_DEVICE_ID);
    expect(bound.device.cfIdentityIssuer).toBe(TEST_TEAM_DOMAIN);
    expect(bound.device.cfIdentitySubject).toBe('cf-sub-deva-owner');

    // 5. Idempotency: re-binding identical WARP ID to the same device succeeds cleanly
    const idempotent = await bindDeviceCloudflareWarpId(ownerClient, {
      hostname: STAGING_DEMO_HOSTNAME,
      role: 'organization_owner',
      device: bound.device,
      cfDeviceId: REAL_WARP_DEVICE_ID,
    });
    expect(idempotent.device.cfDeviceId).toBe(REAL_WARP_DEVICE_ID);

    // 6. Conflicting WARP Device IDs rejected cleanly:
    //    a) Different WARP ID on already-bound Deva-Chrome-Staging -> 409
    await expect(
      bindDeviceCloudflareWarpId(ownerClient, {
        hostname: STAGING_DEMO_HOSTNAME,
        role: 'organization_owner',
        device: bound.device,
        cfDeviceId: '99999999-1111-2222-3333-444444444444',
      }),
    ).rejects.toMatchObject({ status: 409, code: 'cf_device_already_bound' });

    //    b) Enrolling a second device for Devendhiran and trying to bind the same REAL_WARP_DEVICE_ID -> 409
    const { device: secondDevaDevice } = await enrollStagingBrowserDevice(
      ownerClient,
      createInMemoryKeyStore(),
      {
        hostname: STAGING_DEMO_HOSTNAME,
        role: 'organization_owner',
        orgId: 'org-northstar',
        employeeId: devaEmp.id,
        deviceName: 'Deva-Secondary-Staging',
        existingDevices: [bound.device],
      },
    );
    await expect(
      bindDeviceCloudflareWarpId(ownerClient, {
        hostname: STAGING_DEMO_HOSTNAME,
        role: 'organization_owner',
        device: secondDevaDevice,
        cfDeviceId: REAL_WARP_DEVICE_ID,
      }),
    ).rejects.toMatchObject({ status: 409, code: 'cf_device_already_bound' });

    // 7. Revoked device rejection (both client guard and direct backend API)
    const revokeRes = await rawApiCall(
      'POST',
      `/api/devices/${secondDevaDevice.id}/revoke`,
      { 'Cf-Access-Jwt-Assertion': devaOwnerJwt },
      { reason: 'Testing revoked device guard' },
    );
    expect(revokeRes.status).toBe(200);
    const revokedPayload = (await revokeRes.json()) as {
      device: typeof secondDevaDevice;
    };

    await expect(
      bindDeviceCloudflareWarpId(ownerClient, {
        hostname: STAGING_DEMO_HOSTNAME,
        role: 'organization_owner',
        device: revokedPayload.device,
        cfDeviceId: '77777777-8888-9999-0000-111111111111',
      }),
    ).rejects.toThrow(/revoked/i);

    const revokedBackendRes = await rawApiCall(
      'POST',
      `/api/devices/${secondDevaDevice.id}/cloudflare-binding`,
      { 'Cf-Access-Jwt-Assertion': devaOwnerJwt },
      { cfDeviceId: '77777777-8888-9999-0000-111111111111' },
    );
    expect(revokedBackendRes.status).toBe(403);

    // 8. Unauthorized roles and non-staging hostname blocked on both UI helpers and backend API
    await expect(
      bindEmployeeCurrentCloudflareIdentity(ownerClient, {
        hostname: 'localhost',
        role: 'organization_owner',
        employeeId: devaEmp.id,
        confirmEmailMismatch: true,
      }),
    ).rejects.toThrow(/restricted/i);

    await expect(
      bindDeviceCloudflareWarpId(ownerClient, {
        hostname: 'aegisgate.example',
        role: 'organization_owner',
        device: bound.device,
        cfDeviceId: REAL_WARP_DEVICE_ID,
      }),
    ).rejects.toThrow(/restricted/i);

    const adminJwt = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
    );
    const readOnlyJwt = await issueCfJwt(
      'grace.lin@northstar.example',
      'cf-sub-grace-006',
    );

    expect(
      (
        await rawApiCall(
          'POST',
          `/api/employees/${devaEmp.id}/identity`,
          { 'Cf-Access-Jwt-Assertion': adminJwt },
          { confirmEmailMismatch: true },
        )
      ).status,
    ).toBe(403);
    expect(
      (
        await rawApiCall(
          'POST',
          `/api/devices/${devaDevice.id}/cloudflare-binding`,
          { 'Cf-Access-Jwt-Assertion': adminJwt },
          { cfDeviceId: REAL_WARP_DEVICE_ID },
        )
      ).status,
    ).toBe(403);
    expect(
      (
        await rawApiCall(
          'POST',
          `/api/employees/${devaEmp.id}/identity`,
          { 'Cf-Access-Jwt-Assertion': readOnlyJwt },
          { confirmEmailMismatch: true },
        )
      ).status,
    ).toBe(403);
    expect(
      (
        await rawApiCall(
          'POST',
          `/api/devices/${devaDevice.id}/cloudflare-binding`,
          { 'Cf-Access-Jwt-Assertion': readOnlyJwt },
          { cfDeviceId: REAL_WARP_DEVICE_ID },
        )
      ).status,
    ).toBe(403);
  }, 15_000);
});
