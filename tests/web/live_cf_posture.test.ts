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
  evaluateLiveCloudflarePosture,
  isStagingDeviceWorkflowEligible,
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

const TEST_TEAM_DOMAIN = 'https://wild-pond-8237.cloudflareaccess.com';
const TEST_AUD = '8de02180b5f8f8bbbee96bc66286becf3d73f014f4ad38d44db30ce4ca2ca221';
const REAL_WARP_DEVICE_ID = '01a2591e-ff31-1985-877a-7d2214be199a';

function stripSqlComments(sql: string): string {
  return sql
    .split(/\r?\n/)
    .filter((line) => !line.trimStart().startsWith('--'))
    .join('\n');
}

async function applySqlScript(db: D1Database, sql: string): Promise<void> {
  const cleaned = stripSqlComments(sql);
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
  )) as JsonWebKey & { kid?: string; alg?: string; use?: string };
  publicJwk.kid = kid;
  publicJwk.alg = 'RS256';
  publicJwk.use = 'sig';

  return { privateKey: keyPair.privateKey, publicJwk, kid };
}

async function signTestJwt(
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
  const keys = new Map<string, StoredDeviceKeyLike>();
  return {
    async generateAndStoreDeviceKeyPair(keyId = 'local-device-key') {
      const pair = (await crypto.subtle.generateKey(
        { name: 'ECDSA', namedCurve: 'P-256' },
        false,
        ['sign', 'verify'],
      )) as CryptoKeyPair;
      const publicKeyJwk = (await crypto.subtle.exportKey(
        'jwk',
        pair.publicKey,
      )) as EcP256PublicJwk;
      const bytes = new TextEncoder().encode(
        JSON.stringify({
          crv: publicKeyJwk.crv,
          kty: publicKeyJwk.kty,
          x: publicKeyJwk.x,
          y: publicKeyJwk.y,
        }),
      );
      const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
      const keyFingerprint = Array.from(digest)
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
      keys.set(keyId, record);
      return record;
    },
    async getStoredDeviceKey(keyId = 'local-device-key') {
      return keys.get(keyId) ?? null;
    },
    async bindStoredDeviceId(keyId, deviceId) {
      const existing = keys.get(keyId);
      if (!existing) throw new Error(`Missing key ${keyId}`);
      keys.set(keyId, { ...existing, deviceId });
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
      const sig = new Uint8Array(
        await crypto.subtle.sign(
          { name: 'ECDSA', hash: 'SHA-256' },
          privateKey,
          new TextEncoder().encode(payload),
        ),
      );
      return encodeBytesToBase64Url(sig);
    },
  };
}

describe('Live Cloudflare Posture Evaluation Workflow (Staging)', () => {
  const typedEnv = env as unknown as Env;
  let signingKey: Awaited<ReturnType<typeof generateRsaSigningPair>>;
  let ownerSessionJwt: string;
  let getIdentityStatus: number;
  let getIdentityPayload: Record<string, unknown>;
  const capturedRequests: Array<{ method: string; path: string; bodyText?: string }> = [];

  const mockExternalFetcher: typeof fetch = async (input) => {
    const url =
      typeof input === 'string'
        ? input
        : input instanceof URL
          ? input.toString()
          : input.url;
    if (url === `${TEST_TEAM_DOMAIN}/cdn-cgi/access/certs`) {
      return Response.json({ keys: [signingKey.publicJwk] });
    }
    if (url === `${TEST_TEAM_DOMAIN}/cdn-cgi/access/get-identity`) {
      if (getIdentityStatus !== 200) {
        return new Response('Upstream error', { status: getIdentityStatus });
      }
      return Response.json(getIdentityPayload, { status: 200 });
    }
    return new Response('Not Found', { status: 404 });
  };

  function makeTestEnv(overrides: Partial<Env> = {}): Env {
    return {
      ...typedEnv,
      ENVIRONMENT: 'production',
      CF_ACCESS_TEAM_DOMAIN: TEST_TEAM_DOMAIN,
      CF_ACCESS_AUD: TEST_AUD,
      ALLOWED_ORIGIN: `https://${STAGING_DEMO_HOSTNAME}`,
      SIMULATED_POSTURE_ENABLED: 'false',
      ...overrides,
    };
  }

  async function issueCfJwt(
    email: string,
    sub: string,
    issuer = TEST_TEAM_DOMAIN,
  ): Promise<string> {
    const now = Math.floor(Date.now() / 1000);
    return signTestJwt(
      { iss: issuer, aud: TEST_AUD, email, sub, nbf: now - 5, exp: now + 600 },
      signingKey.privateKey,
      signingKey.kid,
    );
  }

  function createSessionClient(
    cfJwt: string,
    orgId = 'org-northstar',
    envOverrides: Partial<Env> = {},
  ): AegisApiClient {
    const testEnv = makeTestEnv(envOverrides);
    const localFetcher: typeof fetch = async (input, init) => {
      const rawUrl =
        typeof input === 'string'
          ? input
          : input instanceof URL
            ? input.toString()
            : input.url;
      const fullUrl = rawUrl.startsWith('http')
        ? rawUrl
        : `https://${STAGING_DEMO_HOSTNAME}${rawUrl}`;
      const headers = new Headers(init?.headers);
      headers.set('Cf-Access-Jwt-Assertion', cfJwt);
      const bodyText =
        typeof init?.body === 'string' ? init.body : undefined;
      const parsedUrl = new URL(fullUrl);
      capturedRequests.push({
        method: init?.method ?? 'GET',
        path: parsedUrl.pathname,
        bodyText,
      });

      return handleWorkerFetch(
        new Request(fullUrl, {
          method: init?.method ?? 'GET',
          headers,
          body: bodyText,
        }),
        testEnv,
        { fetcher: mockExternalFetcher },
      );
    };

    return createApiClient({
      orgId,
      fetcher: localFetcher,
    });
  }

  beforeAll(async () => {
    for (const mig of ORDERED_MIGRATIONS) {
      await applyMigrationSql(typedEnv.DB, mig.name, mig.sql);
    }
    await applySqlScript(typedEnv.DB, seedSql);
    signingKey = await generateRsaSigningPair('live-cf-posture-key-1');

    const nowSec = Math.floor(Date.now() / 1000);
    await typedEnv.DB.batch([
      typedEnv.DB.prepare(
        `INSERT OR IGNORE INTO admin_identities (id, email, display_name, cf_subject, status, created_at, updated_at)
         VALUES ('adm-deva', 'devendhiranofficial@gmail.com', 'Devendhiran', 'cf-sub-owner-deva', 'active', ?, ?)`,
      ).bind(nowSec, nowSec),
      typedEnv.DB.prepare(
        `INSERT OR IGNORE INTO admin_external_identities (id, admin_id, external_issuer, external_subject, created_at)
         VALUES ('adm-ext-deva', 'adm-deva', ?, 'cf-sub-owner-deva', ?)`,
      ).bind(TEST_TEAM_DOMAIN, nowSec),
      typedEnv.DB.prepare(
        `INSERT OR IGNORE INTO organization_memberships (id, admin_id, org_id, role, status, is_default, created_at)
         VALUES ('mem-deva-ns', 'adm-deva', 'org-northstar', 'organization_owner', 'active', 1, ?)`,
      ).bind(nowSec),
      typedEnv.DB.prepare(
        `INSERT OR IGNORE INTO admin_external_identities (id, admin_id, external_issuer, external_subject, created_at)
         VALUES ('adm-ext-alice', 'adm-alice', ?, 'cf-sub-alice-001', ?)`,
      ).bind(TEST_TEAM_DOMAIN, nowSec),
      typedEnv.DB.prepare(
        `INSERT OR IGNORE INTO admin_external_identities (id, admin_id, external_issuer, external_subject, created_at)
         VALUES ('adm-ext-grace', 'adm-grace-readonly', ?, 'cf-sub-grace-006', ?)`,
      ).bind(TEST_TEAM_DOMAIN, nowSec),
    ]);

    ownerSessionJwt = await issueCfJwt(
      'devendhiranofficial@gmail.com',
      'cf-sub-owner-deva',
    );
  });

  beforeEach(() => {
    clearJwksCache();
    capturedRequests.length = 0;
    getIdentityStatus = 200;
    const nowIso = new Date().toISOString();
    getIdentityPayload = {
      email: 'devendhiranofficial@gmail.com',
      device_id: REAL_WARP_DEVICE_ID,
      is_warp: true,
      devicePosture: {
        warp_connected: { type: 'warp', success: true, timestamp: nowIso },
        disk_encryption: {
          type: 'disk_encryption',
          success: true,
          timestamp: nowIso,
        },
        firewall: { type: 'firewall', success: true, timestamp: nowIso },
        os_compliance: { type: 'os_version', success: true, timestamp: nowIso },
      },
    };
  });

  it('evaluates live Cloudflare posture for confirmed mismatched employee/Cloudflare emails, enforces strict validation failures, and preserves staging/production controls', async () => {
    const ownerClient = createSessionClient(ownerSessionJwt);

    // Create employee with distinct directory email (deva@gmail.com vs session devendhiranofficial@gmail.com)
    const { employee: devaEmp } = await ownerClient.createEmployee({
      email: 'deva@gmail.com',
      fullName: 'Devendhiran',
      department: 'Engineering',
    });

    // Bind Cloudflare Access identity with confirmed email mismatch
    await bindEmployeeCurrentCloudflareIdentity(ownerClient, {
      hostname: STAGING_DEMO_HOSTNAME,
      role: 'organization_owner',
      employeeId: devaEmp.id,
      confirmEmailMismatch: true,
    });

    // Enroll Deva-Chrome-Staging device
    const keyStore = createInMemoryKeyStore();
    const { device: unboundDevice } = await enrollStagingBrowserDevice(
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

    // 1. Missing WARP binding -> UNKNOWN (posture_device_identity_unbound)
    const unboundEval = await evaluateLiveCloudflarePosture(ownerClient, {
      hostname: STAGING_DEMO_HOSTNAME,
      role: 'organization_owner',
      device: unboundDevice,
    });
    expect(unboundEval.evaluation.overallStatus).toBe('UNKNOWN');
    expect(unboundEval.evaluation.reasonCode).toBe(
      'posture_device_identity_unbound',
    );
    expect(capturedRequests.some((r) => r.path === '/api/posture/simulate')).toBe(false);
    const evalCall = capturedRequests.find(
      (r) => r.path === '/api/posture/evaluate',
    );
    expect(evalCall?.bodyText).toBe(
      JSON.stringify({
        deviceId: unboundDevice.id,
        provider: 'cloudflare_access',
      }),
    );

    // Bind real WARP Device ID
    const { device: boundDevice } = await bindDeviceCloudflareWarpId(
      ownerClient,
      {
        hostname: STAGING_DEMO_HOSTNAME,
        role: 'organization_owner',
        device: unboundDevice,
        cfDeviceId: REAL_WARP_DEVICE_ID,
      },
    );

    // 2. Confirmed employee/CF email mismatch + matching (iss, sub) + matching response email + matching cf_device_id -> PASS
    const passEval = await evaluateLiveCloudflarePosture(ownerClient, {
      hostname: STAGING_DEMO_HOSTNAME,
      role: 'organization_owner',
      device: boundDevice,
    });
    expect(passEval.evaluation.provider).toBe('cloudflare_access');
    expect(passEval.evaluation.overallStatus).toBe('PASS');
    expect(
      passEval.evaluation.checks.map((c) => [c.checkType, c.evaluationStatus]),
    ).toEqual([
      ['warp_connected', 'PASS'],
      ['disk_encryption', 'PASS'],
      ['firewall', 'PASS'],
      ['os_compliance', 'PASS'],
    ]);

    // 3. Response email NOT matching authenticated session email -> UNKNOWN (posture_session_email_mismatch)
    getIdentityPayload = {
      ...getIdentityPayload,
      email: 'attacker@other-domain.example',
    };
    const badEmailEval = await evaluateLiveCloudflarePosture(ownerClient, {
      hostname: STAGING_DEMO_HOSTNAME,
      role: 'organization_owner',
      device: boundDevice,
    });
    expect(badEmailEval.evaluation.overallStatus).toBe('UNKNOWN');
    expect(badEmailEval.evaluation.reasonCode).toBe(
      'posture_session_email_mismatch',
    );

    // 4. Incorrect Cloudflare device_id -> UNKNOWN (posture_device_identity_mismatch)
    getIdentityPayload = {
      ...getIdentityPayload,
      email: 'devendhiranofficial@gmail.com',
      device_id: '00000000-0000-0000-0000-000000000000',
    };
    const wrongDeviceIdEval = await evaluateLiveCloudflarePosture(ownerClient, {
      hostname: STAGING_DEMO_HOSTNAME,
      role: 'organization_owner',
      device: boundDevice,
    });
    expect(wrongDeviceIdEval.evaluation.overallStatus).toBe('UNKNOWN');
    expect(wrongDeviceIdEval.evaluation.reasonCode).toBe(
      'posture_device_identity_mismatch',
    );

    // 5. Missing posture rules in get-identity payload must remain UNKNOWN (never substitute PASS)
    getIdentityPayload = {
      email: 'devendhiranofficial@gmail.com',
      device_id: REAL_WARP_DEVICE_ID,
    };
    const noRulesEval = await evaluateLiveCloudflarePosture(ownerClient, {
      hostname: STAGING_DEMO_HOSTNAME,
      role: 'organization_owner',
      device: boundDevice,
    });
    expect(noRulesEval.evaluation.overallStatus).toBe('UNKNOWN');
    expect(noRulesEval.evaluation.reasonCode).toBe('posture_signal_unknown');
    expect(
      noRulesEval.evaluation.checks.map((c) => c.evaluationStatus),
    ).toEqual(['UNKNOWN', 'UNKNOWN', 'UNKNOWN', 'UNKNOWN']);

    // 6. Incorrect (issuer, subject): another admin calling /api/posture/evaluate without matching employee identity -> UNKNOWN
    const aliceJwt = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
    );
    const aliceClient = createSessionClient(aliceJwt);
    const wrongIdentityEval = await aliceClient.evaluateDevicePosture(
      boundDevice.id,
    );
    expect(wrongIdentityEval.evaluation.overallStatus).toBe('UNKNOWN');
    expect(wrongIdentityEval.evaluation.reasonCode).toBe(
      'posture_admin_session_mismatch',
    );

    // 7. Reloading posture inspect + history reflects persisted evaluations
    const inspectAfter = await ownerClient.inspectDevicePosture(boundDevice.id);
    const historyAfter = await ownerClient.getDevicePostureHistory(boundDevice.id);
    expect(inspectAfter.latestEvaluation?.evaluationId).toBe(
      wrongIdentityEval.evaluation.evaluationId,
    );
    expect(historyAfter.history.length).toBeGreaterThanOrEqual(6);

    // 8. Staging hostname & organization_owner restrictions
    expect(
      isStagingDeviceWorkflowEligible(
        STAGING_DEMO_HOSTNAME,
        'organization_owner',
      ),
    ).toBe(true);
    expect(
      isStagingDeviceWorkflowEligible('aegisgate.example', 'organization_owner'),
    ).toBe(false);
    expect(
      isStagingDeviceWorkflowEligible(STAGING_DEMO_HOSTNAME, 'security_admin'),
    ).toBe(false);

    await expect(
      evaluateLiveCloudflarePosture(ownerClient, {
        hostname: 'localhost',
        role: 'organization_owner',
        device: boundDevice,
      }),
    ).rejects.toThrow(/restricted/i);

    await expect(
      evaluateLiveCloudflarePosture(ownerClient, {
        hostname: STAGING_DEMO_HOSTNAME,
        role: 'security_admin',
        device: boundDevice,
      }),
    ).rejects.toThrow(/restricted/i);

    // Non-trusted device rejected before network call
    await expect(
      evaluateLiveCloudflarePosture(ownerClient, {
        hostname: STAGING_DEMO_HOSTNAME,
        role: 'organization_owner',
        device: { ...boundDevice, trustStatus: 'revoked' },
      }),
    ).rejects.toThrow(/trusted, non-revoked/i);

    // 9. Production simulated posture remains strictly forbidden
    const prodSimRes = await handleWorkerFetch(
      new Request(`https://${STAGING_DEMO_HOSTNAME}/api/posture/simulate`, {
        method: 'POST',
        headers: {
          'Cf-Access-Jwt-Assertion': ownerSessionJwt,
          'X-Org-Id': 'org-northstar',
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          deviceId: boundDevice.id,
          warpConnected: true,
          diskEncrypted: true,
          firewallEnabled: true,
          osCompliant: true,
        }),
      }),
      makeTestEnv({
        ENVIRONMENT: 'production',
        SIMULATED_POSTURE_ENABLED: 'true',
      }),
      { fetcher: mockExternalFetcher },
    );
    expect(prodSimRes.status).toBe(403);
    expect(((await prodSimRes.json()) as { code: string }).code).toBe(
      'simulated_posture_forbidden',
    );
  });
});
