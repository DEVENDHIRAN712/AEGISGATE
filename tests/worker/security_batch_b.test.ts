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
  DeviceRecord,
  EcP256PublicJwk,
  EnrollmentChallengeResponse,
} from '../../shared/types/devices';
import type { PolicyRecord } from '../../shared/types/policy';
import type { PostureEvaluationResponse } from '../../shared/types/posture';
import type { SecurityEventRecord } from '../../shared/types/security';
import { clearJwksCache } from '../../worker/auth/cfAccess';
import { issueDevToken } from '../../worker/auth/devAuth';
import { encodeBytesToBase64Url } from '../../worker/auth/jwt';
import {
  buildCanonicalRequestString,
  buildEnrollmentChallengePayload,
  computePublicKeyFingerprint,
  sha256Hex,
} from '../../worker/devices/crypto';
import type { Env } from '../../worker/env';
import { handleWorkerFetch } from '../../worker/index';
import { evaluateZeroTrustPolicy } from '../../worker/policy/pdp';
import {
  evaluateAndPersistDevicePosture,
  inspectDevicePosture,
} from '../../worker/posture/engine';
import { MAX_REQUEST_BODY_BYTES } from '../../worker/utils/http';

const TEST_TEAM_DOMAIN = 'https://aegisgate-test.cloudflareaccess.com';
const TEST_AUD = 'aegisgate-test-aud-tag-001';
const TEST_DEV_SECRET = 'test-only-dev-secret-minimum-32-chars-batchb';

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

async function signEcPayload(
  privateKey: CryptoKey,
  payload: string,
): Promise<string> {
  const sig = new Uint8Array(
    await crypto.subtle.sign(
      { name: 'ECDSA', hash: 'SHA-256' },
      privateKey,
      new TextEncoder().encode(payload),
    ),
  );
  return encodeBytesToBase64Url(sig);
}

describe('Security Remediation Batch B (F6, F7, F9, F12, F13)', () => {
  let signingKey: Awaited<ReturnType<typeof generateRsaSigningPair>>;
  let deviceId: string;
  let deviceKeyPair: CryptoKeyPair;
  let getIdentityByTokenSub = new Map<string, Record<string, unknown>>();
  let nonceCounter = 0;

  const typedEnv = env as unknown as Env;

  function makeTestEnv(overrides: Partial<Env> = {}): Env {
    return {
      ...typedEnv,
      ENVIRONMENT: 'production',
      SIMULATED_POSTURE_ENABLED: 'false',
      CF_ACCESS_TEAM_DOMAIN: TEST_TEAM_DOMAIN,
      CF_ACCESS_AUD: TEST_AUD,
      DEV_AUTH_SECRET: TEST_DEV_SECRET,
      ...overrides,
    };
  }

  const mockFetcher: typeof fetch = async (input, init) => {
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
      const cookieHeader =
        init?.headers &&
        (init.headers instanceof Headers
          ? init.headers.get('Cookie')
          : (init.headers as Record<string, string>)['Cookie']);
      const tokenMatch = /CF_Authorization=([^;]+)/.exec(cookieHeader ?? '');
      let subKey = 'default';
      if (tokenMatch) {
        const parts = tokenMatch[1].split('.');
        const claims = JSON.parse(
          atob(parts[1].replace(/-/g, '+').replace(/_/g, '/')),
        ) as { sub?: string };
        if (claims.sub) subKey = claims.sub;
      }
      return Response.json(getIdentityByTokenSub.get(subKey) ?? {}, {
        status: 200,
      });
    }
    return new Response('Not Found', { status: 404 });
  };

  async function issueCfJwt(
    email: string,
    sub: string,
    nowMs = Date.now(),
  ): Promise<string> {
    const now = Math.floor(nowMs / 1000);
    return signRs256Jwt(
      {
        iss: TEST_TEAM_DOMAIN,
        aud: TEST_AUD,
        email,
        sub,
        nbf: now - 5,
        exp: now + 900,
      },
      signingKey.privateKey,
      signingKey.kid,
    );
  }

  async function callApi(
    method: string,
    path: string,
    token: string | null,
    options: {
      orgId?: string;
      body?: unknown;
      rawBody?: string | ReadableStream<Uint8Array>;
      extraHeaders?: Record<string, string>;
      nowMs?: number;
      envOverrides?: Partial<Env>;
      signedDevice?: {
        deviceId: string;
        privateKey: CryptoKey;
        overrideSignature?: string;
        timestampMs?: number;
        nonce?: string;
      };
    } = {},
  ): Promise<Response> {
    const nowMs = options.nowMs ?? Date.now();
    const headers = new Headers(options.extraHeaders ?? {});
    if (token) headers.set('Cf-Access-Jwt-Assertion', token);
    if (options.orgId) headers.set('X-Org-Id', options.orgId);

    let bodyInit: BodyInit | undefined;
    let bodyTextForHash = '';
    if (options.rawBody !== undefined) {
      bodyInit = options.rawBody;
      if (typeof options.rawBody === 'string') {
        bodyTextForHash = options.rawBody;
      }
    } else if (options.body !== undefined) {
      bodyTextForHash = JSON.stringify(options.body);
      bodyInit = bodyTextForHash;
      headers.set('Content-Type', 'application/json');
    }

    if (options.signedDevice) {
      nonceCounter += 1;
      const nonce =
        options.signedDevice.nonce ??
        `batchb-nonce-${String(nonceCounter).padStart(10, '0')}`;
      const ts = String(options.signedDevice.timestampMs ?? nowMs);
      const bodyHashHex = await sha256Hex(
        new TextEncoder().encode(bodyTextForHash),
      );
      const canonical = buildCanonicalRequestString({
        method,
        requestPath: path,
        bodyHashHex,
        deviceId: options.signedDevice.deviceId,
        orgId: options.orgId ?? 'org-northstar',
        host: 'aegisgate.example',
        environment: options.envOverrides?.ENVIRONMENT ?? 'production',
        timestampMs: ts,
        nonce,
      });
      const sig =
        options.signedDevice.overrideSignature ??
        (await signEcPayload(options.signedDevice.privateKey, canonical));
      headers.set('X-Device-Id', options.signedDevice.deviceId);
      headers.set('X-Device-Timestamp', ts);
      headers.set('X-Device-Nonce', nonce);
      headers.set('X-Device-Signature', sig);
    }

    return handleWorkerFetch(
      new Request(`https://aegisgate.example${path}`, {
        method,
        headers,
        body: bodyInit,
      }),
      makeTestEnv(options.envOverrides),
      { fetcher: mockFetcher, nowMs },
    );
  }

  async function seedHealthyPosture(
    targetDeviceId: string,
    cfDeviceId: string,
    nowMs: number,
  ): Promise<void> {
    const aliceToken = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      nowMs,
    );
    const danaDeviceJwt = await issueCfJwt(
      'dana.reeves@northstar.example',
      'cf-sub-emp-dana-101',
      nowMs,
    );
    const nowIso = new Date(nowMs).toISOString();
    getIdentityByTokenSub.set('cf-sub-emp-dana-101', {
      email: 'dana.reeves@northstar.example',
      device_id: cfDeviceId,
      is_warp: true,
      devicePosture: {
        r1: { type: 'warp', success: true, timestamp: nowIso },
        r2: { type: 'disk_encryption', success: true, timestamp: nowIso },
        r3: { type: 'firewall', success: true, timestamp: nowIso },
        r4: { type: 'os_version', success: true, timestamp: nowIso },
      },
    });
    const res = await callApi('POST', '/api/posture/evaluate', aliceToken, {
      orgId: 'org-northstar',
      nowMs,
      body: { deviceId: targetDeviceId, deviceAccessJwt: danaDeviceJwt },
    });
    expect(res.status).toBe(200);
    expect(
      ((await res.json()) as { evaluation: PostureEvaluationResponse }).evaluation
        .overallStatus,
    ).toBe('PASS');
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
    signingKey = await generateRsaSigningPair('batch-b-key-1');

    const alice = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
    );
    deviceKeyPair = (await crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['sign', 'verify'],
    )) as CryptoKeyPair;
    const pubJwk = (await crypto.subtle.exportKey(
      'jwk',
      deviceKeyPair.publicKey,
    )) as EcP256PublicJwk;
    const fp = await computePublicKeyFingerprint(pubJwk);

    const ch = (await (
      await callApi('POST', '/api/devices/enroll/initiate', alice, {
        orgId: 'org-northstar',
        body: {
          employeeId: 'emp-101',
          deviceName: 'Batch B Endpoint',
          platform: 'macos',
        },
      })
    ).json()) as EnrollmentChallengeResponse;
    const sig = await signEcPayload(
      deviceKeyPair.privateKey,
      buildEnrollmentChallengePayload({
        challengeId: ch.challengeId,
        orgId: ch.orgId,
        employeeId: ch.employeeId,
        challengeNonce: ch.challengeNonce,
        keyFingerprint: fp,
      }),
    );
    const comp = (await (
      await callApi('POST', '/api/devices/enroll/complete', alice, {
        orgId: 'org-northstar',
        body: {
          challengeId: ch.challengeId,
          publicKeyJwk: pubJwk,
          signature: sig,
          cfDeviceId: 'cf-dev-batchb-001',
        },
      })
    ).json()) as { device: DeviceRecord };
    deviceId = comp.device.id;
  });

  beforeEach(() => {
    clearJwksCache();
    getIdentityByTokenSub.clear();
  });

  it('F6: rejects missing, malformed, and >60s future timestamps, duplicate check types, incomplete check sets, and never promotes UNKNOWN/STALE', async () => {
    const nowMs = Date.UTC(2026, 11, 4, 12, 0, 0);
    const nowIso = new Date(nowMs).toISOString();
    const aliceToken = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      nowMs,
    );
    const danaDeviceJwt = await issueCfJwt(
      'dana.reeves@northstar.example',
      'cf-sub-emp-dana-101',
      nowMs,
    );

    // 1a. Missing optional timestamp on disk_encryption never manufactures PASS (remains UNKNOWN)
    getIdentityByTokenSub.set('cf-sub-emp-dana-101', {
      email: 'dana.reeves@northstar.example',
      device_id: 'cf-dev-batchb-001',
      is_warp: true,
      devicePosture: {
        r1: { type: 'warp', success: true },
        r2: { type: 'disk_encryption', success: true },
        r3: { type: 'firewall', success: true, timestamp: nowIso },
        r4: { type: 'os_version', success: true, timestamp: nowIso },
      },
    });
    const missingOptionalTsRes = await callApi(
      'POST',
      '/api/posture/evaluate',
      aliceToken,
      {
        orgId: 'org-northstar',
        nowMs,
        body: { deviceId, deviceAccessJwt: danaDeviceJwt },
      },
    );
    expect(missingOptionalTsRes.status).toBe(200);
    const missingOptionalTsEval = (
      (await missingOptionalTsRes.json()) as {
        evaluation: PostureEvaluationResponse;
      }
    ).evaluation;
    expect(missingOptionalTsEval.overallStatus).toBe('UNKNOWN');
    expect(
      missingOptionalTsEval.checks.find((c) => c.checkType === 'disk_encryption')
        ?.evaluationStatus,
    ).toBe('UNKNOWN');
    expect(
      missingOptionalTsEval.checks.find((c) => c.checkType === 'warp_connected')
        ?.evaluationStatus,
    ).toBe('PASS');

    // 1b. Present but empty rule timestamp -> rejected with posture_invalid_timestamp
    getIdentityByTokenSub.set('cf-sub-emp-dana-101', {
      email: 'dana.reeves@northstar.example',
      device_id: 'cf-dev-batchb-001',
      is_warp: true,
      devicePosture: {
        r1: { type: 'warp', success: true, timestamp: '' },
        r2: { type: 'disk_encryption', success: true, timestamp: nowIso },
        r3: { type: 'firewall', success: true, timestamp: nowIso },
        r4: { type: 'os_version', success: true, timestamp: nowIso },
      },
    });
    const emptyTsRes = await callApi('POST', '/api/posture/evaluate', aliceToken, {
      orgId: 'org-northstar',
      nowMs,
      body: { deviceId, deviceAccessJwt: danaDeviceJwt },
    });
    expect(emptyTsRes.status).toBe(403);
    expect(((await emptyTsRes.json()) as AuthErrorResponse).code).toBe(
      'posture_invalid_timestamp',
    );

    // 2. Malformed rule timestamp -> rejected
    getIdentityByTokenSub.set('cf-sub-emp-dana-101', {
      email: 'dana.reeves@northstar.example',
      device_id: 'cf-dev-batchb-001',
      is_warp: true,
      devicePosture: {
        r1: { type: 'warp', success: true, timestamp: 'not-a-timestamp' },
        r2: { type: 'disk_encryption', success: true, timestamp: nowIso },
        r3: { type: 'firewall', success: true, timestamp: nowIso },
        r4: { type: 'os_version', success: true, timestamp: nowIso },
      },
    });
    const malformedTsRes = await callApi(
      'POST',
      '/api/posture/evaluate',
      aliceToken,
      {
        orgId: 'org-northstar',
        nowMs,
        body: { deviceId, deviceAccessJwt: danaDeviceJwt },
      },
    );
    expect(malformedTsRes.status).toBe(403);
    expect(((await malformedTsRes.json()) as AuthErrorResponse).code).toBe(
      'posture_invalid_timestamp',
    );

    // 3. Future timestamp > 60s -> rejected (cfAccess + simulated_dev)
    const futureIso = new Date(nowMs + 120_000).toISOString();
    getIdentityByTokenSub.set('cf-sub-emp-dana-101', {
      email: 'dana.reeves@northstar.example',
      device_id: 'cf-dev-batchb-001',
      is_warp: true,
      devicePosture: {
        r1: { type: 'warp', success: true, timestamp: futureIso },
        r2: { type: 'disk_encryption', success: true, timestamp: nowIso },
        r3: { type: 'firewall', success: true, timestamp: nowIso },
        r4: { type: 'os_version', success: true, timestamp: nowIso },
      },
    });
    const futureTsRes = await callApi('POST', '/api/posture/evaluate', aliceToken, {
      orgId: 'org-northstar',
      nowMs,
      body: { deviceId, deviceAccessJwt: danaDeviceJwt },
    });
    expect(futureTsRes.status).toBe(403);
    expect(((await futureTsRes.json()) as AuthErrorResponse).code).toBe(
      'posture_future_timestamp',
    );

    const devToken = await issueDevToken(
      {
        email: 'alice.vance@northstar.example',
        sub: 'dev-sub-alice-001',
        ttlSeconds: 300,
      },
      TEST_DEV_SECRET,
      nowMs,
    );
    const futureSimRes = await callApi(
      'POST',
      '/api/posture/simulate',
      null,
      {
        extraHeaders: { Authorization: `Bearer ${devToken}` },
        orgId: 'org-northstar',
        nowMs,
        envOverrides: {
          ENVIRONMENT: 'development',
          SIMULATED_POSTURE_ENABLED: 'true',
        },
        body: {
          deviceId,
          warpConnected: true,
          diskEncrypted: true,
          firewallEnabled: true,
          osCompliant: true,
          observedAt: Math.floor(nowMs / 1000) + 120,
        },
      },
    );
    expect(futureSimRes.status).toBe(400);
    expect(((await futureSimRes.json()) as AuthErrorResponse).code).toBe(
      'posture_future_timestamp',
    );

    // 4. Duplicate check types -> rejected
    getIdentityByTokenSub.set('cf-sub-emp-dana-101', {
      email: 'dana.reeves@northstar.example',
      device_id: 'cf-dev-batchb-001',
      is_warp: true,
      devicePosture: {
        r1: { type: 'warp', success: true, timestamp: nowIso },
        r2: { type: 'disk_encryption', success: true, timestamp: nowIso },
        r2_dup: { type: 'disk_encryption', success: true, timestamp: nowIso },
        r3: { type: 'firewall', success: true, timestamp: nowIso },
        r4: { type: 'os_version', success: true, timestamp: nowIso },
      },
    });
    const dupCheckRes = await callApi('POST', '/api/posture/evaluate', aliceToken, {
      orgId: 'org-northstar',
      nowMs,
      body: { deviceId, deviceAccessJwt: danaDeviceJwt },
    });
    expect(dupCheckRes.status).toBe(403);
    expect(((await dupCheckRes.json()) as AuthErrorResponse).code).toBe(
      'posture_duplicate_check_type',
    );

    // 5. Partial signals directly in D1 (< 4 distinct check types) never resolve to PASS
    const evalIdIncomplete = `peval-incomplete-${crypto.randomUUID()}`;
    const nowSec = Math.floor(nowMs / 1000);
    await typedEnv.DB.prepare(
      `INSERT INTO device_posture_evaluations (
         id, org_id, device_id, provider, overall_status, reason_code,
         device_trust_status, evaluated_by, observed_at, expires_at, evaluated_at
       ) VALUES (?, 'org-northstar', ?, 'cloudflare_access', 'PASS', 'tampered', 'trusted', 'adm-alice', ?, ?, ?)`,
    )
      .bind(evalIdIncomplete, deviceId, nowSec, nowSec + 300, nowSec)
      .run();
    await typedEnv.DB.prepare(
      `INSERT INTO device_posture_signals (
         id, org_id, device_id, evaluation_id, check_type, result, provider,
         source_detail, observed_at, expires_at, evaluation_status, created_at
       ) VALUES (?, 'org-northstar', ?, ?, 'warp_connected', 'PASS', 'cloudflare_access', 'test', ?, ?, 'PASS', ?)`,
    )
      .bind(
        `psig-${crypto.randomUUID()}`,
        deviceId,
        evalIdIncomplete,
        nowSec,
        nowSec + 300,
        nowSec,
      )
      .run();

    const inspectedIncomplete = await inspectDevicePosture(
      typedEnv.DB,
      'org-northstar',
      deviceId,
      nowMs,
    );
    expect(inspectedIncomplete.effectiveStatus).toBe('UNKNOWN');

    // Also verify UNKNOWN / STALE simulation never becomes PASS
    await expect(
      evaluateAndPersistDevicePosture({
        request: new Request('https://aegisgate.example/api/posture/simulate', {
          method: 'POST',
          headers: { Authorization: `Bearer ${devToken}` },
        }),
        env: makeTestEnv({
          ENVIRONMENT: 'development',
          SIMULATED_POSTURE_ENABLED: 'true',
        }),
        adminContext: {
          authMethod: 'development_token',
          externalIdentity: { issuer: 'aegisgate-dev', subject: 'dev-sub-alice-001' },
          administrator: {
            id: 'adm-alice',
            email: 'alice.vance@northstar.example',
            displayName: 'Alice Vance',
            status: 'active',
          },
          organizationSelectionRequired: false,
          activeOrganization: null,
          organizations: [],
        },
        orgId: 'org-northstar',
        deviceId,
        requestedProvider: 'simulated_dev',
        simulatedInput: {
          warpConnected: true,
          diskEncrypted: true,
          firewallEnabled: true,
          osCompliant: null,
        },
        nowMs,
      }),
    ).resolves.toMatchObject({ overallStatus: 'UNKNOWN' });
  });

  it('F7: enforces shared strict policy validation on POST and PATCH and revalidates persisted policy rows during PDP evaluation', async () => {
    const nowMs = Date.UTC(2026, 11, 4, 14, 0, 0);
    const nowSec = Math.floor(nowMs / 1000);
    const aliceToken = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      nowMs,
    );

    // 1. Invalid booleans, floats, inverted effectiveFrom >= expiresAt, invalid maxRiskScore, equal hours on POST
    const invalidPostCases: Array<{ label: string; body: Record<string, unknown> }> = [
      {
        label: 'string boolean',
        body: {
          name: 'Bad Bool Policy',
          zoneId: 'zone-ns-cryo',
          requireZoneAccessGrant: 'false',
        },
      },
      {
        label: 'float timestamp',
        body: {
          name: 'Bad Ts Policy',
          zoneId: 'zone-ns-cryo',
          effectiveFrom: nowSec + 0.5,
        },
      },
      {
        label: 'effectiveFrom >= expiresAt',
        body: {
          name: 'Inverted Window Policy',
          zoneId: 'zone-ns-cryo',
          effectiveFrom: nowSec + 200,
          expiresAt: nowSec + 100,
        },
      },
      {
        label: 'maxRiskScore > 100',
        body: {
          name: 'Bad Risk Cap',
          zoneId: 'zone-ns-cryo',
          maxRiskScore: 101,
        },
      },
      {
        label: 'equal startHourUtc === endHourUtc',
        body: {
          name: 'Equal Hours Policy',
          zoneId: 'zone-ns-cryo',
          allowedHours: { daysUtc: [1], startHourUtc: 8, endHourUtc: 8 },
        },
      },
    ];

    for (const c of invalidPostCases) {
      const res = await callApi('POST', '/api/policies', aliceToken, {
        orgId: 'org-northstar',
        nowMs,
        body: c.body,
      });
      expect(res.status, `POST case '${c.label}' should return 400`).toBe(400);
    }

    // Create valid policy, then verify PATCH enforces the exact same strict validation
    const createRes = await callApi('POST', '/api/policies', aliceToken, {
      orgId: 'org-northstar',
      nowMs,
      body: {
        name: 'Strict Validation Base Policy',
        zoneId: 'zone-ns-cryo',
        requiredRoleId: 'role-ns-it',
        requiredPermission: 'zone:unlock',
        effectiveFrom: nowSec - 60,
        expiresAt: nowSec + 3600,
      },
    });
    expect(createRes.status).toBe(201);
    const basePolicy = ((await createRes.json()) as { policy: PolicyRecord })
      .policy;

    const invalidPatchCases: Array<{ label: string; body: Record<string, unknown> }> = [
      { label: 'string boolean PATCH', body: { requireZoneAccessGrant: 'true' } },
      { label: 'float expiresAt PATCH', body: { expiresAt: nowSec + 500.25 } },
      {
        label: 'effectiveFrom >= existing expiresAt PATCH',
        body: { effectiveFrom: nowSec + 3600 },
      },
      { label: 'negative maxRiskScore PATCH', body: { maxRiskScore: -1 } },
      {
        label: 'equal hours PATCH',
        body: { allowedHours: { daysUtc: [5], startHourUtc: 22, endHourUtc: 22 } },
      },
    ];

    for (const c of invalidPatchCases) {
      const res = await callApi(
        'PATCH',
        `/api/policies/${basePolicy.id}`,
        aliceToken,
        {
          orgId: 'org-northstar',
          nowMs,
          body: c.body,
        },
      );
      expect(res.status, `PATCH case '${c.label}' should return 400`).toBe(400);
    }

    // 2. Revalidate persisted policy data during PDP evaluation (tampered DB row fails closed)
    await typedEnv.DB.prepare(
      `UPDATE policies SET status = 'inactive' WHERE org_id = 'org-northstar'`,
    ).run();
    await typedEnv.DB.prepare(
      `INSERT INTO policies (
         id, org_id, name, version, zone_id, required_role_id, required_permission,
         require_zone_access_grant, required_posture_checks_json, allowed_hours_json,
         max_risk_score, priority, status, effective_from, expires_at,
         created_by, updated_by, created_at, updated_at
       ) VALUES (
         'pol-corrupted-db', 'org-northstar', 'Corrupted DB Policy', 1, 'zone-ns-cryo', 'role-ns-it', 'zone:unlock',
         1, '["warp_connected","disk_encryption","firewall","os_compliance"]',
         '{"daysUtc":[5],"startHourUtc":8,"endHourUtc":8}',
         59, 25, 'active', NULL, NULL, 'adm-alice', 'adm-alice', ?, ?
       )`,
    )
      .bind(nowSec, nowSec)
      .run();

    await seedHealthyPosture(deviceId, 'cf-dev-batchb-001', nowMs);
    const corruptedEval = await evaluateZeroTrustPolicy(makeTestEnv(), {
      orgId: 'org-northstar',
      actorAdminId: 'adm-alice',
      employeeId: 'emp-101',
      deviceId,
      zoneId: 'zone-ns-cryo',
      requestedAction: 'zone:unlock',
      nowMs,
    });
    expect(corruptedEval.decision).toBe('DENY');
    expect(corruptedEval.reasonCodes).toContain('invalid_policy_configuration');
  });

  it('F13: evaluates overnight UTC access window (daysUtc:[5], 22..6) accurately across midnight boundaries', async () => {
    const setupMs = Date.UTC(2026, 11, 4, 15, 0, 0);
    const aliceToken = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      setupMs,
    );
    await typedEnv.DB.prepare(
      `UPDATE policies SET status = 'inactive' WHERE org_id = 'org-northstar'`,
    ).run();

    const createRes = await callApi('POST', '/api/policies', aliceToken, {
      orgId: 'org-northstar',
      nowMs: setupMs,
      body: {
        name: 'Friday Overnight Maintenance',
        zoneId: 'zone-ns-cryo',
        requiredRoleId: 'role-ns-it',
        requiredPermission: 'zone:unlock',
        priority: 40,
        allowedHours: {
          daysUtc: [5], // Friday
          startHourUtc: 22,
          endHourUtc: 6,
        },
      },
    });
    expect(createRes.status).toBe(201);

    // 2026-12-04 is Friday (dayUtc=5); 2026-12-05 is Saturday (dayUtc=6)
    const testCases: Array<{
      label: string;
      nowMs: number;
      expectedDecision: 'ALLOW' | 'DENY';
    }> = [
      {
        label: 'Friday 02:00 UTC',
        nowMs: Date.UTC(2026, 11, 4, 2, 0, 0),
        expectedDecision: 'DENY',
      },
      {
        label: 'Friday 23:00 UTC',
        nowMs: Date.UTC(2026, 11, 4, 23, 0, 0),
        expectedDecision: 'ALLOW',
      },
      {
        label: 'Saturday 02:00 UTC',
        nowMs: Date.UTC(2026, 11, 5, 2, 0, 0),
        expectedDecision: 'ALLOW',
      },
      {
        label: 'Saturday 23:00 UTC',
        nowMs: Date.UTC(2026, 11, 5, 23, 0, 0),
        expectedDecision: 'DENY',
      },
    ];

    for (const tc of testCases) {
      await seedHealthyPosture(deviceId, 'cf-dev-batchb-001', tc.nowMs);
      const decision = await evaluateZeroTrustPolicy(makeTestEnv(), {
        orgId: 'org-northstar',
        actorAdminId: 'adm-alice',
        employeeId: 'emp-101',
        deviceId,
        zoneId: 'zone-ns-cryo',
        requestedAction: 'zone:unlock',
        nowMs: tc.nowMs,
      });
      expect(
        decision.decision,
        `${tc.label} expected ${tc.expectedDecision}, got ${decision.decision} (${decision.reasonCodes.join(',')})`,
      ).toBe(tc.expectedDecision);
      if (tc.expectedDecision === 'DENY') {
        expect(decision.reasonCodes).toContain('outside_allowed_hours');
      }
    }
  });

  it('F9: requires permission on POST /api/devices/verify, verifies signature before trust/employee state, uses consistent external errors, and logs internal security events', async () => {
    const nowMs = Date.UTC(2026, 11, 5, 10, 0, 0);
    const aliceToken = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      nowMs,
    );
    const graceReadOnlyToken = await issueCfJwt(
      'grace.lin@northstar.example',
      'cf-sub-grace-006',
      nowMs,
    );

    // 1. Read-only user blocked from POST /api/devices/verify (permission check)
    const readOnlyVerify = await callApi(
      'POST',
      '/api/devices/verify',
      graceReadOnlyToken,
      {
        orgId: 'org-northstar',
        nowMs,
        signedDevice: { deviceId, privateKey: deviceKeyPair.privateKey },
        body: { ping: true },
      },
    );
    expect(readOnlyVerify.status).toBe(403);
    expect(((await readOnlyVerify.json()) as AuthErrorResponse).code).toBe(
      'insufficient_permissions',
    );

    // 2. Consistent external error across unknown deviceId, wrong signature on active device,
    //    and wrong signature on revoked device (no enumeration without private key!)
    const bogusSig = encodeBytesToBase64Url(new Uint8Array(64).fill(9));

    const unknownVerify = await callApi('POST', '/api/devices/verify', aliceToken, {
      orgId: 'org-northstar',
      nowMs,
      signedDevice: {
        deviceId: 'dev-does-not-exist-999',
        privateKey: deviceKeyPair.privateKey,
        overrideSignature: bogusSig,
      },
      body: { ping: true },
    });
    const unknownBody = (await unknownVerify.json()) as AuthErrorResponse;

    const wrongSigActiveVerify = await callApi(
      'POST',
      '/api/devices/verify',
      aliceToken,
      {
        orgId: 'org-northstar',
        nowMs,
        signedDevice: {
          deviceId,
          privateKey: deviceKeyPair.privateKey,
          overrideSignature: bogusSig,
        },
        body: { ping: true },
      },
    );
    const wrongSigActiveBody =
      (await wrongSigActiveVerify.json()) as AuthErrorResponse;

    // Enroll a separate revocable device to verify revoked + bogus signature also matches
    const revKeys = (await crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['sign', 'verify'],
    )) as CryptoKeyPair;
    const revJwk = (await crypto.subtle.exportKey(
      'jwk',
      revKeys.publicKey,
    )) as EcP256PublicJwk;
    const revFp = await computePublicKeyFingerprint(revJwk);
    const ch = (await (
      await callApi('POST', '/api/devices/enroll/initiate', aliceToken, {
        orgId: 'org-northstar',
        nowMs,
        body: { employeeId: 'emp-101', deviceName: 'Revocable Probe Target' },
      })
    ).json()) as EnrollmentChallengeResponse;
    const chSig = await signEcPayload(
      revKeys.privateKey,
      buildEnrollmentChallengePayload({
        challengeId: ch.challengeId,
        orgId: ch.orgId,
        employeeId: ch.employeeId,
        challengeNonce: ch.challengeNonce,
        keyFingerprint: revFp,
      }),
    );
    const revDev = (
      (await (
        await callApi('POST', '/api/devices/enroll/complete', aliceToken, {
          orgId: 'org-northstar',
          nowMs,
          body: {
            challengeId: ch.challengeId,
            publicKeyJwk: revJwk,
            signature: chSig,
          },
        })
      ).json()) as { device: DeviceRecord }
    ).device;
    await callApi('POST', `/api/devices/${revDev.id}/revoke`, aliceToken, {
      orgId: 'org-northstar',
      nowMs,
      body: { reason: 'F9 test revocation' },
    });

    const wrongSigRevokedVerify = await callApi(
      'POST',
      '/api/devices/verify',
      aliceToken,
      {
        orgId: 'org-northstar',
        nowMs,
        signedDevice: {
          deviceId: revDev.id,
          privateKey: revKeys.privateKey,
          overrideSignature: bogusSig,
        },
        body: { ping: true },
      },
    );
    const wrongSigRevokedBody =
      (await wrongSigRevokedVerify.json()) as AuthErrorResponse;

    expect(unknownVerify.status).toBe(401);
    expect(wrongSigActiveVerify.status).toBe(401);
    expect(wrongSigRevokedVerify.status).toBe(401);
    expect(unknownBody.code).toBe('invalid_device_signature');
    expect(wrongSigActiveBody.code).toBe('invalid_device_signature');
    expect(wrongSigRevokedBody.code).toBe('invalid_device_signature');
    expect(unknownBody.error).toBe(wrongSigActiveBody.error);
    expect(wrongSigRevokedBody.error).toBe(wrongSigActiveBody.error);

    // 3. Valid cryptographic proof on revoked device still enforces 403 device_revoked
    const validSigRevokedVerify = await callApi(
      'POST',
      '/api/devices/verify',
      aliceToken,
      {
        orgId: 'org-northstar',
        nowMs,
        signedDevice: { deviceId: revDev.id, privateKey: revKeys.privateKey },
        body: { ping: true },
      },
    );
    expect(validSigRevokedVerify.status).toBe(403);
    expect(
      ((await validSigRevokedVerify.json()) as AuthErrorResponse).code,
    ).toBe('device_revoked');

    // 4. Verify internal security_events preserved internal unknown_device reason code
    const eventsRes = await callApi('GET', '/api/security/events', aliceToken, {
      orgId: 'org-northstar',
      nowMs,
    });
    expect(eventsRes.status).toBe(200);
    const { events } = (await eventsRes.json()) as {
      events: SecurityEventRecord[];
    };
    const unknownInternalEvt = events.find(
      (e) =>
        e.deviceId === 'dev-does-not-exist-999' &&
        e.reasonCode === 'unknown_device',
    );
    expect(unknownInternalEvt).toBeDefined();
  });

  it('F12: enforces 65,536-byte body limit for Content-Length and chunked streams with HTTP 413 payload_too_large before hashing/parsing', async () => {
    const nowMs = Date.UTC(2026, 11, 5, 12, 0, 0);
    const aliceToken = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      nowMs,
    );

    // 1. Exact 65,536-byte signed body is allowed cleanly on /api/devices/verify
    const exactPrefix = '{"pad":"';
    const exactSuffix = '"}';
    const padLenExact =
      MAX_REQUEST_BODY_BYTES - exactPrefix.length - exactSuffix.length;
    const exactBody = `${exactPrefix}${'a'.repeat(padLenExact)}${exactSuffix}`;
    expect(new TextEncoder().encode(exactBody).byteLength).toBe(
      MAX_REQUEST_BODY_BYTES,
    );

    const exactRes = await callApi('POST', '/api/devices/verify', aliceToken, {
      orgId: 'org-northstar',
      nowMs,
      signedDevice: { deviceId, privateKey: deviceKeyPair.privateKey },
      rawBody: exactBody,
      extraHeaders: { 'Content-Type': 'application/json' },
    });
    expect(exactRes.status).toBe(200);

    // 2. Oversized 65,537-byte JSON body rejected with 413 payload_too_large (early Content-Length & JSON route)
    const oversizedJson = JSON.stringify({
      name: 'TooLarge',
      pad: 'x'.repeat(MAX_REQUEST_BODY_BYTES),
    });
    const oversizedJsonRes = await callApi('POST', '/api/policies', aliceToken, {
      orgId: 'org-northstar',
      nowMs,
      rawBody: oversizedJson,
      extraHeaders: {
        'Content-Type': 'application/json',
        'Content-Length': String(
          new TextEncoder().encode(oversizedJson).byteLength,
        ),
      },
    });
    expect(oversizedJsonRes.status).toBe(413);
    expect(((await oversizedJsonRes.json()) as AuthErrorResponse).code).toBe(
      'payload_too_large',
    );

    // 3. Chunked stream WITHOUT Content-Length exceeding 65,536 bytes on PEP (/api/access/evaluate) -> 413 payload_too_large
    const chunkedStream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new Uint8Array(32_768).fill(65));
        controller.enqueue(new Uint8Array(32_769).fill(66));
        controller.close();
      },
    });
    const bogusSig = encodeBytesToBase64Url(new Uint8Array(64).fill(1));
    const chunkedPepRes = await callApi(
      'POST',
      '/api/access/evaluate',
      aliceToken,
      {
        orgId: 'org-northstar',
        nowMs,
        rawBody: chunkedStream,
        extraHeaders: {
          'Content-Type': 'application/json',
          'X-Device-Id': deviceId,
          'X-Device-Timestamp': String(nowMs),
          'X-Device-Nonce': 'chunked-limit-nonce-0001',
          'X-Device-Signature': bogusSig,
        },
      },
    );
    expect(chunkedPepRes.status).toBe(413);
    expect(((await chunkedPepRes.json()) as AuthErrorResponse).code).toBe(
      'payload_too_large',
    );
  });
});
