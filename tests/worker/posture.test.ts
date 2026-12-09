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
import type {
  DevicePostureInspectResponse,
  PostureEvaluationResponse,
} from '../../shared/types/posture';
import { clearJwksCache } from '../../worker/auth/cfAccess';
import { issueDevToken } from '../../worker/auth/devAuth';
import { encodeBytesToBase64Url } from '../../worker/auth/jwt';
import {
  buildEnrollmentChallengePayload,
  computePublicKeyFingerprint,
} from '../../worker/devices/crypto';
import type { Env } from '../../worker/env';
import { handleWorkerFetch } from '../../worker/index';

const TEST_TEAM_DOMAIN = 'https://aegisgate-test.cloudflareaccess.com';
const TEST_AUD = 'aegisgate-test-aud-tag-001';
const TEST_DEV_SECRET = 'test-only-dev-secret-minimum-32-chars-ok';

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

describe('Phase 5: Intelligent Device Posture Verification', () => {
  let signingKey: Awaited<ReturnType<typeof generateRsaSigningPair>>;
  let enrolledDeviceId: string;
  let getIdentityStatus: number;
  let getIdentityBody: Record<string, unknown>;
  let throwGetIdentityNetworkError: boolean;

  const typedEnv = env as unknown as Env;

  const mockFetcher: typeof fetch = async (input) => {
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
      if (throwGetIdentityNetworkError) {
        throw new Error('Simulated upstream connection error');
      }
      if (getIdentityStatus !== 200) {
        return new Response('Upstream error', { status: getIdentityStatus });
      }
      return Response.json(getIdentityBody, { status: 200 });
    }
    return new Response('Not Found', { status: 404 });
  };

  function makeTestEnv(overrides: Partial<Env> = {}): Env {
    return {
      ...typedEnv,
      ENVIRONMENT: 'production',
      CF_ACCESS_TEAM_DOMAIN: TEST_TEAM_DOMAIN,
      CF_ACCESS_AUD: TEST_AUD,
      DEV_AUTH_SECRET: TEST_DEV_SECRET,
      SIMULATED_POSTURE_ENABLED: 'false',
      ...overrides,
    };
  }

  async function adminCfToken(
    email = 'alice.vance@northstar.example',
    sub = 'cf-sub-alice-001',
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
        exp: now + 600,
      },
      signingKey.privateKey,
      signingKey.kid,
    );
  }

  async function callApi(
    method: string,
    path: string,
    headers: Record<string, string>,
    options: {
      body?: unknown;
      envOverrides?: Partial<Env>;
      nowMs?: number;
    } = {},
  ): Promise<Response> {
    const reqHeaders = new Headers(headers);
    if (options.body !== undefined) {
      reqHeaders.set('Content-Type', 'application/json');
    }
    return handleWorkerFetch(
      new Request(`https://aegisgate.example${path}`, {
        method,
        headers: reqHeaders,
        body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
      }),
      makeTestEnv(options.envOverrides),
      { fetcher: mockFetcher, nowMs: options.nowMs },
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
    signingKey = await generateRsaSigningPair('posture-key-1');

    // Enroll a trusted device for emp-101 in org-northstar
    const aliceToken = await adminCfToken();
    const ecPair = (await crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['sign', 'verify'],
    )) as CryptoKeyPair;
    const pubJwk = (await crypto.subtle.exportKey(
      'jwk',
      ecPair.publicKey,
    )) as EcP256PublicJwk;
    const fp = await computePublicKeyFingerprint(pubJwk);

    const initRes = await callApi(
      'POST',
      '/api/devices/enroll/initiate',
      { 'Cf-Access-Jwt-Assertion': aliceToken, 'X-Org-Id': 'org-northstar' },
      {
        body: {
          employeeId: 'emp-101',
          deviceName: 'Posture Test Laptop',
          platform: 'macos',
        },
      },
    );
    const ch = (await initRes.json()) as EnrollmentChallengeResponse;
    const sigBytes = new Uint8Array(
      await crypto.subtle.sign(
        { name: 'ECDSA', hash: 'SHA-256' },
        ecPair.privateKey,
        new TextEncoder().encode(
          buildEnrollmentChallengePayload({
            challengeId: ch.challengeId,
            orgId: ch.orgId,
            employeeId: ch.employeeId,
            challengeNonce: ch.challengeNonce,
            keyFingerprint: fp,
          }),
        ),
      ),
    );
    const compRes = await callApi(
      'POST',
      '/api/devices/enroll/complete',
      { 'Cf-Access-Jwt-Assertion': aliceToken, 'X-Org-Id': 'org-northstar' },
      {
        body: {
          challengeId: ch.challengeId,
          publicKeyJwk: pubJwk,
          signature: encodeBytesToBase64Url(sigBytes),
          cfDeviceId: 'cf-warp-dev-001',
        },
      },
    );
    const { device } = (await compRes.json()) as { device: DeviceRecord };
    enrolledDeviceId = device.id;
  });

  beforeEach(() => {
    clearJwksCache();
    getIdentityStatus = 200;
    throwGetIdentityNetworkError = false;
    const nowIso = new Date().toISOString();
    getIdentityBody = {
      email: 'dana.reeves@northstar.example',
      is_warp: true,
      device_id: 'cf-warp-dev-001',
      devicePosture: {
        r1: {
          type: 'warp',
          rule_name: 'WARP Enabled',
          success: true,
          timestamp: nowIso,
        },
        r2: {
          type: 'disk_encryption',
          rule_name: 'FileVault',
          success: true,
          timestamp: nowIso,
        },
        r3: {
          type: 'firewall',
          rule_name: 'macOS Firewall',
          success: true,
          timestamp: nowIso,
        },
        r4: {
          type: 'os_version',
          rule_name: 'OS >= 15.0',
          success: true,
          timestamp: nowIso,
        },
      },
    };
  });

  it('passes when all Cloudflare Access checks pass and records history', async () => {
    const token = await adminCfToken();
    const deviceJwt = await adminCfToken(
      'dana.reeves@northstar.example',
      'cf-sub-emp-dana-101',
    );
    const evalRes = await callApi(
      'POST',
      '/api/posture/evaluate',
      {
        'Cf-Access-Jwt-Assertion': token,
        'X-Device-Access-Jwt': deviceJwt,
        'X-Org-Id': 'org-northstar',
      },
      { body: { deviceId: enrolledDeviceId } },
    );
    expect(evalRes.status).toBe(200);
    const { evaluation } = (await evalRes.json()) as {
      evaluation: PostureEvaluationResponse;
    };
    expect(evaluation.provider).toBe('cloudflare_access');
    expect(evaluation.overallStatus).toBe('PASS');
    expect(evaluation.checks).toHaveLength(4);
    expect(evaluation.checks.every((c) => c.evaluationStatus === 'PASS')).toBe(
      true,
    );

    const inspectRes = await callApi(
      'GET',
      `/api/devices/${enrolledDeviceId}/posture`,
      { 'Cf-Access-Jwt-Assertion': token, 'X-Org-Id': 'org-northstar' },
    );
    expect(inspectRes.status).toBe(200);
    const inspectBody = (await inspectRes.json()) as DevicePostureInspectResponse;
    expect(inspectBody.effectiveStatus).toBe('PASS');
    expect(inspectBody.isStale).toBe(false);

    const historyRes = await callApi(
      'GET',
      `/api/devices/${enrolledDeviceId}/posture/history`,
      { 'Cf-Access-Jwt-Assertion': token, 'X-Org-Id': 'org-northstar' },
    );
    expect(historyRes.status).toBe(200);
    const historyBody = (await historyRes.json()) as {
      history: PostureEvaluationResponse[];
    };
    expect(historyBody.history.length).toBeGreaterThanOrEqual(1);
  });

  it('detects disk encryption failure, firewall failure, and WARP disconnected', async () => {
    const token = await adminCfToken();
    const deviceJwt = await adminCfToken(
      'dana.reeves@northstar.example',
      'cf-sub-emp-dana-101',
    );
    const nowIso = new Date().toISOString();

    // 1. Disk encryption failure
    getIdentityBody.devicePosture = {
      ...(getIdentityBody.devicePosture as Record<string, unknown>),
      r2: {
        type: 'disk_encryption',
        rule_name: 'FileVault',
        success: false,
        timestamp: nowIso,
      },
    };
    const diskFailRes = await callApi(
      'POST',
      '/api/posture/evaluate',
      {
        'Cf-Access-Jwt-Assertion': token,
        'X-Device-Access-Jwt': deviceJwt,
        'X-Org-Id': 'org-northstar',
      },
      { body: { deviceId: enrolledDeviceId } },
    );
    const diskEval = (
      (await diskFailRes.json()) as { evaluation: PostureEvaluationResponse }
    ).evaluation;
    expect(diskEval.overallStatus).toBe('FAIL');
    expect(
      diskEval.checks.find((c) => c.checkType === 'disk_encryption')
        ?.evaluationStatus,
    ).toBe('FAIL');

    // 2. Firewall failure
    getIdentityBody.devicePosture = {
      ...(getIdentityBody.devicePosture as Record<string, unknown>),
      r2: {
        type: 'disk_encryption',
        rule_name: 'FileVault',
        success: true,
        timestamp: nowIso,
      },
      r3: {
        type: 'firewall',
        rule_name: 'Firewall',
        success: false,
        timestamp: nowIso,
      },
    };
    const fwFailRes = await callApi(
      'POST',
      '/api/posture/evaluate',
      {
        'Cf-Access-Jwt-Assertion': token,
        'X-Device-Access-Jwt': deviceJwt,
        'X-Org-Id': 'org-northstar',
      },
      { body: { deviceId: enrolledDeviceId } },
    );
    expect(
      (
        (await fwFailRes.json()) as {
          evaluation: PostureEvaluationResponse;
        }
      ).evaluation.overallStatus,
    ).toBe('FAIL');

    // 3. WARP disconnected
    getIdentityBody.is_warp = false;
    getIdentityBody.devicePosture = {
      ...(getIdentityBody.devicePosture as Record<string, unknown>),
      r3: {
        type: 'firewall',
        rule_name: 'Firewall',
        success: true,
        timestamp: nowIso,
      },
      r1: {
        type: 'warp',
        rule_name: 'WARP',
        success: false,
        timestamp: nowIso,
      },
    };
    const warpFailRes = await callApi(
      'POST',
      '/api/posture/evaluate',
      {
        'Cf-Access-Jwt-Assertion': token,
        'X-Device-Access-Jwt': deviceJwt,
        'X-Org-Id': 'org-northstar',
      },
      { body: { deviceId: enrolledDeviceId } },
    );
    const warpEval = (
      (await warpFailRes.json()) as { evaluation: PostureEvaluationResponse }
    ).evaluation;
    expect(warpEval.overallStatus).toBe('FAIL');
    expect(
      warpEval.checks.find((c) => c.checkType === 'warp_connected')
        ?.evaluationStatus,
    ).toBe('FAIL');
  });

  it('never promotes UNKNOWN, STALE, or expired posture to PASS', async () => {
    const nowMs = Date.now();
    const token = await adminCfToken(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      nowMs,
    );
    const deviceJwt = await adminCfToken(
      'dana.reeves@northstar.example',
      'cf-sub-emp-dana-101',
      nowMs,
    );

    // 1. Unknown check (missing os_version rule) -> overallStatus UNKNOWN
    const nowIso = new Date(nowMs).toISOString();
    getIdentityBody.devicePosture = {
      r1: { type: 'warp', success: true, timestamp: nowIso },
      r2: { type: 'disk_encryption', success: true, timestamp: nowIso },
      r3: { type: 'firewall', success: true, timestamp: nowIso },
    };
    const unknownRes = await callApi(
      'POST',
      '/api/posture/evaluate',
      {
        'Cf-Access-Jwt-Assertion': token,
        'X-Device-Access-Jwt': deviceJwt,
        'X-Org-Id': 'org-northstar',
      },
      { body: { deviceId: enrolledDeviceId }, nowMs },
    );
    const unknownEval = (
      (await unknownRes.json()) as { evaluation: PostureEvaluationResponse }
    ).evaluation;
    expect(unknownEval.overallStatus).toBe('UNKNOWN');

    // 2. Stale rule timestamp (> 300s old) -> STALE
    const staleIso = new Date(nowMs - 600_000).toISOString();
    getIdentityBody.devicePosture = {
      r1: { type: 'warp', success: true, timestamp: staleIso },
      r2: { type: 'disk_encryption', success: true, timestamp: nowIso },
      r3: { type: 'firewall', success: true, timestamp: nowIso },
      r4: { type: 'os_version', success: true, timestamp: nowIso },
    };
    const staleRes = await callApi(
      'POST',
      '/api/posture/evaluate',
      {
        'Cf-Access-Jwt-Assertion': token,
        'X-Device-Access-Jwt': deviceJwt,
        'X-Org-Id': 'org-northstar',
      },
      { body: { deviceId: enrolledDeviceId }, nowMs },
    );
    const staleEval = (
      (await staleRes.json()) as { evaluation: PostureEvaluationResponse }
    ).evaluation;
    expect(staleEval.overallStatus).toBe('STALE');

    // 3. Fresh PASS expires after TTL -> inspection later reports STALE
    getIdentityBody.devicePosture = {
      r1: { type: 'warp', success: true, timestamp: nowIso },
      r2: { type: 'disk_encryption', success: true, timestamp: nowIso },
      r3: { type: 'firewall', success: true, timestamp: nowIso },
      r4: { type: 'os_version', success: true, timestamp: nowIso },
    };
    await callApi(
      'POST',
      '/api/posture/evaluate',
      {
        'Cf-Access-Jwt-Assertion': token,
        'X-Device-Access-Jwt': deviceJwt,
        'X-Org-Id': 'org-northstar',
      },
      { body: { deviceId: enrolledDeviceId }, nowMs },
    );

    const expiredInspectRes = await callApi(
      'GET',
      `/api/devices/${enrolledDeviceId}/posture`,
      { 'Cf-Access-Jwt-Assertion': token, 'X-Org-Id': 'org-northstar' },
      { nowMs: nowMs + 400_000 },
    );
    const expiredInspect =
      (await expiredInspectRes.json()) as DevicePostureInspectResponse;
    expect(expiredInspect.isStale).toBe(true);
    expect(expiredInspect.effectiveStatus).toBe('STALE');
  });

  it('rejects forged client posture headers and fails closed on Cloudflare integration failure', async () => {
    const token = await adminCfToken();
    const deviceJwt = await adminCfToken(
      'dana.reeves@northstar.example',
      'cf-sub-emp-dana-101',
    );

    // 1. Forged client posture header
    const forgedRes = await callApi(
      'POST',
      '/api/posture/evaluate',
      {
        'Cf-Access-Jwt-Assertion': token,
        'X-Org-Id': 'org-northstar',
        'X-Device-Posture': 'PASS',
      },
      { body: { deviceId: enrolledDeviceId } },
    );
    expect(forgedRes.status).toBe(403);
    expect(((await forgedRes.json()) as AuthErrorResponse).code).toBe(
      'forged_posture_header',
    );

    // 2. Cloudflare get-identity HTTP 500 -> fail closed
    getIdentityStatus = 500;
    const cfErrRes = await callApi(
      'POST',
      '/api/posture/evaluate',
      {
        'Cf-Access-Jwt-Assertion': token,
        'X-Device-Access-Jwt': deviceJwt,
        'X-Org-Id': 'org-northstar',
      },
      { body: { deviceId: enrolledDeviceId } },
    );
    expect(cfErrRes.status).toBe(403);
    expect(((await cfErrRes.json()) as AuthErrorResponse).code).toBe(
      'posture_provider_unavailable',
    );

    // 3. Cloudflare network failure -> fail closed 502
    throwGetIdentityNetworkError = true;
    const netErrRes = await callApi(
      'POST',
      '/api/posture/evaluate',
      {
        'Cf-Access-Jwt-Assertion': token,
        'X-Device-Access-Jwt': deviceJwt,
        'X-Org-Id': 'org-northstar',
      },
      { body: { deviceId: enrolledDeviceId } },
    );
    expect(netErrRes.status).toBe(502);
  });

  it('rejects posture simulation in production, allows it in explicit dev mode, and enforces cross-tenant isolation', async () => {
    const cfToken = await adminCfToken();
    const devToken = await issueDevToken(
      {
        email: 'alice.vance@northstar.example',
        sub: 'dev-sub-alice-001',
        ttlSeconds: 300,
      },
      TEST_DEV_SECRET,
    );

    // 1. Simulation endpoint rejected in production
    const prodSimRes = await callApi(
      'POST',
      '/api/posture/simulate',
      { 'Cf-Access-Jwt-Assertion': cfToken, 'X-Org-Id': 'org-northstar' },
      {
        envOverrides: { ENVIRONMENT: 'production', SIMULATED_POSTURE_ENABLED: 'true' },
        body: { deviceId: enrolledDeviceId, warpConnected: true },
      },
    );
    expect(prodSimRes.status).toBe(403);
    expect(((await prodSimRes.json()) as AuthErrorResponse).code).toBe(
      'simulated_posture_forbidden',
    );

    // 2. Evaluate requesting provider=simulated_dev rejected in production
    const prodForceSim = await callApi(
      'POST',
      '/api/posture/evaluate',
      { 'Cf-Access-Jwt-Assertion': cfToken, 'X-Org-Id': 'org-northstar' },
      {
        envOverrides: { ENVIRONMENT: 'production' },
        body: { deviceId: enrolledDeviceId, provider: 'simulated_dev' },
      },
    );
    expect(prodForceSim.status).toBe(403);
    expect(((await prodForceSim.json()) as AuthErrorResponse).code).toBe(
      'simulated_posture_forbidden',
    );

    // 3. Simulation works in explicit development mode
    const devSimRes = await callApi(
      'POST',
      '/api/posture/simulate',
      { Authorization: `Bearer ${devToken}`, 'X-Org-Id': 'org-northstar' },
      {
        envOverrides: {
          ENVIRONMENT: 'development',
          SIMULATED_POSTURE_ENABLED: 'true',
        },
        body: {
          deviceId: enrolledDeviceId,
          warpConnected: true,
          diskEncrypted: true,
          firewallEnabled: true,
          osCompliant: true,
        },
      },
    );
    expect(devSimRes.status).toBe(201);
    const devSimBody = (await devSimRes.json()) as {
      evaluation: PostureEvaluationResponse;
    };
    expect(devSimBody.evaluation.provider).toBe('simulated_dev');
    expect(devSimBody.evaluation.overallStatus).toBe('PASS');

    // 4. Cross-tenant inspection fails 404 (alice scoped to org-meridian cannot inspect org-northstar device)
    const crossRes = await callApi(
      'GET',
      `/api/devices/${enrolledDeviceId}/posture`,
      { 'Cf-Access-Jwt-Assertion': cfToken, 'X-Org-Id': 'org-meridian' },
    );
    expect(crossRes.status).toBe(404);
  });

  it('validates Cloudflare get-identity email against authenticated Cloudflare session email rather than employee directory email', async () => {
    const token = await adminCfToken();
    const mismatchedEmailSessionJwt = await adminCfToken(
      'dana.personal@gmail.com',
      'cf-sub-emp-dana-101',
    );
    const nowIso = new Date().toISOString();

    // 1. Confirmed employee/Cloudflare email mismatch passes when verified (iss, sub) + session email match
    getIdentityBody = {
      email: 'dana.personal@gmail.com',
      device_id: 'cf-warp-dev-001',
      is_warp: true,
      devicePosture: {
        warp_rule: { type: 'warp', success: true, timestamp: nowIso },
        disk_rule: { type: 'disk_encryption', success: true, timestamp: nowIso },
        fw_rule: { type: 'firewall', success: true, timestamp: nowIso },
        os_rule: { type: 'os_version', success: true, timestamp: nowIso },
      },
    };
    const mismatchOkRes = await callApi(
      'POST',
      '/api/posture/evaluate',
      {
        'Cf-Access-Jwt-Assertion': token,
        'X-Device-Access-Jwt': mismatchedEmailSessionJwt,
        'X-Org-Id': 'org-northstar',
      },
      { body: { deviceId: enrolledDeviceId, provider: 'cloudflare_access' } },
    );
    expect(mismatchOkRes.status).toBe(200);
    const mismatchOkBody = (await mismatchOkRes.json()) as {
      evaluation: PostureEvaluationResponse;
    };
    expect(mismatchOkBody.evaluation.overallStatus).toBe('PASS');
    expect(mismatchOkBody.evaluation.provider).toBe('cloudflare_access');
    expect(
      mismatchOkBody.evaluation.checks.map((c) => [c.checkType, c.evaluationStatus]),
    ).toEqual([
      ['warp_connected', 'PASS'],
      ['disk_encryption', 'PASS'],
      ['firewall', 'PASS'],
      ['os_compliance', 'PASS'],
    ]);

    // 2. get-identity email NOT matching authenticated Cloudflare session email fails closed as UNKNOWN
    getIdentityBody = {
      ...getIdentityBody,
      email: 'someone.else@example.com',
    };
    const sessionMismatchRes = await callApi(
      'POST',
      '/api/posture/evaluate',
      {
        'Cf-Access-Jwt-Assertion': token,
        'X-Device-Access-Jwt': mismatchedEmailSessionJwt,
        'X-Org-Id': 'org-northstar',
      },
      { body: { deviceId: enrolledDeviceId, provider: 'cloudflare_access' } },
    );
    expect(sessionMismatchRes.status).toBe(200);
    const sessionMismatchBody = (await sessionMismatchRes.json()) as {
      evaluation: PostureEvaluationResponse;
    };
    expect(sessionMismatchBody.evaluation.overallStatus).toBe('UNKNOWN');
    expect(sessionMismatchBody.evaluation.reasonCode).toBe(
      'posture_session_email_mismatch',
    );
    expect(
      sessionMismatchBody.evaluation.checks.map((c) => c.evaluationStatus),
    ).toEqual(['UNKNOWN', 'UNKNOWN', 'UNKNOWN', 'UNKNOWN']);

    // 3. Missing, null, empty, or whitespace-only get-identity email fails closed as UNKNOWN
    const baseIdentityBody = {
      device_id: 'cf-warp-dev-001',
      is_warp: true,
      devicePosture: {
        warp_rule: { type: 'warp', success: true, timestamp: nowIso },
        disk_rule: { type: 'disk_encryption', success: true, timestamp: nowIso },
        fw_rule: { type: 'firewall', success: true, timestamp: nowIso },
        os_rule: { type: 'os_version', success: true, timestamp: nowIso },
      },
    };
    const invalidEmails: Array<Record<string, unknown>> = [
      { ...baseIdentityBody }, // missing
      { ...baseIdentityBody, email: null }, // null
      { ...baseIdentityBody, email: '' }, // empty
      { ...baseIdentityBody, email: '   \t  ' }, // whitespace-only
    ];

    for (const candidateBody of invalidEmails) {
      getIdentityBody = candidateBody;
      const missingRes = await callApi(
        'POST',
        '/api/posture/evaluate',
        {
          'Cf-Access-Jwt-Assertion': token,
          'X-Device-Access-Jwt': mismatchedEmailSessionJwt,
          'X-Org-Id': 'org-northstar',
        },
        { body: { deviceId: enrolledDeviceId, provider: 'cloudflare_access' } },
      );
      expect(missingRes.status).toBe(200);
      const missingBody = (await missingRes.json()) as {
        evaluation: PostureEvaluationResponse;
      };
      expect(missingBody.evaluation.overallStatus).toBe('UNKNOWN');
      expect(missingBody.evaluation.reasonCode).toBe(
        'posture_session_email_missing',
      );
      expect(
        missingBody.evaluation.checks.map((c) => c.evaluationStatus),
      ).toEqual(['UNKNOWN', 'UNKNOWN', 'UNKNOWN', 'UNKNOWN']);
    }
  });

  it('handles live Cloudflare get-identity responses without optional timestamps and isolates WARP vs Gateway/non-WARP evidence', async () => {
    const nowMs = Date.now();
    const token = await adminCfToken(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      nowMs,
    );
    const deviceJwt = await adminCfToken(
      'dana.reeves@northstar.example',
      'cf-sub-emp-dana-101',
      nowMs,
    );

    // 1. Real staging Cloudflare get-identity payload (is_warp + is_gateway + rules without timestamps)
    getIdentityBody = {
      id: 'cf-sub-emp-dana-101',
      name: 'Dana Reeves',
      email: 'dana.reeves@northstar.example',
      idp: { id: 'idp-1', type: 'onetimepin' },
      geo: { country: 'IN' },
      user_uuid: '00000000-0000-0000-0000-000000000001',
      account_id: 'acct-staging-001',
      iat: Math.floor(nowMs / 1000),
      is_warp: true,
      is_gateway: true,
      device_id: 'cf-warp-dev-001',
      devicePosture: {
        'rule-warp-id': {
          id: 'rule-warp-id',
          type: 'warp',
          rule_name: 'WARP Client Required',
          success: true,
        },
        'rule-gateway-id': {
          id: 'rule-gateway-id',
          type: 'gateway',
          rule_name: 'Cloudflare Gateway Required',
          success: true,
        },
      },
    };

    const realShapeRes = await callApi(
      'POST',
      '/api/posture/evaluate',
      {
        'Cf-Access-Jwt-Assertion': token,
        'X-Device-Access-Jwt': deviceJwt,
        'X-Org-Id': 'org-northstar',
      },
      { body: { deviceId: enrolledDeviceId, provider: 'cloudflare_access' }, nowMs },
    );
    expect(realShapeRes.status).toBe(200);
    const realShapeEval = (
      (await realShapeRes.json()) as { evaluation: PostureEvaluationResponse }
    ).evaluation;
    expect(realShapeEval.provider).toBe('cloudflare_access');
    // WARP passes on verified is_warp=true; Gateway is never mapped to firewall/disk/os;
    // disk_encryption, firewall, os_compliance remain UNKNOWN cleanly.
    expect(realShapeEval.overallStatus).toBe('UNKNOWN');
    expect(realShapeEval.reasonCode).toBe('posture_signal_unknown');
    expect(
      realShapeEval.checks.map((c) => [c.checkType, c.evaluationStatus]),
    ).toEqual([
      ['warp_connected', 'PASS'],
      ['disk_encryption', 'UNKNOWN'],
      ['firewall', 'UNKNOWN'],
      ['os_compliance', 'UNKNOWN'],
    ]);

    // 2. Missing timestamps on non-WARP rules (even with success: true) do NOT cause 403 and NEVER promote to PASS
    getIdentityBody = {
      email: 'dana.reeves@northstar.example',
      is_warp: true,
      is_gateway: true,
      device_id: 'cf-warp-dev-001',
      devicePosture: {
        r_warp: { type: 'warp', success: true },
        r_gw: { type: 'gateway', success: true },
        r_disk: { type: 'disk_encryption', rule_name: 'Disk', success: true },
        r_fw: { type: 'firewall', rule_name: 'FW', success: true },
        r_os: { type: 'os_version', rule_name: 'OS', success: true },
      },
    };
    const noTsNonWarpRes = await callApi(
      'POST',
      '/api/posture/evaluate',
      {
        'Cf-Access-Jwt-Assertion': token,
        'X-Device-Access-Jwt': deviceJwt,
        'X-Org-Id': 'org-northstar',
      },
      { body: { deviceId: enrolledDeviceId }, nowMs },
    );
    expect(noTsNonWarpRes.status).toBe(200);
    const noTsNonWarpEval = (
      (await noTsNonWarpRes.json()) as { evaluation: PostureEvaluationResponse }
    ).evaluation;
    expect(
      noTsNonWarpEval.checks.map((c) => [c.checkType, c.evaluationStatus]),
    ).toEqual([
      ['warp_connected', 'PASS'],
      ['disk_encryption', 'UNKNOWN'],
      ['firewall', 'UNKNOWN'],
      ['os_compliance', 'UNKNOWN'],
    ]);

    // 3. WARP FAIL when is_warp=false even if warp posture rule says success=true
    getIdentityBody = {
      email: 'dana.reeves@northstar.example',
      is_warp: false,
      is_gateway: true,
      device_id: 'cf-warp-dev-001',
      devicePosture: {
        r_warp: { type: 'warp', success: true },
      },
    };
    const isWarpFalseRes = await callApi(
      'POST',
      '/api/posture/evaluate',
      {
        'Cf-Access-Jwt-Assertion': token,
        'X-Device-Access-Jwt': deviceJwt,
        'X-Org-Id': 'org-northstar',
      },
      { body: { deviceId: enrolledDeviceId }, nowMs },
    );
    expect(isWarpFalseRes.status).toBe(200);
    const isWarpFalseEval = (
      (await isWarpFalseRes.json()) as { evaluation: PostureEvaluationResponse }
    ).evaluation;
    expect(isWarpFalseEval.overallStatus).toBe('FAIL');
    expect(
      isWarpFalseEval.checks.find((c) => c.checkType === 'warp_connected')
        ?.evaluationStatus,
    ).toBe('FAIL');

    // 4. Contradictory WARP evidence (is_warp=true + warp rule success=false) fails closed as FAIL
    getIdentityBody = {
      email: 'dana.reeves@northstar.example',
      is_warp: true,
      device_id: 'cf-warp-dev-001',
      devicePosture: {
        r_warp: { type: 'warp', success: false },
      },
    };
    const contraWarpRes = await callApi(
      'POST',
      '/api/posture/evaluate',
      {
        'Cf-Access-Jwt-Assertion': token,
        'X-Device-Access-Jwt': deviceJwt,
        'X-Org-Id': 'org-northstar',
      },
      { body: { deviceId: enrolledDeviceId }, nowMs },
    );
    expect(contraWarpRes.status).toBe(200);
    const contraWarpEval = (
      (await contraWarpRes.json()) as { evaluation: PostureEvaluationResponse }
    ).evaluation;
    expect(contraWarpEval.overallStatus).toBe('FAIL');
    expect(
      contraWarpEval.checks.find((c) => c.checkType === 'warp_connected')
        ?.evaluationStatus,
    ).toBe('FAIL');

    // 5. WARP PASS only with verified is_warp=true (omitted is_warp does not PASS)
    const nowIso = new Date(nowMs).toISOString();
    getIdentityBody = {
      email: 'dana.reeves@northstar.example',
      device_id: 'cf-warp-dev-001',
      devicePosture: {
        r_warp: { type: 'warp', success: true, timestamp: nowIso },
        r_disk: { type: 'disk_encryption', success: true, timestamp: nowIso },
        r_fw: { type: 'firewall', success: true, timestamp: nowIso },
        r_os: { type: 'os_version', success: true, timestamp: nowIso },
      },
    };
    const missingIsWarpRes = await callApi(
      'POST',
      '/api/posture/evaluate',
      {
        'Cf-Access-Jwt-Assertion': token,
        'X-Device-Access-Jwt': deviceJwt,
        'X-Org-Id': 'org-northstar',
      },
      { body: { deviceId: enrolledDeviceId }, nowMs },
    );
    expect(missingIsWarpRes.status).toBe(200);
    const missingIsWarpEval = (
      (await missingIsWarpRes.json()) as { evaluation: PostureEvaluationResponse }
    ).evaluation;
    expect(missingIsWarpEval.overallStatus).toBe('UNKNOWN');
    expect(
      missingIsWarpEval.checks.find((c) => c.checkType === 'warp_connected')
        ?.evaluationStatus,
    ).toBe('UNKNOWN');

    // 6. When present, malformed / non-string / future timestamps remain strictly rejected (403)
    for (const badTs of ['not-a-date', '', 123456]) {
      getIdentityBody = {
        email: 'dana.reeves@northstar.example',
        is_warp: true,
        device_id: 'cf-warp-dev-001',
        devicePosture: {
          r_warp: { type: 'warp', success: true, timestamp: badTs },
        },
      };
      const badTsRes = await callApi(
        'POST',
        '/api/posture/evaluate',
        {
          'Cf-Access-Jwt-Assertion': token,
          'X-Device-Access-Jwt': deviceJwt,
          'X-Org-Id': 'org-northstar',
        },
        { body: { deviceId: enrolledDeviceId }, nowMs },
      );
      expect(badTsRes.status).toBe(403);
      expect(((await badTsRes.json()) as AuthErrorResponse).code).toBe(
        'posture_invalid_timestamp',
      );
    }

    getIdentityBody = {
      email: 'dana.reeves@northstar.example',
      is_warp: true,
      device_id: 'cf-warp-dev-001',
      devicePosture: {
        r_warp: {
          type: 'warp',
          success: true,
          timestamp: new Date(nowMs + 120_000).toISOString(),
        },
      },
    };
    const futureTsRes = await callApi(
      'POST',
      '/api/posture/evaluate',
      {
        'Cf-Access-Jwt-Assertion': token,
        'X-Device-Access-Jwt': deviceJwt,
        'X-Org-Id': 'org-northstar',
      },
      { body: { deviceId: enrolledDeviceId }, nowMs },
    );
    expect(futureTsRes.status).toBe(403);
    expect(((await futureTsRes.json()) as AuthErrorResponse).code).toBe(
      'posture_future_timestamp',
    );
  });

  it('rejects untrusted (pending/quarantined) and revoked devices', async () => {
    const token = await adminCfToken();

    // Create a pending device directly in D1 to test untrusted status
    await typedEnv.DB.prepare(
      `INSERT INTO devices (
         id, org_id, employee_id, device_name, platform, public_key_jwk,
         key_fingerprint, trust_status, attestation_kind, enrolled_by, enrolled_at
       ) VALUES ('dev-pending-test', 'org-northstar', 'emp-101', 'Pending Unit', 'linux', '{}', 'fp-pending-001', 'pending', 'software_webcrypto', 'adm-alice', 1764547200)`,
    ).run();

    const pendingRes = await callApi(
      'POST',
      '/api/posture/evaluate',
      { 'Cf-Access-Jwt-Assertion': token, 'X-Org-Id': 'org-northstar' },
      { body: { deviceId: 'dev-pending-test' } },
    );
    expect(pendingRes.status).toBe(403);
    expect(((await pendingRes.json()) as AuthErrorResponse).code).toBe(
      'device_not_trusted',
    );

    // Revoke enrolledDeviceId -> evaluation fails closed 403 device_revoked
    await callApi(
      'POST',
      `/api/devices/${enrolledDeviceId}/revoke`,
      { 'Cf-Access-Jwt-Assertion': token, 'X-Org-Id': 'org-northstar' },
      { body: { reason: 'Compromised endpoint' } },
    );

    const revokedEvalRes = await callApi(
      'POST',
      '/api/posture/evaluate',
      { 'Cf-Access-Jwt-Assertion': token, 'X-Org-Id': 'org-northstar' },
      { body: { deviceId: enrolledDeviceId } },
    );
    expect(revokedEvalRes.status).toBe(403);
    expect(((await revokedEvalRes.json()) as AuthErrorResponse).code).toBe(
      'device_revoked',
    );

    const revokedInspectRes = await callApi(
      'GET',
      `/api/devices/${enrolledDeviceId}/posture`,
      { 'Cf-Access-Jwt-Assertion': token, 'X-Org-Id': 'org-northstar' },
    );
    const revokedInspect =
      (await revokedInspectRes.json()) as DevicePostureInspectResponse;
    expect(revokedInspect.effectiveStatus).toBe('FAIL');
  });
});
