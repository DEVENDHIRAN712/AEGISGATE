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
  PolicyDecisionResponse,
  PolicyRecord,
} from '../../shared/types/policy';
import type { PostureEvaluationResponse } from '../../shared/types/posture';
import type { SecurityEventRecord } from '../../shared/types/security';
import { clearJwksCache } from '../../worker/auth/cfAccess';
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

describe('Security Remediation Batch A (F1, F2, F3, F4, F5, F8)', () => {
  let signingKey: Awaited<ReturnType<typeof generateRsaSigningPair>>;
  let deviceId: string;
  let deviceKeyPair: CryptoKeyPair;
  let getIdentityStatus = 200;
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
      if (getIdentityStatus !== 200) {
        return new Response('Upstream error', { status: getIdentityStatus });
      }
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
      const payload =
        getIdentityByTokenSub.get(subKey) ??
        getIdentityByTokenSub.get('default') ??
        {};
      return Response.json(payload, { status: 200 });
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
      nowMs?: number;
      envOverrides?: Partial<Env>;
      extraHeaders?: Record<string, string>;
      signedDevice?: {
        deviceId: string;
        privateKey: CryptoKey;
        timestampMs?: number;
        nonce?: string;
      };
    } = {},
  ): Promise<Response> {
    const nowMs = options.nowMs ?? Date.now();
    const bodyStr =
      options.body !== undefined ? JSON.stringify(options.body) : undefined;
    const headers = new Headers(options.extraHeaders ?? {});
    if (token) headers.set('Cf-Access-Jwt-Assertion', token);
    if (options.orgId) headers.set('X-Org-Id', options.orgId);
    if (bodyStr !== undefined) headers.set('Content-Type', 'application/json');

    if (options.signedDevice) {
      nonceCounter += 1;
      const nonce =
        options.signedDevice.nonce ??
        `batcha-nonce-${String(nonceCounter).padStart(10, '0')}`;
      const ts = String(options.signedDevice.timestampMs ?? nowMs);
      const bodyHashHex = await sha256Hex(
        bodyStr ? new TextEncoder().encode(bodyStr) : new Uint8Array(0),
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
      const sig = await signEcPayload(options.signedDevice.privateKey, canonical);
      headers.set('X-Device-Id', options.signedDevice.deviceId);
      headers.set('X-Device-Timestamp', ts);
      headers.set('X-Device-Nonce', nonce);
      headers.set('X-Device-Signature', sig);
    }

    return handleWorkerFetch(
      new Request(`https://aegisgate.example${path}`, {
        method,
        headers,
        body: bodyStr,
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
    signingKey = await generateRsaSigningPair('batch-a-key-1');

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
          deviceName: 'Batch A Endpoint',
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
          cfDeviceId: 'cf-dev-dana-001',
        },
      })
    ).json()) as { device: DeviceRecord };
    deviceId = comp.device.id;
  });

  beforeEach(() => {
    clearJwksCache();
    getIdentityStatus = 200;
    getIdentityByTokenSub.clear();
  });

  it('F1: rejects admin workstation posture for another employee device and requires matching employee (iss, sub) + cf_device_id', async () => {
    const nowMs = Date.UTC(2026, 11, 1, 12, 0, 0);
    const aliceToken = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      nowMs,
    );
    const nowIso = new Date(nowMs).toISOString();

    // Ensure baseline policy allows zone:unlock on zone-ns-cryo when posture passes
    await typedEnv.DB.prepare(
      `UPDATE policies SET status = 'inactive' WHERE org_id = 'org-northstar'`,
    ).run();
    const polRes = await callApi('POST', '/api/policies', aliceToken, {
      orgId: 'org-northstar',
      nowMs,
      body: {
        name: 'BatchA F1 Policy',
        zoneId: 'zone-ns-cryo',
        requiredRoleId: 'role-ns-it',
        requiredPermission: 'zone:unlock',
        priority: 40,
      },
    });
    expect(polRes.status).toBe(201);

    // 1. Admin workstation PASS posture must NEVER pass for emp-101's device
    getIdentityByTokenSub.set('cf-sub-alice-001', {
      email: 'alice.vance@northstar.example',
      device_id: 'cf-dev-alice-workstation',
      is_warp: true,
      devicePosture: {
        r1: { type: 'warp', success: true, timestamp: nowIso },
        r2: { type: 'disk_encryption', success: true, timestamp: nowIso },
        r3: { type: 'firewall', success: true, timestamp: nowIso },
        r4: { type: 'os_version', success: true, timestamp: nowIso },
      },
    });

    const adminEvalRes = await callApi('POST', '/api/posture/evaluate', aliceToken, {
      orgId: 'org-northstar',
      nowMs,
      body: { deviceId },
    });
    expect(adminEvalRes.status).toBe(200);
    const adminEval = (
      (await adminEvalRes.json()) as { evaluation: PostureEvaluationResponse }
    ).evaluation;
    expect(adminEval.overallStatus).toBe('UNKNOWN');
    expect(adminEval.reasonCode).toBe('posture_admin_session_mismatch');

    const deniedByUnknown = await callApi(
      'POST',
      '/api/access/evaluate',
      aliceToken,
      {
        orgId: 'org-northstar',
        nowMs,
        signedDevice: { deviceId, privateKey: deviceKeyPair.privateKey },
        body: { zoneId: 'zone-ns-cryo', action: 'zone:unlock' },
      },
    );
    expect(deniedByUnknown.status).toBe(403);
    expect(
      ((await deniedByUnknown.json()) as PolicyDecisionResponse).decision,
    ).toBe('DENY');

    // 2. Employee token with mismatched Cloudflare device_id -> UNKNOWN + DENY
    const danaDeviceJwt = await issueCfJwt(
      'dana.reeves@northstar.example',
      'cf-sub-emp-dana-101',
      nowMs,
    );
    getIdentityByTokenSub.set('cf-sub-emp-dana-101', {
      email: 'dana.reeves@northstar.example',
      device_id: 'cf-dev-wrong-device',
      is_warp: true,
      devicePosture: {
        r1: { type: 'warp', success: true, timestamp: nowIso },
        r2: { type: 'disk_encryption', success: true, timestamp: nowIso },
        r3: { type: 'firewall', success: true, timestamp: nowIso },
        r4: { type: 'os_version', success: true, timestamp: nowIso },
      },
    });
    const wrongDevEvalRes = await callApi(
      'POST',
      '/api/posture/evaluate',
      aliceToken,
      {
        orgId: 'org-northstar',
        nowMs,
        body: { deviceId, deviceAccessJwt: danaDeviceJwt },
      },
    );
    const wrongDevEval = (
      (await wrongDevEvalRes.json()) as { evaluation: PostureEvaluationResponse }
    ).evaluation;
    expect(wrongDevEval.overallStatus).toBe('UNKNOWN');
    expect(wrongDevEval.reasonCode).toBe('posture_device_identity_mismatch');

    // 3. Matching employee (iss, sub) + matching cf_device_id -> PASS -> ALLOW
    await seedHealthyPosture(deviceId, 'cf-dev-dana-001', nowMs + 600_000);
    const aliceLater = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      nowMs + 600_000,
    );
    const allowRes = await callApi('POST', '/api/access/evaluate', aliceLater, {
      orgId: 'org-northstar',
      nowMs: nowMs + 600_000,
      signedDevice: { deviceId, privateKey: deviceKeyPair.privateKey },
      body: { zoneId: 'zone-ns-cryo', action: 'zone:unlock' },
    });
    expect(allowRes.status).toBe(200);
    expect(((await allowRes.json()) as PolicyDecisionResponse).decision).toBe(
      'ALLOW',
    );
  });

  it('F2: fails closed with DENY when risk_dependency_error occurs even if policy max_risk_score = 100', async () => {
    const nowMs = Date.UTC(2026, 11, 1, 13, 0, 0);
    const aliceToken = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      nowMs,
    );
    await typedEnv.DB.prepare(
      `UPDATE policies SET status = 'inactive' WHERE org_id = 'org-northstar'`,
    ).run();
    await callApi('POST', '/api/policies', aliceToken, {
      orgId: 'org-northstar',
      nowMs,
      body: {
        name: 'Permissive Risk 100 Policy',
        zoneId: 'zone-ns-cryo',
        requiredRoleId: 'role-ns-it',
        requiredPermission: 'zone:unlock',
        maxRiskScore: 100,
        priority: 40,
      },
    });
    await seedHealthyPosture(deviceId, 'cf-dev-dana-001', nowMs);

    const brokenRiskNamespace = {
      idFromName: () => {
        throw new Error('DO namespace outage');
      },
      get: () => {
        throw new Error('DO unreachable');
      },
    } as unknown as Env['RISK_WINDOW'];

    const decision = await evaluateZeroTrustPolicy(
      makeTestEnv({ RISK_WINDOW: brokenRiskNamespace }),
      {
        orgId: 'org-northstar',
        actorAdminId: 'adm-alice',
        employeeId: 'emp-101',
        deviceId,
        zoneId: 'zone-ns-cryo',
        requestedAction: 'zone:unlock',
        nowMs,
      },
    );

    expect(decision.decision).toBe('DENY');
    expect(decision.riskScore).toBe(100);
    expect(decision.reasonCodes).toContain('risk_dependency_error');
  });

  it('F3: prioritizes zone policies over org defaults, matches action, blocks expired strict fallthrough, and enforces deny-overrides', async () => {
    const nowMs = Date.UTC(2026, 11, 1, 14, 0, 0);
    const nowSec = Math.floor(nowMs / 1000);
    const frankOwner = await issueCfJwt(
      'frank.hale@northstar.example',
      'cf-sub-frank-005',
      nowMs,
    );
    const aliceToken = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      nowMs,
    );
    await seedHealthyPosture(deviceId, 'cf-dev-dana-001', nowMs);

    // Clear existing policies
    await typedEnv.DB.prepare(
      `UPDATE policies SET status = 'inactive' WHERE org_id = 'org-northstar'`,
    ).run();

    // 1. Zone-specific (priority 60, role-ns-sec -> DENY) MUST override Org-wide default (priority 10, role-ns-it -> ALLOW)
    await callApi('POST', '/api/policies', frankOwner, {
      orgId: 'org-northstar',
      nowMs,
      body: {
        name: 'Org-Wide Default Unlock',
        zoneId: null,
        requiredRoleId: 'role-ns-it',
        requiredPermission: 'zone:unlock',
        priority: 10,
      },
    });
    const zoneStrictRes = await callApi('POST', '/api/policies', aliceToken, {
      orgId: 'org-northstar',
      nowMs,
      body: {
        name: 'Cryo Strict Zone Gate',
        zoneId: 'zone-ns-cryo',
        requiredRoleId: 'role-ns-sec',
        requiredPermission: 'zone:unlock',
        priority: 60,
      },
    });
    const zoneStrictId = (
      (await zoneStrictRes.json()) as { policy: PolicyRecord }
    ).policy.id;

    // Also add unrelated action policy (zone:enter, priority 20) to verify action filtering
    await callApi('POST', '/api/policies', aliceToken, {
      orgId: 'org-northstar',
      nowMs,
      body: {
        name: 'Cryo Entry Policy',
        zoneId: 'zone-ns-cryo',
        requiredRoleId: 'role-ns-it',
        requiredPermission: 'zone:enter',
        priority: 20,
      },
    });

    const zonePrecDeny = await callApi(
      'POST',
      '/api/access/evaluate',
      aliceToken,
      {
        orgId: 'org-northstar',
        nowMs,
        signedDevice: { deviceId, privateKey: deviceKeyPair.privateKey },
        body: { zoneId: 'zone-ns-cryo', action: 'zone:unlock' },
      },
    );
    expect(zonePrecDeny.status).toBe(403);
    const zonePrecEnf = (await zonePrecDeny.json()) as { decisionId: string };
    const zonePrecDiagRes = await callApi(
      'GET',
      `/api/decisions/${zonePrecEnf.decisionId}`,
      aliceToken,
      { orgId: 'org-northstar', nowMs },
    );
    const zonePrecBody = (
      (await zonePrecDiagRes.json()) as { decision: PolicyDecisionResponse }
    ).decision;
    expect(zonePrecBody.policyId).toBe(zoneStrictId);
    expect(zonePrecBody.reasonCodes).toContain('missing_required_role');

    // Requesting 'zone:enter' matches 'Cryo Entry Policy' -> ALLOW
    const enterAllow = await callApi('POST', '/api/access/evaluate', aliceToken, {
      orgId: 'org-northstar',
      nowMs,
      signedDevice: { deviceId, privateKey: deviceKeyPair.privateKey },
      body: { zoneId: 'zone-ns-cryo', action: 'zone:enter' },
    });
    expect(enterAllow.status).toBe(200);

    // 2. Expired strict zone policy must FAIL CLOSED instead of silently falling through to org-wide or weaker zone policy
    await callApi('POST', `/api/policies/${zoneStrictId}/deactivate`, aliceToken, {
      orgId: 'org-northstar',
      nowMs,
    });
    await callApi('POST', '/api/policies', aliceToken, {
      orgId: 'org-northstar',
      nowMs,
      body: {
        name: 'Expired Strict Unlock',
        zoneId: 'zone-ns-cryo',
        requiredRoleId: 'role-ns-sec',
        requiredPermission: 'zone:unlock',
        priority: 25,
        expiresAt: nowSec - 60,
      },
    });
    await callApi('POST', '/api/policies', aliceToken, {
      orgId: 'org-northstar',
      nowMs,
      body: {
        name: 'Weaker Active Unlock',
        zoneId: 'zone-ns-cryo',
        requiredRoleId: 'role-ns-it',
        requiredPermission: 'zone:unlock',
        priority: 80,
      },
    });

    const expiredFallthroughDeny = await callApi(
      'POST',
      '/api/access/evaluate',
      aliceToken,
      {
        orgId: 'org-northstar',
        nowMs,
        signedDevice: { deviceId, privateKey: deviceKeyPair.privateKey },
        body: { zoneId: 'zone-ns-cryo', action: 'zone:unlock' },
      },
    );
    expect(expiredFallthroughDeny.status).toBe(403);
    const expiredEnf = (await expiredFallthroughDeny.json()) as {
      decisionId: string;
    };
    const expiredDiagRes = await callApi(
      'GET',
      `/api/decisions/${expiredEnf.decisionId}`,
      aliceToken,
      { orgId: 'org-northstar', nowMs },
    );
    expect(
      (
        (await expiredDiagRes.json()) as { decision: PolicyDecisionResponse }
      ).decision.reasonCodes,
    ).toContain('policy_expired');

    // 3. Explicit deny-overrides across multiple applicable active policies at different priorities
    await typedEnv.DB.prepare(
      `UPDATE policies SET status = 'inactive' WHERE org_id = 'org-northstar'`,
    ).run();
    await callApi('POST', '/api/policies', aliceToken, {
      orgId: 'org-northstar',
      nowMs,
      body: {
        name: 'Allow Tier Policy',
        zoneId: 'zone-ns-cryo',
        requiredRoleId: 'role-ns-it',
        requiredPermission: 'zone:unlock',
        priority: 20,
      },
    });
    const denyTierRes = await callApi('POST', '/api/policies', aliceToken, {
      orgId: 'org-northstar',
      nowMs,
      body: {
        name: 'Deny Tier Policy',
        zoneId: 'zone-ns-cryo',
        requiredRoleId: 'role-ns-sec',
        requiredPermission: 'zone:unlock',
        priority: 90,
      },
    });
    const denyTierId = ((await denyTierRes.json()) as { policy: PolicyRecord })
      .policy.id;

    const denyOverrideRes = await callApi(
      'POST',
      '/api/access/evaluate',
      aliceToken,
      {
        orgId: 'org-northstar',
        nowMs,
        signedDevice: { deviceId, privateKey: deviceKeyPair.privateKey },
        body: { zoneId: 'zone-ns-cryo', action: 'zone:unlock' },
      },
    );
    expect(denyOverrideRes.status).toBe(403);
    const denyOverrideEnf = (await denyOverrideRes.json()) as {
      decisionId: string;
    };
    const denyOverrideDiagRes = await callApi(
      'GET',
      `/api/decisions/${denyOverrideEnf.decisionId}`,
      aliceToken,
      { orgId: 'org-northstar', nowMs },
    );
    const denyOverrideBody = (
      (await denyOverrideDiagRes.json()) as { decision: PolicyDecisionResponse }
    ).decision;
    expect(denyOverrideBody.decision).toBe('DENY');
    expect(denyOverrideBody.policyId).toBe(denyTierId);
    expect(denyOverrideBody.reasonCodes).toContain('missing_required_role');
  });

  it('F4: atomically reserves concurrent risk attempts in RiskWindowDO without Promise.all TOCTOU bypass', async () => {
    // Advance well past any previous 15-minute window so risk counter starts cleanly at 0
    const nowMs = Date.UTC(2026, 11, 1, 16, 0, 0);
    const aliceToken = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      nowMs,
    );

    await typedEnv.DB.prepare(
      `UPDATE policies SET status = 'inactive' WHERE org_id = 'org-northstar'`,
    ).run();
    await callApi('POST', '/api/policies', aliceToken, {
      orgId: 'org-northstar',
      nowMs,
      body: {
        name: 'Concurrent Velocity Gate',
        zoneId: 'zone-ns-cryo',
        requiredRoleId: 'role-ns-it',
        requiredPermission: 'zone:unlock',
        maxRiskScore: 15, // Triggers DENY once excess frequency reaches +20 (>= 9 requests total -> 8 prior -> 4 excess * 5 = 20)
        priority: 40,
      },
    });
    await seedHealthyPosture(deviceId, 'cf-dev-dana-001', nowMs);

    // Fire 10 concurrent evaluations in parallel via Promise.all
    const concurrentCalls = Array.from({ length: 10 }, (_, idx) =>
      evaluateZeroTrustPolicy(makeTestEnv(), {
        orgId: 'org-northstar',
        actorAdminId: 'adm-alice',
        employeeId: 'emp-101',
        deviceId,
        zoneId: 'zone-ns-cryo',
        requestedAction: 'zone:unlock',
        nowMs: nowMs + idx,
      }),
    );

    const results = await Promise.all(concurrentCalls);
    const riskScores = results.map((r) => r.riskScore ?? 0).sort((a, b) => a - b);

    // Monotonic velocity escalation across concurrent batch (0s then 5, 10, 15, 20, 25 -> never all 0!)
    expect(riskScores[0]).toBe(0);
    expect(riskScores[riskScores.length - 1]).toBe(25);
    expect(
      results.some((r) => r.decision === 'DENY' && r.reasonCodes.includes('risk_threshold_exceeded')),
    ).toBe(true);
  });

  it('F5: persists authenticated PEP denials to security_events and isolates unauthenticated requests from employee risk', async () => {
    const nowMs = Date.UTC(2026, 11, 1, 18, 0, 0);
    const aliceToken = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      nowMs,
    );

    const riskStub = typedEnv.RISK_WINDOW.get(
      typedEnv.RISK_WINDOW.idFromName('risk:org-northstar:emp-101'),
    );
    const riskBefore = await riskStub.getRiskWindowSnapshot(
      'org-northstar',
      'emp-101',
      nowMs,
    );

    // Unauthenticated PEP request must be rejected cleanly and NOT mutate security_events or emp-101 risk counters
    const unauthRes = await callApi('POST', '/api/access/evaluate', null, {
      orgId: 'org-northstar',
      nowMs,
      body: { zoneId: 'zone-ns-cryo', action: 'zone:unlock', employeeId: 'emp-101' },
    });
    expect(unauthRes.status).toBe(401);

    const riskAfterUnauth = await riskStub.getRiskWindowSnapshot(
      'org-northstar',
      'emp-101',
      nowMs,
    );
    expect(riskAfterUnauth).toEqual(riskBefore);

    // Authenticated PEP denials:
    // 1. Forged posture header
    const forgedRes = await callApi('POST', '/api/access/evaluate', aliceToken, {
      orgId: 'org-northstar',
      nowMs,
      extraHeaders: { 'X-Device-Posture': 'PASS' },
      signedDevice: { deviceId, privateKey: deviceKeyPair.privateKey },
      body: { zoneId: 'zone-ns-cryo', action: 'zone:unlock' },
    });
    expect(forgedRes.status).toBe(403);

    // 2. Invalid device signature
    const wrongKeys = (await crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['sign', 'verify'],
    )) as CryptoKeyPair;
    const badSigRes = await callApi('POST', '/api/access/evaluate', aliceToken, {
      orgId: 'org-northstar',
      nowMs,
      signedDevice: { deviceId, privateKey: wrongKeys.privateKey },
      body: { zoneId: 'zone-ns-cryo', action: 'zone:unlock' },
    });
    expect(badSigRes.status).toBe(401);

    // 3. Employee/device mismatch claim
    const mismatchRes = await callApi(
      'POST',
      '/api/access/evaluate',
      aliceToken,
      {
        orgId: 'org-northstar',
        nowMs,
        signedDevice: { deviceId, privateKey: deviceKeyPair.privateKey },
        body: {
          zoneId: 'zone-ns-cryo',
          action: 'zone:unlock',
          employeeId: 'emp-999-attacker',
        },
      },
    );
    expect(mismatchRes.status).toBe(403);

    // Query persisted organization-scoped security events
    const eventsRes = await callApi('GET', '/api/security/events', aliceToken, {
      orgId: 'org-northstar',
      nowMs,
    });
    expect(eventsRes.status).toBe(200);
    const { events } = (await eventsRes.json()) as {
      events: SecurityEventRecord[];
    };
    const reasons = events.map((e) => e.reasonCode);
    expect(reasons).toContain('forged_posture_header');
    expect(reasons).toContain('invalid_device_signature');
    expect(reasons).toContain('employee_device_mismatch');
    expect(events.every((e) => e.orgId === 'org-northstar')).toBe(true);

    // Unauthenticated request did not leak into security_events
    expect(reasons).not.toContain('missing_token');
  });

  it('F8: rejects replay of +60s skewed signed device request at exact +120s nonce boundary', async () => {
    const t0 = Date.UTC(2026, 11, 1, 20, 0, 0);
    const skewedTimestampMs = t0 + 60_000;
    const fixedNonce = 'skew-boundary-nonce-00001';

    const tokenAt0 = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      t0,
    );
    const res1 = await callApi('POST', '/api/devices/verify', tokenAt0, {
      orgId: 'org-northstar',
      nowMs: t0,
      signedDevice: {
        deviceId,
        privateKey: deviceKeyPair.privateKey,
        timestampMs: skewedTimestampMs,
        nonce: fixedNonce,
      },
      body: { ping: 'boundary-test' },
    });
    expect(res1.status).toBe(200);

    // Replay at T = t0 + 120_000: timestamp is still valid (-60s from nowMs),
    // so nonce retention MUST strictly outlive it and reject as 401 nonce_reused.
    const t120 = t0 + 120_000;
    const tokenAt120 = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      t120,
    );
    const replayRes = await callApi('POST', '/api/devices/verify', tokenAt120, {
      orgId: 'org-northstar',
      nowMs: t120,
      signedDevice: {
        deviceId,
        privateKey: deviceKeyPair.privateKey,
        timestampMs: skewedTimestampMs,
        nonce: fixedNonce,
      },
      body: { ping: 'boundary-test' },
    });
    expect(replayRes.status).toBe(401);
    expect(((await replayRes.json()) as AuthErrorResponse).code).toBe(
      'nonce_reused',
    );
  });
});
