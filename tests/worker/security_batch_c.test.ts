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
  AccessEnforcementResponse,
  PolicyDecisionResponse,
  PolicyRecord,
} from '../../shared/types/policy';
import { signCanonicalDeviceRequest } from '../../shared/crypto/requestSigning';
import { clearJwksCache } from '../../worker/auth/cfAccess';
import { encodeBytesToBase64Url } from '../../worker/auth/jwt';
import {
  buildCanonicalRequestString,
  buildEnrollmentChallengePayload,
  computePublicKeyFingerprint,
  normalizeRequestHost,
  sha256Hex,
} from '../../worker/devices/crypto';
import type { Env } from '../../worker/env';
import { handleWorkerFetch } from '../../worker/index';
import { evaluateZeroTrustPolicy } from '../../worker/policy/pdp';
import { assessAccessRisk } from '../../worker/risk/engine';

const TEST_TEAM_DOMAIN = 'https://aegisgate-test.cloudflareaccess.com';
const TEST_AUD = 'aegisgate-test-aud-tag-001';
const TEST_DEV_SECRET = 'test-only-dev-secret-minimum-32-chars-batchc';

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

describe('Security Remediation Batch C (F10, F11, F14, F16 + Policy Baseline)', () => {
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
      rawBody?: string;
      extraHeaders?: Record<string, string>;
      nowMs?: number;
      host?: string;
      envOverrides?: Partial<Env>;
      signedDevice?: {
        deviceId: string;
        privateKey: CryptoKey;
        orgId?: string;
        host?: string;
        environment?: string;
        timestampMs?: number;
        nonce?: string;
      };
    } = {},
  ): Promise<Response> {
    const nowMs = options.nowMs ?? Date.now();
    const requestHost = options.host ?? 'aegisgate.example';
    const headers = new Headers(options.extraHeaders ?? {});
    if (token) headers.set('Cf-Access-Jwt-Assertion', token);
    if (options.orgId) headers.set('X-Org-Id', options.orgId);

    const bodyStr =
      options.rawBody !== undefined
        ? options.rawBody
        : options.body !== undefined
          ? JSON.stringify(options.body)
          : undefined;
    if (bodyStr !== undefined && !headers.has('Content-Type')) {
      headers.set('Content-Type', 'application/json');
    }

    if (options.signedDevice) {
      nonceCounter += 1;
      const nonce =
        options.signedDevice.nonce ??
        `batchc-nonce-${String(nonceCounter).padStart(10, '0')}`;
      const ts = String(options.signedDevice.timestampMs ?? nowMs);
      const bodyHashHex = await sha256Hex(
        bodyStr ? new TextEncoder().encode(bodyStr) : new Uint8Array(0),
      );
      const canonical = buildCanonicalRequestString({
        method,
        requestPath: path,
        bodyHashHex,
        deviceId: options.signedDevice.deviceId,
        orgId: options.signedDevice.orgId ?? options.orgId ?? 'org-northstar',
        host: options.signedDevice.host ?? requestHost,
        environment:
          options.signedDevice.environment ??
          options.envOverrides?.ENVIRONMENT ??
          'production',
        timestampMs: ts,
        nonce,
      });
      const sig = await signEcPayload(options.signedDevice.privateKey, canonical);
      headers.set('X-Device-Id', options.signedDevice.deviceId);
      headers.set('X-Device-Timestamp', ts);
      headers.set('X-Device-Nonce', nonce);
      headers.set('X-Device-Signature', sig);
      headers.set('X-Device-Signature-Version', 'v2');
    }

    return handleWorkerFetch(
      new Request(`https://${requestHost}${path}`, {
        method,
        headers,
        body: bodyStr,
      }),
      makeTestEnv(options.envOverrides),
      { fetcher: mockFetcher, nowMs },
    );
  }

  async function recordPostureState(
    targetDeviceId: string,
    cfDeviceId: string,
    state: 'PASS' | 'FAIL' | 'UNKNOWN',
    nowMs: number,
  ): Promise<void> {
    const aliceToken = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      nowMs,
    );
    const danaJwt = await issueCfJwt(
      'dana.reeves@northstar.example',
      'cf-sub-emp-dana-101',
      nowMs,
    );
    const nowIso = new Date(nowMs).toISOString();

    const postureRules: Record<string, unknown> = {
      r1: { type: 'warp', success: true, timestamp: nowIso },
      r2: {
        type: 'disk_encryption',
        success: state !== 'FAIL',
        timestamp: nowIso,
      },
      r3: { type: 'firewall', success: true, timestamp: nowIso },
    };
    if (state !== 'UNKNOWN') {
      postureRules.r4 = { type: 'os_version', success: true, timestamp: nowIso };
    }

    getIdentityByTokenSub.set('cf-sub-emp-dana-101', {
      email: 'dana.reeves@northstar.example',
      device_id: cfDeviceId,
      is_warp: true,
      devicePosture: postureRules,
    });
    const res = await callApi('POST', '/api/posture/evaluate', aliceToken, {
      orgId: 'org-northstar',
      nowMs,
      body: { deviceId: targetDeviceId, deviceAccessJwt: danaJwt },
    });
    expect(res.status).toBe(200);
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
    signingKey = await generateRsaSigningPair('batch-c-key-1');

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
          deviceName: 'Batch C Endpoint',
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
          cfDeviceId: 'cf-dev-batchc-001',
        },
      })
    ).json()) as { device: DeviceRecord };
    deviceId = comp.device.id;
  });

  beforeEach(() => {
    clearJwksCache();
    getIdentityByTokenSub.clear();
  });

  it('F10: returns minimal PEP enforcement response and restricts full decision diagnostics to authorized administrators', async () => {
    const nowMs = Date.UTC(2026, 11, 1, 10, 0, 0);
    const aliceSecAdmin = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      nowMs,
    );
    const graceReadOnly = await issueCfJwt(
      'grace.lin@northstar.example',
      'cf-sub-grace-006',
      nowMs,
    );
    const elenaOperator = await issueCfJwt(
      'elena.rostova@meridian.example',
      'cf-sub-elena-004',
      nowMs,
    );

    await typedEnv.DB.prepare(
      `UPDATE policies SET status = 'inactive' WHERE org_id = 'org-northstar'`,
    ).run();
    const polRes = await callApi('POST', '/api/policies', aliceSecAdmin, {
      orgId: 'org-northstar',
      nowMs,
      body: {
        name: 'F10 Diagnostics Scope Policy',
        zoneId: 'zone-ns-cryo',
        requiredRoleId: 'role-ns-sec', // emp-101 lacks SECURITY_OFFICER -> DENY
        requiredPermission: 'zone:unlock',
        priority: 40,
      },
    });
    const policyId = ((await polRes.json()) as { policy: PolicyRecord }).policy.id;

    await recordPostureState(deviceId, 'cf-dev-batchc-001', 'PASS', nowMs);

    const pepRes = await callApi('POST', '/api/access/evaluate', aliceSecAdmin, {
      orgId: 'org-northstar',
      nowMs,
      signedDevice: { deviceId, privateKey: deviceKeyPair.privateKey },
      body: { zoneId: 'zone-ns-cryo', action: 'zone:unlock' },
    });
    expect(pepRes.status).toBe(403);
    const pepBody = (await pepRes.json()) as Record<string, unknown>;

    // Minimal external enforcement fields present
    expect(pepBody.decision).toBe('DENY');
    expect(typeof pepBody.decisionId).toBe('string');
    expect(pepBody.orgId).toBe('org-northstar');
    expect(pepBody.zoneId).toBe('zone-ns-cryo');
    expect(pepBody.reasonCode).toBe('access_denied');
    expect(pepBody.enforcementAction).toBe('NONE_PHASE_6');

    // Internal security diagnostics MUST NOT leak on enforcement response
    expect(pepBody).not.toHaveProperty('riskScore');
    expect(pepBody).not.toHaveProperty('riskAssessmentId');
    expect(pepBody).not.toHaveProperty('policyId');
    expect(pepBody).not.toHaveProperty('policyVersion');
    expect(pepBody).not.toHaveProperty('evaluatedConditions');
    expect(pepBody).not.toHaveProperty('explanation');
    expect(pepBody).not.toHaveProperty('reasonCodes');

    const decisionId = pepBody.decisionId as string;

    // Unauthorized diagnostic access blocked cleanly
    const unauthDiag = await callApi(
      'GET',
      `/api/decisions/${decisionId}`,
      null,
      { orgId: 'org-northstar', nowMs },
    );
    expect(unauthDiag.status).toBe(401);

    const readOnlyDiag = await callApi(
      'GET',
      `/api/decisions/${decisionId}`,
      graceReadOnly,
      { orgId: 'org-northstar', nowMs },
    );
    expect(readOnlyDiag.status).toBe(403);
    expect(((await readOnlyDiag.json()) as AuthErrorResponse).code).toBe(
      'insufficient_permissions',
    );

    const opListDiag = await callApi('GET', '/api/decisions', elenaOperator, {
      orgId: 'org-meridian',
      nowMs,
    });
    expect(opListDiag.status).toBe(403);

    // Cross-organization diagnostic lookup denied (alice as auditor in org-meridian lacks decisions:diagnostics too -> 403)
    const crossOrgDiag = await callApi(
      'GET',
      `/api/decisions/${decisionId}`,
      aliceSecAdmin,
      { orgId: 'org-meridian', nowMs },
    );
    expect(crossOrgDiag.status).toBe(403);

    // Authorized security_admin retrieves complete internal audit diagnostics
    const adminDiagRes = await callApi(
      'GET',
      `/api/decisions/${decisionId}`,
      aliceSecAdmin,
      { orgId: 'org-northstar', nowMs },
    );
    expect(adminDiagRes.status).toBe(200);
    const diag = (
      (await adminDiagRes.json()) as { decision: PolicyDecisionResponse }
    ).decision;
    expect(diag.policyId).toBe(policyId);
    expect(typeof diag.riskScore).toBe('number');
    expect(diag.evaluatedConditions.length).toBeGreaterThan(0);
    expect(diag.reasonCodes).toContain('missing_required_role');
    expect(diag.explanation).toContain('risk=');
  });

  it('F11: enforces AEGISGATE-REQ-V2 signing, host normalization, rejects V1 signatures, and prevents cross-org/cross-env replay', async () => {
    const nowMs = Date.UTC(2026, 11, 1, 11, 0, 0);
    const aliceToken = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      nowMs,
    );

    // 1. Host normalization safety checks
    expect(normalizeRequestHost('AEGISGATE.EXAMPLE:443')).toBe(
      'aegisgate.example',
    );
    expect(normalizeRequestHost('aegisgate.example.')).toBe('aegisgate.example');
    expect(normalizeRequestHost('localhost:5173')).toBe('localhost:5173');
    expect(() => normalizeRequestHost('evil.example\nX-Injected')).toThrow();
    expect(() => normalizeRequestHost('user@evil.example')).toThrow();

    // 2. Client Web Crypto V2 helper signs valid request accepted by Worker
    const payloadStr = JSON.stringify({ check: 'v2-ok' });
    const clientHeaders = await signCanonicalDeviceRequest(
      deviceKeyPair.privateKey,
      {
        method: 'POST',
        requestPath: '/api/devices/verify',
        bodyBytes: new TextEncoder().encode(payloadStr),
        deviceId,
        orgId: 'org-northstar',
        host: 'AEGISGATE.EXAMPLE:443',
        environment: 'production',
        timestampMs: nowMs,
        nonce: 'client-v2-valid-nonce-001',
      },
    );
    const v2OkRes = await callApi('POST', '/api/devices/verify', aliceToken, {
      orgId: 'org-northstar',
      nowMs,
      rawBody: payloadStr,
      extraHeaders: clientHeaders,
    });
    expect(v2OkRes.status).toBe(200);

    // 3. Reject legacy V1 signature (even if well-formed ECDSA over AEGISGATE-REQ-V1)
    const bodyHashHex = await sha256Hex(new TextEncoder().encode(payloadStr));
    const ts = String(nowMs);
    const v1Nonce = 'legacy-v1-nonce-000001';
    const v1Canonical = [
      'AEGISGATE-REQ-V1',
      'POST',
      '/api/devices/verify',
      bodyHashHex,
      deviceId,
      ts,
      v1Nonce,
    ].join('\n');
    const v1Sig = await signEcPayload(deviceKeyPair.privateKey, v1Canonical);
    const v1Rejected = await callApi(
      'POST',
      '/api/devices/verify',
      aliceToken,
      {
        orgId: 'org-northstar',
        nowMs,
        rawBody: payloadStr,
        extraHeaders: {
          'X-Device-Id': deviceId,
          'X-Device-Timestamp': ts,
          'X-Device-Nonce': v1Nonce,
          'X-Device-Signature': v1Sig,
        },
      },
    );
    expect(v1Rejected.status).toBe(401);
    expect(((await v1Rejected.json()) as AuthErrorResponse).code).toBe(
      'invalid_device_signature',
    );

    // 4. Cross-organization replay rejected
    const crossOrgSigRes = await callApi(
      'POST',
      '/api/devices/verify',
      aliceToken,
      {
        orgId: 'org-northstar',
        nowMs,
        signedDevice: {
          deviceId,
          privateKey: deviceKeyPair.privateKey,
          orgId: 'org-meridian', // Signed for different org
        },
        body: { check: 'cross-org-replay' },
      },
    );
    expect(crossOrgSigRes.status).toBe(401);

    // 5. Cross-environment replay rejected (signed for 'development', replayed on 'production')
    const crossEnvSigRes = await callApi(
      'POST',
      '/api/devices/verify',
      aliceToken,
      {
        orgId: 'org-northstar',
        nowMs,
        envOverrides: { ENVIRONMENT: 'production' },
        signedDevice: {
          deviceId,
          privateKey: deviceKeyPair.privateKey,
          environment: 'development',
        },
        body: { check: 'cross-env-replay' },
      },
    );
    expect(crossEnvSigRes.status).toBe(401);

    // 6. Conflicting Host header replay rejected
    const crossHostRes = await callApi(
      'POST',
      '/api/devices/verify',
      aliceToken,
      {
        orgId: 'org-northstar',
        nowMs,
        rawBody: payloadStr,
        extraHeaders: {
          ...clientHeaders,
          Host: 'other-tenant.example',
          'X-Device-Nonce': 'host-mismatch-nonce-0001',
        },
      },
    );
    expect(crossHostRes.status).toBe(401);
  });

  it('F14: detects PASS->FAIL, PASS->STALE, PASS->UNKNOWN, keeps downgrade signal active across consecutive failures, and clears on PASS recovery', async () => {
    const baseMs = Date.UTC(2026, 11, 1, 14, 0, 0);

    // Initial healthy PASS
    await recordPostureState(deviceId, 'cf-dev-batchc-001', 'PASS', baseMs);

    // 1. PASS -> STALE (without even needing a new DB row, expired PASS becomes STALE)
    const staleRisk = await assessAccessRisk(makeTestEnv(), {
      orgId: 'org-northstar',
      employeeId: 'emp-101',
      deviceId,
      zoneId: 'zone-ns-cryo',
      zoneSensitivity: 3,
      deviceTrusted: true,
      postureStatus: 'STALE',
      outsideAllowedHours: false,
      nowMs: baseMs + 400_000,
    });
    expect(staleRisk.reasonCodes).toContain('posture_downgrade');
    expect(staleRisk.riskScore).toBe(30);

    // 2. PASS -> UNKNOWN
    await recordPostureState(
      deviceId,
      'cf-dev-batchc-001',
      'UNKNOWN',
      baseMs + 500_000,
    );
    const unknownRisk = await assessAccessRisk(makeTestEnv(), {
      orgId: 'org-northstar',
      employeeId: 'emp-101',
      deviceId,
      zoneId: 'zone-ns-cryo',
      zoneSensitivity: 3,
      deviceTrusted: true,
      postureStatus: 'UNKNOWN',
      outsideAllowedHours: false,
      nowMs: baseMs + 505_000,
    });
    expect(unknownRisk.reasonCodes).toContain('posture_downgrade');
    expect(unknownRisk.riskScore).toBe(25);

    // 3. PASS -> FAIL -> consecutive FAIL -> consecutive FAIL keeps posture_downgrade active!
    await recordPostureState(
      deviceId,
      'cf-dev-batchc-001',
      'FAIL',
      baseMs + 600_000,
    );
    await recordPostureState(
      deviceId,
      'cf-dev-batchc-001',
      'FAIL',
      baseMs + 700_000,
    );
    await recordPostureState(
      deviceId,
      'cf-dev-batchc-001',
      'FAIL',
      baseMs + 800_000,
    );

    const streakRisk = await assessAccessRisk(makeTestEnv(), {
      orgId: 'org-northstar',
      employeeId: 'emp-101',
      deviceId,
      zoneId: 'zone-ns-cryo',
      zoneSensitivity: 3,
      deviceTrusted: true,
      postureStatus: 'FAIL',
      outsideAllowedHours: false,
      nowMs: baseMs + 805_000,
    });
    expect(streakRisk.reasonCodes).toContain('posture_downgrade');
    expect(streakRisk.riskScore).toBe(35);
    expect(
      streakRisk.signals.find((s) => s.signal === 'posture_downgrade')?.detail,
    ).toContain('consecutive');

    // 4. Valid PASS recovery clears posture_downgrade
    await recordPostureState(
      deviceId,
      'cf-dev-batchc-001',
      'PASS',
      baseMs + 900_000,
    );
    const recoveredRisk = await assessAccessRisk(makeTestEnv(), {
      orgId: 'org-northstar',
      employeeId: 'emp-101',
      deviceId,
      zoneId: 'zone-ns-cryo',
      zoneSensitivity: 3,
      deviceTrusted: true,
      postureStatus: 'PASS',
      outsideAllowedHours: false,
      nowMs: baseMs + 905_000,
    });
    expect(recoveredRisk.reasonCodes).not.toContain('posture_downgrade');
    expect(recoveredRisk.reasonCodes).toEqual(['normal_access_activity']);
    expect(recoveredRisk.riskScore).toBe(0);
  });

  it('F16: isolates RiskWindowDO instances by explicit namespace, organization, and employee/device identity', async () => {
    const nowMs = Date.UTC(2026, 11, 1, 16, 0, 0);

    // 1. Bind nonce DO explicitly via `nonce:<orgId>:<deviceId>` and reject mismatched org/device
    const nonceStub = typedEnv.RISK_WINDOW.get(
      typedEnv.RISK_WINDOW.idFromName('nonce:org-northstar:dev-f16-a'),
    );
    const okNonce = await nonceStub.consumeNonce({
      orgId: 'org-northstar',
      deviceId: 'dev-f16-a',
      nonceKey: 'org-northstar:dev-f16-a:nonce-0001',
      ttlMs: 120_000,
      nowMs,
    });
    expect(okNonce.accepted).toBe(true);

    // Mismatched organization on same nonce DO instance -> fails closed
    const badOrgNonce = await nonceStub.consumeNonce({
      orgId: 'org-meridian',
      deviceId: 'dev-f16-a',
      nonceKey: 'org-meridian:dev-f16-a:nonce-0002',
      ttlMs: 120_000,
      nowMs,
    });
    expect(badOrgNonce.accepted).toBe(false);
    expect(badOrgNonce.rejectedReason).toContain('do_tenant_mismatch');

    // Mismatched device on same nonce DO instance -> fails closed
    const badDevNonce = await nonceStub.consumeNonce({
      orgId: 'org-northstar',
      deviceId: 'dev-f16-other',
      nonceKey: 'org-northstar:dev-f16-other:nonce-0003',
      ttlMs: 120_000,
      nowMs,
    });
    expect(badDevNonce.accepted).toBe(false);
    expect(badDevNonce.rejectedReason).toContain('do_identity_mismatch');

    // Calling risk operation on bound `nonce:` DO -> fails closed
    const nsMismatchSnap = await nonceStub.getRiskWindowSnapshot(
      'org-northstar',
      'dev-f16-a',
      nowMs,
    );
    expect(nsMismatchSnap.rejected).toBe(true);
    expect(nsMismatchSnap.error).toContain('do_namespace_mismatch');

    // 2. Bind risk DO explicitly via `risk:<orgId>:<employeeId>` and reject mismatched org/employee
    const riskStub = typedEnv.RISK_WINDOW.get(
      typedEnv.RISK_WINDOW.idFromName('risk:org-northstar:emp-f16-1'),
    );
    const snap = await riskStub.getRiskWindowSnapshot(
      'org-northstar',
      'emp-f16-1',
      nowMs,
    );
    expect(snap.recentRequestCount).toBe(0);
    expect(snap.rejected).toBeUndefined();

    const wrongOrgSnap = await riskStub.getRiskWindowSnapshot(
      'org-meridian',
      'emp-f16-1',
      nowMs,
    );
    expect(wrongOrgSnap.rejected).toBe(true);
    expect(wrongOrgSnap.error).toContain('do_tenant_mismatch');

    const wrongEmpSnap = await riskStub.getRiskWindowSnapshot(
      'org-northstar',
      'emp-f16-other',
      nowMs,
    );
    expect(wrongEmpSnap.rejected).toBe(true);
    expect(wrongEmpSnap.error).toContain('do_identity_mismatch');

    const wrongOrgRec = await riskStub.recordRiskEvent({
      eventId: 'evt-bad-org',
      orgId: 'org-meridian',
      employeeId: 'emp-f16-1',
      deviceId: 'dev-f16-a',
      zoneId: 'zone-ns-cryo',
      outcome: 'allow',
      nowMs,
    });
    expect(wrongOrgRec.rejected).toBe(true);
    expect(wrongOrgRec.error).toContain('do_tenant_mismatch');

    const wrongEmpReserve = await riskStub.reserveRiskAttempt({
      eventId: 'evt-bad-emp',
      orgId: 'org-northstar',
      employeeId: 'emp-f16-other',
      deviceId: 'dev-f16-a',
      zoneId: 'zone-ns-cryo',
      nowMs,
    });
    expect(wrongEmpReserve.rejected).toBe(true);
    expect(wrongEmpReserve.error).toContain('do_identity_mismatch');

    // Verify fail-closed DO mismatch propagates cleanly to CRITICAL risk score 100
    const mismatchedRisk = await assessAccessRisk(
      makeTestEnv({
        RISK_WINDOW: {
          idFromName: () =>
            typedEnv.RISK_WINDOW.idFromName('risk:org-northstar:emp-f16-1'),
          get: () => riskStub,
        } as unknown as Env['RISK_WINDOW'],
      }),
      {
        orgId: 'org-meridian',
        employeeId: 'emp-f16-1',
        deviceId: 'dev-f16-a',
        zoneId: 'zone-md-sub',
        zoneSensitivity: 3,
        deviceTrusted: true,
        postureStatus: 'PASS',
        outsideAllowedHours: false,
        nowMs,
      },
    );
    expect(mismatchedRisk.riskScore).toBe(100);
    expect(mismatchedRisk.reasonCodes).toContain('risk_dependency_error');
  });

  it('Additional Policy Validation: organization-wide baseline restrictions cannot be weakened by zone-specific policies', async () => {
    const nowMs = Date.UTC(2026, 11, 1, 18, 0, 0);
    const frankOwner = await issueCfJwt(
      'frank.hale@northstar.example',
      'cf-sub-frank-005',
      nowMs,
    );
    const aliceSecAdmin = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      nowMs,
    );

    await typedEnv.DB.prepare(
      `UPDATE policies SET status = 'inactive' WHERE org_id = 'org-northstar'`,
    ).run();

    // Org-wide baseline requires SECURITY_OFFICER role & maxRiskScore 40
    const baselineRes = await callApi('POST', '/api/policies', frankOwner, {
      orgId: 'org-northstar',
      nowMs,
      body: {
        name: 'Org-Wide Mandatory Security Baseline',
        zoneId: null,
        requiredRoleId: 'role-ns-sec',
        requiredPermission: 'zone:unlock',
        maxRiskScore: 40,
        priority: 80,
      },
    });
    expect(baselineRes.status).toBe(201);
    const baselineId = ((await baselineRes.json()) as { policy: PolicyRecord })
      .policy.id;

    // Zone-specific permissive policy tries to weaken requirements (`role-ns-it`, `maxRiskScore: 100`, priority 10)
    const zonePermissiveRes = await callApi('POST', '/api/policies', frankOwner, {
      orgId: 'org-northstar',
      nowMs,
      body: {
        name: 'Cryo Permissive Zone Override Attempt',
        zoneId: 'zone-ns-cryo',
        requiredRoleId: 'role-ns-it',
        requiredPermission: 'zone:unlock',
        maxRiskScore: 100,
        priority: 10,
      },
    });
    expect(zonePermissiveRes.status).toBe(201);

    await recordPostureState(deviceId, 'cf-dev-batchc-001', 'PASS', nowMs);

    const res = await callApi('POST', '/api/access/evaluate', aliceSecAdmin, {
      orgId: 'org-northstar',
      nowMs,
      signedDevice: { deviceId, privateKey: deviceKeyPair.privateKey },
      body: { zoneId: 'zone-ns-cryo', action: 'zone:unlock' },
    });
    expect(res.status).toBe(403);
    const enf = (await res.json()) as AccessEnforcementResponse;
    expect(enf.decision).toBe('DENY');

    // Verify internal diagnostic confirms org-wide baseline forced DENY
    const diagRes = await callApi(
      'GET',
      `/api/decisions/${enf.decisionId}`,
      aliceSecAdmin,
      { orgId: 'org-northstar', nowMs },
    );
    const diag = (
      (await diagRes.json()) as { decision: PolicyDecisionResponse }
    ).decision;
    expect(diag.policyId).toBe(baselineId);
    expect(diag.reasonCodes).toContain('missing_required_role');

    // Direct PDP call without any zone weakening still passes cleanly when both pass
    const directBaselineTest = await evaluateZeroTrustPolicy(makeTestEnv(), {
      orgId: 'org-northstar',
      actorAdminId: 'adm-alice',
      employeeId: 'emp-101',
      deviceId,
      zoneId: 'zone-ns-cryo',
      requestedAction: 'zone:unlock',
      nowMs,
    });
    expect(directBaselineTest.decision).toBe('DENY');
  });
});
