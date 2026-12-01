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
import type {
  DeviceRecord,
  EcP256PublicJwk,
  EnrollmentChallengeResponse,
} from '../../shared/types/devices';
import type {
  RiskAssessmentRecord,
  RiskSummaryResponse,
} from '../../shared/types/risk';
import { clearJwksCache } from '../../worker/auth/cfAccess';
import { encodeBytesToBase64Url } from '../../worker/auth/jwt';
import {
  buildEnrollmentChallengePayload,
  computePublicKeyFingerprint,
} from '../../worker/devices/crypto';
import type { Env } from '../../worker/env';
import { handleWorkerFetch } from '../../worker/index';
import { evaluateZeroTrustPolicy } from '../../worker/policy/pdp';
import {
  assessAccessRisk,
  classifyRiskScore,
  RISK_ALGORITHM_VERSION,
} from '../../worker/risk/engine';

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

describe('Phase 7: Adaptive Risk Intelligence Engine', () => {
  let signingKey: Awaited<ReturnType<typeof generateRsaSigningPair>>;
  let deviceId: string;
  let getIdentityBody: Record<string, unknown>;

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
      SIMULATED_POSTURE_ENABLED: 'false',
      ...overrides,
    };
  }

  async function adminToken(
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
        exp: now + 900,
      },
      signingKey.privateKey,
      signingKey.kid,
    );
  }

  async function callApi(
    method: string,
    path: string,
    token: string,
    options: { orgId?: string; body?: unknown; nowMs?: number } = {},
  ): Promise<Response> {
    const headers = new Headers({ 'Cf-Access-Jwt-Assertion': token });
    if (options.orgId) headers.set('X-Org-Id', options.orgId);
    const bodyStr =
      options.body !== undefined ? JSON.stringify(options.body) : undefined;
    if (bodyStr !== undefined) headers.set('Content-Type', 'application/json');
    return handleWorkerFetch(
      new Request(`https://aegisgate.example${path}`, {
        method,
        headers,
        body: bodyStr,
      }),
      makeTestEnv(),
      { fetcher: mockFetcher, nowMs: options.nowMs },
    );
  }

  async function setPosture(
    passAll: boolean,
    nowMs: number,
  ): Promise<void> {
    const token = await adminToken(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      nowMs,
    );
    const deviceJwt = await adminToken(
      'dana.reeves@northstar.example',
      'cf-sub-emp-dana-101',
      nowMs,
    );
    const nowIso = new Date(nowMs).toISOString();
    getIdentityBody = {
      email: 'dana.reeves@northstar.example',
      device_id: 'cf-risk-dev-001',
      is_warp: true,
      devicePosture: {
        r1: { type: 'warp', success: true, timestamp: nowIso },
        r2: { type: 'disk_encryption', success: passAll, timestamp: nowIso },
        r3: { type: 'firewall', success: true, timestamp: nowIso },
        r4: { type: 'os_version', success: true, timestamp: nowIso },
      },
    };
    const res = await callApi('POST', '/api/posture/evaluate', token, {
      orgId: 'org-northstar',
      nowMs,
      body: { deviceId, deviceAccessJwt: deviceJwt },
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
    signingKey = await generateRsaSigningPair('risk-key-1');

    const alice = await adminToken();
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

    const ch = (await (
      await callApi('POST', '/api/devices/enroll/initiate', alice, {
        orgId: 'org-northstar',
        body: { employeeId: 'emp-101', deviceName: 'Risk Test Device' },
      })
    ).json()) as EnrollmentChallengeResponse;
    const sig = await signEcPayload(
      ecPair.privateKey,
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
          cfDeviceId: 'cf-risk-dev-001',
        },
      })
    ).json()) as { device: DeviceRecord };
    deviceId = comp.device.id;

    // Create default policy for zone-ns-cryo with maxRiskScore: 59
    await callApi('POST', '/api/policies', alice, {
      orgId: 'org-northstar',
      body: {
        name: 'Cryo Risk Policy',
        zoneId: 'zone-ns-cryo',
        requiredRoleId: 'role-ns-it',
        requiredPermission: 'zone:unlock',
        maxRiskScore: 59,
        priority: 50,
      },
    });
  });

  beforeEach(() => {
    clearJwksCache();
  });

  it('classifies risk boundaries accurately', () => {
    expect(classifyRiskScore(0)).toBe('LOW');
    expect(classifyRiskScore(29)).toBe('LOW');
    expect(classifyRiskScore(30)).toBe('MEDIUM');
    expect(classifyRiskScore(59)).toBe('MEDIUM');
    expect(classifyRiskScore(60)).toBe('HIGH');
    expect(classifyRiskScore(79)).toBe('HIGH');
    expect(classifyRiskScore(80)).toBe('CRITICAL');
    expect(classifyRiskScore(100)).toBe('CRITICAL');
  });

  it('scores normal access activity as LOW (0) and allows access via PDP', async () => {
    // Daytime UTC 12:00
    const noonMs = Date.UTC(2026, 11, 1, 12, 0, 0);
    await setPosture(true, noonMs);

    const decision = await evaluateZeroTrustPolicy(makeTestEnv(), {
      orgId: 'org-northstar',
      actorAdminId: 'adm-alice',
      employeeId: 'emp-101',
      deviceId,
      zoneId: 'zone-ns-cryo',
      requestedAction: 'zone:unlock',
      nowMs: noonMs,
    });

    expect(decision.decision).toBe('ALLOW');
    expect(decision.riskScore).toBe(0);
    expect(decision.riskAssessmentId).toBeTruthy();
    expect(decision.reasonCodes).toEqual(['policy_allow']);
  });

  it('detects repeated failures, excessive frequency, posture downgrade, caps at 100, and expires windows', async () => {
    const baseMs = Date.UTC(2026, 11, 1, 14, 0, 0);
    const riskStub = typedEnv.RISK_WINDOW.get(
      typedEnv.RISK_WINDOW.idFromName('risk:org-northstar:emp-101'),
    );

    // Record 4 denied events + 3 additional requests (7 total -> 3 above threshold 4 = 15 pts; 4 failures = 40 -> capped 35)
    for (let i = 1; i <= 4; i++) {
      await riskStub.recordRiskEvent({
        eventId: `evt-fail-${i}`,
        orgId: 'org-northstar',
        employeeId: 'emp-101',
        deviceId,
        zoneId: `zone-ns-z${i}`, // 4 distinct zones -> +15 suspicious_device_activity
        outcome: 'deny',
        nowMs: baseMs + i * 1000,
      });
    }
    // Duplicate eventId must NOT inflate counts
    const dup = await riskStub.recordRiskEvent({
      eventId: 'evt-fail-1',
      orgId: 'org-northstar',
      employeeId: 'emp-101',
      deviceId,
      zoneId: 'zone-ns-z1',
      outcome: 'deny',
      nowMs: baseMs + 5000,
    });
    expect(dup.deduplicated).toBe(true);

    for (let i = 1; i <= 3; i++) {
      await riskStub.recordRiskEvent({
        eventId: `evt-ok-${i}`,
        orgId: 'org-northstar',
        employeeId: 'emp-101',
        deviceId,
        zoneId: 'zone-ns-cryo',
        outcome: 'allow',
        nowMs: baseMs + 6000 + i * 1000,
      });
    }

    // Downgrade posture from PASS -> FAIL (+25 base + 10 downgrade = 35)
    await setPosture(true, baseMs);
    await setPosture(false, baseMs + 10_000);

    // Also untrusted + outside hours (+20 timing + 25 device) -> raw > 100 -> capped at 100
    const capped = await assessAccessRisk(makeTestEnv(), {
      orgId: 'org-northstar',
      employeeId: 'emp-101',
      deviceId,
      zoneId: 'zone-ns-cryo',
      zoneSensitivity: 5,
      deviceTrusted: false,
      postureStatus: 'FAIL',
      outsideAllowedHours: true,
      nowMs: baseMs + 15_000,
    });
    expect(capped.riskScore).toBe(100);
    expect(capped.classification).toBe('CRITICAL');
    expect(capped.algorithmVersion).toBe(RISK_ALGORITHM_VERSION);
    expect(capped.reasonCodes).toContain('repeated_access_failures');
    expect(capped.reasonCodes).toContain('excessive_request_frequency');
    expect(capped.reasonCodes).toContain('posture_downgrade');
    expect(capped.reasonCodes).toContain('unusual_access_timing');
    expect(capped.reasonCodes).toContain('suspicious_device_activity');

    // Enforce risk threshold in PDP (even if posture were temporarily ignored, HIGH/CRITICAL risk denies)
    await setPosture(true, baseMs + 20_000);
    const highRiskDecision = await evaluateZeroTrustPolicy(makeTestEnv(), {
      orgId: 'org-northstar',
      actorAdminId: 'adm-alice',
      employeeId: 'emp-101',
      deviceId,
      zoneId: 'zone-ns-cryo',
      requestedAction: 'zone:unlock',
      nowMs: baseMs + 25_000,
    });
    // 35 (failures) + 20 (frequency: 8 requests -> 4*5=20) + 15 (zones) = 70 (HIGH > 59)
    expect(highRiskDecision.decision).toBe('DENY');
    expect(highRiskDecision.riskScore).toBeGreaterThanOrEqual(60);
    expect(highRiskDecision.reasonCodes).toContain('risk_threshold_exceeded');

    // After 20 minutes (> 15 min window), rolling counters expire back to 0
    const afterExpiryMs = baseMs + 20 * 60 * 1000;
    await setPosture(true, afterExpiryMs);
    const postExpiry = await assessAccessRisk(makeTestEnv(), {
      orgId: 'org-northstar',
      employeeId: 'emp-101',
      deviceId,
      zoneId: 'zone-ns-cryo',
      zoneSensitivity: 5,
      deviceTrusted: true,
      postureStatus: 'PASS',
      outsideAllowedHours: false,
      nowMs: afterExpiryMs,
    });
    expect(postExpiry.riskScore).toBe(0);
    expect(postExpiry.classification).toBe('LOW');
  });

  it('never lets LOW risk override mandatory security denials and fails safely on RiskWindowDO error', async () => {
    const futureCleanMs = Date.UTC(2026, 11, 2, 12, 0, 0);
    await setPosture(true, futureCleanMs);
    const frankOwner = await adminToken(
      'frank.hale@northstar.example',
      'cf-sub-frank-005',
      futureCleanMs,
    );
    const lockPolRes = await callApi('POST', '/api/policies', frankOwner, {
      orgId: 'org-northstar',
      nowMs: futureCleanMs,
      body: {
        name: 'Cryo Lockdown Risk Policy',
        zoneId: 'zone-ns-cryo',
        requiredPermission: 'zone:lockdown',
        maxRiskScore: 59,
        priority: 50,
      },
    });
    expect(lockPolRes.status).toBe(201);

    // 1. Mandatory denial (missing zone:lockdown permission) still DENYs despite LOW risk (0)
    const mandatoryDeny = await evaluateZeroTrustPolicy(makeTestEnv(), {
      orgId: 'org-northstar',
      actorAdminId: 'adm-alice',
      employeeId: 'emp-101',
      deviceId,
      zoneId: 'zone-ns-cryo',
      requestedAction: 'zone:lockdown',
      nowMs: futureCleanMs,
    });
    expect(mandatoryDeny.riskScore).toBe(0);
    expect(mandatoryDeny.decision).toBe('DENY');
    expect(mandatoryDeny.reasonCodes).toContain(
      'missing_operational_permission',
    );

    // 2. Risk dependency failure -> fails closed with CRITICAL (100) and DENY
    const brokenDoEnv = makeTestEnv({
      RISK_WINDOW: {
        idFromName: () => {
          throw new Error('DO unavailable');
        },
      } as unknown as Env['RISK_WINDOW'],
    });
    const depFail = await evaluateZeroTrustPolicy(brokenDoEnv, {
      orgId: 'org-northstar',
      actorAdminId: 'adm-alice',
      employeeId: 'emp-101',
      deviceId,
      zoneId: 'zone-ns-cryo',
      requestedAction: 'zone:unlock',
      nowMs: futureCleanMs,
    });
    expect(depFail.decision).toBe('DENY');
    expect(depFail.riskScore).toBe(100);
    expect(depFail.reasonCodes).toContain('risk_threshold_exceeded');
  });

  it('enforces risk:read permissions and strict tenant isolation on Risk APIs', async () => {
    const alice = await adminToken();
    const elenaMeridian = await adminToken(
      'elena.rostova@meridian.example',
      'cf-sub-elena-004',
    );

    // Northstar admin can list assessments & summary
    const listRes = await callApi('GET', '/api/risk/assessments', alice, {
      orgId: 'org-northstar',
    });
    expect(listRes.status).toBe(200);
    const listBody = (await listRes.json()) as {
      assessments: RiskAssessmentRecord[];
    };
    expect(listBody.assessments.length).toBeGreaterThan(0);
    expect(
      listBody.assessments.every((a) => a.orgId === 'org-northstar'),
    ).toBe(true);

    const summaryRes = await callApi('GET', '/api/risk/summary', alice, {
      orgId: 'org-northstar',
    });
    expect(summaryRes.status).toBe(200);
    const summary = (await summaryRes.json()) as RiskSummaryResponse;
    expect(summary.totalAssessments).toBeGreaterThan(0);

    // Cross-tenant isolation: Meridian admin cannot read Northstar assessment ID
    const targetId = listBody.assessments[0].id;
    const crossGet = await callApi(
      'GET',
      `/api/risk/assessments/${targetId}`,
      elenaMeridian,
    );
    expect(crossGet.status).toBe(404);
  });
});
