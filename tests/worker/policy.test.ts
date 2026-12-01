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

describe('Phase 6: Zero Trust Policy Decision Engine (PDP / PEP)', () => {
  let signingKey: Awaited<ReturnType<typeof generateRsaSigningPair>>;
  let deviceKeyPair: CryptoKeyPair;
  let enrolledDeviceId: string;
  let getIdentityBody: Record<string, unknown>;
  let nonceCounter = 0;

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
    options: {
      orgId?: string;
      body?: unknown;
      nowMs?: number;
      signedDevice?: {
        deviceId: string;
        privateKey: CryptoKey;
      };
    } = {},
  ): Promise<Response> {
    const nowMs = options.nowMs ?? Date.now();
    const bodyStr =
      options.body !== undefined ? JSON.stringify(options.body) : undefined;
    const headers = new Headers({
      'Cf-Access-Jwt-Assertion': token,
    });
    if (options.orgId) headers.set('X-Org-Id', options.orgId);
    if (bodyStr !== undefined) headers.set('Content-Type', 'application/json');

    if (options.signedDevice) {
      nonceCounter += 1;
      const nonce = `policy-nonce-${String(nonceCounter).padStart(10, '0')}`;
      const ts = String(nowMs);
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
        environment: 'production',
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
      makeTestEnv(),
      { fetcher: mockFetcher, nowMs },
    );
  }

  async function getDiag(
    decisionId: string,
    token: string,
    nowMs = Date.now(),
    orgId = 'org-northstar',
  ): Promise<PolicyDecisionResponse> {
    const res = await callApi('GET', `/api/decisions/${decisionId}`, token, {
      orgId,
      nowMs,
    });
    expect(res.status).toBe(200);
    return ((await res.json()) as { decision: PolicyDecisionResponse })
      .decision;
  }

  async function refreshHealthyPosture(nowMs = Date.now()): Promise<void> {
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
      device_id: 'cf-policy-dev-001',
      is_warp: true,
      devicePosture: {
        r1: { type: 'warp', success: true, timestamp: nowIso },
        r2: { type: 'disk_encryption', success: true, timestamp: nowIso },
        r3: { type: 'firewall', success: true, timestamp: nowIso },
        r4: { type: 'os_version', success: true, timestamp: nowIso },
      },
    };
    const res = await callApi('POST', '/api/posture/evaluate', token, {
      orgId: 'org-northstar',
      nowMs,
      body: { deviceId: enrolledDeviceId, deviceAccessJwt: deviceJwt },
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
    signingKey = await generateRsaSigningPair('policy-key-1');

    // Enroll device for active emp-101 (org-northstar, role-ns-it -> zone:enter, zone:unlock, access to zone-ns-cryo)
    const alice = await adminToken();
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

    const initRes = await callApi('POST', '/api/devices/enroll/initiate', alice, {
      orgId: 'org-northstar',
      body: {
        employeeId: 'emp-101',
        deviceName: 'Policy Test Endpoint',
        platform: 'macos',
      },
    });
    const ch = (await initRes.json()) as EnrollmentChallengeResponse;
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
    const compRes = await callApi('POST', '/api/devices/enroll/complete', alice, {
      orgId: 'org-northstar',
      body: {
        challengeId: ch.challengeId,
        publicKeyJwk: pubJwk,
        signature: sig,
        cfDeviceId: 'cf-policy-dev-001',
      },
    });
    const { device } = (await compRes.json()) as { device: DeviceRecord };
    enrolledDeviceId = device.id;
  });

  beforeEach(() => {
    clearJwksCache();
  });

  it('allows valid employee access with deterministic explanation and without unlocking simulated doors', async () => {
    const nowMs = Date.now();
    const alice = await adminToken(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      nowMs,
    );

    const createPolRes = await callApi('POST', '/api/policies', alice, {
      orgId: 'org-northstar',
      nowMs,
      body: {
        name: 'Cryo Standard Zero Trust',
        zoneId: 'zone-ns-cryo',
        requiredRoleId: 'role-ns-it',
        requiredPermission: 'zone:unlock',
        requireZoneAccessGrant: true,
        priority: 50,
      },
    });
    expect(createPolRes.status).toBe(201);
    const { policy } = (await createPolRes.json()) as { policy: PolicyRecord };
    expect(policy.version).toBe(1);

    await refreshHealthyPosture(nowMs);

    const evalRes = await callApi('POST', '/api/access/evaluate', alice, {
      orgId: 'org-northstar',
      nowMs,
      signedDevice: {
        deviceId: enrolledDeviceId,
        privateKey: deviceKeyPair.privateKey,
      },
      body: {
        zoneId: 'zone-ns-cryo',
        action: 'zone:unlock',
      },
    });
    expect(evalRes.status).toBe(200);
    const enforcement = (await evalRes.json()) as AccessEnforcementResponse;
    expect(enforcement.decision).toBe('ALLOW');
    expect(enforcement.enforcementAction).toBe('NONE_PHASE_6');
    const decision = await getDiag(enforcement.decisionId, alice, nowMs);
    expect(decision.policyId).toBe(policy.id);
    expect(decision.policyVersion).toBe(1);
    expect(decision.reasonCodes).toEqual(['policy_allow']);
    expect(decision.evaluatedConditions.every((c) => c.passed)).toBe(true);
    expect(decision.enforcementAction).toBe('NONE_PHASE_6');
  });

  it('denies missing operational permissions, missing zone grants, and time-restricted access', async () => {
    // Monday 2026-11-30T10:00:00Z (day=1, hour=10)
    const insideWindowMs = Date.UTC(2026, 10, 30, 10, 0, 0);
    // Monday 2026-11-30T22:00:00Z (day=1, hour=22)
    const outsideWindowMs = Date.UTC(2026, 10, 30, 22, 0, 0);
    const aliceInside = await adminToken(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      insideWindowMs,
    );
    const aliceOutside = await adminToken(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      outsideWindowMs,
    );

    await refreshHealthyPosture(insideWindowMs);

    // 1. Missing operational permission (emp-101 has zone:enter/zone:unlock, NOT zone:lockdown)
    const missingPermRes = await callApi(
      'POST',
      '/api/access/evaluate',
      aliceInside,
      {
        orgId: 'org-northstar',
        nowMs: insideWindowMs,
        signedDevice: {
          deviceId: enrolledDeviceId,
          privateKey: deviceKeyPair.privateKey,
        },
        body: {
          zoneId: 'zone-ns-cryo',
          action: 'zone:lockdown',
        },
      },
    );
    expect(missingPermRes.status).toBe(403);
    const missingPermEnf =
      (await missingPermRes.json()) as AccessEnforcementResponse;
    expect(missingPermEnf.decision).toBe('DENY');
    const missingPermBody = await getDiag(
      missingPermEnf.decisionId,
      aliceInside,
      insideWindowMs,
    );
    expect(missingPermBody.reasonCodes).toContain(
      'missing_operational_permission',
    );

    // 2. Missing zone access grant + outside time window (emp-101 has no grant on zone-ns-lobby)
    await callApi('POST', '/api/policies', aliceInside, {
      orgId: 'org-northstar',
      nowMs: insideWindowMs,
      body: {
        name: 'Lobby Hours Policy',
        zoneId: 'zone-ns-lobby',
        requiredPermission: 'zone:enter',
        requireZoneAccessGrant: true,
        priority: 40,
        allowedHours: {
          daysUtc: [1, 2, 3, 4, 5],
          startHourUtc: 8,
          endHourUtc: 18,
        },
      },
    });

    await refreshHealthyPosture(outsideWindowMs);

    const missingZoneGrantRes = await callApi(
      'POST',
      '/api/access/evaluate',
      aliceOutside,
      {
        orgId: 'org-northstar',
        nowMs: outsideWindowMs,
        signedDevice: {
          deviceId: enrolledDeviceId,
          privateKey: deviceKeyPair.privateKey,
        },
        body: {
          zoneId: 'zone-ns-lobby',
          action: 'zone:enter',
        },
      },
    );
    expect(missingZoneGrantRes.status).toBe(403);
    const timeAndGrantEnf =
      (await missingZoneGrantRes.json()) as AccessEnforcementResponse;
    expect(timeAndGrantEnf.decision).toBe('DENY');
    const timeAndGrantBody = await getDiag(
      timeAndGrantEnf.decisionId,
      aliceOutside,
      outsideWindowMs,
    );
    expect(timeAndGrantBody.reasonCodes).toContain('missing_zone_access');
    expect(timeAndGrantBody.reasonCodes).toContain('outside_allowed_hours');
  });

  it('denies failed, unknown, and stale device posture', async () => {
    const baseMs = Date.now();
    const alice = await adminToken(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      baseMs,
    );

    // 1. Unknown posture (freshly enrolled device with no posture evaluation)
    const keys2 = (await crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['sign', 'verify'],
    )) as CryptoKeyPair;
    const pubJwk2 = (await crypto.subtle.exportKey(
      'jwk',
      keys2.publicKey,
    )) as EcP256PublicJwk;
    const fp2 = await computePublicKeyFingerprint(pubJwk2);
    const ch2 = (await (
      await callApi('POST', '/api/devices/enroll/initiate', alice, {
        orgId: 'org-northstar',
        nowMs: baseMs,
        body: { employeeId: 'emp-101', deviceName: 'No Posture Device' },
      })
    ).json()) as EnrollmentChallengeResponse;
    const sig2 = await signEcPayload(
      keys2.privateKey,
      buildEnrollmentChallengePayload({
        challengeId: ch2.challengeId,
        orgId: ch2.orgId,
        employeeId: ch2.employeeId,
        challengeNonce: ch2.challengeNonce,
        keyFingerprint: fp2,
      }),
    );
    const dev2 = (
      (await (
        await callApi('POST', '/api/devices/enroll/complete', alice, {
          orgId: 'org-northstar',
          nowMs: baseMs,
          body: {
            challengeId: ch2.challengeId,
            publicKeyJwk: pubJwk2,
            signature: sig2,
            cfDeviceId: 'cf-policy-dev-002',
          },
        })
      ).json()) as { device: DeviceRecord }
    ).device;

    const unknownRes = await callApi('POST', '/api/access/evaluate', alice, {
      orgId: 'org-northstar',
      nowMs: baseMs,
      signedDevice: { deviceId: dev2.id, privateKey: keys2.privateKey },
      body: { zoneId: 'zone-ns-cryo', action: 'zone:unlock' },
    });
    expect(unknownRes.status).toBe(403);
    const unknownEnf = (await unknownRes.json()) as AccessEnforcementResponse;
    const unknownDiag = await getDiag(unknownEnf.decisionId, alice, baseMs);
    expect(unknownDiag.reasonCodes).toContain('posture_unknown');

    // 2. Failed posture (firewall = false)
    const danaDeviceJwt = await adminToken(
      'dana.reeves@northstar.example',
      'cf-sub-emp-dana-101',
      baseMs,
    );
    const nowIso = new Date(baseMs).toISOString();
    getIdentityBody = {
      email: 'dana.reeves@northstar.example',
      device_id: 'cf-policy-dev-002',
      is_warp: true,
      devicePosture: {
        r1: { type: 'warp', success: true, timestamp: nowIso },
        r2: { type: 'disk_encryption', success: true, timestamp: nowIso },
        r3: { type: 'firewall', success: false, timestamp: nowIso },
        r4: { type: 'os_version', success: true, timestamp: nowIso },
      },
    };
    await callApi('POST', '/api/posture/evaluate', alice, {
      orgId: 'org-northstar',
      nowMs: baseMs,
      body: { deviceId: dev2.id, deviceAccessJwt: danaDeviceJwt },
    });

    const failRes = await callApi('POST', '/api/access/evaluate', alice, {
      orgId: 'org-northstar',
      nowMs: baseMs,
      signedDevice: { deviceId: dev2.id, privateKey: keys2.privateKey },
      body: { zoneId: 'zone-ns-cryo', action: 'zone:unlock' },
    });
    expect(failRes.status).toBe(403);
    const failEnf = (await failRes.json()) as AccessEnforcementResponse;
    const failDiag = await getDiag(failEnf.decisionId, alice, baseMs);
    expect(failDiag.reasonCodes).toContain('posture_failed_firewall');

    // 3. Stale posture (healthy evaluation expires after >300s)
    getIdentityBody = {
      email: 'dana.reeves@northstar.example',
      device_id: 'cf-policy-dev-002',
      is_warp: true,
      devicePosture: {
        r1: { type: 'warp', success: true, timestamp: nowIso },
        r2: { type: 'disk_encryption', success: true, timestamp: nowIso },
        r3: { type: 'firewall', success: true, timestamp: nowIso },
        r4: { type: 'os_version', success: true, timestamp: nowIso },
      },
    };
    await callApi('POST', '/api/posture/evaluate', alice, {
      orgId: 'org-northstar',
      nowMs: baseMs,
      body: { deviceId: dev2.id, deviceAccessJwt: danaDeviceJwt },
    });

    const staleToken = await adminToken(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      baseMs + 400_000,
    );
    const staleRes = await callApi('POST', '/api/access/evaluate', staleToken, {
      orgId: 'org-northstar',
      nowMs: baseMs + 400_000,
      signedDevice: { deviceId: dev2.id, privateKey: keys2.privateKey },
      body: { zoneId: 'zone-ns-cryo', action: 'zone:unlock' },
    });
    expect(staleRes.status).toBe(403);
    const staleEnf = (await staleRes.json()) as AccessEnforcementResponse;
    const staleDiag = await getDiag(
      staleEnf.decisionId,
      staleToken,
      baseMs + 400_000,
    );
    expect(staleDiag.reasonCodes).toContain('posture_stale');
  });

  it('enforces policy priority, versioning, expiration, deactivation, and blocks unauthorized modification', async () => {
    const nowMs = Date.now();
    const nowSec = Math.floor(nowMs / 1000);
    const aliceSecAdmin = await adminToken(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      nowMs,
    );
    const frankOwner = await adminToken(
      'frank.hale@northstar.example',
      'cf-sub-frank-005',
      nowMs,
    );
    const elenaOp = await adminToken(
      'elena.rostova@meridian.example',
      'cf-sub-elena-004',
      nowMs,
    );

    // 1. Unauthorized policy modification (security_operator cannot create/modify policies)
    const opPolCreate = await callApi('POST', '/api/policies', elenaOp, {
      nowMs,
      body: { name: 'Operator Policy', zoneId: 'zone-md-sub' },
    });
    expect(opPolCreate.status).toBe(403);
    expect(((await opPolCreate.json()) as AuthErrorResponse).code).toBe(
      'insufficient_permissions',
    );

    // 2. Privilege escalation blocked: security_admin cannot create priority < 20 policy
    const secAdminEsc = await callApi('POST', '/api/policies', aliceSecAdmin, {
      orgId: 'org-northstar',
      nowMs,
      body: {
        name: 'Override Low Prio',
        zoneId: 'zone-ns-cryo',
        priority: 5,
      },
    });
    expect(secAdminEsc.status).toBe(403);
    expect(((await secAdminEsc.json()) as AuthErrorResponse).code).toBe(
      'privilege_escalation_denied',
    );

    // 3. Priority ordering: owner creates priority 10 policy -> takes precedence over priority 50 policy
    const highPrioRes = await callApi('POST', '/api/policies', frankOwner, {
      orgId: 'org-northstar',
      nowMs,
      body: {
        name: 'Cryo High Priority Gate',
        zoneId: 'zone-ns-cryo',
        requiredRoleId: 'role-ns-sec', // emp-101 lacks SECURITY_OFFICER -> DENY
        requiredPermission: 'zone:unlock',
        priority: 10,
      },
    });
    expect(highPrioRes.status).toBe(201);
    const highPrioPol = ((await highPrioRes.json()) as { policy: PolicyRecord })
      .policy;

    await refreshHealthyPosture(nowMs);
    const prioDenyRes = await callApi('POST', '/api/access/evaluate', aliceSecAdmin, {
      orgId: 'org-northstar',
      nowMs,
      signedDevice: {
        deviceId: enrolledDeviceId,
        privateKey: deviceKeyPair.privateKey,
      },
      body: { zoneId: 'zone-ns-cryo', action: 'zone:unlock' },
    });
    expect(prioDenyRes.status).toBe(403);
    const prioEnf = (await prioDenyRes.json()) as AccessEnforcementResponse;
    const prioBody = await getDiag(prioEnf.decisionId, frankOwner, nowMs);
    expect(prioBody.policyId).toBe(highPrioPol.id);
    expect(prioBody.reasonCodes).toContain('missing_required_role');

    // 4. Versioning via PATCH: creates v2 (with role-ns-it) and deactivates v1
    const patchRes = await callApi(
      'PATCH',
      `/api/policies/${highPrioPol.id}`,
      frankOwner,
      {
        orgId: 'org-northstar',
        nowMs,
        body: { requiredRoleId: 'role-ns-it' },
      },
    );
    expect(patchRes.status).toBe(200);
    const v2Pol = ((await patchRes.json()) as { policy: PolicyRecord }).policy;
    expect(v2Pol.version).toBe(2);

    const v1Check = await callApi(
      'GET',
      `/api/policies/${highPrioPol.id}`,
      frankOwner,
      { orgId: 'org-northstar', nowMs },
    );
    expect(((await v1Check.json()) as { policy: PolicyRecord }).policy.status).toBe(
      'inactive',
    );

    const v2CleanMs = nowMs + 25 * 60 * 1000;
    const aliceV2Clean = await adminToken(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      v2CleanMs,
    );
    await refreshHealthyPosture(v2CleanMs);

    const v2AllowRes = await callApi('POST', '/api/access/evaluate', aliceV2Clean, {
      orgId: 'org-northstar',
      nowMs: v2CleanMs,
      signedDevice: {
        deviceId: enrolledDeviceId,
        privateKey: deviceKeyPair.privateKey,
      },
      body: { zoneId: 'zone-ns-cryo', action: 'zone:unlock' },
    });
    expect(v2AllowRes.status).toBe(200);
    const v2Enf = (await v2AllowRes.json()) as AccessEnforcementResponse;
    const v2Body = await getDiag(v2Enf.decisionId, aliceV2Clean, v2CleanMs);
    expect(v2Body.policyId).toBe(v2Pol.id);
    expect(v2Body.policyVersion).toBe(2);

    // 5. Expired policy in org-meridian fails closed with policy_expired
    const expiredPolRes = await callApi('POST', '/api/policies', aliceSecAdmin, {
      orgId: 'org-northstar',
      nowMs,
      body: {
        name: 'Expired Cryo Window',
        zoneId: 'zone-ns-cryo',
        requiredPermission: 'zone:unlock',
        priority: 25,
        expiresAt: nowSec - 10,
      },
    });
    expect(expiredPolRes.status).toBe(201);
    const expiredPol = (
      (await expiredPolRes.json()) as { policy: PolicyRecord }
    ).policy;

    // Deactivate all other active policies for zone-ns-cryo except expiredPol
    const allPols = (
      (await (
        await callApi('GET', '/api/policies?zoneId=zone-ns-cryo', frankOwner, {
          orgId: 'org-northstar',
          nowMs,
        })
      ).json()) as { policies: PolicyRecord[] }
    ).policies;
    for (const p of allPols) {
      if (p.id !== expiredPol.id && p.status === 'active') {
        await callApi('POST', `/api/policies/${p.id}/deactivate`, frankOwner, {
          orgId: 'org-northstar',
          nowMs,
        });
      }
    }

    const expiredDenyRes = await callApi(
      'POST',
      '/api/access/evaluate',
      aliceSecAdmin,
      {
        orgId: 'org-northstar',
        nowMs,
        signedDevice: {
          deviceId: enrolledDeviceId,
          privateKey: deviceKeyPair.privateKey,
        },
        body: { zoneId: 'zone-ns-cryo', action: 'zone:unlock' },
      },
    );
    expect(expiredDenyRes.status).toBe(403);
    const expiredEnf = (await expiredDenyRes.json()) as AccessEnforcementResponse;
    const expiredDiag = await getDiag(expiredEnf.decisionId, frankOwner, nowMs);
    expect(expiredDiag.reasonCodes).toContain('policy_expired');
  });

  it('fails closed for invalid device signature, revoked device, inactive employee, inactive org, and cross-tenant access', async () => {
    const nowMs = Date.now();
    const alice = await adminToken(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      nowMs,
    );
    const carolInactiveOrg = await adminToken(
      'carol.chen@halcyon.example',
      'cf-sub-carol-003',
      nowMs,
    );

    // 1. Cross-tenant zone policy creation fails 404
    const crossPol = await callApi('POST', '/api/policies', alice, {
      orgId: 'org-northstar',
      nowMs,
      body: { name: 'Cross Tenant', zoneId: 'zone-md-sub' },
    });
    expect(crossPol.status).toBe(404);

    // 2. Inactive organization fails closed 403
    const inactiveOrgRes = await callApi(
      'POST',
      '/api/access/evaluate',
      carolInactiveOrg,
      {
        nowMs,
        signedDevice: {
          deviceId: enrolledDeviceId,
          privateKey: deviceKeyPair.privateKey,
        },
        body: { zoneId: 'zone-ns-cryo', action: 'zone:unlock' },
      },
    );
    expect(inactiveOrgRes.status).toBe(403);
    expect(
      ((await inactiveOrgRes.json()) as PolicyDecisionResponse).decision,
    ).toBe('DENY');

    // 3. Invalid device signature fails closed 401
    const wrongKeys = (await crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['sign', 'verify'],
    )) as CryptoKeyPair;
    const badSigRes = await callApi('POST', '/api/access/evaluate', alice, {
      orgId: 'org-northstar',
      nowMs,
      signedDevice: {
        deviceId: enrolledDeviceId,
        privateKey: wrongKeys.privateKey,
      },
      body: { zoneId: 'zone-ns-cryo', action: 'zone:unlock' },
    });
    expect(badSigRes.status).toBe(401);
    expect(((await badSigRes.json()) as PolicyDecisionResponse).decision).toBe(
      'DENY',
    );

    // 4. Inactive employee fails closed 403
    await callApi('PATCH', '/api/employees/emp-101', alice, {
      orgId: 'org-northstar',
      nowMs,
      body: { status: 'suspended' },
    });
    const inactiveEmpRes = await callApi('POST', '/api/access/evaluate', alice, {
      orgId: 'org-northstar',
      nowMs,
      signedDevice: {
        deviceId: enrolledDeviceId,
        privateKey: deviceKeyPair.privateKey,
      },
      body: { zoneId: 'zone-ns-cryo', action: 'zone:unlock' },
    });
    expect(inactiveEmpRes.status).toBe(403);
    const inactiveEmpEnf =
      (await inactiveEmpRes.json()) as AccessEnforcementResponse;
    expect(inactiveEmpEnf.decision).toBe('DENY');
    const secEvts1 = (
      (await (
        await callApi('GET', '/api/security/events', alice, {
          orgId: 'org-northstar',
          nowMs,
        })
      ).json()) as { events: SecurityEventRecord[] }
    ).events;
    expect(
      secEvts1.some(
        (e) =>
          e.decisionId === inactiveEmpEnf.decisionId &&
          e.reasonCode === 'employee_inactive',
      ),
    ).toBe(true);

    // Re-activate emp-101 then revoke device -> fails closed 403 device_revoked (logged internally)
    await callApi('PATCH', '/api/employees/emp-101', alice, {
      orgId: 'org-northstar',
      nowMs,
      body: { status: 'active' },
    });
    await callApi('POST', `/api/devices/${enrolledDeviceId}/revoke`, alice, {
      orgId: 'org-northstar',
      nowMs,
      body: { reason: 'Phase 6 revocation test' },
    });

    const revokedDevRes = await callApi('POST', '/api/access/evaluate', alice, {
      orgId: 'org-northstar',
      nowMs,
      signedDevice: {
        deviceId: enrolledDeviceId,
        privateKey: deviceKeyPair.privateKey,
      },
      body: { zoneId: 'zone-ns-cryo', action: 'zone:unlock' },
    });
    expect(revokedDevRes.status).toBe(403);
    const revokedDevEnf =
      (await revokedDevRes.json()) as AccessEnforcementResponse;
    expect(revokedDevEnf.decision).toBe('DENY');
    const secEvts2 = (
      (await (
        await callApi('GET', '/api/security/events', alice, {
          orgId: 'org-northstar',
          nowMs,
        })
      ).json()) as { events: SecurityEventRecord[] }
    ).events;
    expect(
      secEvts2.some(
        (e) =>
          e.decisionId === revokedDevEnf.decisionId &&
          e.reasonCode === 'device_revoked',
      ),
    ).toBe(true);
  });

  it('enforces identity binding, rejects substitution/cross-org device use, denies missing policy, and tie-breaks equal priority deterministically', async () => {
    const nowMs = Date.now();
    const alice = await adminToken(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      nowMs,
    );
    const elenaMeridian = await adminToken(
      'elena.rostova@meridian.example',
      'cf-sub-elena-004',
      nowMs,
    );

    // Enroll a fresh trusted device for emp-101 in org-northstar
    const freshKeys = (await crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['sign', 'verify'],
    )) as CryptoKeyPair;
    const pubJwk = (await crypto.subtle.exportKey(
      'jwk',
      freshKeys.publicKey,
    )) as EcP256PublicJwk;
    const fp = await computePublicKeyFingerprint(pubJwk);
    const ch = (await (
      await callApi('POST', '/api/devices/enroll/initiate', alice, {
        orgId: 'org-northstar',
        nowMs,
        body: { employeeId: 'emp-101', deviceName: 'Audit Binding Device' },
      })
    ).json()) as EnrollmentChallengeResponse;
    const sig = await signEcPayload(
      freshKeys.privateKey,
      buildEnrollmentChallengePayload({
        challengeId: ch.challengeId,
        orgId: ch.orgId,
        employeeId: ch.employeeId,
        challengeNonce: ch.challengeNonce,
        keyFingerprint: fp,
      }),
    );
    const freshDevice = (
      (await (
        await callApi('POST', '/api/devices/enroll/complete', alice, {
          orgId: 'org-northstar',
          nowMs,
          body: {
            challengeId: ch.challengeId,
            publicKeyJwk: pubJwk,
            signature: sig,
            cfDeviceId: 'cf-policy-dev-003',
          },
        })
      ).json()) as { device: DeviceRecord }
    ).device;

    // Seed healthy posture for freshDevice
    const danaDeviceJwt = await adminToken(
      'dana.reeves@northstar.example',
      'cf-sub-emp-dana-101',
      nowMs,
    );
    const nowIso = new Date(nowMs).toISOString();
    getIdentityBody = {
      email: 'dana.reeves@northstar.example',
      device_id: 'cf-policy-dev-003',
      is_warp: true,
      devicePosture: {
        r1: { type: 'warp', success: true, timestamp: nowIso },
        r2: { type: 'disk_encryption', success: true, timestamp: nowIso },
        r3: { type: 'firewall', success: true, timestamp: nowIso },
        r4: { type: 'os_version', success: true, timestamp: nowIso },
      },
    };
    await callApi('POST', '/api/posture/evaluate', alice, {
      orgId: 'org-northstar',
      nowMs,
      body: { deviceId: freshDevice.id, deviceAccessJwt: danaDeviceJwt },
    });

    // 1. Unauthorized identity substitution: client supplies mismatched employeeId / orgId / deviceId
    const empSubRes = await callApi('POST', '/api/access/evaluate', alice, {
      orgId: 'org-northstar',
      nowMs,
      signedDevice: { deviceId: freshDevice.id, privateKey: freshKeys.privateKey },
      body: {
        zoneId: 'zone-ns-cryo',
        action: 'zone:unlock',
        employeeId: 'emp-999-spoofed',
      },
    });
    expect(empSubRes.status).toBe(403);
    const empSubEnf = (await empSubRes.json()) as AccessEnforcementResponse;
    expect(empSubEnf.decision).toBe('DENY');

    const orgSubRes = await callApi('POST', '/api/access/evaluate', alice, {
      orgId: 'org-northstar',
      nowMs,
      signedDevice: { deviceId: freshDevice.id, privateKey: freshKeys.privateKey },
      body: {
        zoneId: 'zone-ns-cryo',
        action: 'zone:unlock',
        orgId: 'org-meridian',
      },
    });
    expect(orgSubRes.status).toBe(403);
    const orgSubEnf = (await orgSubRes.json()) as AccessEnforcementResponse;
    expect(orgSubEnf.decision).toBe('DENY');

    const subSecEvents = (
      (await (
        await callApi('GET', '/api/security/events', alice, {
          orgId: 'org-northstar',
          nowMs,
        })
      ).json()) as { events: SecurityEventRecord[] }
    ).events;
    expect(
      subSecEvents.some(
        (e) =>
          e.decisionId === empSubEnf.decisionId &&
          e.reasonCode === 'employee_device_mismatch',
      ),
    ).toBe(true);
    expect(
      subSecEvents.some(
        (e) =>
          e.decisionId === orgSubEnf.decisionId &&
          e.reasonCode === 'cross_organization_denied',
      ),
    ).toBe(true);

    // 2. Direct PDP employee/device ownership mismatch check
    const pdpMismatch = await evaluateZeroTrustPolicy(makeTestEnv(), {
      orgId: 'org-northstar',
      actorAdminId: 'adm-alice',
      employeeId: 'emp-102', // does NOT own freshDevice
      deviceId: freshDevice.id,
      zoneId: 'zone-ns-cryo',
      requestedAction: 'zone:unlock',
      nowMs,
    });
    expect(pdpMismatch.decision).toBe('DENY');
    expect(pdpMismatch.reasonCodes).toContain('employee_device_mismatch');

    // 3. Cross-organization device usage (org-northstar device used in org-meridian)
    const crossOrgDevRes = await callApi(
      'POST',
      '/api/access/evaluate',
      elenaMeridian,
      {
        orgId: 'org-meridian',
        nowMs,
        signedDevice: {
          deviceId: freshDevice.id,
          privateKey: freshKeys.privateKey,
        },
        body: { zoneId: 'zone-md-sub', action: 'zone:enter' },
      },
    );
    // F9 + F10: cross-organization unknown device returns consistent external 401 without device-existence oracle
    expect(crossOrgDevRes.status).toBe(401);
    const crossOrgEnf =
      (await crossOrgDevRes.json()) as AccessEnforcementResponse;
    expect(crossOrgEnf.reasonCode).toBe('invalid_device_signature');

    // 4. Missing applicable policy -> DENY (no_active_policy)
    await typedEnv.DB.prepare(
      `UPDATE policies SET status = 'inactive' WHERE org_id = 'org-northstar'`,
    ).run();

    const noPolicyRes = await callApi('POST', '/api/access/evaluate', alice, {
      orgId: 'org-northstar',
      nowMs,
      signedDevice: { deviceId: freshDevice.id, privateKey: freshKeys.privateKey },
      body: { zoneId: 'zone-ns-cryo', action: 'zone:unlock' },
    });
    expect(noPolicyRes.status).toBe(403);
    const noPolicyEnf = (await noPolicyRes.json()) as AccessEnforcementResponse;
    expect(noPolicyEnf.decision).toBe('DENY');
    const noPolicyBody = await getDiag(noPolicyEnf.decisionId, alice, nowMs);
    expect(noPolicyBody.reasonCodes).toContain('no_active_policy');
    expect(noPolicyBody.actorAdminId).toBe('adm-alice');
    expect(noPolicyBody.subjectEmployeeId).toBe('emp-101');

    // 5. Equal-priority policy conflict: deterministic tie-breaking (created_at ASC, id ASC)
    const nowSec = Math.floor(nowMs / 1000);
    await typedEnv.DB.prepare(
      `INSERT INTO policies (
         id, org_id, name, version, zone_id, required_role_id, required_permission,
         require_zone_access_grant, required_posture_checks_json, allowed_hours_json,
         priority, status, effective_from, expires_at, created_by, updated_by, created_at, updated_at
       ) VALUES
         ('pol-tie-a', 'org-northstar', 'Tie Policy A', 1, 'zone-ns-cryo', 'role-ns-it', 'zone:unlock', 1,
          '["warp_connected","disk_encryption","firewall","os_compliance"]', NULL, 30, 'active', NULL, NULL, 'adm-alice', 'adm-alice', ?, ?),
         ('pol-tie-b', 'org-northstar', 'Tie Policy B', 1, 'zone-ns-cryo', 'role-ns-sec', 'zone:unlock', 1,
          '["warp_connected","disk_encryption","firewall","os_compliance"]', NULL, 30, 'active', NULL, NULL, 'adm-alice', 'adm-alice', ?, ?)`,
    )
      .bind(nowSec, nowSec, nowSec, nowSec)
      .run();

    const tieMs = nowMs + 50 * 60 * 1000;
    const aliceTie = await adminToken(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      tieMs,
    );
    const danaTieJwt = await adminToken(
      'dana.reeves@northstar.example',
      'cf-sub-emp-dana-101',
      tieMs,
    );
    const tieIso = new Date(tieMs).toISOString();
    getIdentityBody = {
      email: 'dana.reeves@northstar.example',
      device_id: 'cf-policy-dev-003',
      is_warp: true,
      devicePosture: {
        r1: { type: 'warp', success: true, timestamp: tieIso },
        r2: { type: 'disk_encryption', success: true, timestamp: tieIso },
        r3: { type: 'firewall', success: true, timestamp: tieIso },
        r4: { type: 'os_version', success: true, timestamp: tieIso },
      },
    };
    await callApi('POST', '/api/posture/evaluate', aliceTie, {
      orgId: 'org-northstar',
      nowMs: tieMs,
      body: { deviceId: freshDevice.id, deviceAccessJwt: danaTieJwt },
    });

    const tieRes = await callApi('POST', '/api/access/evaluate', aliceTie, {
      orgId: 'org-northstar',
      nowMs: tieMs,
      signedDevice: { deviceId: freshDevice.id, privateKey: freshKeys.privateKey },
      body: { zoneId: 'zone-ns-cryo', action: 'zone:unlock' },
    });
    // Batch A F3: explicit deny-overrides across conflicting applicable policies
    expect(tieRes.status).toBe(403);
    const tieEnf = (await tieRes.json()) as AccessEnforcementResponse;
    expect(tieEnf.decision).toBe('DENY');
    const tieBody = await getDiag(tieEnf.decisionId, aliceTie, tieMs);
    expect(tieBody.policyId).toBe('pol-tie-b');
    expect(tieBody.decision).toBe('DENY');
    expect(tieBody.reasonCodes).toContain('missing_required_role');
    expect(tieBody.actorAdminId).toBe('adm-alice');
    expect(tieBody.subjectEmployeeId).toBe('emp-101');
  });
});
