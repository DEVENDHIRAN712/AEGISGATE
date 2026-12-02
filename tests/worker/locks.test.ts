import { beforeAll, beforeEach, describe, expect, it } from 'vitest';
import {
  env,
  runDurableObjectAlarm,
  runInDurableObject,
} from 'cloudflare:test';
import migration0001 from '../../migrations/0001_identity_auth.sql?raw';
import migration0002 from '../../migrations/0002_external_identity_mappings.sql?raw';
import migration0003 from '../../migrations/0003_rbac_zones.sql?raw';
import migration0004 from '../../migrations/0004_devices_enrollment.sql?raw';
import migration0005 from '../../migrations/0005_device_posture.sql?raw';
import migration0006 from '../../migrations/0006_zero_trust_policies.sql?raw';
import migration0007 from '../../migrations/0007_decision_actor_audit.sql?raw';
import migration0008 from '../../migrations/0008_adaptive_risk.sql?raw';
import migration0009 from '../../migrations/0009_security_batch_a.sql?raw';
import migration0010 from '../../migrations/0010_smart_locks_simulation.sql?raw';
import migration0011 from '../../migrations/0011_lock_request_idempotency.sql?raw';
import migration0012 from '../../migrations/0012_lock_request_fencing.sql?raw';
import migration0013 from '../../migrations/0013_batch_e1_admin_audit.sql?raw';
import migration0014 from '../../migrations/0014_batch_e1_registry_sync.sql?raw';
import migration0015 from '../../migrations/0015_batch_e2_telemetry_revocation.sql?raw';
import migration0016 from '../../migrations/0016_batch_e2_revocation_barrier.sql?raw';
import migration0017 from '../../migrations/0017_batch_e3_audit_immutability.sql?raw';
import migration0018 from '../../migrations/0018_batch_e2_3_telemetry_lease.sql?raw';
import seedSql from '../../seeds/local_seed.sql?raw';
import type { AuthErrorResponse } from '../../shared/types/auth';
import type {
  DeviceRecord,
  EcP256PublicJwk,
  EnrollmentChallengeResponse,
} from '../../shared/types/devices';
import type {
  LockAccessExecutionResponse,
  LockAccessHistoryRecord,
  LockAdminActionRecord,
  LockLiveStatus,
  SmartLockRecord,
  SmartLockWithStatus,
  WsTelemetryTicketResponse,
} from '../../shared/types/locks';
import type { PolicyRecord } from '../../shared/types/policy';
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
import { getLockCoordinatorKey } from '../../worker/locks/service';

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

async function applySqlExec(db: D1Database, rawSql: string): Promise<void> {
  const cleaned = stripSqlComments(rawSql)
    .replace(/\r?\n/g, ' ')
    .trim();
  if (cleaned.length > 0) {
    await db.exec(cleaned);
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

describe('Phase 8: Intelligent Smart Lock Simulation', () => {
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
      extraHeaders?: Record<string, string>;
      nowMs?: number;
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

    const bodyStr =
      options.body !== undefined ? JSON.stringify(options.body) : undefined;
    if (bodyStr !== undefined) headers.set('Content-Type', 'application/json');

    if (options.signedDevice) {
      nonceCounter += 1;
      const nonce =
        options.signedDevice.nonce ??
        `lock-nonce-${String(nonceCounter).padStart(10, '0')}`;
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
        environment: 'production',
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
      headers.set('X-Device-Signature-Version', 'v2');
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

  async function seedPosture(
    targetDeviceId: string,
    cfDeviceId: string,
    healthy: boolean,
    nowMs = Date.now(),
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
    getIdentityByTokenSub.set('cf-sub-emp-dana-101', {
      email: 'dana.reeves@northstar.example',
      device_id: cfDeviceId,
      is_warp: true,
      devicePosture: {
        r1: { type: 'warp', success: true, timestamp: nowIso },
        r2: { type: 'disk_encryption', success: healthy, timestamp: nowIso },
        r3: { type: 'firewall', success: true, timestamp: nowIso },
        r4: { type: 'os_version', success: true, timestamp: nowIso },
      },
    });
    const res = await callApi('POST', '/api/posture/evaluate', aliceToken, {
      orgId: 'org-northstar',
      nowMs,
      body: { deviceId: targetDeviceId, deviceAccessJwt: danaJwt },
    });
    expect(res.status).toBe(200);
  }

  async function ensureActiveUnlockPolicy(
    nowMs = Date.now(),
    overrides: Partial<{
      requiredRoleId: string;
      maxRiskScore: number;
    }> = {},
  ): Promise<string> {
    const frankOwner = await issueCfJwt(
      'frank.hale@northstar.example',
      'cf-sub-frank-005',
      nowMs,
    );
    await typedEnv.DB.prepare(
      `UPDATE policies SET status = 'inactive' WHERE org_id = 'org-northstar'`,
    ).run();
    const res = await callApi('POST', '/api/policies', frankOwner, {
      orgId: 'org-northstar',
      nowMs,
      body: {
        name: `Lock Policy ${crypto.randomUUID()}`,
        zoneId: 'zone-ns-cryo',
        requiredRoleId: overrides.requiredRoleId ?? 'role-ns-it',
        requiredPermission: 'zone:unlock',
        requireZoneAccessGrant: true,
        maxRiskScore: overrides.maxRiskScore ?? 59,
        priority: 30,
      },
    });
    expect(res.status).toBe(201);
    return ((await res.json()) as { policy: PolicyRecord }).policy.id;
  }

  async function enrollFreshDevice(
    cfDeviceId: string,
    nowMs = Date.now(),
  ): Promise<{ id: string; keyPair: CryptoKeyPair }> {
    const alice = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      nowMs,
    );
    const kp = (await crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['sign', 'verify'],
    )) as CryptoKeyPair;
    const pubJwk = (await crypto.subtle.exportKey(
      'jwk',
      kp.publicKey,
    )) as EcP256PublicJwk;
    const fp = await computePublicKeyFingerprint(pubJwk);
    const ch = (await (
      await callApi('POST', '/api/devices/enroll/initiate', alice, {
        orgId: 'org-northstar',
        nowMs,
        body: {
          employeeId: 'emp-101',
          deviceName: `Lock Endpoint ${cfDeviceId}`,
          platform: 'macos',
        },
      })
    ).json()) as EnrollmentChallengeResponse;
    const sig = await signEcPayload(
      kp.privateKey,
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
        nowMs,
        body: {
          challengeId: ch.challengeId,
          publicKeyJwk: pubJwk,
          signature: sig,
          cfDeviceId,
        },
      })
    ).json()) as { device: DeviceRecord };
    return { id: comp.device.id, keyPair: kp };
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
    await applySqlScript(typedEnv.DB, migration0010);
    await applySqlScript(typedEnv.DB, migration0011);
    await applySqlScript(typedEnv.DB, migration0012);
    await applySqlScript(typedEnv.DB, migration0013);
    await applySqlScript(typedEnv.DB, migration0014);
    await applySqlScript(typedEnv.DB, migration0015);
    await applySqlScript(typedEnv.DB, migration0016);
    await applySqlExec(typedEnv.DB, migration0017);
    await applySqlScript(typedEnv.DB, migration0018);
    await applySqlScript(typedEnv.DB, seedSql);
    signingKey = await generateRsaSigningPair('phase8-lock-key-1');

    const enrolled = await enrollFreshDevice('cf-dev-phase8-001');
    deviceId = enrolled.id;
    deviceKeyPair = enrolled.keyPair;
  });

  beforeEach(async () => {
    clearJwksCache();
    getIdentityByTokenSub.clear();
    await typedEnv.DB.prepare(
      `UPDATE zones SET status = 'normal' WHERE org_id = 'org-northstar'`,
    ).run();
  });

  it('registers, updates, inspects, and runs authorized unlock + idempotency + automatic DO Alarm relock', async () => {
    const nowMs = Date.now();
    const aliceToken = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      nowMs,
    );

    // 1. Register virtual door in zone-ns-cryo with 1s relock TTL
    const regRes = await callApi('POST', '/api/locks', aliceToken, {
      orgId: 'org-northstar',
      nowMs,
      body: {
        zoneId: 'zone-ns-cryo',
        name: 'Cryo Airlock Alpha',
        description: 'Primary containment vestibule lock',
        relockTtlSec: 1,
      },
    });
    expect(regRes.status).toBe(201);
    const { door, liveStatus } = (await regRes.json()) as {
      door: SmartLockRecord;
      liveStatus: LockLiveStatus;
    };
    expect(door.zoneId).toBe('zone-ns-cryo');
    expect(liveStatus.lockState).toBe('LOCKED');

    // 2. Authorized Zero Trust unlock (PEP -> PDP ALLOW -> LockCoordinatorDO UNLOCKED)
    await ensureActiveUnlockPolicy(nowMs);
    await seedPosture(deviceId, 'cf-dev-phase8-001', true, nowMs);

    const requestId = `req-auth-unlock-${crypto.randomUUID()}`;
    const unlockRes = await callApi(
      'POST',
      `/api/locks/${door.id}/access`,
      aliceToken,
      {
        orgId: 'org-northstar',
        nowMs,
        signedDevice: { deviceId, privateKey: deviceKeyPair.privateKey },
        body: { requestId, action: 'zone:unlock' },
      },
    );
    expect(unlockRes.status).toBe(200);
    const unlockBody = (await unlockRes.json()) as LockAccessExecutionResponse;
    expect(unlockBody.decision).toBe('ALLOW');
    expect(unlockBody.lockTransition).toBe('LOCKED_TO_UNLOCKED');
    expect(unlockBody.doorState).toBe('UNLOCKED');
    expect(unlockBody.relockAt).toBeGreaterThan(nowMs);

    // Idempotent same-requestId replay does not re-unlock
    const replayRes = await callApi(
      'POST',
      `/api/locks/${door.id}/access`,
      aliceToken,
      {
        orgId: 'org-northstar',
        nowMs: nowMs + 100,
        signedDevice: { deviceId, privateKey: deviceKeyPair.privateKey },
        body: { requestId, action: 'zone:unlock' },
      },
    );
    expect(replayRes.status).toBe(200);
    const replayBody = (await replayRes.json()) as LockAccessExecutionResponse;
    expect(replayBody.lockTransition).toBe('NONE_DUPLICATE_IDEMPOTENT');

    // 3. Wait past 1s TTL so automatic relock occurs via DO Alarm
    await new Promise((resolve) => setTimeout(resolve, 1150));
    const doStub = typedEnv.LOCK_COORDINATOR.get(
      typedEnv.LOCK_COORDINATOR.idFromName(
        getLockCoordinatorKey('org-northstar', 'zone-ns-cryo'),
      ),
    );
    // In Miniflare, real-time DO alarms may already fire automatically once >=1s passes;
    // runDurableObjectAlarm executes it immediately if still pending.
    await runDurableObjectAlarm(doStub);

    const eventsBeforeGet = await doStub.getRecentEvents(
      'org-northstar',
      'zone-ns-cryo',
      10,
      Date.now(),
    );
    expect(
      eventsBeforeGet.events.some(
        (ev) =>
          ev.door_id === door.id &&
          ev.event_type === 'AUTO_RELOCK' &&
          ev.reason_code === 'auto_relock_alarm',
      ),
    ).toBe(true);

    const postAlarmStatusRes = await callApi(
      'GET',
      `/api/locks/${door.id}/status`,
      aliceToken,
      { orgId: 'org-northstar', nowMs: Date.now() },
    );
    expect(postAlarmStatusRes.status).toBe(200);
    const postAlarmStatus = (
      (await postAlarmStatusRes.json()) as { status: LockLiveStatus }
    ).status;
    expect(postAlarmStatus.lockState).toBe('LOCKED');
    expect(postAlarmStatus.relockAt).toBeNull();

    // 4. Update offlineMode=true -> OFFLINE blocks unlock even when PDP ALLOWs; then deactivate
    const offlinePatch = await callApi(
      'PATCH',
      `/api/locks/${door.id}`,
      aliceToken,
      {
        orgId: 'org-northstar',
        nowMs: Date.now(),
        body: { offlineMode: true },
      },
    );
    expect(offlinePatch.status).toBe(200);
    expect(
      ((await offlinePatch.json()) as SmartLockWithStatus).liveStatus.lockState,
    ).toBe('OFFLINE');

    const offlineAccess = await callApi(
      'POST',
      `/api/locks/${door.id}/access`,
      aliceToken,
      {
        orgId: 'org-northstar',
        nowMs: Date.now(),
        signedDevice: { deviceId, privateKey: deviceKeyPair.privateKey },
        body: { requestId: `req-offline-${crypto.randomUUID()}` },
      },
    );
    expect(offlineAccess.status).toBe(503);
    expect(
      ((await offlineAccess.json()) as LockAccessExecutionResponse)
        .lockTransition,
    ).toBe('NONE_OFFLINE');

    const deactRes = await callApi(
      'POST',
      `/api/locks/${door.id}/deactivate`,
      aliceToken,
      { orgId: 'org-northstar', nowMs: Date.now() },
    );
    expect(deactRes.status).toBe(200);
    expect(
      ((await deactRes.json()) as SmartLockWithStatus).door.status,
    ).toBe('inactive');
  });

  it('denies unauthorized, compromised-device, forged-allow, and high-risk requests while leaving door LOCKED and logging history', async () => {
    const nowMs = Date.now();
    const aliceToken = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      nowMs,
    );

    const doorRes = await callApi('POST', '/api/locks', aliceToken, {
      orgId: 'org-northstar',
      nowMs,
      body: {
        zoneId: 'zone-ns-cryo',
        name: `Deny Verification Door ${crypto.randomUUID()}`,
        relockTtlSec: 15,
      },
    });
    const door = ((await doorRes.json()) as { door: SmartLockRecord }).door;

    // 1. Unauthorized policy denial (role-ns-sec required, emp-101 has role-ns-it), even if client supplies fake allow=true
    await ensureActiveUnlockPolicy(nowMs, { requiredRoleId: 'role-ns-sec' });
    await seedPosture(deviceId, 'cf-dev-phase8-001', true, nowMs);

    const roleDenyRes = await callApi(
      'POST',
      `/api/locks/${door.id}/access`,
      aliceToken,
      {
        orgId: 'org-northstar',
        nowMs,
        signedDevice: { deviceId, privateKey: deviceKeyPair.privateKey },
        body: {
          requestId: 'req-role-deny-01',
          allow: true,
          decision: 'ALLOW',
        },
      },
    );
    expect(roleDenyRes.status).toBe(403);
    const roleDenyBody =
      (await roleDenyRes.json()) as LockAccessExecutionResponse;
    expect(roleDenyBody.decision).toBe('DENY');
    expect(roleDenyBody.lockTransition).toBe('NONE_DENIED');
    expect(roleDenyBody.doorState).toBe('LOCKED');

    // 2. High-risk denial (failed posture -> 35 pts exceeds maxRiskScore: 10 -> DENY)
    await ensureActiveUnlockPolicy(nowMs, {
      requiredRoleId: 'role-ns-it',
      maxRiskScore: 10,
    });
    await seedPosture(deviceId, 'cf-dev-phase8-001', false, nowMs + 1000);

    const riskDenyRes = await callApi(
      'POST',
      `/api/locks/${door.id}/access`,
      aliceToken,
      {
        orgId: 'org-northstar',
        nowMs: nowMs + 2000,
        signedDevice: { deviceId, privateKey: deviceKeyPair.privateKey },
        body: { requestId: 'req-risk-deny-02' },
      },
    );
    expect(riskDenyRes.status).toBe(403);
    const riskDenyBody =
      (await riskDenyRes.json()) as LockAccessExecutionResponse;
    expect(riskDenyBody.decision).toBe('DENY');
    expect(riskDenyBody.lockTransition).toBe('NONE_DENIED');
    expect(riskDenyBody.doorState).toBe('LOCKED');

    // 3. Compromised / revoked device denial
    const compDev = await enrollFreshDevice(
      `cf-rev-${crypto.randomUUID()}`,
      nowMs + 3000,
    );
    await seedPosture(compDev.id, 'cf-rev-unused', true, nowMs + 3000);
    await callApi('POST', `/api/devices/${compDev.id}/revoke`, aliceToken, {
      orgId: 'org-northstar',
      nowMs: nowMs + 3000,
      body: { reason: 'Compromised hardware' },
    });

    const compromisedRes = await callApi(
      'POST',
      `/api/locks/${door.id}/access`,
      aliceToken,
      {
        orgId: 'org-northstar',
        nowMs: nowMs + 4000,
        signedDevice: { deviceId: compDev.id, privateKey: compDev.keyPair.privateKey },
        body: { requestId: 'req-revoked-deny-03' },
      },
    );
    expect(compromisedRes.status).toBe(403);
    expect(
      ((await compromisedRes.json()) as LockAccessExecutionResponse)
        .lockTransition,
    ).toBe('NONE_DENIED');

    // Verify D1 lock_access_history distinguishes denied requests clearly
    const histRes = await callApi(
      'GET',
      `/api/locks/${door.id}/history`,
      aliceToken,
      { orgId: 'org-northstar', nowMs: nowMs + 5000 },
    );
    expect(histRes.status).toBe(200);
    const { history } = (await histRes.json()) as {
      history: LockAccessHistoryRecord[];
    };
    expect(history.length).toBeGreaterThanOrEqual(3);
    expect(history.every((h) => h.accessDecision === 'DENY')).toBe(true);
    expect(history.every((h) => h.lockTransition === 'NONE_DENIED')).toBe(true);
    expect(history.every((h) => h.resultingState === 'LOCKED')).toBe(true);
  });

  it('serializes concurrent unlock requests and prevents duplicate unlock transitions', async () => {
    const nowMs = Date.now() + 30 * 60 * 1000;
    const aliceToken = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      nowMs,
    );

    const doorRes = await callApi('POST', '/api/locks', aliceToken, {
      orgId: 'org-northstar',
      nowMs,
      body: {
        zoneId: 'zone-ns-cryo',
        name: `Concurrent Serialization Door ${crypto.randomUUID()}`,
        relockTtlSec: 30,
      },
    });
    const door = ((await doorRes.json()) as { door: SmartLockRecord }).door;

    await ensureActiveUnlockPolicy(nowMs, { maxRiskScore: 100 });
    await seedPosture(deviceId, 'cf-dev-phase8-001', true, nowMs);

    const attempts = Array.from({ length: 4 }, (_, i) =>
      callApi('POST', `/api/locks/${door.id}/access`, aliceToken, {
        orgId: 'org-northstar',
        nowMs: nowMs + i,
        signedDevice: {
          deviceId,
          privateKey: deviceKeyPair.privateKey,
          timestampMs: nowMs + i,
        },
        body: { requestId: `req-conc-${crypto.randomUUID()}` },
      }),
    );

    const responses = await Promise.all(attempts);
    const bodies = await Promise.all(
      responses.map((r) => r.json() as Promise<LockAccessExecutionResponse>),
    );

    const unlockedCount = bodies.filter(
      (b) => b.lockTransition === 'LOCKED_TO_UNLOCKED',
    ).length;
    const alreadyUnlockedCount = bodies.filter(
      (b) => b.lockTransition === 'NONE_ALREADY_UNLOCKED',
    ).length;

    expect(unlockedCount).toBe(1);
    expect(alreadyUnlockedCount).toBe(3);

    // Manual admin relock cleanly restores LOCKED state
    const manualLockRes = await callApi(
      'POST',
      `/api/locks/${door.id}/lock`,
      aliceToken,
      { orgId: 'org-northstar', nowMs: nowMs + 100 },
    );
    expect(manualLockRes.status).toBe(200);
    expect(
      ((await manualLockRes.json()) as { status: LockLiveStatus }).status
        .lockState,
    ).toBe('LOCKED');
  });

  it('enforces authorized emergency zone lockdown, blocks unlocks during lockdown, requires authorized release, and isolates tenants/DOs', async () => {
    const nowMs = Date.now() + 60 * 60 * 1000;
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
    const elenaMeridian = await issueCfJwt(
      'elena.rostova@meridian.example',
      'cf-sub-elena-004',
      nowMs,
    );

    await ensureActiveUnlockPolicy(nowMs, { maxRiskScore: 100 });
    await seedPosture(deviceId, 'cf-dev-phase8-001', true, nowMs);

    const d1 = (
      (await (
        await callApi('POST', '/api/locks', aliceSecAdmin, {
          orgId: 'org-northstar',
          nowMs,
          body: {
            zoneId: 'zone-ns-cryo',
            name: `Lockdown Door A ${crypto.randomUUID()}`,
          },
        })
      ).json()) as { door: SmartLockRecord }
    ).door;
    const d2 = (
      (await (
        await callApi('POST', '/api/locks', aliceSecAdmin, {
          orgId: 'org-northstar',
          nowMs,
          body: {
            zoneId: 'zone-ns-cryo',
            name: `Lockdown Door B ${crypto.randomUUID()}`,
          },
        })
      ).json()) as { door: SmartLockRecord }
    ).door;

    // 1. Unauthorized lockdown attempts blocked (read_only, operator)
    const unauthLockdown = await callApi(
      'POST',
      '/api/zones/zone-ns-cryo/lockdown',
      graceReadOnly,
      {
        orgId: 'org-northstar',
        nowMs,
        body: { reason: 'Unauthorized attempt' },
      },
    );
    expect(unauthLockdown.status).toBe(403);

    // Cross-tenant lockdown attempt blocked
    const crossTenantLockdown = await callApi(
      'POST',
      '/api/zones/zone-ns-cryo/lockdown',
      elenaMeridian,
      {
        orgId: 'org-meridian',
        nowMs,
        body: { reason: 'Cross tenant lockdown' },
      },
    );
    expect(crossTenantLockdown.status).toBe(403);

    // Cross-tenant door access -> 404
    const crossTenantDoorGet = await callApi(
      'GET',
      `/api/locks/${d1.id}`,
      elenaMeridian,
      { orgId: 'org-meridian', nowMs },
    );
    expect(crossTenantDoorGet.status).toBe(404);

    // Direct LockCoordinatorDO org/zone mismatch fails closed
    const cryoDoStub = typedEnv.LOCK_COORDINATOR.get(
      typedEnv.LOCK_COORDINATOR.idFromName(
        getLockCoordinatorKey('org-northstar', 'zone-ns-cryo'),
      ),
    );
    const badOrgDo = await cryoDoStub.getDoorStatus(
      'org-meridian',
      'zone-ns-cryo',
      d1.id,
      nowMs,
    );
    expect(badOrgDo.ok).toBe(false);
    expect(badOrgDo.error).toBe('do_tenant_mismatch');

    const badZoneDo = await cryoDoStub.getDoorStatus(
      'org-northstar',
      'zone-ns-lobby',
      d1.id,
      nowMs,
    );
    expect(badZoneDo.ok).toBe(false);
    expect(badZoneDo.error).toBe('do_zone_mismatch');

    // 2. Authorized emergency lockdown locks ALL doors in zone-ns-cryo
    const lockdownRes = await callApi(
      'POST',
      '/api/zones/zone-ns-cryo/lockdown',
      aliceSecAdmin,
      {
        orgId: 'org-northstar',
        nowMs,
        body: { reason: 'Containment perimeter breach drill' },
      },
    );
    expect(lockdownRes.status).toBe(200);
    const lockdownBody = (await lockdownRes.json()) as {
      doors: LockLiveStatus[];
    };
    const d1Locked = lockdownBody.doors.find((x) => x.doorId === d1.id);
    const d2Locked = lockdownBody.doors.find((x) => x.doorId === d2.id);
    expect(d1Locked?.lockState).toBe('LOCKDOWN');
    expect(d2Locked?.lockState).toBe('LOCKDOWN');

    // 3. Employee unlock rejected during lockdown
    const lockedOutAccess = await callApi(
      'POST',
      `/api/locks/${d1.id}/access`,
      aliceSecAdmin,
      {
        orgId: 'org-northstar',
        nowMs: nowMs + 1000,
        signedDevice: { deviceId, privateKey: deviceKeyPair.privateKey },
        body: { requestId: `req-during-lockdown-${crypto.randomUUID()}` },
      },
    );
    expect(lockedOutAccess.status).toBe(403);
    const lockedOutBody =
      (await lockedOutAccess.json()) as LockAccessExecutionResponse;
    expect(lockedOutBody.doorState).toBe('LOCKDOWN');
    expect(lockedOutBody.lockTransition).toBe('NONE_LOCKDOWN');

    // 4. Unauthorized lockdown release blocked; authorized release restores LOCKED
    const unauthRelease = await callApi(
      'POST',
      '/api/zones/zone-ns-cryo/lockdown/release',
      graceReadOnly,
      {
        orgId: 'org-northstar',
        nowMs: nowMs + 2000,
        body: { reason: 'Unauthorized release' },
      },
    );
    expect(unauthRelease.status).toBe(403);

    const releaseRes = await callApi(
      'POST',
      '/api/zones/zone-ns-cryo/lockdown/release',
      aliceSecAdmin,
      {
        orgId: 'org-northstar',
        nowMs: nowMs + 3000,
        body: { reason: 'All clear verified by security admin' },
      },
    );
    expect(releaseRes.status).toBe(200);
    const releasedDoors = (
      (await releaseRes.json()) as { doors: LockLiveStatus[] }
    ).doors;
    expect(releasedDoors.find((x) => x.doorId === d1.id)?.lockState).toBe(
      'LOCKED',
    );

    // Admin actions audit trail recorded both lockdown activation and release
    const actionsRes = await callApi(
      'GET',
      '/api/locks/admin-actions?zoneId=zone-ns-cryo',
      aliceSecAdmin,
      { orgId: 'org-northstar', nowMs: nowMs + 3500 },
    );
    expect(actionsRes.status).toBe(200);
    const { actions } = (await actionsRes.json()) as {
      actions: LockAdminActionRecord[];
    };
    const actionTypes = actions.map((a) => a.actionType);
    expect(actionTypes).toContain('ZONE_LOCKDOWN_ACTIVATED');
    expect(actionTypes).toContain('ZONE_LOCKDOWN_RELEASED');
  });

  it('enforces WebSocket ticket expiration, read-only telemetry enforcement, lockdown closure, and DO restart persistence', async () => {
    const nowMs = Date.now() + 90 * 60 * 1000;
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

    await ensureActiveUnlockPolicy(nowMs, { maxRiskScore: 100 });
    await seedPosture(deviceId, 'cf-dev-phase8-001', true, nowMs);

    const doorRes = await callApi('POST', '/api/locks', aliceSecAdmin, {
      orgId: 'org-northstar',
      nowMs,
      body: {
        zoneId: 'zone-ns-cryo',
        name: `Telemetry Persistence Door ${crypto.randomUUID()}`,
        relockTtlSec: 20,
      },
    });
    const door = ((await doorRes.json()) as { door: SmartLockRecord }).door;

    // 1. Read-only user cannot obtain telemetry WS ticket
    const unauthTicketRes = await callApi(
      'POST',
      '/api/ws/ticket',
      graceReadOnly,
      {
        orgId: 'org-northstar',
        nowMs,
        body: { zoneId: 'zone-ns-cryo' },
      },
    );
    expect(unauthTicketRes.status).toBe(403);

    // 2. Expired ticket rejected at /ws/locks upgrade
    const expiredTicketRes = await callApi(
      'POST',
      '/api/ws/ticket',
      aliceSecAdmin,
      {
        orgId: 'org-northstar',
        nowMs,
        body: { zoneId: 'zone-ns-cryo' },
      },
    );
    expect(expiredTicketRes.status).toBe(201);
    const expiredTicket = (
      (await expiredTicketRes.json()) as WsTelemetryTicketResponse
    ).ticket;

    const expiredUpgrade = await callApi(
      'GET',
      `/ws/locks?ticket=${encodeURIComponent(expiredTicket)}&orgId=org-northstar`,
      aliceSecAdmin,
      {
        orgId: 'org-northstar',
        nowMs: nowMs + 60_000, // > 30s TTL
        extraHeaders: { Upgrade: 'websocket' },
      },
    );
    expect(expiredUpgrade.status).toBe(401);
    expect(((await expiredUpgrade.json()) as AuthErrorResponse).code).toBe(
      'ws_ticket_expired',
    );

    // 3. Valid ticket upgrades to 101 WebSocket, receives snapshot + live unlock event, rejects write commands
    const ticketRes = await callApi('POST', '/api/ws/ticket', aliceSecAdmin, {
      orgId: 'org-northstar',
      nowMs,
      body: { zoneId: 'zone-ns-cryo' },
    });
    const wsTicket = ((await ticketRes.json()) as WsTelemetryTicketResponse)
      .ticket;

    const upgradeRes = await callApi(
      'GET',
      `/ws/locks?ticket=${encodeURIComponent(wsTicket)}&orgId=org-northstar`,
      aliceSecAdmin,
      {
        orgId: 'org-northstar',
        nowMs,
        extraHeaders: { Upgrade: 'websocket' },
      },
    );
    expect(upgradeRes.status).toBe(101);
    const clientWs = upgradeRes.webSocket!;
    expect(clientWs).toBeDefined();

    const receivedFrames: Record<string, unknown>[] = [];
    let closedEvent: { code: number; reason: string } | null = null;
    clientWs.accept();
    clientWs.addEventListener('message', (evt) => {
      receivedFrames.push(JSON.parse(String(evt.data)) as Record<string, unknown>);
    });
    clientWs.addEventListener('close', (evt) => {
      closedEvent = { code: evt.code, reason: evt.reason };
    });

    // Ticket replay rejected (single-use)
    const ticketReplay = await callApi(
      'GET',
      `/ws/locks?ticket=${encodeURIComponent(wsTicket)}&orgId=org-northstar`,
      aliceSecAdmin,
      {
        orgId: 'org-northstar',
        nowMs,
        extraHeaders: { Upgrade: 'websocket' },
      },
    );
    expect(ticketReplay.status).toBe(401);

    // Trigger authorized unlock -> pushes telemetry update over live WebSocket
    const unlockRes = await callApi(
      'POST',
      `/api/locks/${door.id}/access`,
      aliceSecAdmin,
      {
        orgId: 'org-northstar',
        nowMs: nowMs + 1000,
        signedDevice: { deviceId, privateKey: deviceKeyPair.privateKey },
        body: { requestId: `req-ws-push-${crypto.randomUUID()}` },
      },
    );
    expect(unlockRes.status).toBe(200);

    await new Promise((resolve) => setTimeout(resolve, 60));
    expect(
      receivedFrames.some((f) => f.type === 'telemetry_snapshot' && f.readOnly === true),
    ).toBe(true);
    expect(
      receivedFrames.some(
        (f) => f.type === 'lock_state_changed' && f.event === 'DOOR_UNLOCKED',
      ),
    ).toBe(true);

    // Attempting a state-changing command over WebSocket fails closed (read-only enforcement)
    clientWs.send(JSON.stringify({ type: 'lock', doorId: door.id }));
    await new Promise((resolve) => setTimeout(resolve, 60));
    expect(
      receivedFrames.some(
        (f) => f.type === 'error' && f.code === 'read_only_telemetry',
      ),
    ).toBe(true);
    expect(closedEvent).not.toBeNull();

    // Door must remain UNLOCKED (WebSocket command never mutated lock state)
    const statusAfterWsAttempt = await callApi(
      'GET',
      `/api/locks/${door.id}/status`,
      aliceSecAdmin,
      { orgId: 'org-northstar', nowMs: nowMs + 1500 },
    );
    expect(
      ((await statusAfterWsAttempt.json()) as { status: LockLiveStatus }).status
        .lockState,
    ).toBe('UNLOCKED');

    // Open a second socket to verify emergency lockdown actively closes live telemetry sockets
    const ticket2 = (
      (await (
        await callApi('POST', '/api/ws/ticket', aliceSecAdmin, {
          orgId: 'org-northstar',
          nowMs: nowMs + 2000,
          body: { zoneId: 'zone-ns-cryo' },
        })
      ).json()) as WsTelemetryTicketResponse
    ).ticket;
    const upgrade2 = await callApi(
      'GET',
      `/ws/locks?ticket=${encodeURIComponent(ticket2)}&orgId=org-northstar`,
      aliceSecAdmin,
      {
        orgId: 'org-northstar',
        nowMs: nowMs + 2000,
        extraHeaders: { Upgrade: 'websocket' },
      },
    );
    const ws2 = upgrade2.webSocket!;
    ws2.accept();
    let ws2Closed: { code: number; reason: string } | null = null;
    ws2.addEventListener('close', (evt) => {
      ws2Closed = { code: evt.code, reason: evt.reason };
    });

    await callApi('POST', '/api/zones/zone-ns-cryo/lockdown', aliceSecAdmin, {
      orgId: 'org-northstar',
      nowMs: nowMs + 2500,
      body: { reason: 'WS lockdown close check' },
    });
    await new Promise((resolve) => setTimeout(resolve, 60));
    expect(ws2Closed).not.toBeNull();

    // 4. Durable Object restart & SQLite state persistence verification
    const cryoDoId = typedEnv.LOCK_COORDINATOR.idFromName(
      getLockCoordinatorKey('org-northstar', 'zone-ns-cryo'),
    );
    const cryoStub = typedEnv.LOCK_COORDINATOR.get(cryoDoId);

    // Abort the active DO instance to force a cold restart from persistent SQLite storage
    await expect(
      runInDurableObject(cryoStub, async (_instance, state) => {
        state.abort('simulated DO restart');
      }),
    ).rejects.toThrow();

    // Subsequent status inspection recovers exact persisted LOCKDOWN state across DO restart
    const postRestartStub = typedEnv.LOCK_COORDINATOR.get(cryoDoId);
    const persistedAfterRestart = await postRestartStub.getDoorStatus(
      'org-northstar',
      'zone-ns-cryo',
      door.id,
      nowMs + 3000,
    );
    expect(persistedAfterRestart.ok).toBe(true);
    expect(persistedAfterRestart.door?.lockState).toBe('LOCKDOWN');

    const ringRes = await postRestartStub.getRecentEvents(
      'org-northstar',
      'zone-ns-cryo',
      20,
      nowMs + 3000,
    );
    expect(ringRes.ok).toBe(true);
    expect(ringRes.events.length).toBeGreaterThan(0);
  });
});
