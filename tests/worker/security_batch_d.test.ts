import { beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { env, runInDurableObject } from 'cloudflare:test';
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
import type {
  DeviceRecord,
  EcP256PublicJwk,
  EnrollmentChallengeResponse,
} from '../../shared/types/devices';
import type {
  LockAccessExecutionResponse,
  LockAccessHistoryRecord,
  LockLiveStatus,
  SmartLockRecord,
} from '../../shared/types/locks';
import type { PolicyDecisionResponse } from '../../shared/types/policy';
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
import {
  computeLockRequestFingerprint,
  executeZeroTrustDoorAccess,
  getLockCoordinatorKey,
} from '../../worker/locks/service';
import type { PdpEvaluationInput } from '../../worker/policy/pdp';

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

describe('Phase 8 Security Remediation Batch D: Door Access Safety & Idempotency', () => {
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

  async function buildSignedRequest(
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
  ): Promise<Request> {
    const nowMs = options.nowMs ?? Date.now();
    const bodyStr =
      options.body !== undefined ? JSON.stringify(options.body) : undefined;
    const headers = new Headers();
    headers.set('Cf-Access-Jwt-Assertion', token);
    if (options.orgId) headers.set('X-Org-Id', options.orgId);
    if (bodyStr !== undefined) headers.set('Content-Type', 'application/json');

    if (options.signedDevice) {
      nonceCounter += 1;
      const nonce = `batchd-nonce-${String(nonceCounter).padStart(10, '0')}`;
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
      headers.set('X-Device-Signature-Version', 'v2');
    }

    return new Request(`https://aegisgate.example${path}`, {
      method,
      headers,
      body: bodyStr,
    });
  }

  async function callApi(
    method: string,
    path: string,
    token: string,
    options: {
      orgId?: string;
      body?: unknown;
      nowMs?: number;
      envOverrides?: Partial<Env>;
      signedDevice?: {
        deviceId: string;
        privateKey: CryptoKey;
      };
    } = {},
  ): Promise<Response> {
    const nowMs = options.nowMs ?? Date.now();
    const req = await buildSignedRequest(method, path, token, options);
    return handleWorkerFetch(req, makeTestEnv(options.envOverrides), {
      fetcher: mockFetcher,
      nowMs,
    });
  }

  async function seedPosture(nowMs: number, healthy = true): Promise<void> {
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
      device_id: 'cf-dev-batchd-001',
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
      body: { deviceId, deviceAccessJwt: danaJwt },
    });
    expect(res.status).toBe(200);
  }

  async function configurePolicies(
    nowMs: number,
    options: {
      allowUnlock?: boolean;
      allowEnter?: boolean;
      zoneId?: string;
    } = {},
  ): Promise<void> {
    const frankOwner = await issueCfJwt(
      'frank.hale@northstar.example',
      'cf-sub-frank-005',
      nowMs,
    );
    await typedEnv.DB.prepare(
      `UPDATE policies SET status = 'inactive' WHERE org_id = 'org-northstar'`,
    ).run();

    if (options.allowUnlock !== false) {
      const res = await callApi('POST', '/api/policies', frankOwner, {
        orgId: 'org-northstar',
        nowMs,
        body: {
          name: `Unlock Policy ${crypto.randomUUID()}`,
          zoneId: options.zoneId ?? null,
          requiredRoleId: 'role-ns-it',
          requiredPermission: 'zone:unlock',
          requireZoneAccessGrant: false,
          maxRiskScore: 100,
          priority: 20,
        },
      });
      expect(res.status).toBe(201);
    }

    if (options.allowEnter) {
      const res = await callApi('POST', '/api/policies', frankOwner, {
        orgId: 'org-northstar',
        nowMs,
        body: {
          name: `Entry Policy ${crypto.randomUUID()}`,
          zoneId: options.zoneId ?? null,
          requiredRoleId: 'role-ns-it',
          requiredPermission: 'zone:enter',
          requireZoneAccessGrant: false,
          maxRiskScore: 100,
          priority: 10,
        },
      });
      expect(res.status).toBe(201);
    }
  }

  async function registerDoor(
    token: string,
    zoneId: string,
    nowMs: number,
    overrides: Partial<{ offlineMode: boolean; relockTtlSec: number }> = {},
  ): Promise<SmartLockRecord> {
    const res = await callApi('POST', '/api/locks', token, {
      orgId: 'org-northstar',
      nowMs,
      body: {
        zoneId,
        name: `BatchD Door ${crypto.randomUUID()}`,
        relockTtlSec: overrides.relockTtlSec ?? 30,
        offlineMode: overrides.offlineMode ?? false,
      },
    });
    expect(res.status).toBe(201);
    return ((await res.json()) as { door: SmartLockRecord }).door;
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
    signingKey = await generateRsaSigningPair('batchd-key-1');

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
          deviceName: 'BatchD Test Device',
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
          cfDeviceId: 'cf-dev-batchd-001',
        },
      })
    ).json()) as { device: DeviceRecord };
    deviceId = comp.device.id;
  });

  beforeEach(async () => {
    clearJwksCache();
    getIdentityByTokenSub.clear();
    await typedEnv.DB.prepare(
      `UPDATE zones SET status = 'normal' WHERE org_id = 'org-northstar'`,
    ).run();
  });

  it('P8-10: rejects zone:enter with 400, allows zone:unlock, never calls unlockDoor on PDP DENY, and fails closed on mismatched PDP org/zone/action', async () => {
    const nowMs = Date.now();
    const aliceToken = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      nowMs,
    );
    await configurePolicies(nowMs, { allowUnlock: false, allowEnter: true });
    await seedPosture(nowMs, true);
    const door = await registerDoor(aliceToken, 'zone-ns-cryo', nowMs);

    // 1. zone:enter must be rejected with HTTP 400 even when an active zone:enter policy exists
    const enterRes = await callApi(
      'POST',
      `/api/locks/${door.id}/access`,
      aliceToken,
      {
        orgId: 'org-northstar',
        nowMs,
        signedDevice: { deviceId, privateKey: deviceKeyPair.privateKey },
        body: {
          requestId: `req-enter-reject-${crypto.randomUUID()}`,
          action: 'zone:enter',
        },
      },
    );
    expect(enterRes.status).toBe(400);

    // Confirm door remained LOCKED
    const statusAfterEnter = (
      (await (
        await callApi('GET', `/api/locks/${door.id}/status`, aliceToken, {
          orgId: 'org-northstar',
          nowMs,
        })
      ).json()) as { status: LockLiveStatus }
    ).status;
    expect(statusAfterEnter.lockState).toBe('LOCKED');

    // 2. zone:unlock works when active zone:unlock policy allows
    await configurePolicies(nowMs + 1000, { allowUnlock: true });
    const allowRes = await callApi(
      'POST',
      `/api/locks/${door.id}/access`,
      aliceToken,
      {
        orgId: 'org-northstar',
        nowMs: nowMs + 1000,
        signedDevice: { deviceId, privateKey: deviceKeyPair.privateKey },
        body: {
          requestId: `req-unlock-allow-${crypto.randomUUID()}`,
          action: 'zone:unlock',
        },
      },
    );
    expect(allowRes.status).toBe(200);
    expect(
      ((await allowRes.json()) as LockAccessExecutionResponse).lockTransition,
    ).toBe('LOCKED_TO_UNLOCKED');

    // 3. Spy on LOCK_COORDINATOR to prove PDP DENY & mismatched PDP contexts NEVER call unlockDoor
    const door2 = await registerDoor(aliceToken, 'zone-ns-cryo', nowMs + 2000);
    let unlockDoorCalls = 0;
    const spyDoNamespace = {
      idFromName: (name: string) => typedEnv.LOCK_COORDINATOR.idFromName(name),
      get: (id: DurableObjectId) => {
        const stub = typedEnv.LOCK_COORDINATOR.get(id);
        return {
          getDoorStatus: (
            orgId: string,
            zoneId: string,
            targetDoorId: string,
            ts?: number,
          ) => stub.getDoorStatus(orgId, zoneId, targetDoorId, ts),
          syncRegisteredDoor: (
            input: Parameters<typeof stub.syncRegisteredDoor>[0],
          ) => stub.syncRegisteredDoor(input),
          getCommandOutcome: (
            input: Parameters<typeof stub.getCommandOutcome>[0],
          ) => stub.getCommandOutcome(input),
          unlockDoor: (input: Parameters<typeof stub.unlockDoor>[0]) => {
            unlockDoorCalls += 1;
            return stub.unlockDoor(input);
          },
        };
      },
    } as unknown as Env['LOCK_COORDINATOR'];

    const spyEnv = makeTestEnv({ LOCK_COORDINATOR: spyDoNamespace });

    const denyReq = await buildSignedRequest(
      'POST',
      `/api/locks/${door2.id}/access`,
      aliceToken,
      {
        orgId: 'org-northstar',
        nowMs: nowMs + 2500,
        signedDevice: { deviceId, privateKey: deviceKeyPair.privateKey },
        body: {
          requestId: `req-pdp-deny-${crypto.randomUUID()}`,
          action: 'zone:unlock',
        },
      },
    );
    const denyOut = await executeZeroTrustDoorAccess({
      request: denyReq,
      env: spyEnv,
      orgId: 'org-northstar',
      actorAdminId: 'adm-alice',
      doorId: door2.id,
      nowMs: nowMs + 2500,
      evaluatePolicy: async (): Promise<PolicyDecisionResponse> => ({
        decisionId: `dec-${crypto.randomUUID()}`,
        decision: 'DENY',
        decidedAt: Math.floor((nowMs + 2500) / 1000),
        orgId: 'org-northstar',
        actorAdminId: 'adm-alice',
        subjectEmployeeId: 'emp-101',
        zoneId: 'zone-ns-cryo',
        requestedAction: 'zone:unlock',
        policyId: null,
        policyVersion: null,
        riskAssessmentId: null,
        riskScore: null,
        evaluatedConditions: [],
        reasonCodes: ['policy_deny'],
        explanation: 'Denied',
        enforcementAction: 'NONE_PHASE_6',
      }),
    });
    expect(denyOut.status).toBe(403);
    expect(denyOut.body.decision).toBe('DENY');
    expect(unlockDoorCalls).toBe(0);

    // 4. Mismatched PDP org, zone, or action returns 403 fail-closed and NEVER invokes unlockDoor
    const mismatches: Array<Partial<PolicyDecisionResponse>> = [
      { orgId: 'org-meridian' },
      { zoneId: 'zone-ns-lobby' },
      { requestedAction: 'zone:enter' },
      { subjectEmployeeId: 'emp-999' },
    ];
    for (const override of mismatches) {
      const mReq = await buildSignedRequest(
        'POST',
        `/api/locks/${door2.id}/access`,
        aliceToken,
        {
          orgId: 'org-northstar',
          nowMs: nowMs + 3000,
          signedDevice: { deviceId, privateKey: deviceKeyPair.privateKey },
          body: {
            requestId: `req-pdp-mismatch-${crypto.randomUUID()}`,
            action: 'zone:unlock',
          },
        },
      );
      const mOut = await executeZeroTrustDoorAccess({
        request: mReq,
        env: spyEnv,
        orgId: 'org-northstar',
        actorAdminId: 'adm-alice',
        doorId: door2.id,
        nowMs: nowMs + 3000,
        evaluatePolicy: async (
          _env: Env,
          input: PdpEvaluationInput,
        ): Promise<PolicyDecisionResponse> => ({
          decisionId: `dec-${crypto.randomUUID()}`,
          decision: 'ALLOW',
          decidedAt: Math.floor((nowMs + 3000) / 1000),
          orgId: override.orgId ?? input.orgId,
          actorAdminId: input.actorAdminId ?? null,
          subjectEmployeeId: override.subjectEmployeeId ?? input.employeeId,
          zoneId: override.zoneId ?? input.zoneId,
          requestedAction: override.requestedAction ?? input.requestedAction,
          policyId: 'pol-1',
          policyVersion: 1,
          riskAssessmentId: 'risk-1',
          riskScore: 0,
          evaluatedConditions: [],
          reasonCodes: ['policy_allow'],
          explanation: 'Mismatched ALLOW',
          enforcementAction: 'NONE_PHASE_6',
        }),
      });
      expect(mOut.status).toBe(403);
      expect(mOut.body.decision).toBe('DENY');
      expect(mOut.body.lockTransition).toBe('NONE_DENIED');
      expect(mOut.body.doorState).toBe('LOCKED');
    }
    expect(unlockDoorCalls).toBe(0);
  });

  it('P8-1 & P8-4: rejects cross-zone and cross-door requestId reuse with 409 and rejects concurrent cross-zone duplicates', async () => {
    const nowMs = Date.now() + 10 * 60 * 1000;
    const aliceToken = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      nowMs,
    );
    await configurePolicies(nowMs, { allowUnlock: true });
    await seedPosture(nowMs, true);

    const doorCryoA = await registerDoor(aliceToken, 'zone-ns-cryo', nowMs);
    const doorCryoB = await registerDoor(aliceToken, 'zone-ns-cryo', nowMs);
    const doorLobby = await registerDoor(aliceToken, 'zone-ns-lobby', nowMs);

    const sharedReqId = `req-shared-${crypto.randomUUID()}`;
    const first = await callApi(
      'POST',
      `/api/locks/${doorCryoA.id}/access`,
      aliceToken,
      {
        orgId: 'org-northstar',
        nowMs,
        signedDevice: { deviceId, privateKey: deviceKeyPair.privateKey },
        body: { requestId: sharedReqId, action: 'zone:unlock' },
      },
    );
    expect(first.status).toBe(200);

    // Identical replay on same door replays 200 NONE_DUPLICATE_IDEMPOTENT without bumping version
    const identicalReplay = await callApi(
      'POST',
      `/api/locks/${doorCryoA.id}/access`,
      aliceToken,
      {
        orgId: 'org-northstar',
        nowMs: nowMs + 100,
        signedDevice: { deviceId, privateKey: deviceKeyPair.privateKey },
        body: { requestId: sharedReqId, action: 'zone:unlock' },
      },
    );
    expect(identicalReplay.status).toBe(200);
    expect(
      ((await identicalReplay.json()) as LockAccessExecutionResponse)
        .lockTransition,
    ).toBe('NONE_DUPLICATE_IDEMPOTENT');

    // Cross-door (same zone) with same requestId -> 409 request_id_conflict & second door stays LOCKED
    const crossDoor = await callApi(
      'POST',
      `/api/locks/${doorCryoB.id}/access`,
      aliceToken,
      {
        orgId: 'org-northstar',
        nowMs: nowMs + 200,
        signedDevice: { deviceId, privateKey: deviceKeyPair.privateKey },
        body: { requestId: sharedReqId, action: 'zone:unlock' },
      },
    );
    expect(crossDoor.status).toBe(409);
    expect(((await crossDoor.json()) as { code: string }).code).toBe(
      'request_id_conflict',
    );
    expect(
      (
        (await (
          await callApi('GET', `/api/locks/${doorCryoB.id}/status`, aliceToken, {
            orgId: 'org-northstar',
            nowMs: nowMs + 200,
          })
        ).json()) as { status: LockLiveStatus }
      ).status.lockState,
    ).toBe('LOCKED');

    // Cross-zone with same requestId -> 409 request_id_conflict & lobby door stays LOCKED
    const crossZone = await callApi(
      'POST',
      `/api/locks/${doorLobby.id}/access`,
      aliceToken,
      {
        orgId: 'org-northstar',
        nowMs: nowMs + 300,
        signedDevice: { deviceId, privateKey: deviceKeyPair.privateKey },
        body: { requestId: sharedReqId, action: 'zone:unlock' },
      },
    );
    expect(crossZone.status).toBe(409);
    expect(((await crossZone.json()) as { code: string }).code).toBe(
      'request_id_conflict',
    );
    expect(
      (
        (await (
          await callApi('GET', `/api/locks/${doorLobby.id}/status`, aliceToken, {
            orgId: 'org-northstar',
            nowMs: nowMs + 300,
          })
        ).json()) as { status: LockLiveStatus }
      ).status.lockState,
    ).toBe('LOCKED');

    // Direct LockCoordinatorDO cross-door command replay also rejects conflict fail-closed
    const cryoStub = typedEnv.LOCK_COORDINATOR.get(
      typedEnv.LOCK_COORDINATOR.idFromName(
        getLockCoordinatorKey('org-northstar', 'zone-ns-cryo'),
      ),
    );
    const crossDoorFp = await computeLockRequestFingerprint({
      orgId: 'org-northstar',
      zoneId: 'zone-ns-cryo',
      doorId: doorCryoB.id,
      employeeId: 'emp-101',
      deviceId,
      requestedAction: 'zone:unlock',
      actorAdminId: 'adm-alice',
    });
    const directConflict = await cryoStub.unlockDoor({
      orgId: 'org-northstar',
      zoneId: 'zone-ns-cryo',
      doorId: doorCryoB.id,
      requestId: sharedReqId,
      decisionId: 'dec-direct-conflict',
      employeeId: 'emp-101',
      deviceId,
      requestFingerprint: crossDoorFp,
      nowMs: nowMs + 400,
    });
    expect(directConflict.ok).toBe(false);
    expect(directConflict.conflict).toBe(true);
    expect(directConflict.reasonCode).toBe('request_id_conflict');

    // Concurrent cross-zone race with a fresh shared requestId -> at most 1 succeeds, other gets 409
    const doorCryoC = await registerDoor(aliceToken, 'zone-ns-cryo', nowMs + 500);
    const doorLobbyB = await registerDoor(aliceToken, 'zone-ns-lobby', nowMs + 500);
    const raceReqId = `req-race-${crypto.randomUUID()}`;
    const [r1, r2] = await Promise.all([
      callApi('POST', `/api/locks/${doorCryoC.id}/access`, aliceToken, {
        orgId: 'org-northstar',
        nowMs: nowMs + 600,
        signedDevice: { deviceId, privateKey: deviceKeyPair.privateKey },
        body: { requestId: raceReqId, action: 'zone:unlock' },
      }),
      callApi('POST', `/api/locks/${doorLobbyB.id}/access`, aliceToken, {
        orgId: 'org-northstar',
        nowMs: nowMs + 601,
        signedDevice: { deviceId, privateKey: deviceKeyPair.privateKey },
        body: { requestId: raceReqId, action: 'zone:unlock' },
      }),
    ]);
    const statuses = [r1.status, r2.status].sort((a, b) => a - b);
    expect(statuses).toEqual([200, 409]);

    const historyRowCount = await typedEnv.DB.prepare(
      'SELECT COUNT(*) AS cnt FROM lock_access_history WHERE org_id = ? AND request_id = ?',
    )
      .bind('org-northstar', raceReqId)
      .first<{ cnt: number }>();
    expect(historyRowCount?.cnt).toBe(1);
  });

  it('P8-4: keeps previous DENY sticky across policy changes and never replays rejected DO commands as 200 success', async () => {
    const nowMs = Date.now() + 20 * 60 * 1000;
    const aliceToken = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      nowMs,
    );
    await seedPosture(nowMs, true);

    // 1. Previous DENY must never flip to ALLOW when policy later becomes permissive
    await configurePolicies(nowMs, { allowUnlock: false });
    const door1 = await registerDoor(aliceToken, 'zone-ns-cryo', nowMs);
    const stickyDenyId = `req-sticky-deny-${crypto.randomUUID()}`;

    const initialDeny = await callApi(
      'POST',
      `/api/locks/${door1.id}/access`,
      aliceToken,
      {
        orgId: 'org-northstar',
        nowMs,
        signedDevice: { deviceId, privateKey: deviceKeyPair.privateKey },
        body: { requestId: stickyDenyId, action: 'zone:unlock' },
      },
    );
    expect(initialDeny.status).toBe(403);
    expect(
      ((await initialDeny.json()) as LockAccessExecutionResponse).lockTransition,
    ).toBe('NONE_DENIED');

    await configurePolicies(nowMs + 1000, { allowUnlock: true });
    const replayAfterPolicyChange = await callApi(
      'POST',
      `/api/locks/${door1.id}/access`,
      aliceToken,
      {
        orgId: 'org-northstar',
        nowMs: nowMs + 1000,
        signedDevice: { deviceId, privateKey: deviceKeyPair.privateKey },
        body: { requestId: stickyDenyId, action: 'zone:unlock' },
      },
    );
    expect(replayAfterPolicyChange.status).toBe(403);
    const replayDenyBody =
      (await replayAfterPolicyChange.json()) as LockAccessExecutionResponse;
    expect(replayDenyBody.decision).toBe('DENY');
    expect(replayDenyBody.lockTransition).toBe('NONE_DENIED');
    expect(replayDenyBody.doorState).toBe('LOCKED');

    // 2. Rejected offline command (503 NONE_OFFLINE) must preserve rejection on endpoint & DO replay
    const offlineDoor = await registerDoor(aliceToken, 'zone-ns-cryo', nowMs + 2000, {
      offlineMode: true,
    });
    const offlineReqId = `req-offline-replay-${crypto.randomUUID()}`;
    const offlineRes1 = await callApi(
      'POST',
      `/api/locks/${offlineDoor.id}/access`,
      aliceToken,
      {
        orgId: 'org-northstar',
        nowMs: nowMs + 2000,
        signedDevice: { deviceId, privateKey: deviceKeyPair.privateKey },
        body: { requestId: offlineReqId, action: 'zone:unlock' },
      },
    );
    expect(offlineRes1.status).toBe(503);
    expect(
      ((await offlineRes1.json()) as LockAccessExecutionResponse).lockTransition,
    ).toBe('NONE_OFFLINE');

    const offlineRes2 = await callApi(
      'POST',
      `/api/locks/${offlineDoor.id}/access`,
      aliceToken,
      {
        orgId: 'org-northstar',
        nowMs: nowMs + 2100,
        signedDevice: { deviceId, privateKey: deviceKeyPair.privateKey },
        body: { requestId: offlineReqId, action: 'zone:unlock' },
      },
    );
    expect(offlineRes2.status).toBe(503);
    expect(
      ((await offlineRes2.json()) as LockAccessExecutionResponse).lockTransition,
    ).toBe('NONE_OFFLINE');

    const cryoStub = typedEnv.LOCK_COORDINATOR.get(
      typedEnv.LOCK_COORDINATOR.idFromName(
        getLockCoordinatorKey('org-northstar', 'zone-ns-cryo'),
      ),
    );
    const offlineFp = await computeLockRequestFingerprint({
      orgId: 'org-northstar',
      zoneId: 'zone-ns-cryo',
      doorId: offlineDoor.id,
      employeeId: 'emp-101',
      deviceId,
      requestedAction: 'zone:unlock',
      actorAdminId: 'adm-alice',
    });
    const doOfflineReplay = await cryoStub.unlockDoor({
      orgId: 'org-northstar',
      zoneId: 'zone-ns-cryo',
      doorId: offlineDoor.id,
      requestId: offlineReqId,
      decisionId: 'dec-offline-replay',
      employeeId: 'emp-101',
      deviceId,
      requestFingerprint: offlineFp,
      nowMs: nowMs + 2200,
    });
    expect(doOfflineReplay.ok).toBe(false);
    expect(doOfflineReplay.lockTransition).toBe('NONE_OFFLINE');

    // 3. Rejected inactive command (403 NONE_DOOR_INACTIVE) must replay 403 NONE_DOOR_INACTIVE
    const inactiveDoor = await registerDoor(aliceToken, 'zone-ns-cryo', nowMs + 3000);
    await callApi('POST', `/api/locks/${inactiveDoor.id}/deactivate`, aliceToken, {
      orgId: 'org-northstar',
      nowMs: nowMs + 3000,
    });
    const inactReqId = `req-inactive-replay-${crypto.randomUUID()}`;
    const inact1 = await callApi(
      'POST',
      `/api/locks/${inactiveDoor.id}/access`,
      aliceToken,
      {
        orgId: 'org-northstar',
        nowMs: nowMs + 3100,
        signedDevice: { deviceId, privateKey: deviceKeyPair.privateKey },
        body: { requestId: inactReqId, action: 'zone:unlock' },
      },
    );
    expect(inact1.status).toBe(403);
    const inact2 = await callApi(
      'POST',
      `/api/locks/${inactiveDoor.id}/access`,
      aliceToken,
      {
        orgId: 'org-northstar',
        nowMs: nowMs + 3200,
        signedDevice: { deviceId, privateKey: deviceKeyPair.privateKey },
        body: { requestId: inactReqId, action: 'zone:unlock' },
      },
    );
    expect(inact2.status).toBe(403);
    expect(
      ((await inact2.json()) as LockAccessExecutionResponse).lockTransition,
    ).toBe('NONE_DOOR_INACTIVE');

    // 4. Rejected lockdown command (403 NONE_LOCKDOWN) must replay 403 NONE_LOCKDOWN even via DO RPC
    const lockdownDoor = await registerDoor(
      aliceToken,
      'zone-ns-lobby',
      nowMs + 4000,
    );
    await callApi('POST', '/api/zones/zone-ns-lobby/lockdown', aliceToken, {
      orgId: 'org-northstar',
      nowMs: nowMs + 4000,
      body: { reason: 'Batch D lockdown replay test' },
    });
    const lobbyStub = typedEnv.LOCK_COORDINATOR.get(
      typedEnv.LOCK_COORDINATOR.idFromName(
        getLockCoordinatorKey('org-northstar', 'zone-ns-lobby'),
      ),
    );
    const lockReqId = `req-do-lockdown-${crypto.randomUUID()}`;
    const lockFp = await computeLockRequestFingerprint({
      orgId: 'org-northstar',
      zoneId: 'zone-ns-lobby',
      doorId: lockdownDoor.id,
      employeeId: 'emp-101',
      deviceId,
      requestedAction: 'zone:unlock',
      actorAdminId: 'adm-alice',
    });
    const doLock1 = await lobbyStub.unlockDoor({
      orgId: 'org-northstar',
      zoneId: 'zone-ns-lobby',
      doorId: lockdownDoor.id,
      requestId: lockReqId,
      decisionId: 'dec-lock-1',
      employeeId: 'emp-101',
      deviceId,
      requestFingerprint: lockFp,
      nowMs: nowMs + 4100,
    });
    expect(doLock1.ok).toBe(false);
    expect(doLock1.lockTransition).toBe('NONE_LOCKDOWN');

    const doLock2 = await lobbyStub.unlockDoor({
      orgId: 'org-northstar',
      zoneId: 'zone-ns-lobby',
      doorId: lockdownDoor.id,
      requestId: lockReqId,
      decisionId: 'dec-lock-1',
      employeeId: 'emp-101',
      deviceId,
      requestFingerprint: lockFp,
      nowMs: nowMs + 4200,
    });
    expect(doLock2.ok).toBe(false);
    expect(doLock2.lockTransition).toBe('NONE_LOCKDOWN');
  });

  it('P8-2: handles ambiguous DO timeouts and D1 audit failures safely via idempotent reconciliation', async () => {
    const nowMs = Date.now() + 40 * 60 * 1000;
    const aliceToken = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      nowMs,
    );
    await configurePolicies(nowMs, { allowUnlock: true });
    await seedPosture(nowMs, true);

    // 1. Ambiguous DO RPC timeout where unlockDoor actually committed, and getCommandOutcome also fails initially:
    //    must NOT falsely claim LOCKED / NONE_FAILED_SAFE, and retry must reconcile cleanly to 200 + history!
    const doorAmbig = await registerDoor(aliceToken, 'zone-ns-cryo', nowMs);
    const ambigReqId = `req-ambig-${crypto.randomUUID()}`;

    const flakyDoNamespace = {
      idFromName: (name: string) => typedEnv.LOCK_COORDINATOR.idFromName(name),
      get: (id: DurableObjectId) => {
        const stub = typedEnv.LOCK_COORDINATOR.get(id);
        return {
          getDoorStatus: (
            orgId: string,
            zoneId: string,
            targetDoorId: string,
            ts?: number,
          ) => stub.getDoorStatus(orgId, zoneId, targetDoorId, ts),
          syncRegisteredDoor: (
            input: Parameters<typeof stub.syncRegisteredDoor>[0],
          ) => stub.syncRegisteredDoor(input),
          unlockDoor: async (input: Parameters<typeof stub.unlockDoor>[0]) => {
            // Simulate DO actually executing unlock, then network timing out before response returns
            await stub.unlockDoor(input);
            throw new Error('Simulated DO RPC timeout after commit');
          },
          getCommandOutcome: async () => {
            throw new Error('Simulated DO unreachable during immediate reconcile');
          },
        };
      },
    } as unknown as Env['LOCK_COORDINATOR'];

    const ambigRes1 = await callApi(
      'POST',
      `/api/locks/${doorAmbig.id}/access`,
      aliceToken,
      {
        orgId: 'org-northstar',
        nowMs,
        envOverrides: { LOCK_COORDINATOR: flakyDoNamespace },
        signedDevice: { deviceId, privateKey: deviceKeyPair.privateKey },
        body: { requestId: ambigReqId, action: 'zone:unlock' },
      },
    );
    expect(ambigRes1.status).toBe(503);
    const ambigBody1 = (await ambigRes1.json()) as LockAccessExecutionResponse;
    expect(ambigBody1.lockTransition).toBe('AMBIGUOUS_RECONCILIATION_REQUIRED');
    expect(ambigBody1.doorState).toBe('UNKNOWN');

    // No premature NONE_FAILED_SAFE row written to append-only lock_access_history
    const preReconcileHist = await typedEnv.DB.prepare(
      'SELECT * FROM lock_access_history WHERE org_id = ? AND request_id = ?',
    )
      .bind('org-northstar', ambigReqId)
      .all<LockAccessHistoryRecord>();
    expect(preReconcileHist.results?.length ?? 0).toBe(0);

    // Retry when DO is healthy -> reconciles via getCommandOutcome without double-unlocking & inserts history!
    const ambigRes2 = await callApi(
      'POST',
      `/api/locks/${doorAmbig.id}/access`,
      aliceToken,
      {
        orgId: 'org-northstar',
        nowMs: nowMs + 500,
        signedDevice: { deviceId, privateKey: deviceKeyPair.privateKey },
        body: { requestId: ambigReqId, action: 'zone:unlock' },
      },
    );
    expect(ambigRes2.status).toBe(200);
    const ambigBody2 = (await ambigRes2.json()) as LockAccessExecutionResponse;
    expect(ambigBody2.doorState).toBe('UNLOCKED');
    expect(ambigBody2.lockTransition).toBe('NONE_DUPLICATE_IDEMPOTENT');

    const postReconcileHist = await typedEnv.DB.prepare(
      'SELECT * FROM lock_access_history WHERE org_id = ? AND request_id = ?',
    )
      .bind('org-northstar', ambigReqId)
      .first<{ lock_transition: string; resulting_state: string }>();
    expect(postReconcileHist?.lock_transition).toBe('LOCKED_TO_UNLOCKED');
    expect(postReconcileHist?.resulting_state).toBe('UNLOCKED');

    // 2. D1 audit batch failure after DO unlockDoor succeeded:
    //    must NOT falsely claim LOCKED / NONE_FAILED_SAFE, and retry must complete audit write!
    const doorAuditFail = await registerDoor(
      aliceToken,
      'zone-ns-cryo',
      nowMs + 2000,
    );
    const auditFailReqId = `req-audit-fail-${crypto.randomUUID()}`;
    const failingBatchDb = {
      prepare: (query: string) => typedEnv.DB.prepare(query),
      exec: (query: string) => typedEnv.DB.exec(query),
      dump: () => typedEnv.DB.dump(),
      withSession: (constraint?: string) => typedEnv.DB.withSession(constraint),
      batch: async () => {
        throw new Error('Simulated D1 batch failure on history insert');
      },
    } as unknown as D1Database;

    const auditFailRes1 = await callApi(
      'POST',
      `/api/locks/${doorAuditFail.id}/access`,
      aliceToken,
      {
        orgId: 'org-northstar',
        nowMs: nowMs + 2000,
        envOverrides: { DB: failingBatchDb },
        signedDevice: { deviceId, privateKey: deviceKeyPair.privateKey },
        body: { requestId: auditFailReqId, action: 'zone:unlock' },
      },
    );
    expect(auditFailRes1.status).toBe(503);
    const auditFailBody1 =
      (await auditFailRes1.json()) as LockAccessExecutionResponse;
    expect(auditFailBody1.doorState).toBe('UNLOCKED');
    expect(auditFailBody1.lockTransition).toBe('LOCKED_TO_UNLOCKED');
    expect(auditFailBody1.reasonCode).toBe('audit_persistence_pending');

    // Retry with healthy DB finishes audit write cleanly and replays 200 NONE_DUPLICATE_IDEMPOTENT
    const auditRecoverRes2 = await callApi(
      'POST',
      `/api/locks/${doorAuditFail.id}/access`,
      aliceToken,
      {
        orgId: 'org-northstar',
        nowMs: nowMs + 2500,
        signedDevice: { deviceId, privateKey: deviceKeyPair.privateKey },
        body: { requestId: auditFailReqId, action: 'zone:unlock' },
      },
    );
    expect(auditRecoverRes2.status).toBe(200);
    const recoveredHist = await typedEnv.DB.prepare(
      'SELECT * FROM lock_access_history WHERE org_id = ? AND request_id = ?',
    )
      .bind('org-northstar', auditFailReqId)
      .first<{ lock_transition: string; resulting_state: string }>();
    expect(recoveredHist?.lock_transition).toBe('LOCKED_TO_UNLOCKED');
    expect(recoveredHist?.resulting_state).toBe('UNLOCKED');
  });

  it('Batch D.1 (Fix 1): upgrades legacy DO lock_command_log table and replays legacy LOCKED_TO_UNLOCKED & NONE_LOCKDOWN accurately', async () => {
    const legacyStub = typedEnv.LOCK_COORDINATOR.get(
      typedEnv.LOCK_COORDINATOR.idFromName(
        getLockCoordinatorKey('org-legacy', 'zone-legacy-mig'),
      ),
    );

    // Populate pre-Batch-D SQLite schema without request_fingerprint / command_ok / relock_at
    await runInDurableObject(legacyStub, async (_instance, state) => {
      state.storage.sql.exec(`
        CREATE TABLE do_identity_binding (
          id INTEGER PRIMARY KEY CHECK (id = 1),
          org_id TEXT NOT NULL,
          zone_id TEXT NOT NULL,
          bound_at INTEGER NOT NULL
        );
        INSERT INTO do_identity_binding (id, org_id, zone_id, bound_at)
        VALUES (1, 'org-legacy', 'zone-legacy-mig', 1000);

        CREATE TABLE locks_state (
          door_id TEXT PRIMARY KEY,
          name TEXT NOT NULL,
          registry_status TEXT NOT NULL,
          lock_state TEXT NOT NULL,
          relock_ttl_sec INTEGER NOT NULL DEFAULT 10,
          offline_mode INTEGER NOT NULL DEFAULT 0,
          unlocked_by TEXT,
          unlocked_decision_id TEXT,
          unlocked_at INTEGER,
          relock_at INTEGER,
          lockdown_reason TEXT,
          version INTEGER NOT NULL DEFAULT 1,
          updated_at INTEGER NOT NULL
        );
        INSERT INTO locks_state (door_id, name, registry_status, lock_state, relock_ttl_sec, offline_mode, version, updated_at)
        VALUES
          ('door-leg-1', 'Legacy Door 1', 'active', 'UNLOCKED', 15, 0, 2, 1000),
          ('door-leg-2', 'Legacy Door 2', 'active', 'LOCKDOWN', 15, 0, 1, 1001);

        CREATE TABLE lock_command_log (
          request_id TEXT PRIMARY KEY,
          door_id TEXT NOT NULL,
          command_type TEXT NOT NULL,
          transition TEXT NOT NULL,
          resulting_state TEXT NOT NULL,
          reason_code TEXT NOT NULL,
          decision_id TEXT,
          created_at INTEGER NOT NULL
        );
        INSERT INTO lock_command_log (request_id, door_id, command_type, transition, resulting_state, reason_code, decision_id, created_at)
        VALUES
          ('req-leg-success', 'door-leg-1', 'UNLOCK', 'LOCKED_TO_UNLOCKED', 'UNLOCKED', 'authorized_unlock', 'dec-leg-1', 1000),
          ('req-leg-lockdown', 'door-leg-2', 'UNLOCK', 'NONE_LOCKDOWN', 'LOCKDOWN', 'zone_lockdown_active', 'dec-leg-2', 1001);

        CREATE TABLE lock_events_ring (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          door_id TEXT,
          event_type TEXT NOT NULL,
          prev_state TEXT,
          next_state TEXT NOT NULL,
          actor_id TEXT,
          decision_id TEXT,
          reason_code TEXT NOT NULL,
          occurred_at INTEGER NOT NULL
        );
      `);
    });

    // Legacy successful record must backfill command_ok = 1 and replay ok: true + NONE_DUPLICATE_IDEMPOTENT
    const replayLegacyOk = await legacyStub.unlockDoor({
      orgId: 'org-legacy',
      zoneId: 'zone-legacy-mig',
      doorId: 'door-leg-1',
      requestId: 'req-leg-success',
      decisionId: 'dec-leg-1',
      employeeId: 'emp-101',
      deviceId: 'dev-leg-1',
      requestFingerprint: 'fp-legacy-ok-1',
      nowMs: 2000,
    });
    expect(replayLegacyOk.ok).toBe(true);
    expect(replayLegacyOk.idempotentReplay).toBe(true);
    expect(replayLegacyOk.lockTransition).toBe('NONE_DUPLICATE_IDEMPOTENT');

    const lookupLegacyOk = await legacyStub.getCommandOutcome({
      orgId: 'org-legacy',
      zoneId: 'zone-legacy-mig',
      doorId: 'door-leg-1',
      requestId: 'req-leg-success',
      requestFingerprint: 'fp-legacy-ok-1',
      nowMs: 2000,
    });
    expect(lookupLegacyOk.found).toBe(true);
    expect(lookupLegacyOk.ok).toBe(true);
    expect(lookupLegacyOk.lockTransition).toBe('LOCKED_TO_UNLOCKED');

    // Legacy rejected record must keep command_ok = 0 and replay ok: false + NONE_LOCKDOWN
    const replayLegacyDeny = await legacyStub.unlockDoor({
      orgId: 'org-legacy',
      zoneId: 'zone-legacy-mig',
      doorId: 'door-leg-2',
      requestId: 'req-leg-lockdown',
      decisionId: 'dec-leg-2',
      employeeId: 'emp-101',
      deviceId: 'dev-leg-1',
      requestFingerprint: 'fp-legacy-deny-2',
      nowMs: 2000,
    });
    expect(replayLegacyDeny.ok).toBe(false);
    expect(replayLegacyDeny.idempotentReplay).toBe(true);
    expect(replayLegacyDeny.lockTransition).toBe('NONE_LOCKDOWN');
    expect(replayLegacyDeny.reasonCode).toBe('zone_lockdown_active');
  });

  it('Batch D.1 (Fix 2): safely recovers stale RESERVED requests with CAS + DO fencing, blocks stale worker takeover, and prevents concurrent duplicate unlocks', async () => {
    const nowMs = Date.now() + 50 * 60 * 1000;
    const aliceToken = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      nowMs,
    );
    await configurePolicies(nowMs, { allowUnlock: true });
    await seedPosture(nowMs, true);

    // 1. Stale RESERVED recovery (crashed before PDP/DO): recovers cleanly after >= 30s without deadlock
    const doorStale = await registerDoor(aliceToken, 'zone-ns-cryo', nowMs);
    const staleReqId = `req-stale-res-${crypto.randomUUID()}`;
    const staleFp = await computeLockRequestFingerprint({
      orgId: 'org-northstar',
      zoneId: 'zone-ns-cryo',
      doorId: doorStale.id,
      employeeId: 'emp-101',
      deviceId,
      requestedAction: 'zone:unlock',
      actorAdminId: 'adm-alice',
    });
    const staleCreatedSec = Math.floor((nowMs - 45_000) / 1000);
    await typedEnv.DB.prepare(
      `INSERT INTO lock_access_requests (
         org_id, request_id, door_id, zone_id, employee_id, device_id,
         requested_action, request_fingerprint, actor_admin_id,
         status, attempt_generation, audit_recorded, created_at, updated_at
       ) VALUES (?, ?, ?, ?, ?, ?, 'zone:unlock', ?, 'adm-alice', 'RESERVED', 1, 0, ?, ?)`,
    )
      .bind(
        'org-northstar',
        staleReqId,
        doorStale.id,
        'zone-ns-cryo',
        'emp-101',
        deviceId,
        staleFp,
        staleCreatedSec,
        staleCreatedSec,
      )
      .run();

    const recoveredStale = await callApi(
      'POST',
      `/api/locks/${doorStale.id}/access`,
      aliceToken,
      {
        orgId: 'org-northstar',
        nowMs,
        signedDevice: { deviceId, privateKey: deviceKeyPair.privateKey },
        body: { requestId: staleReqId, action: 'zone:unlock' },
      },
    );
    expect(recoveredStale.status).toBe(200);
    expect(
      ((await recoveredStale.json()) as LockAccessExecutionResponse)
        .lockTransition,
    ).toBe('LOCKED_TO_UNLOCKED');

    // 2. Stale worker attempting execution AFTER newer attempt takes over (fenced at DO + D1 CAS)
    const doorFence = await registerDoor(
      aliceToken,
      'zone-ns-cryo',
      nowMs + 2000,
    );
    const fencedReqId = `req-fenced-${crypto.randomUUID()}`;

    let releaseStaleWorker!: () => void;
    const staleWorkerPaused = new Promise<void>((resolve) => {
      releaseStaleWorker = resolve;
    });
    let enteredStalePdp!: () => void;
    const waitStaleEnteredPdp = new Promise<void>((resolve) => {
      enteredStalePdp = resolve;
    });

    const staleReq = await buildSignedRequest(
      'POST',
      `/api/locks/${doorFence.id}/access`,
      aliceToken,
      {
        orgId: 'org-northstar',
        nowMs: nowMs + 2000,
        signedDevice: { deviceId, privateKey: deviceKeyPair.privateKey },
        body: { requestId: fencedReqId, action: 'zone:unlock' },
      },
    );

    const staleAttemptPromise = executeZeroTrustDoorAccess({
      request: staleReq,
      env: makeTestEnv(),
      orgId: 'org-northstar',
      actorAdminId: 'adm-alice',
      doorId: doorFence.id,
      nowMs: nowMs + 2000,
      evaluatePolicy: async (_env, input) => {
        enteredStalePdp();
        await staleWorkerPaused;
        return {
          decisionId: `dec-stale-${crypto.randomUUID()}`,
          decision: 'ALLOW',
          decidedAt: Math.floor((nowMs + 2000) / 1000),
          orgId: input.orgId,
          actorAdminId: input.actorAdminId ?? null,
          subjectEmployeeId: input.employeeId,
          zoneId: input.zoneId,
          requestedAction: input.requestedAction,
          policyId: 'pol-1',
          policyVersion: 1,
          riskAssessmentId: 'risk-1',
          riskScore: 0,
          evaluatedConditions: [],
          reasonCodes: ['policy_allow'],
          explanation: 'Stale worker late ALLOW',
          enforcementAction: 'NONE_PHASE_6',
        };
      },
    });

    await waitStaleEnteredPdp;

    // Newer recovery attempt arrives past staleness window, wins CAS & DO fence, and unlocks once
    const newerAttemptRes = await callApi(
      'POST',
      `/api/locks/${doorFence.id}/access`,
      aliceToken,
      {
        orgId: 'org-northstar',
        nowMs: nowMs + 40_000,
        signedDevice: { deviceId, privateKey: deviceKeyPair.privateKey },
        body: { requestId: fencedReqId, action: 'zone:unlock' },
      },
    );
    expect(newerAttemptRes.status).toBe(200);
    expect(
      ((await newerAttemptRes.json()) as LockAccessExecutionResponse)
        .lockTransition,
    ).toBe('LOCKED_TO_UNLOCKED');

    // Now resume stale worker: DO fence blocks it and D1 refuses overwrite (409 stale_request_attempt)
    releaseStaleWorker();
    await expect(staleAttemptPromise).rejects.toMatchObject({
      status: 409,
      code: 'stale_request_attempt',
    });

    const fenceHistCount = await typedEnv.DB.prepare(
      'SELECT COUNT(*) AS cnt FROM lock_access_history WHERE org_id = ? AND request_id = ?',
    )
      .bind('org-northstar', fencedReqId)
      .first<{ cnt: number }>();
    expect(fenceHistCount?.cnt).toBe(1);

    // 3. Concurrent recovery on a stale RESERVED request cannot unlock twice
    const doorConcRec = await registerDoor(
      aliceToken,
      'zone-ns-cryo',
      nowMs + 50_000,
    );
    const concRecId = `req-conc-rec-${crypto.randomUUID()}`;
    const concFp = await computeLockRequestFingerprint({
      orgId: 'org-northstar',
      zoneId: 'zone-ns-cryo',
      doorId: doorConcRec.id,
      employeeId: 'emp-101',
      deviceId,
      requestedAction: 'zone:unlock',
      actorAdminId: 'adm-alice',
    });
    const concStaleSec = Math.floor((nowMs + 10_000) / 1000);
    await typedEnv.DB.prepare(
      `INSERT INTO lock_access_requests (
         org_id, request_id, door_id, zone_id, employee_id, device_id,
         requested_action, request_fingerprint, actor_admin_id,
         status, attempt_generation, audit_recorded, created_at, updated_at
       ) VALUES (?, ?, ?, ?, ?, ?, 'zone:unlock', ?, 'adm-alice', 'RESERVED', 1, 0, ?, ?)`,
    )
      .bind(
        'org-northstar',
        concRecId,
        doorConcRec.id,
        'zone-ns-cryo',
        'emp-101',
        deviceId,
        concFp,
        concStaleSec,
        concStaleSec,
      )
      .run();

    const [rec1, rec2] = await Promise.all([
      callApi('POST', `/api/locks/${doorConcRec.id}/access`, aliceToken, {
        orgId: 'org-northstar',
        nowMs: nowMs + 60_000,
        signedDevice: { deviceId, privateKey: deviceKeyPair.privateKey },
        body: { requestId: concRecId, action: 'zone:unlock' },
      }),
      callApi('POST', `/api/locks/${doorConcRec.id}/access`, aliceToken, {
        orgId: 'org-northstar',
        nowMs: nowMs + 60_001,
        signedDevice: { deviceId, privateKey: deviceKeyPair.privateKey },
        body: { requestId: concRecId, action: 'zone:unlock' },
      }),
    ]);
    const recBodies = await Promise.all([
      rec1.json() as Promise<LockAccessExecutionResponse>,
      rec2.json() as Promise<LockAccessExecutionResponse>,
    ]);
    const unlockTransitions = recBodies.filter(
      (b) => b.lockTransition === 'LOCKED_TO_UNLOCKED',
    );
    expect(unlockTransitions.length).toBeLessThanOrEqual(1);

    const concStatus = (
      (await (
        await callApi('GET', `/api/locks/${doorConcRec.id}/status`, aliceToken, {
          orgId: 'org-northstar',
          nowMs: nowMs + 60_100,
        })
      ).json()) as { status: LockLiveStatus }
    ).status;
    expect(concStatus.lockState).toBe('UNLOCKED');
    expect(concStatus.version).toBe(2); // 1 register + 1 unlock
  });

  it('Batch D.1 (Fix 3 & Fix 4): rejects malformed/throwing PDP, reconciles immediate DO timeout/missing cmd, enforces DO fingerprints, and preserves granular PDP reasons', async () => {
    const nowMs = Date.now() + 70 * 60 * 1000;
    const aliceToken = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      nowMs,
    );
    await configurePolicies(nowMs, { allowUnlock: true });
    await seedPosture(nowMs, true);

    const door = await registerDoor(aliceToken, 'zone-ns-cryo', nowMs);
    let unlockCalls = 0;
    const spyEnv = makeTestEnv({
      LOCK_COORDINATOR: {
        idFromName: (name: string) => typedEnv.LOCK_COORDINATOR.idFromName(name),
        get: (id: DurableObjectId) => {
          const stub = typedEnv.LOCK_COORDINATOR.get(id);
          return {
            getDoorStatus: (
              orgId: string,
              zoneId: string,
              targetDoorId: string,
              ts?: number,
            ) => stub.getDoorStatus(orgId, zoneId, targetDoorId, ts),
            syncRegisteredDoor: (
              input: Parameters<typeof stub.syncRegisteredDoor>[0],
            ) => stub.syncRegisteredDoor(input),
            getCommandOutcome: (
              input: Parameters<typeof stub.getCommandOutcome>[0],
            ) => stub.getCommandOutcome(input),
            fenceRequestAttempt: (
              input: Parameters<typeof stub.fenceRequestAttempt>[0],
            ) => stub.fenceRequestAttempt(input),
            unlockDoor: (input: Parameters<typeof stub.unlockDoor>[0]) => {
              unlockCalls += 1;
              return stub.unlockDoor(input);
            },
          };
        },
      } as unknown as Env['LOCK_COORDINATOR'],
    });

    // 1. Malformed / null PDP response
    const nullReq = await buildSignedRequest(
      'POST',
      `/api/locks/${door.id}/access`,
      aliceToken,
      {
        orgId: 'org-northstar',
        nowMs,
        signedDevice: { deviceId, privateKey: deviceKeyPair.privateKey },
        body: { requestId: `req-null-pdp-${crypto.randomUUID()}`, action: 'zone:unlock' },
      },
    );
    const nullOut = await executeZeroTrustDoorAccess({
      request: nullReq,
      env: spyEnv,
      orgId: 'org-northstar',
      actorAdminId: 'adm-alice',
      doorId: door.id,
      nowMs,
      evaluatePolicy: async () => null as unknown as PolicyDecisionResponse,
    });
    expect(nullOut.status).toBe(403);
    expect(nullOut.body.decision).toBe('DENY');

    // 2. Invalid PDP decision value
    const invalidDecReq = await buildSignedRequest(
      'POST',
      `/api/locks/${door.id}/access`,
      aliceToken,
      {
        orgId: 'org-northstar',
        nowMs: nowMs + 100,
        signedDevice: { deviceId, privateKey: deviceKeyPair.privateKey },
        body: { requestId: `req-inv-pdp-${crypto.randomUUID()}`, action: 'zone:unlock' },
      },
    );
    const invalidDecOut = await executeZeroTrustDoorAccess({
      request: invalidDecReq,
      env: spyEnv,
      orgId: 'org-northstar',
      actorAdminId: 'adm-alice',
      doorId: door.id,
      nowMs: nowMs + 100,
      evaluatePolicy: async () =>
        ({
          decisionId: 'dec-inv-1',
          decision: 'PERMIT',
          orgId: 'org-northstar',
          zoneId: 'zone-ns-cryo',
          requestedAction: 'zone:unlock',
          subjectEmployeeId: 'emp-101',
        }) as unknown as PolicyDecisionResponse,
    });
    expect(invalidDecOut.status).toBe(403);
    expect(invalidDecOut.body.decision).toBe('DENY');

    // 3. PDP throwing an exception
    const throwReq = await buildSignedRequest(
      'POST',
      `/api/locks/${door.id}/access`,
      aliceToken,
      {
        orgId: 'org-northstar',
        nowMs: nowMs + 200,
        signedDevice: { deviceId, privateKey: deviceKeyPair.privateKey },
        body: { requestId: `req-throw-pdp-${crypto.randomUUID()}`, action: 'zone:unlock' },
      },
    );
    const throwOut = await executeZeroTrustDoorAccess({
      request: throwReq,
      env: spyEnv,
      orgId: 'org-northstar',
      actorAdminId: 'adm-alice',
      doorId: door.id,
      nowMs: nowMs + 200,
      evaluatePolicy: async () => {
        throw new Error('PDP subsystem crashed');
      },
    });
    expect(throwOut.status).toBe(403);
    expect(throwOut.body.decision).toBe('DENY');
    expect(unlockCalls).toBe(0);

    // 4. unlockDoor timeout after commit, followed by immediate successful lookup -> recovers 200 LOCKED_TO_UNLOCKED
    const commitTimeoutReqId = `req-immd-commit-${crypto.randomUUID()}`;
    const commitThenTimeoutEnv = makeTestEnv({
      LOCK_COORDINATOR: {
        idFromName: (name: string) => typedEnv.LOCK_COORDINATOR.idFromName(name),
        get: (id: DurableObjectId) => {
          const stub = typedEnv.LOCK_COORDINATOR.get(id);
          return {
            getDoorStatus: (
              orgId: string,
              zoneId: string,
              targetDoorId: string,
              ts?: number,
            ) => stub.getDoorStatus(orgId, zoneId, targetDoorId, ts),
            syncRegisteredDoor: (
              input: Parameters<typeof stub.syncRegisteredDoor>[0],
            ) => stub.syncRegisteredDoor(input),
            getCommandOutcome: (
              input: Parameters<typeof stub.getCommandOutcome>[0],
            ) => stub.getCommandOutcome(input),
            fenceRequestAttempt: (
              input: Parameters<typeof stub.fenceRequestAttempt>[0],
            ) => stub.fenceRequestAttempt(input),
            unlockDoor: async (input: Parameters<typeof stub.unlockDoor>[0]) => {
              await stub.unlockDoor(input);
              throw new Error('RPC timeout after commit');
            },
          };
        },
      } as unknown as Env['LOCK_COORDINATOR'],
    });
    const immdCommitRes = await handleWorkerFetch(
      await buildSignedRequest(
        'POST',
        `/api/locks/${door.id}/access`,
        aliceToken,
        {
          orgId: 'org-northstar',
          nowMs: nowMs + 1000,
          signedDevice: { deviceId, privateKey: deviceKeyPair.privateKey },
          body: { requestId: commitTimeoutReqId, action: 'zone:unlock' },
        },
      ),
      commitThenTimeoutEnv,
      { fetcher: mockFetcher, nowMs: nowMs + 1000 },
    );
    expect(immdCommitRes.status).toBe(200);
    expect(
      ((await immdCommitRes.json()) as LockAccessExecutionResponse)
        .lockTransition,
    ).toBe('LOCKED_TO_UNLOCKED');

    // 5. unlockDoor timeout BEFORE commit with confirmed missing command -> 503 NONE_FAILED_SAFE
    const doorMissing = await registerDoor(
      aliceToken,
      'zone-ns-cryo',
      nowMs + 2000,
    );
    const missingTimeoutReqId = `req-immd-miss-${crypto.randomUUID()}`;
    const throwBeforeCommitEnv = makeTestEnv({
      LOCK_COORDINATOR: {
        idFromName: (name: string) => typedEnv.LOCK_COORDINATOR.idFromName(name),
        get: (id: DurableObjectId) => {
          const stub = typedEnv.LOCK_COORDINATOR.get(id);
          return {
            getDoorStatus: (
              orgId: string,
              zoneId: string,
              targetDoorId: string,
              ts?: number,
            ) => stub.getDoorStatus(orgId, zoneId, targetDoorId, ts),
            syncRegisteredDoor: (
              input: Parameters<typeof stub.syncRegisteredDoor>[0],
            ) => stub.syncRegisteredDoor(input),
            getCommandOutcome: (
              input: Parameters<typeof stub.getCommandOutcome>[0],
            ) => stub.getCommandOutcome(input),
            fenceRequestAttempt: (
              input: Parameters<typeof stub.fenceRequestAttempt>[0],
            ) => stub.fenceRequestAttempt(input),
            unlockDoor: async () => {
              throw new Error('RPC timeout before reaching DO commit');
            },
          };
        },
      } as unknown as Env['LOCK_COORDINATOR'],
    });
    const missRes = await handleWorkerFetch(
      await buildSignedRequest(
        'POST',
        `/api/locks/${doorMissing.id}/access`,
        aliceToken,
        {
          orgId: 'org-northstar',
          nowMs: nowMs + 2000,
          signedDevice: { deviceId, privateKey: deviceKeyPair.privateKey },
          body: { requestId: missingTimeoutReqId, action: 'zone:unlock' },
        },
      ),
      throwBeforeCommitEnv,
      { fetcher: mockFetcher, nowMs: nowMs + 2000 },
    );
    expect(missRes.status).toBe(503);
    const missBody = (await missRes.json()) as LockAccessExecutionResponse;
    expect(missBody.lockTransition).toBe('NONE_FAILED_SAFE');
    expect(missBody.doorState).toBe('LOCKED');

    // 6. Internal DO missing and mismatched requestFingerprint rejected fail-closed
    const cryoStub = typedEnv.LOCK_COORDINATOR.get(
      typedEnv.LOCK_COORDINATOR.idFromName(
        getLockCoordinatorKey('org-northstar', 'zone-ns-cryo'),
      ),
    );
    const missingFpUnlock = await cryoStub.unlockDoor({
      orgId: 'org-northstar',
      zoneId: 'zone-ns-cryo',
      doorId: door.id,
      requestId: commitTimeoutReqId,
      decisionId: 'dec-fp-miss',
      employeeId: 'emp-101',
      deviceId,
      requestFingerprint: '   ',
      nowMs: nowMs + 2500,
    });
    expect(missingFpUnlock.ok).toBe(false);
    expect(missingFpUnlock.conflict).toBe(true);
    expect(missingFpUnlock.reasonCode).toBe('missing_request_fingerprint');

    const mismatchFpUnlock = await cryoStub.unlockDoor({
      orgId: 'org-northstar',
      zoneId: 'zone-ns-cryo',
      doorId: door.id,
      requestId: commitTimeoutReqId,
      decisionId: 'dec-fp-wrong',
      employeeId: 'emp-101',
      deviceId,
      requestFingerprint: 'wrong-fingerprint-value',
      nowMs: nowMs + 2600,
    });
    expect(mismatchFpUnlock.ok).toBe(false);
    expect(mismatchFpUnlock.conflict).toBe(true);
    expect(mismatchFpUnlock.reasonCode).toBe('request_id_conflict');

    const mismatchLookup = await cryoStub.getCommandOutcome({
      orgId: 'org-northstar',
      zoneId: 'zone-ns-cryo',
      doorId: door.id,
      requestId: commitTimeoutReqId,
      requestFingerprint: 'wrong-fingerprint-value',
      nowMs: nowMs + 2600,
    });
    expect(mismatchLookup.conflict).toBe(true);

    // 7. Granular internal PDP reason code preserved in lock_access_history during audit_recorded=0 recovery
    const denyAuditReqId = `req-deny-audit-rec-${crypto.randomUUID()}`;
    const failingBatchDb = {
      prepare: (q: string) => typedEnv.DB.prepare(q),
      exec: (q: string) => typedEnv.DB.exec(q),
      dump: () => typedEnv.DB.dump(),
      withSession: (c?: string) => typedEnv.DB.withSession(c),
      batch: async () => {
        throw new Error('Simulated D1 batch failure on PDP DENY');
      },
    } as unknown as D1Database;

    const denyAuditFailOut = await executeZeroTrustDoorAccess({
      request: await buildSignedRequest(
        'POST',
        `/api/locks/${doorMissing.id}/access`,
        aliceToken,
        {
          orgId: 'org-northstar',
          nowMs: nowMs + 3000,
          signedDevice: { deviceId, privateKey: deviceKeyPair.privateKey },
          body: { requestId: denyAuditReqId, action: 'zone:unlock' },
        },
      ),
      env: makeTestEnv({ DB: failingBatchDb }),
      orgId: 'org-northstar',
      actorAdminId: 'adm-alice',
      doorId: doorMissing.id,
      nowMs: nowMs + 3000,
      evaluatePolicy: async () => ({
        decisionId: 'dec-granular-deny-1',
        decision: 'DENY',
        decidedAt: Math.floor((nowMs + 3000) / 1000),
        orgId: 'org-northstar',
        actorAdminId: 'adm-alice',
        subjectEmployeeId: 'emp-101',
        zoneId: 'zone-ns-cryo',
        requestedAction: 'zone:unlock',
        policyId: 'pol-1',
        policyVersion: 1,
        riskAssessmentId: null,
        riskScore: null,
        evaluatedConditions: [],
        reasonCodes: ['missing_required_role'],
        explanation: 'Role missing',
        enforcementAction: 'NONE_PHASE_6',
      }),
    });
    expect(denyAuditFailOut.status).toBe(503);
    expect(denyAuditFailOut.body.reasonCode).toBe('audit_persistence_pending');

    const denyAuditRecover = await callApi(
      'POST',
      `/api/locks/${doorMissing.id}/access`,
      aliceToken,
      {
        orgId: 'org-northstar',
        nowMs: nowMs + 3100,
        signedDevice: { deviceId, privateKey: deviceKeyPair.privateKey },
        body: { requestId: denyAuditReqId, action: 'zone:unlock' },
      },
    );
    expect(denyAuditRecover.status).toBe(403);
    expect(
      ((await denyAuditRecover.json()) as LockAccessExecutionResponse)
        .reasonCode,
    ).toBe('access_denied');

    const recoveredDenyHist = await typedEnv.DB.prepare(
      'SELECT reason_code FROM lock_access_history WHERE org_id = ? AND request_id = ?',
    )
      .bind('org-northstar', denyAuditReqId)
      .first<{ reason_code: string }>();
    expect(recoveredDenyHist?.reason_code).toBe('missing_required_role');
  });

  it('Batch D.2: proves DO-first fencing, handoff reconciliation, DO/D1 failure recovery, and atomic self-healing legacy migration', async () => {
    const nowMs = Date.now() + 90 * 60 * 1000;
    const aliceToken = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      nowMs,
    );
    await configurePolicies(nowMs, { allowUnlock: true });
    await seedPosture(nowMs, true);

    const cryoStub = typedEnv.LOCK_COORDINATOR.get(
      typedEnv.LOCK_COORDINATOR.idFromName(
        getLockCoordinatorKey('org-northstar', 'zone-ns-cryo'),
      ),
    );

    // 1. Direct DO fence rejects outdated generation & discovers existing command during fencing
    const doorDirect = await registerDoor(aliceToken, 'zone-ns-cryo', nowMs);
    const directFenceReqId = `req-d2-direct-${crypto.randomUUID()}`;
    const directFp = await computeLockRequestFingerprint({
      orgId: 'org-northstar',
      zoneId: 'zone-ns-cryo',
      doorId: doorDirect.id,
      employeeId: 'emp-101',
      deviceId,
      requestedAction: 'zone:unlock',
      actorAdminId: 'adm-alice',
    });

    const fenceGrant = await cryoStub.fenceRequestAttempt({
      orgId: 'org-northstar',
      zoneId: 'zone-ns-cryo',
      doorId: doorDirect.id,
      requestId: directFenceReqId,
      expectedCurrentGeneration: 1,
      staleThresholdMs: 30_000,
      requestFingerprint: directFp,
      nowMs,
    });
    expect(fenceGrant.ok).toBe(true);
    expect(fenceGrant.fenced).toBe(true);
    expect(fenceGrant.attemptGeneration).toBe(2);

    const outdatedUnlock = await cryoStub.unlockDoor({
      orgId: 'org-northstar',
      zoneId: 'zone-ns-cryo',
      doorId: doorDirect.id,
      requestId: directFenceReqId,
      decisionId: 'dec-outdated-1',
      employeeId: 'emp-101',
      deviceId,
      requestFingerprint: directFp,
      attemptGeneration: 1,
      nowMs: nowMs + 10,
    });
    expect(outdatedUnlock.ok).toBe(false);
    expect(outdatedUnlock.staleAttempt).toBe(true);
    expect(outdatedUnlock.reasonCode).toBe('stale_request_attempt_fenced');

    // Authorized generation 2 succeeds, and subsequent fenceRequestAttempt discovers committed command
    const authGenUnlock = await cryoStub.unlockDoor({
      orgId: 'org-northstar',
      zoneId: 'zone-ns-cryo',
      doorId: doorDirect.id,
      requestId: directFenceReqId,
      decisionId: 'dec-auth-2',
      employeeId: 'emp-101',
      deviceId,
      requestFingerprint: directFp,
      attemptGeneration: 2,
      nowMs: nowMs + 20,
    });
    expect(authGenUnlock.ok).toBe(true);
    expect(authGenUnlock.lockTransition).toBe('LOCKED_TO_UNLOCKED');

    const fenceSeesCommitted = await cryoStub.fenceRequestAttempt({
      orgId: 'org-northstar',
      zoneId: 'zone-ns-cryo',
      doorId: doorDirect.id,
      requestId: directFenceReqId,
      expectedCurrentGeneration: 1,
      staleThresholdMs: 30_000,
      requestFingerprint: directFp,
      nowMs: nowMs + 30,
    });
    expect(fenceSeesCommitted.ok).toBe(true);
    expect(fenceSeesCommitted.fenced).toBe(false);
    expect(fenceSeesCommitted.existingOutcome?.found).toBe(true);
    expect(fenceSeesCommitted.existingOutcome?.lockTransition).toBe(
      'LOCKED_TO_UNLOCKED',
    );

    // 2. Old Worker A paused AFTER bindDecisionRes right before stub.unlockDoor(1) is blocked by DO fence
    const doorPostBind = await registerDoor(
      aliceToken,
      'zone-ns-cryo',
      nowMs + 1000,
    );
    const postBindReqId = `req-d2-postbind-${crypto.randomUUID()}`;
    let oldUnlockCalled = false;
    let releaseOldPreUnlock!: () => void;
    const pauseOldPreUnlock = new Promise<void>((resolve) => {
      releaseOldPreUnlock = resolve;
    });
    let enteredOldPreUnlock!: () => void;
    const waitOldPreUnlock = new Promise<void>((resolve) => {
      enteredOldPreUnlock = resolve;
    });

    const pauseRightBeforeUnlockEnv = makeTestEnv({
      LOCK_COORDINATOR: {
        idFromName: (name: string) => typedEnv.LOCK_COORDINATOR.idFromName(name),
        get: (id: DurableObjectId) => {
          const stub = typedEnv.LOCK_COORDINATOR.get(id);
          return {
            getDoorStatus: async (
              orgId: string,
              zoneId: string,
              targetDoorId: string,
              ts?: number,
            ) => {
              const res = await stub.getDoorStatus(orgId, zoneId, targetDoorId, ts);
              // Pause Worker A cleanly after D1 bindDecisionRes, right before stub.unlockDoor(1)
              if (targetDoorId === doorPostBind.id) {
                enteredOldPreUnlock();
                await pauseOldPreUnlock;
              }
              return res;
            },
            syncRegisteredDoor: (
              input: Parameters<typeof stub.syncRegisteredDoor>[0],
            ) => stub.syncRegisteredDoor(input),
            getCommandOutcome: (
              input: Parameters<typeof stub.getCommandOutcome>[0],
            ) => stub.getCommandOutcome(input),
            fenceRequestAttempt: (
              input: Parameters<typeof stub.fenceRequestAttempt>[0],
            ) => stub.fenceRequestAttempt(input),
            markFenceD1Failed: (
              input: Parameters<typeof stub.markFenceD1Failed>[0],
            ) => stub.markFenceD1Failed(input),
            unlockDoor: (input: Parameters<typeof stub.unlockDoor>[0]) => {
              oldUnlockCalled = true;
              return stub.unlockDoor(input);
            },
          };
        },
      } as unknown as Env['LOCK_COORDINATOR'],
    });

    const oldWorkerPromise = handleWorkerFetch(
      await buildSignedRequest(
        'POST',
        `/api/locks/${doorPostBind.id}/access`,
        aliceToken,
        {
          orgId: 'org-northstar',
          nowMs: nowMs + 1000,
          signedDevice: { deviceId, privateKey: deviceKeyPair.privateKey },
          body: { requestId: postBindReqId, action: 'zone:unlock' },
        },
      ),
      pauseRightBeforeUnlockEnv,
      { fetcher: mockFetcher, nowMs: nowMs + 1000 },
    );

    await waitOldPreUnlock;

    // Worker B takes over stale reservation -> DO fence (gen 2) -> D1 CAS -> unlocks once
    const recoveryRes = await callApi(
      'POST',
      `/api/locks/${doorPostBind.id}/access`,
      aliceToken,
      {
        orgId: 'org-northstar',
        nowMs: nowMs + 40_000,
        signedDevice: { deviceId, privateKey: deviceKeyPair.privateKey },
        body: { requestId: postBindReqId, action: 'zone:unlock' },
      },
    );
    expect(recoveryRes.status).toBe(200);
    expect(
      ((await recoveryRes.json()) as LockAccessExecutionResponse)
        .lockTransition,
    ).toBe('LOCKED_TO_UNLOCKED');

    // Release Worker A -> ACTUALLY calls stub.unlockDoor(1) and is rejected by DO fence (409)
    releaseOldPreUnlock();
    const oldWorkerRes = await oldWorkerPromise;
    expect(oldUnlockCalled).toBe(true);
    expect(oldWorkerRes.status).toBe(409);
    expect(((await oldWorkerRes.json()) as { code: string }).code).toBe(
      'stale_request_attempt',
    );

    const postBindStatus = (
      (await (
        await callApi('GET', `/api/locks/${doorPostBind.id}/status`, aliceToken, {
          orgId: 'org-northstar',
          nowMs: nowMs + 40_100,
        })
      ).json()) as { status: LockLiveStatus }
    ).status;
    expect(postBindStatus.version).toBe(2); // register + 1 unlock

    // 3. Old Worker A commits unlock during Worker B handoff (between getCommandOutcome and fenceRequestAttempt):
    //    Worker B's fenceRequestAttempt discovers committed command and reconciles without a second unlock
    const doorHandoff = await registerDoor(
      aliceToken,
      'zone-ns-cryo',
      nowMs + 50_000,
    );
    const handoffReqId = `req-d2-handoff-${crypto.randomUUID()}`;
    const handoffFp = await computeLockRequestFingerprint({
      orgId: 'org-northstar',
      zoneId: 'zone-ns-cryo',
      doorId: doorHandoff.id,
      employeeId: 'emp-101',
      deviceId,
      requestedAction: 'zone:unlock',
      actorAdminId: 'adm-alice',
    });
    const staleHandoffSec = Math.floor((nowMs + 15_000) / 1000);
    await typedEnv.DB.prepare(
      `INSERT INTO lock_access_requests (
         org_id, request_id, door_id, zone_id, employee_id, device_id,
         requested_action, request_fingerprint, actor_admin_id,
         status, attempt_generation, audit_recorded, created_at, updated_at
       ) VALUES (?, ?, ?, ?, ?, ?, 'zone:unlock', ?, 'adm-alice', 'RESERVED', 1, 0, ?, ?)`,
    )
      .bind(
        'org-northstar',
        handoffReqId,
        doorHandoff.id,
        'zone-ns-cryo',
        'emp-101',
        deviceId,
        handoffFp,
        staleHandoffSec,
        staleHandoffSec,
      )
      .run();

    let workerBUnlockCalls = 0;
    const handoffRaceEnv = makeTestEnv({
      LOCK_COORDINATOR: {
        idFromName: (name: string) => typedEnv.LOCK_COORDINATOR.idFromName(name),
        get: (id: DurableObjectId) => {
          const stub = typedEnv.LOCK_COORDINATOR.get(id);
          return {
            getDoorStatus: (
              orgId: string,
              zoneId: string,
              targetDoorId: string,
              ts?: number,
            ) => stub.getDoorStatus(orgId, zoneId, targetDoorId, ts),
            syncRegisteredDoor: (
              input: Parameters<typeof stub.syncRegisteredDoor>[0],
            ) => stub.syncRegisteredDoor(input),
            getCommandOutcome: async (
              input: Parameters<typeof stub.getCommandOutcome>[0],
            ) => {
              const res = await stub.getCommandOutcome(input);
              // Simulate Worker A committing right after Worker B saw found=false, before fenceRequestAttempt
              if (!res.found && input.doorId === doorHandoff.id) {
                await stub.unlockDoor({
                  orgId: 'org-northstar',
                  zoneId: 'zone-ns-cryo',
                  doorId: doorHandoff.id,
                  requestId: handoffReqId,
                  decisionId: 'dec-handoff-old-a',
                  employeeId: 'emp-101',
                  deviceId,
                  requestFingerprint: handoffFp,
                  attemptGeneration: 1,
                  nowMs: nowMs + 50_000,
                });
              }
              return res;
            },
            fenceRequestAttempt: (
              input: Parameters<typeof stub.fenceRequestAttempt>[0],
            ) => stub.fenceRequestAttempt(input),
            markFenceD1Failed: (
              input: Parameters<typeof stub.markFenceD1Failed>[0],
            ) => stub.markFenceD1Failed(input),
            unlockDoor: (input: Parameters<typeof stub.unlockDoor>[0]) => {
              workerBUnlockCalls += 1;
              return stub.unlockDoor(input);
            },
          };
        },
      } as unknown as Env['LOCK_COORDINATOR'],
    });

    const handoffRes = await handleWorkerFetch(
      await buildSignedRequest(
        'POST',
        `/api/locks/${doorHandoff.id}/access`,
        aliceToken,
        {
          orgId: 'org-northstar',
          nowMs: nowMs + 55_000,
          signedDevice: { deviceId, privateKey: deviceKeyPair.privateKey },
          body: { requestId: handoffReqId, action: 'zone:unlock' },
        },
      ),
      handoffRaceEnv,
      { fetcher: mockFetcher, nowMs: nowMs + 55_000 },
    );
    expect(handoffRes.status).toBe(200);
    expect(workerBUnlockCalls).toBe(0);
    expect(
      ((await handoffRes.json()) as LockAccessExecutionResponse).lockTransition,
    ).toBe('NONE_DUPLICATE_IDEMPOTENT');

    const handoffHist = await typedEnv.DB.prepare(
      'SELECT COUNT(*) AS cnt FROM lock_access_history WHERE org_id = ? AND request_id = ?',
    )
      .bind('org-northstar', handoffReqId)
      .first<{ cnt: number }>();
    expect(handoffHist?.cnt).toBe(1);

    // 4. DO unavailable during fencing -> preserves stale timestamp -> immediate retry recovers without 30s wait
    const doorDoFenceOut = await registerDoor(
      aliceToken,
      'zone-ns-cryo',
      nowMs + 60_000,
    );
    const fenceOutReqId = `req-d2-fenceout-${crypto.randomUUID()}`;
    const fenceOutFp = await computeLockRequestFingerprint({
      orgId: 'org-northstar',
      zoneId: 'zone-ns-cryo',
      doorId: doorDoFenceOut.id,
      employeeId: 'emp-101',
      deviceId,
      requestedAction: 'zone:unlock',
      actorAdminId: 'adm-alice',
    });
    const staleOutSec = Math.floor((nowMs + 20_000) / 1000);
    await typedEnv.DB.prepare(
      `INSERT INTO lock_access_requests (
         org_id, request_id, door_id, zone_id, employee_id, device_id,
         requested_action, request_fingerprint, actor_admin_id,
         status, attempt_generation, audit_recorded, created_at, updated_at
       ) VALUES (?, ?, ?, ?, ?, ?, 'zone:unlock', ?, 'adm-alice', 'RESERVED', 1, 0, ?, ?)`,
    )
      .bind(
        'org-northstar',
        fenceOutReqId,
        doorDoFenceOut.id,
        'zone-ns-cryo',
        'emp-101',
        deviceId,
        fenceOutFp,
        staleOutSec,
        staleOutSec,
      )
      .run();

    const fenceUnavailableEnv = makeTestEnv({
      LOCK_COORDINATOR: {
        idFromName: (name: string) => typedEnv.LOCK_COORDINATOR.idFromName(name),
        get: (id: DurableObjectId) => {
          const stub = typedEnv.LOCK_COORDINATOR.get(id);
          return {
            getDoorStatus: (
              orgId: string,
              zoneId: string,
              targetDoorId: string,
              ts?: number,
            ) => stub.getDoorStatus(orgId, zoneId, targetDoorId, ts),
            syncRegisteredDoor: (
              input: Parameters<typeof stub.syncRegisteredDoor>[0],
            ) => stub.syncRegisteredDoor(input),
            getCommandOutcome: (
              input: Parameters<typeof stub.getCommandOutcome>[0],
            ) => stub.getCommandOutcome(input),
            fenceRequestAttempt: async () => {
              throw new Error('DO unreachable during fencing');
            },
            markFenceD1Failed: (
              input: Parameters<typeof stub.markFenceD1Failed>[0],
            ) => stub.markFenceD1Failed(input),
            unlockDoor: (input: Parameters<typeof stub.unlockDoor>[0]) =>
              stub.unlockDoor(input),
          };
        },
      } as unknown as Env['LOCK_COORDINATOR'],
    });

    const fenceFailRes = await handleWorkerFetch(
      await buildSignedRequest(
        'POST',
        `/api/locks/${doorDoFenceOut.id}/access`,
        aliceToken,
        {
          orgId: 'org-northstar',
          nowMs: nowMs + 60_000,
          signedDevice: { deviceId, privateKey: deviceKeyPair.privateKey },
          body: { requestId: fenceOutReqId, action: 'zone:unlock' },
        },
      ),
      fenceUnavailableEnv,
      { fetcher: mockFetcher, nowMs: nowMs + 60_000 },
    );
    expect(fenceFailRes.status).toBe(503);
    expect(
      ((await fenceFailRes.json()) as LockAccessExecutionResponse)
        .lockTransition,
    ).toBe('AMBIGUOUS_RECONCILIATION_REQUIRED');

    // Immediate retry (only 100ms later, NOT waiting 30s!) succeeds cleanly once DO is reachable
    const immdRecoverRes = await callApi(
      'POST',
      `/api/locks/${doorDoFenceOut.id}/access`,
      aliceToken,
      {
        orgId: 'org-northstar',
        nowMs: nowMs + 60_100,
        signedDevice: { deviceId, privateKey: deviceKeyPair.privateKey },
        body: { requestId: fenceOutReqId, action: 'zone:unlock' },
      },
    );
    expect(immdRecoverRes.status).toBe(200);
    expect(
      ((await immdRecoverRes.json()) as LockAccessExecutionResponse)
        .lockTransition,
    ).toBe('LOCKED_TO_UNLOCKED');

    // 5. D1 failure after successful DO fencing -> blocks old gen, marks D1_FAILED, immediate retry recovers
    const doorD1AfterFence = await registerDoor(
      aliceToken,
      'zone-ns-cryo',
      nowMs + 70_000,
    );
    const d1FailReqId = `req-d2-d1fail-${crypto.randomUUID()}`;
    const d1FailFp = await computeLockRequestFingerprint({
      orgId: 'org-northstar',
      zoneId: 'zone-ns-cryo',
      doorId: doorD1AfterFence.id,
      employeeId: 'emp-101',
      deviceId,
      requestedAction: 'zone:unlock',
      actorAdminId: 'adm-alice',
    });
    const staleD1Sec = Math.floor((nowMs + 30_000) / 1000);
    await typedEnv.DB.prepare(
      `INSERT INTO lock_access_requests (
         org_id, request_id, door_id, zone_id, employee_id, device_id,
         requested_action, request_fingerprint, actor_admin_id,
         status, attempt_generation, audit_recorded, created_at, updated_at
       ) VALUES (?, ?, ?, ?, ?, ?, 'zone:unlock', ?, 'adm-alice', 'RESERVED', 1, 0, ?, ?)`,
    )
      .bind(
        'org-northstar',
        d1FailReqId,
        doorD1AfterFence.id,
        'zone-ns-cryo',
        'emp-101',
        deviceId,
        d1FailFp,
        staleD1Sec,
        staleD1Sec,
      )
      .run();

    const failCasDb = {
      prepare: (query: string) => {
        if (
          query.includes('UPDATE lock_access_requests') &&
          query.includes('SET status = \'RESERVED\'') &&
          query.includes('attempt_generation = ?')
        ) {
          const stmt = typedEnv.DB.prepare(query);
          return {
            bind: (...args: unknown[]) => {
              const bound = stmt.bind(...args);
              return {
                run: async () => {
                  throw new Error('Simulated D1 CAS failure after DO fence');
                },
                first: bound.first.bind(bound),
                all: bound.all.bind(bound),
                raw: bound.raw.bind(bound),
              };
            },
          } as unknown as D1PreparedStatement;
        }
        return typedEnv.DB.prepare(query);
      },
      exec: (q: string) => typedEnv.DB.exec(q),
      dump: () => typedEnv.DB.dump(),
      batch: (stmts: D1PreparedStatement[]) => typedEnv.DB.batch(stmts),
      withSession: (c?: string) => typedEnv.DB.withSession(c),
    } as unknown as D1Database;

    const d1FailOut = await handleWorkerFetch(
      await buildSignedRequest(
        'POST',
        `/api/locks/${doorD1AfterFence.id}/access`,
        aliceToken,
        {
          orgId: 'org-northstar',
          nowMs: nowMs + 70_000,
          signedDevice: { deviceId, privateKey: deviceKeyPair.privateKey },
          body: { requestId: d1FailReqId, action: 'zone:unlock' },
        },
      ),
      makeTestEnv({ DB: failCasDb }),
      { fetcher: mockFetcher, nowMs: nowMs + 70_000 },
    );
    expect(d1FailOut.status).toBe(503);
    expect(
      ((await d1FailOut.json()) as LockAccessExecutionResponse).reasonCode,
    ).toBe('d1_reservation_failed');

    // Old attempt gen 1 MUST still remain blocked by DO fence after D1 CAS failure
    const blockedGen1AfterD1Fail = await cryoStub.unlockDoor({
      orgId: 'org-northstar',
      zoneId: 'zone-ns-cryo',
      doorId: doorD1AfterFence.id,
      requestId: d1FailReqId,
      decisionId: 'dec-gen1-blocked',
      employeeId: 'emp-101',
      deviceId,
      requestFingerprint: d1FailFp,
      attemptGeneration: 1,
      nowMs: nowMs + 70_050,
    });
    expect(blockedGen1AfterD1Fail.ok).toBe(false);
    expect(blockedGen1AfterD1Fail.staleAttempt).toBe(true);

    // Immediate retry (only 100ms later!) with healthy D1 advances fence to gen 3 and succeeds once
    const d1RecoverRes = await callApi(
      'POST',
      `/api/locks/${doorD1AfterFence.id}/access`,
      aliceToken,
      {
        orgId: 'org-northstar',
        nowMs: nowMs + 70_100,
        signedDevice: { deviceId, privateKey: deviceKeyPair.privateKey },
        body: { requestId: d1FailReqId, action: 'zone:unlock' },
      },
    );
    expect(d1RecoverRes.status).toBe(200);
    expect(
      ((await d1RecoverRes.json()) as LockAccessExecutionResponse)
        .lockTransition,
    ).toBe('LOCKED_TO_UNLOCKED');

    // 6. Interrupted legacy migration (command_ok added with DEFAULT 0 before backfill) + repeated ensureSchema across DO restart
    const intDoId = typedEnv.LOCK_COORDINATOR.idFromName(
      getLockCoordinatorKey('org-legacy-int', 'zone-legacy-int'),
    );
    const intStub = typedEnv.LOCK_COORDINATOR.get(intDoId);
    await runInDurableObject(intStub, async (_instance, state) => {
      state.storage.sql.exec(`
        CREATE TABLE do_identity_binding (
          id INTEGER PRIMARY KEY CHECK (id = 1),
          org_id TEXT NOT NULL,
          zone_id TEXT NOT NULL,
          bound_at INTEGER NOT NULL
        );
        INSERT INTO do_identity_binding (id, org_id, zone_id, bound_at)
        VALUES (1, 'org-legacy-int', 'zone-legacy-int', 1000);

        CREATE TABLE locks_state (
          door_id TEXT PRIMARY KEY,
          name TEXT NOT NULL,
          registry_status TEXT NOT NULL,
          lock_state TEXT NOT NULL,
          relock_ttl_sec INTEGER NOT NULL DEFAULT 10,
          offline_mode INTEGER NOT NULL DEFAULT 0,
          unlocked_by TEXT,
          unlocked_decision_id TEXT,
          unlocked_at INTEGER,
          relock_at INTEGER,
          lockdown_reason TEXT,
          version INTEGER NOT NULL DEFAULT 1,
          updated_at INTEGER NOT NULL
        );
        INSERT INTO locks_state (door_id, name, registry_status, lock_state, relock_ttl_sec, offline_mode, version, updated_at)
        VALUES
          ('door-int-1', 'Interrupted Door 1', 'active', 'UNLOCKED', 15, 0, 2, 1000),
          ('door-int-2', 'Interrupted Door 2', 'active', 'LOCKDOWN', 15, 0, 1, 1001);

        -- Simulate interrupted pre-D.2 migration where ALTER TABLE added command_ok DEFAULT 0 before UPDATE ran
        CREATE TABLE lock_command_log (
          request_id TEXT PRIMARY KEY,
          door_id TEXT NOT NULL,
          command_type TEXT NOT NULL,
          transition TEXT NOT NULL,
          resulting_state TEXT NOT NULL,
          reason_code TEXT NOT NULL,
          decision_id TEXT,
          request_fingerprint TEXT,
          command_ok INTEGER NOT NULL DEFAULT 0,
          relock_at INTEGER,
          created_at INTEGER NOT NULL
        );
        INSERT INTO lock_command_log (request_id, door_id, command_type, transition, resulting_state, reason_code, decision_id, command_ok, created_at)
        VALUES
          ('req-int-ok', 'door-int-1', 'UNLOCK', 'LOCKED_TO_UNLOCKED', 'UNLOCKED', 'authorized_unlock', 'dec-int-1', 0, 1000),
          ('req-int-rej', 'door-int-2', 'UNLOCK', 'NONE_LOCKDOWN', 'LOCKDOWN', 'zone_lockdown_active', 'dec-int-2', 0, 1001);

        CREATE TABLE lock_events_ring (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          door_id TEXT,
          event_type TEXT NOT NULL,
          prev_state TEXT,
          next_state TEXT NOT NULL,
          actor_id TEXT,
          decision_id TEXT,
          reason_code TEXT NOT NULL,
          occurred_at INTEGER NOT NULL
        );
      `);
    });

    // Self-healing atomic backfill heals req-int-ok -> command_ok = 1 while keeping req-int-rej = 0
    const intOkReplay = await intStub.unlockDoor({
      orgId: 'org-legacy-int',
      zoneId: 'zone-legacy-int',
      doorId: 'door-int-1',
      requestId: 'req-int-ok',
      decisionId: 'dec-int-1',
      employeeId: 'emp-101',
      deviceId: 'dev-int',
      requestFingerprint: 'fp-int-1',
      nowMs: 2000,
    });
    expect(intOkReplay.ok).toBe(true);
    expect(intOkReplay.lockTransition).toBe('NONE_DUPLICATE_IDEMPOTENT');

    // Force DO restart and re-fetch stub so ensureSchema() runs repeatedly on the already-migrated DO
    await expect(
      runInDurableObject(intStub, async (_instance, state) => {
        state.abort('simulated DO restart after migration');
      }),
    ).rejects.toThrow();

    const postRestartIntStub = typedEnv.LOCK_COORDINATOR.get(intDoId);
    const intRejReplay = await postRestartIntStub.unlockDoor({
      orgId: 'org-legacy-int',
      zoneId: 'zone-legacy-int',
      doorId: 'door-int-2',
      requestId: 'req-int-rej',
      decisionId: 'dec-int-2',
      employeeId: 'emp-101',
      deviceId: 'dev-int',
      requestFingerprint: 'fp-int-2',
      nowMs: 3000,
    });
    expect(intRejReplay.ok).toBe(false);
    expect(intRejReplay.lockTransition).toBe('NONE_LOCKDOWN');

    // Also prove mid-transactionSync failure rolls back ALTER TABLE cleanly so next ensureSchema() recovers
    const rbDoId = typedEnv.LOCK_COORDINATOR.idFromName(
      getLockCoordinatorKey('org-legacy-rb', 'zone-legacy-rb'),
    );
    const rbStub = typedEnv.LOCK_COORDINATOR.get(rbDoId);
    await runInDurableObject(rbStub, async (_instance, state) => {
      state.storage.sql.exec(`
        CREATE TABLE do_identity_binding (
          id INTEGER PRIMARY KEY CHECK (id = 1),
          org_id TEXT NOT NULL,
          zone_id TEXT NOT NULL,
          bound_at INTEGER NOT NULL
        );
        INSERT INTO do_identity_binding (id, org_id, zone_id, bound_at)
        VALUES (1, 'org-legacy-rb', 'zone-legacy-rb', 1000);
        CREATE TABLE locks_state (
          door_id TEXT PRIMARY KEY,
          name TEXT NOT NULL,
          registry_status TEXT NOT NULL,
          lock_state TEXT NOT NULL,
          relock_ttl_sec INTEGER NOT NULL DEFAULT 10,
          offline_mode INTEGER NOT NULL DEFAULT 0,
          unlocked_by TEXT,
          unlocked_decision_id TEXT,
          unlocked_at INTEGER,
          relock_at INTEGER,
          lockdown_reason TEXT,
          version INTEGER NOT NULL DEFAULT 1,
          updated_at INTEGER NOT NULL
        );
        INSERT INTO locks_state (door_id, name, registry_status, lock_state, relock_ttl_sec, offline_mode, version, updated_at)
        VALUES ('door-rb-1', 'Rollback Door 1', 'active', 'UNLOCKED', 15, 0, 2, 1000);
        CREATE TABLE lock_command_log (
          request_id TEXT PRIMARY KEY,
          door_id TEXT NOT NULL,
          command_type TEXT NOT NULL,
          transition TEXT NOT NULL,
          resulting_state TEXT NOT NULL,
          reason_code TEXT NOT NULL,
          decision_id TEXT,
          created_at INTEGER NOT NULL
        );
        INSERT INTO lock_command_log (request_id, door_id, command_type, transition, resulting_state, reason_code, decision_id, created_at)
        VALUES ('req-rb-ok', 'door-rb-1', 'UNLOCK', 'LOCKED_TO_UNLOCKED', 'UNLOCKED', 'authorized_unlock', 'dec-rb-1', 1000);
      `);
      expect(() => {
        state.storage.transactionSync(() => {
          state.storage.sql.exec(
            'ALTER TABLE lock_command_log ADD COLUMN command_ok INTEGER NOT NULL DEFAULT 0',
          );
          throw new Error('simulated mid-migration crash');
        });
      }).toThrow();
    });

    const rbOkReplay = await rbStub.unlockDoor({
      orgId: 'org-legacy-rb',
      zoneId: 'zone-legacy-rb',
      doorId: 'door-rb-1',
      requestId: 'req-rb-ok',
      decisionId: 'dec-rb-1',
      employeeId: 'emp-101',
      deviceId: 'dev-rb',
      requestFingerprint: 'fp-rb-1',
      nowMs: 4000,
    });
    expect(rbOkReplay.ok).toBe(true);
    expect(rbOkReplay.lockTransition).toBe('NONE_DUPLICATE_IDEMPOTENT');
  });

  it('Batch D.3: recovers safely after double failure (D1 CAS + markFenceD1Failed) once stale DO fence expires', async () => {
    const t0 = Date.now() + 120 * 60 * 1000;
    const aliceToken = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      t0,
    );
    await configurePolicies(t0, { allowUnlock: true });
    await seedPosture(t0, true);

    const door = await registerDoor(aliceToken, 'zone-ns-cryo', t0);
    const reqId = `req-d3-doublefail-${crypto.randomUUID()}`;
    const fp = await computeLockRequestFingerprint({
      orgId: 'org-northstar',
      zoneId: 'zone-ns-cryo',
      doorId: door.id,
      employeeId: 'emp-101',
      deviceId,
      requestedAction: 'zone:unlock',
      actorAdminId: 'adm-alice',
    });

    const staleSec = Math.floor((t0 - 45_000) / 1000);
    await typedEnv.DB.prepare(
      `INSERT INTO lock_access_requests (
         org_id, request_id, door_id, zone_id, employee_id, device_id,
         requested_action, request_fingerprint, actor_admin_id,
         status, attempt_generation, audit_recorded, created_at, updated_at
       ) VALUES (?, ?, ?, ?, ?, ?, 'zone:unlock', ?, 'adm-alice', 'RESERVED', 1, 0, ?, ?)`,
    )
      .bind(
        'org-northstar',
        reqId,
        door.id,
        'zone-ns-cryo',
        'emp-101',
        deviceId,
        fp,
        staleSec,
        staleSec,
      )
      .run();

    // 1-3. Worker B fences generation 2 in DO, then D1 CAS fails, AND markFenceD1Failed fails
    const failCasDb = {
      prepare: (query: string) => {
        if (
          query.includes('UPDATE lock_access_requests') &&
          query.includes("SET status = 'RESERVED'") &&
          query.includes('attempt_generation = ?')
        ) {
          const stmt = typedEnv.DB.prepare(query);
          return {
            bind: (...args: unknown[]) => {
              const bound = stmt.bind(...args);
              return {
                run: async () => {
                  throw new Error('Simulated D1 CAS failure');
                },
                first: bound.first.bind(bound),
                all: bound.all.bind(bound),
                raw: bound.raw.bind(bound),
              };
            },
          } as unknown as D1PreparedStatement;
        }
        return typedEnv.DB.prepare(query);
      },
      exec: (q: string) => typedEnv.DB.exec(q),
      dump: () => typedEnv.DB.dump(),
      batch: (stmts: D1PreparedStatement[]) => typedEnv.DB.batch(stmts),
      withSession: (c?: string) => typedEnv.DB.withSession(c),
    } as unknown as D1Database;

    const failMarkDoNamespace = {
      idFromName: (name: string) => typedEnv.LOCK_COORDINATOR.idFromName(name),
      get: (id: DurableObjectId) => {
        const stub = typedEnv.LOCK_COORDINATOR.get(id);
        return {
          getDoorStatus: (
            orgId: string,
            zoneId: string,
            targetDoorId: string,
            ts?: number,
          ) => stub.getDoorStatus(orgId, zoneId, targetDoorId, ts),
          syncRegisteredDoor: (
            input: Parameters<typeof stub.syncRegisteredDoor>[0],
          ) => stub.syncRegisteredDoor(input),
          getCommandOutcome: (
            input: Parameters<typeof stub.getCommandOutcome>[0],
          ) => stub.getCommandOutcome(input),
          fenceRequestAttempt: (
            input: Parameters<typeof stub.fenceRequestAttempt>[0],
          ) => stub.fenceRequestAttempt(input),
          markFenceD1Failed: async () => {
            throw new Error('Simulated DO outage during markFenceD1Failed');
          },
          unlockDoor: (input: Parameters<typeof stub.unlockDoor>[0]) =>
            stub.unlockDoor(input),
        };
      },
    } as unknown as Env['LOCK_COORDINATOR'];

    const workerBRes = await handleWorkerFetch(
      await buildSignedRequest(
        'POST',
        `/api/locks/${door.id}/access`,
        aliceToken,
        {
          orgId: 'org-northstar',
          nowMs: t0,
          signedDevice: { deviceId, privateKey: deviceKeyPair.privateKey },
          body: { requestId: reqId, action: 'zone:unlock' },
        },
      ),
      makeTestEnv({ DB: failCasDb, LOCK_COORDINATOR: failMarkDoNamespace }),
      { fetcher: mockFetcher, nowMs: t0 },
    );
    expect(workerBRes.status).toBe(503);
    expect(
      ((await workerBRes.json()) as LockAccessExecutionResponse).reasonCode,
    ).toBe('d1_reservation_failed');

    // 4-5. DO is healthy again, but before 30s elapses the active gen-2 fence rejects takeover as request_in_progress
    const tooEarlyRes = await callApi(
      'POST',
      `/api/locks/${door.id}/access`,
      aliceToken,
      {
        orgId: 'org-northstar',
        nowMs: t0 + 10_000,
        signedDevice: { deviceId, privateKey: deviceKeyPair.privateKey },
        body: { requestId: reqId, action: 'zone:unlock' },
      },
    );
    expect(tooEarlyRes.status).toBe(409);
    expect(((await tooEarlyRes.json()) as { code: string }).code).toBe(
      'request_in_progress',
    );

    // 8. Generation 1 remains unable to unlock
    const cryoStub = typedEnv.LOCK_COORDINATOR.get(
      typedEnv.LOCK_COORDINATOR.idFromName(
        getLockCoordinatorKey('org-northstar', 'zone-ns-cryo'),
      ),
    );
    const gen1Blocked = await cryoStub.unlockDoor({
      orgId: 'org-northstar',
      zoneId: 'zone-ns-cryo',
      doorId: door.id,
      requestId: reqId,
      decisionId: 'dec-gen1-stale',
      employeeId: 'emp-101',
      deviceId,
      requestFingerprint: fp,
      attemptGeneration: 1,
      nowMs: t0 + 15_000,
    });
    expect(gen1Blocked.ok).toBe(false);
    expect(gen1Blocked.staleAttempt).toBe(true);
    expect(gen1Blocked.reasonCode).toBe('stale_request_attempt_fenced');

    // 6-7. Advance controlled clock to stale-fence expiry (t0 + 30s) -> Worker C recovers cleanly with gen 3
    const workerCRes = await callApi(
      'POST',
      `/api/locks/${door.id}/access`,
      aliceToken,
      {
        orgId: 'org-northstar',
        nowMs: t0 + 30_000,
        signedDevice: { deviceId, privateKey: deviceKeyPair.privateKey },
        body: { requestId: reqId, action: 'zone:unlock' },
      },
    );
    expect(workerCRes.status).toBe(200);
    const workerCBody = (await workerCRes.json()) as LockAccessExecutionResponse;
    expect(workerCBody.lockTransition).toBe('LOCKED_TO_UNLOCKED');
    expect(workerCBody.doorState).toBe('UNLOCKED');

    // 9-10. Exactly one unlock occurred, and D1 + DO converged on generation 3
    const doorStatus = (
      (await (
        await callApi('GET', `/api/locks/${door.id}/status`, aliceToken, {
          orgId: 'org-northstar',
          nowMs: t0 + 30_100,
        })
      ).json()) as { status: LockLiveStatus }
    ).status;
    expect(doorStatus.lockState).toBe('UNLOCKED');
    expect(doorStatus.version).toBe(2); // 1 register + 1 unlock

    const d1ReqRow = await typedEnv.DB.prepare(
      'SELECT status, attempt_generation, lock_transition, audit_recorded FROM lock_access_requests WHERE org_id = ? AND request_id = ?',
    )
      .bind('org-northstar', reqId)
      .first<{
        status: string;
        attempt_generation: number;
        lock_transition: string;
        audit_recorded: number;
      }>();
    expect(d1ReqRow).toEqual({
      status: 'FINALIZED',
      attempt_generation: 3,
      lock_transition: 'LOCKED_TO_UNLOCKED',
      audit_recorded: 1,
    });

    const histCount = await typedEnv.DB.prepare(
      'SELECT COUNT(*) AS cnt FROM lock_access_history WHERE org_id = ? AND request_id = ?',
    )
      .bind('org-northstar', reqId)
      .first<{ cnt: number }>();
    expect(histCount?.cnt).toBe(1);
  });
});
