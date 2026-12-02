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
  SmartLockRecord,
  WsTelemetryTicketResponse,
} from '../../shared/types/locks';
import { clearJwksCache } from '../../worker/auth/cfAccess';
import { encodeBytesToBase64Url } from '../../worker/auth/jwt';
import {
  buildCanonicalRequestString,
  buildEnrollmentChallengePayload,
  computePublicKeyFingerprint,
  sha256Hex,
} from '../../worker/devices/crypto';
import type { Env } from '../../worker/env';
import workerDefault, { handleWorkerFetch } from '../../worker/index';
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

describe('Phase 8 Security Remediation Batch E3: TTL/Clock Hardening, DO Key Encoding & Audit Immutability (P8-9, P8-12, F15)', () => {
  let signingKey: Awaited<ReturnType<typeof generateRsaSigningPair>>;
  let deviceKeyPair: CryptoKeyPair;
  let deviceId: string;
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

  const getIdentityByTokenSub = new Map<string, Record<string, unknown>>();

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
      return Response.json(
        getIdentityByTokenSub.get('cf-sub-emp-dana-101') ?? {},
      );
    }
    return new Response('Not found', { status: 404 });
  };

  async function issueCfJwt(
    email: string,
    sub: string,
    nowMs = Date.now(),
  ): Promise<string> {
    const nowSec = Math.floor(nowMs / 1000);
    return signRs256Jwt(
      {
        aud: [TEST_AUD],
        email,
        sub,
        iss: TEST_TEAM_DOMAIN,
        iat: nowSec - 60,
        exp: nowSec + 3600,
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
      headers?: Record<string, string>;
      nowMs?: number;
      envOverrides?: Partial<Env>;
    } = {},
  ): Promise<Response> {
    const headers = new Headers(options.headers);
    headers.set('Cf-Access-Jwt-Assertion', token);
    if (options.orgId) {
      headers.set('X-Org-Id', options.orgId);
    }
    let bodyStr: string | undefined;
    if (options.body !== undefined) {
      headers.set('Content-Type', 'application/json');
      bodyStr =
        typeof options.body === 'string'
          ? options.body
          : JSON.stringify(options.body);
    }
    const req = new Request(`https://aegisgate.example${path}`, {
      method,
      headers,
      body: bodyStr,
    });
    return handleWorkerFetch(req, makeTestEnv(options.envOverrides), {
      fetcher: mockFetcher,
      nowMs: options.nowMs ?? Date.now(),
    });
  }

  async function configureAllowPolicy(nowMs: number): Promise<void> {
    const frank = await issueCfJwt(
      'frank.hale@northstar.example',
      'cf-sub-frank-005',
      nowMs,
    );
    await typedEnv.DB.prepare(
      `UPDATE policies SET status = 'inactive' WHERE org_id = 'org-northstar'`,
    ).run();

    const createRes = await callApi('POST', '/api/policies', frank, {
      orgId: 'org-northstar',
      nowMs,
      body: {
        name: `E3 Unlock Policy ${crypto.randomUUID()}`,
        zoneId: null,
        requiredRoleId: 'role-ns-it',
        requiredPermission: 'zone:unlock',
        requireZoneAccessGrant: false,
        maxRiskScore: 100,
        priority: 20,
      },
    });
    expect(createRes.status).toBe(201);
  }

  async function seedPosture(nowMs: number): Promise<void> {
    const alice = await issueCfJwt(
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
      device_id: 'cf-dev-e3-001',
      is_warp: true,
      devicePosture: {
        r1: { type: 'warp', success: true, timestamp: nowIso },
        r2: { type: 'disk_encryption', success: true, timestamp: nowIso },
        r3: { type: 'firewall', success: true, timestamp: nowIso },
        r4: { type: 'os_version', success: true, timestamp: nowIso },
      },
    });
    const postureRes = await callApi('POST', '/api/posture/evaluate', alice, {
      orgId: 'org-northstar',
      nowMs,
      body: { deviceId, deviceAccessJwt: danaJwt },
    });
    expect(postureRes.status).toBe(200);
  }

  async function callSignedAccess(
    doorId: string,
    token: string,
    bodyObj: Record<string, unknown>,
    options: {
      nowMs?: number;
      orgId?: string;
      extraHeaders?: Record<string, string>;
      useDefaultFetch?: boolean;
      fetcherForProduction?: typeof fetch;
    } = {},
  ): Promise<Response> {
    const nowMs = options.nowMs ?? Date.now();
    const ts = String(nowMs);
    const nonce = `nonce-e3-${++nonceCounter}-${crypto.randomUUID()}`;
    const path = `/api/locks/${doorId}/access`;
    const fullPath = options.useDefaultFetch
      ? `${path}?nowMs=9999999999999`
      : path;
    const bodyStr = JSON.stringify(bodyObj);
    const bodyHashHex = await sha256Hex(new TextEncoder().encode(bodyStr));
    const effectiveOrgId = options.orgId ?? 'org-northstar';
    const canonical = buildCanonicalRequestString({
      method: 'POST',
      requestPath: fullPath,
      bodyHashHex,
      deviceId,
      orgId: effectiveOrgId,
      host: 'aegisgate.example',
      environment: 'production',
      timestampMs: ts,
      nonce,
    });
    const sig = await signEcPayload(deviceKeyPair.privateKey, canonical);

    const headers = new Headers(options.extraHeaders);
    headers.set('Cf-Access-Jwt-Assertion', token);
    headers.set('X-Org-Id', effectiveOrgId);
    headers.set('Content-Type', 'application/json');
    headers.set('X-Device-Id', deviceId);
    headers.set('X-Device-Timestamp', ts);
    headers.set('X-Device-Nonce', nonce);
    headers.set('X-Device-Signature', sig);
    headers.set('X-Device-Signature-Version', 'v2');

    if (options.useDefaultFetch) {
      const req = new Request(`https://aegisgate.example${fullPath}`, {
        method: 'POST',
        headers,
        body: bodyStr,
      });
      // workerDefault.fetch takes NO authOptions argument
      const prevFetch = globalThis.fetch;
      if (options.fetcherForProduction) {
        globalThis.fetch = options.fetcherForProduction;
      }
      try {
        return await workerDefault.fetch(req, makeTestEnv());
      } finally {
        globalThis.fetch = prevFetch;
      }
    }

    return callApi('POST', path, token, {
      orgId: effectiveOrgId,
      nowMs,
      body: bodyStr,
      headers: {
        ...options.extraHeaders,
        'X-Device-Id': deviceId,
        'X-Device-Timestamp': ts,
        'X-Device-Nonce': nonce,
        'X-Device-Signature': sig,
        'X-Device-Signature-Version': 'v2',
      },
    });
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
    await applySqlScript(typedEnv.DB, migration0018);
    await applySqlScript(typedEnv.DB, seedSql);
    signingKey = await generateRsaSigningPair('e3-key-1');

    // Insert pre-migration audit records BEFORE applying 0017 to verify migration preserves existing records
    await typedEnv.DB.batch([
      typedEnv.DB.prepare(
        `INSERT INTO lock_access_history (
           id, org_id, request_id, decision_id, actor_admin_id, employee_id, device_id,
           door_id, zone_id, access_decision, lock_transition, resulting_state, reason_code, recorded_at
         ) VALUES (
           'lhist-pre-0017', 'org-northstar', 'req-pre-0017', 'dec-pre-0017', 'adm-alice', 'emp-101', 'dev-pre',
           'door-pre-0017', 'zone-ns-cryo', 'ALLOW', 'LOCKED_TO_UNLOCKED', 'UNLOCKED', 'authorized_unlock', 1700000000
         )`,
      ),
      typedEnv.DB.prepare(
        `INSERT INTO lock_admin_actions (
           id, org_id, actor_admin_id, zone_id, door_id, action_type, reason, affected_doors_count, created_at
         ) VALUES (
           'lact-pre-0017', 'org-northstar', 'adm-frank-owner', 'zone-ns-cryo', 'door-pre-0017',
           'DOOR_REGISTERED', 'Pre-0017 audit record', 1, 1700000000
         )`,
      ),
    ]);

    await applySqlExec(typedEnv.DB, migration0017);

    // Enroll one trusted device for live F15 unlock tests
    const nowMs = Date.now();
    const alice = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      nowMs,
    );
    deviceKeyPair = (await crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' },
      true,
      ['sign', 'verify'],
    )) as CryptoKeyPair;
    const pubJwk = (await crypto.subtle.exportKey(
      'jwk',
      deviceKeyPair.publicKey,
    )) as EcP256PublicJwk;

    const initRes = await callApi('POST', '/api/devices/enroll/initiate', alice, {
      orgId: 'org-northstar',
      nowMs,
      body: {
        employeeId: 'emp-101',
        deviceName: 'E3 Test Tablet',
        platform: 'ios',
      },
    });
    expect(initRes.status).toBe(201);
    const challenge = (await initRes.json()) as EnrollmentChallengeResponse;
    const fp = await computePublicKeyFingerprint(pubJwk);
    const payload = buildEnrollmentChallengePayload({
      challengeId: challenge.challengeId,
      challengeNonce: challenge.challengeNonce,
      orgId: 'org-northstar',
      employeeId: 'emp-101',
      keyFingerprint: fp,
    });
    const sig = await signEcPayload(deviceKeyPair.privateKey, payload);
    const compRes = await callApi('POST', '/api/devices/enroll/complete', alice, {
      orgId: 'org-northstar',
      nowMs,
      body: {
        challengeId: challenge.challengeId,
        publicKeyJwk: pubJwk,
        signature: sig,
        cfDeviceId: 'cf-dev-e3-001',
      },
    });
    expect(compRes.status).toBe(201);
    deviceId = ((await compRes.json()) as { device: DeviceRecord }).device.id;
  });

  beforeEach(async () => {
    clearJwksCache();
    await typedEnv.DB.prepare(
      `UPDATE zones SET status = 'normal' WHERE org_id = 'org-northstar'`,
    ).run();
    const cryoStub = typedEnv.LOCK_COORDINATOR.get(
      typedEnv.LOCK_COORDINATOR.idFromName(
        getLockCoordinatorKey('org-northstar', 'zone-ns-cryo'),
      ),
    );
    await cryoStub.setTestClockMs(null);
    await cryoStub.releaseZoneLockdown({
      orgId: 'org-northstar',
      zoneId: 'zone-ns-cryo',
      actorAdminId: 'adm-frank-owner',
      reason: 'e3_test_reset',
      nowMs: Date.now(),
    });
  });

  it('P8-9 (TTL Boundaries): accepts 1s and 300s, and rejects 0, -1, 301, floats, NaN, and Infinity across HTTP and DO', async () => {
    const nowMs = Date.now();
    const alice = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      nowMs,
    );

    // 1. Valid boundaries: 1s and 300s accepted at API + DO
    const minRes = await callApi('POST', '/api/locks', alice, {
      orgId: 'org-northstar',
      nowMs,
      body: { zoneId: 'zone-ns-cryo', name: `E3 Door Min ${crypto.randomUUID()}`, relockTtlSec: 1 },
    });
    expect(minRes.status).toBe(201);
    const minDoor = ((await minRes.json()) as { door: SmartLockRecord }).door;
    expect(minDoor.relockTtlSec).toBe(1);

    const maxRes = await callApi('POST', '/api/locks', alice, {
      orgId: 'org-northstar',
      nowMs,
      body: { zoneId: 'zone-ns-cryo', name: `E3 Door Max ${crypto.randomUUID()}`, relockTtlSec: 300 },
    });
    expect(maxRes.status).toBe(201);
    const maxDoor = ((await maxRes.json()) as { door: SmartLockRecord }).door;
    expect(maxDoor.relockTtlSec).toBe(300);

    // 2. Invalid TTLs rejected at HTTP boundary (400)
    for (const invalidHttpTtl of [0, -1, 301, 1.5, '10']) {
      const badRes = await callApi('POST', '/api/locks', alice, {
        orgId: 'org-northstar',
        nowMs,
        body: {
          zoneId: 'zone-ns-cryo',
          name: `E3 Invalid ${String(invalidHttpTtl)} ${crypto.randomUUID()}`,
          relockTtlSec: invalidHttpTtl,
        },
      });
      expect(badRes.status).toBe(400);
    }

    // 3. Direct DO checks for syncRegisteredDoor and unlockDoor (0, -1, 301, 1.5, NaN, Infinity, -Infinity)
    const stub = typedEnv.LOCK_COORDINATOR.get(
      typedEnv.LOCK_COORDINATOR.idFromName(
        getLockCoordinatorKey('org-northstar', 'zone-ns-cryo'),
      ),
    );

    for (const badTtl of [0, -1, 301, 1.5, Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
      const syncBad = await stub.syncRegisteredDoor({
        orgId: 'org-northstar',
        zoneId: 'zone-ns-cryo',
        doorId: `door-bad-${crypto.randomUUID()}`,
        name: 'Bad TTL Door',
        registryStatus: 'active',
        relockTtlSec: badTtl,
        offlineMode: false,
        zoneInLockdown: false,
        actorAdminId: 'adm-alice',
        nowMs,
      });
      expect(syncBad.ok).toBe(false);
      expect(syncBad.error).toBe('invalid_relock_ttl');

      const unlockBad = await stub.unlockDoor({
        orgId: 'org-northstar',
        zoneId: 'zone-ns-cryo',
        doorId: minDoor.id,
        requestId: `req-bad-ttl-${crypto.randomUUID()}`,
        decisionId: `dec-bad-ttl-${crypto.randomUUID()}`,
        employeeId: 'emp-101',
        deviceId,
        requestFingerprint: 'fp-bad-ttl',
        relockTtlSec: badTtl,
        nowMs,
      });
      expect(unlockBad.ok).toBe(false);
      expect(unlockBad.reasonCode).toBe('invalid_relock_ttl');
      expect(unlockBad.relockAt).toBeNull();

      const status = await stub.getDoorStatus('org-northstar', 'zone-ns-cryo', minDoor.id, nowMs);
      expect(status.door?.lockState).toBe('LOCKED');
      expect(status.door?.relockAt).toBeNull();
    }

    // 4. Valid 1s and 300s unlocks compute exact relock_at deadlines
    const uMin = await stub.unlockDoor({
      orgId: 'org-northstar',
      zoneId: 'zone-ns-cryo',
      doorId: minDoor.id,
      requestId: `req-ttl-1s-${crypto.randomUUID()}`,
      decisionId: `dec-ttl-1s-${crypto.randomUUID()}`,
      employeeId: 'emp-101',
      deviceId,
      requestFingerprint: 'fp-ttl-1s',
      relockTtlSec: 1,
      nowMs,
    });
    expect(uMin.ok).toBe(true);
    expect(uMin.relockAt).toBe(nowMs + 1000);

    const uMax = await stub.unlockDoor({
      orgId: 'org-northstar',
      zoneId: 'zone-ns-cryo',
      doorId: maxDoor.id,
      requestId: `req-ttl-300s-${crypto.randomUUID()}`,
      decisionId: `dec-ttl-300s-${crypto.randomUUID()}`,
      employeeId: 'emp-101',
      deviceId,
      requestFingerprint: 'fp-ttl-300s',
      relockTtlSec: 300,
      nowMs,
    });
    expect(uMax.ok).toBe(true);
    expect(uMax.relockAt).toBe(nowMs + 300_000);

    // 5. Legacy/corrupted SQLite relock_ttl_sec fails closed on unlockDoor without leaving UNLOCKED door
    await runInDurableObject(stub, async (_inst, state) => {
      state.storage.sql.exec(
        'UPDATE locks_state SET relock_ttl_sec = 0 WHERE door_id = ?',
        maxDoor.id,
      );
    });
    await stub.manualRelockDoor({
      orgId: 'org-northstar',
      zoneId: 'zone-ns-cryo',
      doorId: maxDoor.id,
      actorAdminId: 'adm-alice',
      reason: 'reset_for_corrupt_ttl_test',
      nowMs: nowMs + 100,
    });
    const corruptUnlock = await stub.unlockDoor({
      orgId: 'org-northstar',
      zoneId: 'zone-ns-cryo',
      doorId: maxDoor.id,
      requestId: `req-corrupt-ttl-${crypto.randomUUID()}`,
      decisionId: `dec-corrupt-ttl-${crypto.randomUUID()}`,
      employeeId: 'emp-101',
      deviceId,
      requestFingerprint: 'fp-corrupt-ttl',
      nowMs: nowMs + 200,
    });
    expect(corruptUnlock.ok).toBe(false);
    expect(corruptUnlock.reasonCode).toBe('invalid_relock_ttl');
    expect(corruptUnlock.resultingState).toBe('LOCKED');
  });

  it('P8-9 (Clock Validation & Trusted DO Clock): rejects invalid nowMs, preserves internal test clock, and ignores overrides in production', async () => {
    const nowMs = Date.now();
    const alice = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      nowMs,
    );
    const doorRes = await callApi('POST', '/api/locks', alice, {
      orgId: 'org-northstar',
      nowMs,
      body: { zoneId: 'zone-ns-cryo', name: `E3 Clock Door ${crypto.randomUUID()}`, relockTtlSec: 30 },
    });
    const door = ((await doorRes.json()) as { door: SmartLockRecord }).door;
    const stub = typedEnv.LOCK_COORDINATOR.get(
      typedEnv.LOCK_COORDINATOR.idFromName(
        getLockCoordinatorKey('org-northstar', 'zone-ns-cryo'),
      ),
    );

    // 1. Invalid nowMs values fail closed across DO RPCs
    for (const badNow of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY, 0, -500]) {
      const syncBad = await stub.syncRegisteredDoor({
        orgId: 'org-northstar',
        zoneId: 'zone-ns-cryo',
        doorId: door.id,
        name: door.name,
        registryStatus: 'active',
        relockTtlSec: 30,
        offlineMode: false,
        zoneInLockdown: false,
        actorAdminId: 'adm-alice',
        nowMs: badNow,
      });
      expect(syncBad.ok).toBe(false);
      expect(syncBad.error).toBe('invalid_clock_timestamp');

      const unlockBad = await stub.unlockDoor({
        orgId: 'org-northstar',
        zoneId: 'zone-ns-cryo',
        doorId: door.id,
        requestId: `req-bad-clock-${crypto.randomUUID()}`,
        decisionId: `dec-bad-clock-${crypto.randomUUID()}`,
        employeeId: 'emp-101',
        deviceId,
        requestFingerprint: 'fp-bad-clock',
        nowMs: badNow,
      });
      expect(unlockBad.ok).toBe(false);
      expect(unlockBad.reasonCode).toBe('invalid_clock_timestamp');

      const statusBad = await stub.getDoorStatus('org-northstar', 'zone-ns-cryo', door.id, badNow);
      expect(statusBad.ok).toBe(false);
      expect(statusBad.error).toBe('invalid_clock_timestamp');

      const genBad = await stub.getTelemetryGeneration('org-northstar', 'zone-ns-cryo', badNow);
      expect(genBad.ok).toBe(false);
      expect(genBad.error).toBe('invalid_clock_timestamp');

      const barrierBad = await stub.beginTelemetryRevocationBarrier('org-northstar', 'zone-ns-cryo', 'test', badNow);
      expect(barrierBad.ok).toBe(false);
      expect(barrierBad.error).toBe('invalid_clock_timestamp');

      const testClockBad = await stub.setTestClockMs(badNow);
      expect(testClockBad.ok).toBe(false);
      expect(testClockBad.error).toBe('invalid_clock_timestamp');
    }

    // 2. Controlled internal test clock works deterministically in non-production DO env
    const baseMs = nowMs;
    expect((await stub.setTestClockMs(baseMs)).ok).toBe(true);
    const u1 = await stub.unlockDoor({
      orgId: 'org-northstar',
      zoneId: 'zone-ns-cryo',
      doorId: door.id,
      requestId: `req-testclock-${crypto.randomUUID()}`,
      decisionId: `dec-testclock-${crypto.randomUUID()}`,
      employeeId: 'emp-101',
      deviceId,
      requestFingerprint: 'fp-testclock',
      relockTtlSec: 10,
    });
    expect(u1.ok).toBe(true);
    expect(u1.relockAt).toBe(baseMs + 10_000);

    // Advance internal test clock past deadline and trigger alarm()
    expect((await stub.setTestClockMs(baseMs + 11_000)).ok).toBe(true);
    await runInDurableObject(stub, async (inst) => {
      await inst.alarm();
    });
    const afterAlarm = await stub.getDoorStatus('org-northstar', 'zone-ns-cryo', door.id);
    expect(afterAlarm.door?.lockState).toBe('LOCKED');

    // 3. In production DO environment, setTestClockMs is rejected and caller-supplied future nowMs is ignored
    await runInDurableObject(stub, async (inst) => {
      const targetEnv = (inst as unknown as { env: { ENVIRONMENT: string; __origEnv?: string } }).env;
      targetEnv.__origEnv = targetEnv.ENVIRONMENT;
      targetEnv.ENVIRONMENT = 'production';
    });
    try {
      const prodClockAttempt = await stub.setTestClockMs(nowMs + 500_000);
      expect(prodClockAttempt.ok).toBe(false);
      expect(prodClockAttempt.error).toBe('test_clock_forbidden_in_production');

      // Attempt to backdate/future-date unlockDoor to +500_000ms while ENVIRONMENT='production'
      const realBefore = Date.now();
      const prodUnlock = await stub.unlockDoor({
        orgId: 'org-northstar',
        zoneId: 'zone-ns-cryo',
        doorId: door.id,
        requestId: `req-prodclock-${crypto.randomUUID()}`,
        decisionId: `dec-prodclock-${crypto.randomUUID()}`,
        employeeId: 'emp-101',
        deviceId,
        requestFingerprint: 'fp-prodclock',
        relockTtlSec: 30,
        nowMs: realBefore + 500_000,
      });
      const realAfter = Date.now();
      expect(prodUnlock.ok).toBe(true);
      expect(prodUnlock.relockAt).toBeGreaterThanOrEqual(realBefore + 30_000);
      expect(prodUnlock.relockAt).toBeLessThanOrEqual(realAfter + 30_000);
    } finally {
      await runInDurableObject(stub, async (inst) => {
        const targetEnv = (inst as unknown as { env: { ENVIRONMENT: string; __origEnv?: string } }).env;
        if (targetEnv.__origEnv !== undefined) {
          targetEnv.ENVIRONMENT = targetEnv.__origEnv;
        }
      });
    }
  });

  it('F15: external callers cannot override production server/DO clock via body, query, headers, or worker entrypoint', async () => {
    const nowMs = Date.now();
    await configureAllowPolicy(nowMs);
    await seedPosture(nowMs);
    const alice = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      nowMs,
    );

    // 1. Register door via default production worker fetch with spoofed query/body/header timestamps
    const registerReq = new Request(
      'https://aegisgate.example/api/locks?nowMs=1000000000000',
      {
        method: 'POST',
        headers: {
          'Cf-Access-Jwt-Assertion': alice,
          'X-Org-Id': 'org-northstar',
          'Content-Type': 'application/json',
          'X-Now-Ms': '1000000000000',
        },
        body: JSON.stringify({
          zoneId: 'zone-ns-cryo',
          name: `E3 F15 Door ${crypto.randomUUID()}`,
          relockTtlSec: 30,
          nowMs: 1000000000000,
        }),
      },
    );

    const prevFetch = globalThis.fetch;
    globalThis.fetch = mockFetcher;
    let regRes: Response;
    const beforeRegSec = Math.floor(Date.now() / 1000);
    try {
      regRes = await workerDefault.fetch(registerReq, makeTestEnv());
    } finally {
      globalThis.fetch = prevFetch;
    }
    const afterRegSec = Math.floor(Date.now() / 1000);
    expect(regRes.status).toBe(201);
    const door = ((await regRes.json()) as { door: SmartLockRecord }).door;
    expect(door.createdAt).toBeGreaterThanOrEqual(beforeRegSec);
    expect(door.createdAt).toBeLessThanOrEqual(afterRegSec);

    // 2. Execute unlock via default entrypoint with attacker-supplied nowMs in JSON body & query & header
    const beforeUnlockMs = Date.now();
    const accessRes = await callSignedAccess(
      door.id,
      alice,
      {
        requestId: `req-f15-${crypto.randomUUID()}`,
        action: 'zone:unlock',
        nowMs: beforeUnlockMs + 999_999_000,
      },
      {
        nowMs: beforeUnlockMs,
        extraHeaders: { 'X-Now-Ms': String(beforeUnlockMs + 999_999_000) },
        useDefaultFetch: true,
        fetcherForProduction: mockFetcher,
      },
    );
    const afterUnlockMs = Date.now();
    expect(accessRes.status).toBe(200);
    const accessBody = (await accessRes.json()) as LockAccessExecutionResponse;
    expect(accessBody.relockAt).toBeGreaterThanOrEqual(beforeUnlockMs + 30_000);
    expect(accessBody.relockAt).toBeLessThanOrEqual(afterUnlockMs + 30_000);

    // 3. Request telemetry ticket via default entrypoint with spoofed timestamp params -> expiresAt stays server-now + 30s
    const beforeTicketSec = Math.floor(Date.now() / 1000);
    globalThis.fetch = mockFetcher;
    let ticketRes: Response;
    try {
      ticketRes = await workerDefault.fetch(
        new Request('https://aegisgate.example/api/ws/ticket?nowMs=1000', {
          method: 'POST',
          headers: {
            'Cf-Access-Jwt-Assertion': alice,
            'X-Org-Id': 'org-northstar',
            'Content-Type': 'application/json',
            'X-Now-Ms': '1000',
          },
          body: JSON.stringify({ zoneId: 'zone-ns-cryo', nowMs: 1000 }),
        }),
        makeTestEnv(),
      );
    } finally {
      globalThis.fetch = prevFetch;
    }
    const afterTicketSec = Math.floor(Date.now() / 1000);
    expect(ticketRes.status).toBe(201);
    const ticketBody = (await ticketRes.json()) as WsTelemetryTicketResponse;
    expect(ticketBody.expiresAt).toBeGreaterThanOrEqual(beforeTicketSec + 30);
    expect(ticketBody.expiresAt).toBeLessThanOrEqual(afterTicketSec + 30);
  });

  it('P8-12 (DO Key Encoding): preserves legacy UUID/alphanumeric keys, prevents delimiter collisions, and validates identifiers', () => {
    // 1. Existing seed and UUID identifiers retain exact legacy DO key names
    expect(getLockCoordinatorKey('org-northstar', 'zone-ns-cryo')).toBe(
      'lock:org-northstar:zone-ns-cryo',
    );
    expect(
      getLockCoordinatorKey(
        'org-550e8400-e29b-41d4-a716-446655440000',
        'zone-123e4567-e29b-12d3-a456-426614174000',
      ),
    ).toBe(
      'lock:org-550e8400-e29b-41d4-a716-446655440000:zone-123e4567-e29b-12d3-a456-426614174000',
    );

    // 2. Delimiter-collision combinations map injectively to distinct DO names and never collide with legacy format
    const pairs: Array<[string, string]> = [
      ['org:a', 'zone:b'],
      ['org', 'a:zone:b'],
      ['org:a:zone', 'b'],
      ['v2:org', 'zone'],
      ['org%3Aa', 'zone:b'],
      ['org:v2', 'zone'],
    ];
    const encodedKeys = pairs.map(([o, z]) => getLockCoordinatorKey(o, z));
    expect(new Set(encodedKeys).size).toBe(pairs.length);
    for (const k of encodedKeys) {
      expect(k.startsWith('lock:v2:')).toBe(true);
      expect(k.split(':').length).toBe(4);
    }

    // Also verify distinct idFromName DO IDs for delimiter collisions
    const id1 = typedEnv.LOCK_COORDINATOR.idFromName(
      getLockCoordinatorKey('a:b', 'c'),
    ).toString();
    const id2 = typedEnv.LOCK_COORDINATOR.idFromName(
      getLockCoordinatorKey('a', 'b:c'),
    ).toString();
    expect(id1).not.toBe(id2);

    // 3. Invalid identifiers rejected consistently
    for (const [badOrg, badZone] of [
      ['', 'zone-1'],
      ['org-1', ''],
      ['   ', 'zone-1'],
      [' org-1', 'zone-1'],
      ['org-1\n', 'zone-1'],
      ['a'.repeat(129), 'zone-1'],
    ]) {
      expect(() => getLockCoordinatorKey(badOrg, badZone)).toThrow();
    }
  });

  it('P8-12 (Audit Immutability): enforces BEFORE UPDATE/DELETE triggers, blocks cascading delete loss, preserves pre-0017 rows, and allows INSERT / INSERT OR IGNORE', async () => {
    // 1. Pre-migration rows from beforeAll were preserved across applying migration 0017
    const preHist = await typedEnv.DB.prepare(
      `SELECT id, lock_transition, reason_code FROM lock_access_history WHERE id = 'lhist-pre-0017'`,
    ).first<{ id: string; lock_transition: string; reason_code: string }>();
    expect(preHist?.id).toBe('lhist-pre-0017');
    expect(preHist?.reason_code).toBe('authorized_unlock');

    const preAdmin = await typedEnv.DB.prepare(
      `SELECT id, action_type, reason FROM lock_admin_actions WHERE id = 'lact-pre-0017'`,
    ).first<{ id: string; action_type: string; reason: string }>();
    expect(preAdmin?.id).toBe('lact-pre-0017');
    expect(preAdmin?.action_type).toBe('DOOR_REGISTERED');

    // 2. UPDATE rejected on both lock_access_history and lock_admin_actions
    await expect(
      typedEnv.DB.prepare(
        `UPDATE lock_access_history SET reason_code = 'tampered' WHERE id = 'lhist-pre-0017'`,
      ).run(),
    ).rejects.toThrow(/append-only/);

    await expect(
      typedEnv.DB.prepare(
        `UPDATE lock_admin_actions SET reason = 'tampered' WHERE id = 'lact-pre-0017'`,
      ).run(),
    ).rejects.toThrow(/append-only/);

    // 3. Direct DELETE rejected on both lock_access_history and lock_admin_actions
    await expect(
      typedEnv.DB.prepare(
        `DELETE FROM lock_access_history WHERE id = 'lhist-pre-0017'`,
      ).run(),
    ).rejects.toThrow(/append-only/);

    await expect(
      typedEnv.DB.prepare(
        `DELETE FROM lock_admin_actions WHERE id = 'lact-pre-0017'`,
      ).run(),
    ).rejects.toThrow(/append-only/);

    // 4. ON DELETE CASCADE on parent organization cannot silently wipe audit history
    await expect(
      typedEnv.DB.prepare(`DELETE FROM organizations WHERE id = 'org-northstar'`).run(),
    ).rejects.toThrow(/append-only/);

    // 5. Normal INSERT and deterministic INSERT OR IGNORE continue working
    const histId = `lhist-e3-${crypto.randomUUID()}`;
    const reqId = `req-e3-hist-${crypto.randomUUID()}`;
    await typedEnv.DB.prepare(
      `INSERT OR IGNORE INTO lock_access_history (
         id, org_id, request_id, decision_id, actor_admin_id, employee_id, device_id,
         door_id, zone_id, access_decision, lock_transition, resulting_state, reason_code, recorded_at
       ) VALUES (?, 'org-northstar', ?, 'dec-e3', 'adm-alice', 'emp-101', 'dev-e3',
                 'door-e3', 'zone-ns-cryo', 'DENY', 'NONE_DENIED', 'LOCKED', 'policy_deny', 1700000100)`,
    )
      .bind(histId, reqId)
      .run();

    // Duplicate INSERT OR IGNORE on conflicting id/request_id does not error and keeps original record
    await typedEnv.DB.prepare(
      `INSERT OR IGNORE INTO lock_access_history (
         id, org_id, request_id, decision_id, actor_admin_id, employee_id, device_id,
         door_id, zone_id, access_decision, lock_transition, resulting_state, reason_code, recorded_at
       ) VALUES (?, 'org-northstar', ?, 'dec-e3-dup', 'adm-alice', 'emp-101', 'dev-e3',
                 'door-e3', 'zone-ns-cryo', 'ALLOW', 'LOCKED_TO_UNLOCKED', 'UNLOCKED', 'tampered', 1700000200)`,
    )
      .bind(histId, reqId)
      .run();

    const storedHist = await typedEnv.DB.prepare(
      `SELECT reason_code FROM lock_access_history WHERE id = ?`,
    )
      .bind(histId)
      .first<{ reason_code: string }>();
    expect(storedHist?.reason_code).toBe('policy_deny');

    const adminActionId = `lact-e3-${crypto.randomUUID()}`;
    await typedEnv.DB.prepare(
      `INSERT OR IGNORE INTO lock_admin_actions (
         id, org_id, actor_admin_id, zone_id, door_id, action_type, reason, affected_doors_count, created_at
       ) VALUES (?, 'org-northstar', 'adm-frank-owner', 'zone-ns-cryo', NULL,
                 'ZONE_LOCKDOWN_ACTIVATED', 'E3 immutability test', 1, 1700000100)`,
    )
      .bind(adminActionId)
      .run();
    await typedEnv.DB.prepare(
      `INSERT OR IGNORE INTO lock_admin_actions (
         id, org_id, actor_admin_id, zone_id, door_id, action_type, reason, affected_doors_count, created_at
       ) VALUES (?, 'org-northstar', 'adm-frank-owner', 'zone-ns-cryo', NULL,
                 'ZONE_LOCKDOWN_RELEASED', 'Duplicate ignored', 0, 1700000200)`,
    )
      .bind(adminActionId)
      .run();

    const storedAdmin = await typedEnv.DB.prepare(
      `SELECT action_type FROM lock_admin_actions WHERE id = ?`,
    )
      .bind(adminActionId)
      .first<{ action_type: string }>();
    expect(storedAdmin?.action_type).toBe('ZONE_LOCKDOWN_ACTIVATED');

    // Verify original pre-migration rows are completely unaltered
    const stillPreHist = await typedEnv.DB.prepare(
      `SELECT reason_code FROM lock_access_history WHERE id = 'lhist-pre-0017'`,
    ).first<{ reason_code: string }>();
    expect(stillPreHist?.reason_code).toBe('authorized_unlock');
  });
});
