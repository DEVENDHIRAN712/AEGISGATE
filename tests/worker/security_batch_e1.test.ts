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
  LockAdminActionRecord,
  LockLiveStatus,
  SmartLockRecord,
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
import { handleWorkerFetch } from '../../worker/index';
import {
  finalizeAdminActionWithAudit,
  getLockCoordinatorKey,
  reconcilePendingAdminActionAudits,
} from '../../worker/locks/service';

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

/**
 * Wraps D1Database to fail queries matching a SQL predicate once or permanently.
 */
function createFaultyDb(
  baseDb: D1Database,
  shouldFail: (sql: string) => boolean,
): D1Database {
  const wrapStmt = (stmt: D1PreparedStatement, sql: string): D1PreparedStatement => {
    return new Proxy(stmt, {
      get(target, prop) {
        if (prop === 'bind') {
          return (...args: unknown[]) =>
            wrapStmt(target.bind(...args), sql);
        }
        if (prop === 'run' || prop === 'first' || prop === 'all' || prop === 'raw') {
          return (...args: unknown[]) => {
            if (shouldFail(sql)) {
              throw new Error('Injected D1 fault');
            }
            return (target[prop] as (...a: unknown[]) => unknown)(...args);
          };
        }
        return Reflect.get(target, prop);
      },
    });
  };

  return new Proxy(baseDb, {
    get(target, prop) {
      if (prop === 'prepare') {
        return (sql: string) => wrapStmt(target.prepare(sql), sql);
      }
      if (prop === 'batch') {
        return async (stmts: D1PreparedStatement[]) => {
          if (shouldFail('BATCH')) {
            throw new Error('Injected D1 batch fault');
          }
          return target.batch(stmts);
        };
      }
      return Reflect.get(target, prop);
    },
  });
}

describe('Phase 8 Security Remediation Batch E1: Admin Audit, Lockdown Reliability & History Security', () => {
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
        if (parts.length === 3) {
          const decoded = JSON.parse(atob(parts[1])) as { sub?: string };
          subKey = decoded.sub ?? 'default';
        }
      }
      return Response.json(getIdentityByTokenSub.get(subKey) ?? {});
    }
    return new Response('Not found', { status: 404 });
  };

  async function issueCfJwt(
    email: string,
    sub: string,
    nowMs = Date.now(),
  ): Promise<string> {
    const nowSec = Math.floor(nowMs / 1000);
    getIdentityByTokenSub.set(sub, { email, sub, groups: [] });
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

  async function callSignedAccess(
    doorId: string,
    token: string,
    bodyObj: Record<string, unknown>,
    options: {
      nowMs?: number;
      orgId?: string;
      overrideSignature?: string;
      overrideDeviceId?: string;
      overrideTimestampSec?: number;
      envOverrides?: Partial<Env>;
    } = {},
  ): Promise<Response> {
    const nowMs = options.nowMs ?? Date.now();
    const ts = String(options.overrideTimestampSec ? options.overrideTimestampSec * 1000 : nowMs);
    const nonce = `nonce-e1-${++nonceCounter}-${crypto.randomUUID()}`;
    const path = `/api/locks/${doorId}/access`;
    const bodyStr = JSON.stringify(bodyObj);
    const bodyHashHex = await sha256Hex(new TextEncoder().encode(bodyStr));
    const effectiveOrgId = options.orgId ?? 'org-northstar';
    const effectiveDeviceId = options.overrideDeviceId ?? deviceId;
    const canonical = buildCanonicalRequestString({
      method: 'POST',
      requestPath: path,
      bodyHashHex,
      deviceId: effectiveDeviceId,
      orgId: effectiveOrgId,
      host: 'aegisgate.example',
      environment: 'production',
      timestampMs: ts,
      nonce,
    });
    const sig =
      options.overrideSignature ??
      (await signEcPayload(deviceKeyPair.privateKey, canonical));

    return callApi('POST', path, token, {
      orgId: effectiveOrgId,
      nowMs,
      body: bodyStr,
      envOverrides: options.envOverrides,
      headers: {
        'X-Device-Id': effectiveDeviceId,
        'X-Device-Timestamp': ts,
        'X-Device-Nonce': nonce,
        'X-Device-Signature': sig,
        'X-Device-Signature-Version': 'v2',
      },
    });
  }

  async function seedPosture(nowMs: number): Promise<void> {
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
      device_id: 'cf-dev-e1-001',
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
      body: { deviceId, deviceAccessJwt: danaJwt },
    });
    expect(res.status).toBe(200);
  }

  async function configureAllowPolicy(nowMs: number): Promise<void> {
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
        name: `E1 Unlock Policy ${crypto.randomUUID()}`,
        zoneId: null,
        requiredRoleId: 'role-ns-it',
        requiredPermission: 'zone:unlock',
        requireZoneAccessGrant: false,
        maxRiskScore: 100,
        priority: 20,
      },
    });
    expect(res.status).toBe(201);
  }

  async function registerDoor(
    token: string,
    zoneId: string,
    nowMs: number,
    relockTtlSec = 30,
  ): Promise<SmartLockRecord> {
    const res = await callApi('POST', '/api/locks', token, {
      orgId: 'org-northstar',
      nowMs,
      body: {
        zoneId,
        name: `E1 Door ${crypto.randomUUID()}`,
        relockTtlSec,
        offlineMode: false,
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

    signingKey = await generateRsaSigningPair('e1-key-1');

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

    const chalRes = await callApi(
      'POST',
      '/api/devices/enroll/initiate',
      alice,
      {
        orgId: 'org-northstar',
        body: {
          employeeId: 'emp-101',
          deviceName: 'E1 Laptop',
          platform: 'linux',
        },
      },
    );
    expect(chalRes.status).toBe(201);
    const challenge = (await chalRes.json()) as EnrollmentChallengeResponse;
    const chalSig = await signEcPayload(
      deviceKeyPair.privateKey,
      buildEnrollmentChallengePayload({
        challengeId: challenge.challengeId,
        orgId: challenge.orgId,
        employeeId: challenge.employeeId,
        challengeNonce: challenge.challengeNonce,
        keyFingerprint: fp,
      }),
    );
    const compRes = await callApi(
      'POST',
      '/api/devices/enroll/complete',
      alice,
      {
        orgId: 'org-northstar',
        body: {
          challengeId: challenge.challengeId,
          publicKeyJwk: pubJwk,
          signature: chalSig,
          cfDeviceId: 'cf-dev-e1-001',
        },
      },
    );
    expect(compRes.status).toBe(201);
    deviceId = ((await compRes.json()) as { device: DeviceRecord }).device.id;
  });

  beforeEach(async () => {
    clearJwksCache();
    await typedEnv.DB.prepare(
      `UPDATE devices SET trust_status = 'trusted' WHERE id = ?`,
    )
      .bind(deviceId)
      .run();
    await typedEnv.DB.prepare(
      `UPDATE zones SET status = 'normal' WHERE org_id = 'org-northstar'`,
    ).run();
    await typedEnv.DB.prepare(
      `DELETE FROM lock_admin_action_intents WHERE org_id = 'org-northstar'`,
    ).run();
    await typedEnv.DB.prepare(
      `DELETE FROM security_events WHERE org_id = 'org-northstar'`,
    ).run();
  });

  it('P8-2: preserves DO commit & recovers missing lock_admin_actions when post-DO audit batch fails', async () => {
    const nowMs = Date.now();
    const alice = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      nowMs,
    );
    // Use 120s relock TTL so automatic alarm relock does not trigger before +40s
    const door = await registerDoor(alice, 'zone-ns-cryo', nowMs, 120);

    await configureAllowPolicy(nowMs);
    await seedPosture(nowMs);
    const unlockRes = await callSignedAccess(
      door.id,
      alice,
      { requestId: `req-e1-unlock-${crypto.randomUUID()}`, action: 'zone:unlock' },
      { nowMs },
    );
    expect(unlockRes.status).toBe(200);

    // Inject a D1 batch failure on finalizeAdminActionWithAudit during manual relock
    let failFinalizeBatch = true;
    const faultyDb = createFaultyDb(typedEnv.DB, (sql) => {
      if (sql === 'BATCH' && failFinalizeBatch) {
        failFinalizeBatch = false;
        return true;
      }
      return false;
    });

    const relockRes = await callApi('POST', `/api/locks/${door.id}/lock`, alice, {
      orgId: 'org-northstar',
      nowMs: nowMs + 1000,
      envOverrides: { DB: faultyDb },
    });
    expect(relockRes.status).toBe(503);
    const relockBody = (await relockRes.json()) as { error: string; code?: string };
    expect(relockBody.code).toBe('audit_persistence_pending');

    // DO must already be LOCKED
    const statusRes = await callApi('GET', `/api/locks/${door.id}`, alice, {
      orgId: 'org-northstar',
      nowMs: nowMs + 2000,
    });
    expect(statusRes.status).toBe(200);
    const live = ((await statusRes.json()) as { liveStatus: LockLiveStatus })
      .liveStatus;
    expect(live.lockState).toBe('LOCKED');

    // Intent should be DO_COMMITTED in D1
    const intentRow = await typedEnv.DB.prepare(
      `SELECT status FROM lock_admin_action_intents
       WHERE org_id = 'org-northstar' AND door_id = ? AND action_type = 'DOOR_MANUAL_LOCK'
       ORDER BY created_at DESC LIMIT 1`,
    )
      .bind(door.id)
      .first<{ status: string }>();
    expect(intentRow?.status).toBe('DO_COMMITTED');

    // Listing admin actions automatically reconciles DO_COMMITTED intents into lock_admin_actions
    const actionsRes = await callApi('GET', '/api/locks/admin-actions', alice, {
      orgId: 'org-northstar',
      nowMs: nowMs + 3000,
    });
    expect(actionsRes.status).toBe(200);
    const actionsBody = (await actionsRes.json()) as {
      actions: LockAdminActionRecord[];
    };
    const manualLockAction = actionsBody.actions.find(
      (a) => a.doorId === door.id && a.actionType === 'DOOR_MANUAL_LOCK',
    );
    expect(manualLockAction).toBeDefined();

    const finalizedIntent = await typedEnv.DB.prepare(
      `SELECT status, audit_action_id FROM lock_admin_action_intents
       WHERE org_id = 'org-northstar' AND door_id = ? AND action_type = 'DOOR_MANUAL_LOCK'
       ORDER BY created_at DESC LIMIT 1`,
    )
      .bind(door.id)
      .first<{ status: string; audit_action_id: string | null }>();
    expect(finalizedIntent?.status).toBe('FINALIZED');
    expect(finalizedIntent?.audit_action_id).toBe(manualLockAction?.id);
  });

  it('P8-2: reconciles stale PENDING intent after simulated Worker crash post-DO commit', async () => {
    const nowMs = Date.now();
    const nowSec = Math.floor(nowMs / 1000);
    const alice = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      nowMs,
    );
    // Use 120s relock TTL so automatic alarm relock does not trigger before +40s
    const door = await registerDoor(alice, 'zone-ns-cryo', nowMs, 120);

    // Simulate a Worker crash right after DO manualRelockDoor committed by leaving a stale PENDING intent
    const stub = typedEnv.LOCK_COORDINATOR.get(
      typedEnv.LOCK_COORDINATOR.idFromName(
        getLockCoordinatorKey('org-northstar', 'zone-ns-cryo'),
      ),
    );
    await configureAllowPolicy(nowMs);
    await seedPosture(nowMs);
    await callSignedAccess(
      door.id,
      alice,
      { requestId: `req-e1-crash-${crypto.randomUUID()}`, action: 'zone:unlock' },
      { nowMs },
    );
    const intentId = `lint-crash-${crypto.randomUUID()}`;
    const relockRes = await stub.manualRelockDoor({
      orgId: 'org-northstar',
      zoneId: 'zone-ns-cryo',
      doorId: door.id,
      actorAdminId: 'adm-alice',
      reason: 'manual_admin_relock',
      intentId,
      nowMs: nowMs + 1000,
    });
    expect(relockRes.ok).toBe(true);

    await typedEnv.DB.prepare(
      `INSERT INTO lock_admin_action_intents (
         id, org_id, actor_admin_id, zone_id, door_id, action_type, reason,
         status, affected_doors_count, created_at, updated_at
       ) VALUES (?, 'org-northstar', 'adm-alice', 'zone-ns-cryo', ?, 'DOOR_MANUAL_LOCK',
         'Manual administrator relock', 'PENDING', 0, ?, ?)`,
    )
      .bind(intentId, door.id, nowSec + 1, nowSec + 1)
      .run();

    // Reconcile after 15 seconds (>10s stale PENDING threshold)
    const rec = await reconcilePendingAdminActionAudits(
      makeTestEnv(),
      'org-northstar',
      nowSec + 16,
    );
    expect(rec.finalizedCount).toBe(1);

    const actionRow = await typedEnv.DB.prepare(
      `SELECT * FROM lock_admin_actions WHERE id = ?`,
    )
      .bind(`lact-${intentId}`)
      .first();
    expect(actionRow).not.toBeNull();
  });

  it('P8-2: marks intent FAILED and writes no lock_admin_actions when DO operation fails', async () => {
    const nowMs = Date.now();
    const alice = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      nowMs,
    );
    // Use 120s relock TTL so automatic alarm relock does not trigger before +40s
    const door = await registerDoor(alice, 'zone-ns-cryo', nowMs, 120);

    // Inject DO failure on manualRelockDoor -> returns 409 and marks intent FAILED
    const failLockNs = {
      idFromName: (name: string) => typedEnv.LOCK_COORDINATOR.idFromName(name),
      get: () => ({
        manualRelockDoor: async () => ({
          ok: false,
          error: 'door_offline',
        }),
      }),
    } as unknown as Env['LOCK_COORDINATOR'];

    const res = await callApi('POST', `/api/locks/${door.id}/lock`, alice, {
      orgId: 'org-northstar',
      nowMs: nowMs + 1000,
      envOverrides: { LOCK_COORDINATOR: failLockNs },
    });
    expect(res.status).toBe(409);

    const intentRow = await typedEnv.DB.prepare(
      `SELECT status FROM lock_admin_action_intents
       WHERE org_id = 'org-northstar' AND door_id = ? AND action_type = 'DOOR_MANUAL_LOCK'`,
    )
      .bind(door.id)
      .first<{ status: string }>();
    expect(intentRow?.status).toBe('FAILED');

    const auditCount = await typedEnv.DB.prepare(
      `SELECT COUNT(*) AS cnt FROM lock_admin_actions
       WHERE org_id = 'org-northstar' AND door_id = ? AND action_type = 'DOOR_MANUAL_LOCK'`,
    )
      .bind(door.id)
      .first<{ cnt: number }>();
    expect(Number(auditCount?.cnt ?? 0)).toBe(0);
  });

  it('P8-3: keeps D1 zone in lockdown if DO release fails, and PDP denies access until D1 is normal', async () => {
    const nowMs = Date.now();
    const frank = await issueCfJwt(
      'frank.hale@northstar.example',
      'cf-sub-frank-005',
      nowMs,
    );
    const alice = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      nowMs,
    );
    const door = await registerDoor(frank, 'zone-ns-cryo', nowMs);
    await configureAllowPolicy(nowMs);
    await seedPosture(nowMs);

    const lockRes = await callApi(
      'POST',
      '/api/zones/zone-ns-cryo/lockdown',
      frank,
      {
        orgId: 'org-northstar',
        nowMs: nowMs + 1000,
        body: { reason: 'Incident response drill' },
      },
    );
    expect(lockRes.status).toBe(200);

    // Inject DO failure on releaseZoneLockdown
    const faultyLockNamespace = {
      idFromName: (name: string) => typedEnv.LOCK_COORDINATOR.idFromName(name),
      get: () => ({
        releaseZoneLockdown: async () => {
          throw new Error('DO unavailable');
        },
      }),
    } as unknown as Env['LOCK_COORDINATOR'];

    const releaseFailRes = await callApi(
      'POST',
      '/api/zones/zone-ns-cryo/lockdown/release',
      frank,
      {
        orgId: 'org-northstar',
        nowMs: nowMs + 2000,
        body: { reason: 'Attempt release while DO down' },
        envOverrides: { LOCK_COORDINATOR: faultyLockNamespace },
      },
    );
    expect(releaseFailRes.status).toBe(503);
    expect(((await releaseFailRes.json()) as { code?: string }).code).toBe(
      'admin_action_ambiguous',
    );
    const pendingReleaseIntent = await typedEnv.DB.prepare(
      `SELECT status FROM lock_admin_action_intents
       WHERE org_id = 'org-northstar' AND zone_id = 'zone-ns-cryo' AND action_type = 'ZONE_LOCKDOWN_RELEASED'
       ORDER BY created_at DESC LIMIT 1`,
    ).first<{ status: string }>();
    expect(pendingReleaseIntent?.status).toBe('PENDING');

    // D1 zone MUST still be 'lockdown'
    const zoneRow = await typedEnv.DB.prepare(
      `SELECT status FROM zones WHERE id = 'zone-ns-cryo' AND org_id = 'org-northstar'`,
    ).first<{ status: string }>();
    expect(zoneRow?.status).toBe('lockdown');

    // PDP / door access MUST still DENY
    const accessRes = await callSignedAccess(
      door.id,
      alice,
      { requestId: `req-e1-lockdown-${crypto.randomUUID()}`, action: 'zone:unlock' },
      { nowMs: nowMs + 3000 },
    );
    expect(accessRes.status).toBe(403);
    const accessBody = (await accessRes.json()) as LockAccessExecutionResponse;
    expect(accessBody.decision).toBe('DENY');
  });

  it('P8-3: allows safe retry & reconciliation when DO release succeeds but D1 update fails', async () => {
    const nowMs = Date.now();
    const frank = await issueCfJwt(
      'frank.hale@northstar.example',
      'cf-sub-frank-005',
      nowMs,
    );
    const door = await registerDoor(frank, 'zone-ns-cryo', nowMs);

    const lockRes = await callApi(
      'POST',
      '/api/zones/zone-ns-cryo/lockdown',
      frank,
      {
        orgId: 'org-northstar',
        nowMs: nowMs + 1000,
        body: { reason: 'Breach containment' },
      },
    );
    expect(lockRes.status).toBe(200);

    // DO release succeeds, but D1 batch (zones = 'normal' + lock_admin_actions) fails
    const faultyDb = createFaultyDb(typedEnv.DB, (sql) => sql === 'BATCH');
    const releaseRes = await callApi(
      'POST',
      '/api/zones/zone-ns-cryo/lockdown/release',
      frank,
      {
        orgId: 'org-northstar',
        nowMs: nowMs + 2000,
        body: { reason: 'All clear' },
        envOverrides: { DB: faultyDb },
      },
    );
    expect(releaseRes.status).toBe(503);

    // Zone stays 'lockdown' in D1 until reconciled or retried, while DO is already LOCKED
    const zoneBefore = await typedEnv.DB.prepare(
      `SELECT status FROM zones WHERE id = 'zone-ns-cryo' AND org_id = 'org-northstar'`,
    ).first<{ status: string }>();
    expect(zoneBefore?.status).toBe('lockdown');

    // Retry release-lockdown (idempotent when DO is already LOCKED while D1 is 'lockdown')
    const retryRes = await callApi(
      'POST',
      '/api/zones/zone-ns-cryo/lockdown/release',
      frank,
      {
        orgId: 'org-northstar',
        nowMs: nowMs + 3000,
        body: { reason: 'All clear retry' },
      },
    );
    expect(retryRes.status).toBe(200);

    const zoneAfter = await typedEnv.DB.prepare(
      `SELECT status FROM zones WHERE id = 'zone-ns-cryo' AND org_id = 'org-northstar'`,
    ).first<{ status: string }>();
    expect(zoneAfter?.status).toBe('normal');

    const statusRes = await callApi('GET', `/api/locks/${door.id}`, frank, {
      orgId: 'org-northstar',
      nowMs: nowMs + 4000,
    });
    expect(
      ((await statusRes.json()) as { liveStatus: LockLiveStatus }).liveStatus
        .lockState,
    ).toBe('LOCKED');
  });

  it('P8-3: recovers split-state when D1 is normal while DO doors remain LOCKDOWN', async () => {
    const nowMs = Date.now();
    const frank = await issueCfJwt(
      'frank.hale@northstar.example',
      'cf-sub-frank-005',
      nowMs,
    );
    const door = await registerDoor(frank, 'zone-ns-cryo', nowMs);

    const lockRes = await callApi(
      'POST',
      '/api/zones/zone-ns-cryo/lockdown',
      frank,
      {
        orgId: 'org-northstar',
        nowMs: nowMs + 1000,
        body: { reason: 'Split state test' },
      },
    );
    expect(lockRes.status).toBe(200);

    // Manually flip D1 back to 'normal' while DO remains LOCKDOWN
    await typedEnv.DB.prepare(
      `UPDATE zones SET status = 'normal' WHERE id = 'zone-ns-cryo' AND org_id = 'org-northstar'`,
    ).run();

    const releaseRes = await callApi(
      'POST',
      '/api/zones/zone-ns-cryo/lockdown/release',
      frank,
      {
        orgId: 'org-northstar',
        nowMs: nowMs + 2000,
        body: { reason: 'Recover split state' },
      },
    );
    expect(releaseRes.status).toBe(200);

    const statusRes = await callApi('GET', `/api/locks/${door.id}`, frank, {
      orgId: 'org-northstar',
      nowMs: nowMs + 3000,
    });
    expect(
      ((await statusRes.json()) as { liveStatus: LockLiveStatus }).liveStatus
        .lockState,
    ).toBe('LOCKED');
  });

  it('P8-3: lockdown activation revokes WS tickets and closes live DO sockets even if DO lockdown fails', async () => {
    const nowMs = Date.now();
    const frank = await issueCfJwt(
      'frank.hale@northstar.example',
      'cf-sub-frank-005',
      nowMs,
    );
    await registerDoor(frank, 'zone-ns-cryo', nowMs);

    // Insert an active telemetry ticket
    const nowSec = Math.floor(nowMs / 1000);
    await typedEnv.DB.prepare(
      `INSERT INTO ws_telemetry_tickets (
         id, org_id, admin_id, zone_id, token_hash, expires_at, revoked_at, created_at
       ) VALUES ('wst-e1-1', 'org-northstar', 'adm-frank-owner', 'zone-ns-cryo', 'hash-e1', ?, NULL, ?)`,
    )
      .bind(nowSec + 300, nowSec)
      .run();

    let closeCalled = false;
    const partialFailLockNs = {
      idFromName: (name: string) => typedEnv.LOCK_COORDINATOR.idFromName(name),
      get: () => ({
        upsertDoor: async () => ({ ok: true, door: {} }),
        activateZoneLockdown: async () => ({
          ok: false,
          error: 'simulated_lockdown_error',
          doors: [],
        }),
        closeTelemetryConnections: async () => {
          closeCalled = true;
          return { ok: true, closedCount: 1 };
        },
      }),
    } as unknown as Env['LOCK_COORDINATOR'];

    const res = await callApi(
      'POST',
      '/api/zones/zone-ns-cryo/lockdown',
      frank,
      {
        orgId: 'org-northstar',
        nowMs: nowMs + 1000,
        body: { reason: 'Emergency partial failure test' },
        envOverrides: { LOCK_COORDINATOR: partialFailLockNs },
      },
    );
    expect(res.status).toBe(500);
    expect(closeCalled).toBe(true);

    const ticket = await typedEnv.DB.prepare(
      `SELECT revoked_at FROM ws_telemetry_tickets WHERE id = 'wst-e1-1'`,
    ).first<{ revoked_at: number | null }>();
    expect(ticket?.revoked_at).not.toBeNull();
  });

  it('P8-5: excludes pre-proof invalid-signature requests with spoofed X-Device-Id from lock_access_history and sanitizes security_events', async () => {
    const nowMs = Date.now();
    const alice = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      nowMs,
    );
    // Use 120s relock TTL so automatic alarm relock does not trigger before +40s
    const door = await registerDoor(alice, 'zone-ns-cryo', nowMs, 120);

    const spoofedId = 'evil-spoofed-device-id-\t\t[31moverlong-' + 'x'.repeat(80);
    const res = await callSignedAccess(
      door.id,
      alice,
      { requestId: `req-e1-spoof-${crypto.randomUUID()}`, action: 'zone:unlock' },
      {
        nowMs: nowMs + 1000,
        overrideDeviceId: spoofedId,
        overrideSignature: 'invalid-signature-value',
      },
    );
    expect(res.status).toBe(401);

    // Zero rows in lock_access_history
    const historyCount = await typedEnv.DB.prepare(
      `SELECT COUNT(*) AS cnt FROM lock_access_history WHERE org_id = 'org-northstar' AND door_id = ?`,
    )
      .bind(door.id)
      .first<{ cnt: number }>();
    expect(Number(historyCount?.cnt ?? 0)).toBe(0);

    // security_events has device_id = NULL and sanitized bounded detail
    const secEvent = await typedEnv.DB.prepare(
      `SELECT device_id, detail, reason_code FROM security_events
       WHERE org_id = 'org-northstar' ORDER BY created_at DESC LIMIT 1`,
    ).first<{ device_id: string | null; detail: string; reason_code: string }>();
    expect(secEvent).not.toBeNull();
    expect(secEvent?.device_id).toBeNull();
    expect(secEvent?.detail).not.toContain('\t');
    expect(secEvent?.detail).toContain('[claimed_device_id=');
  });

  it('P8-5: rate-limits repeated pre-proof failures in RiskWindowDO (429) and resets after window expires', async () => {
    const nowMs = Date.now();
    const alice = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      nowMs,
    );
    // Use 120s relock TTL so automatic alarm relock does not trigger before +40s
    const door = await registerDoor(alice, 'zone-ns-cryo', nowMs, 120);

    // Clear rate-limit DO table for this actor (without wiping schema on live DO instance)
    const rlStub = typedEnv.RISK_WINDOW.get(
      typedEnv.RISK_WINDOW.idFromName('ratelimit:org-northstar:adm-alice'),
    );
    await rlStub.ping();
    await runInDurableObject(rlStub, async (_inst, state) => {
      try {
        state.storage.sql.exec('DELETE FROM preproof_denials');
      } catch {
        // Table not yet initialized
      }
    });

    // Send 10 pre-proof invalid-signature requests (allowed within 60s window)
    for (let i = 0; i < 10; i++) {
      const r = await callSignedAccess(
        door.id,
        alice,
        { requestId: `req-e1-rl-${i}-${crypto.randomUUID()}`, action: 'zone:unlock' },
        {
          nowMs: nowMs + i * 100,
          overrideDeviceId: `spoof-${i}`,
          overrideSignature: 'bad-sig',
        },
      );
      expect(r.status).toBe(401);
    }

    const eventsBefore429 = await typedEnv.DB.prepare(
      `SELECT COUNT(*) AS cnt FROM security_events WHERE org_id = 'org-northstar'`,
    ).first<{ cnt: number }>();
    expect(Number(eventsBefore429?.cnt ?? 0)).toBe(10);

    // 11th request within 60s hits 429 rate_limit_exceeded without writing to D1
    const r11 = await callSignedAccess(
      door.id,
      alice,
      { requestId: `req-e1-rl-11-${crypto.randomUUID()}`, action: 'zone:unlock' },
      {
        nowMs: nowMs + 2000,
        overrideDeviceId: 'spoof-11',
        overrideSignature: 'bad-sig',
      },
    );
    expect(r11.status).toBe(429);
    const body11 = (await r11.json()) as { reasonCode: string };
    expect(body11.reasonCode).toBe('rate_limit_exceeded');

    const eventsAfter429 = await typedEnv.DB.prepare(
      `SELECT COUNT(*) AS cnt FROM security_events WHERE org_id = 'org-northstar'`,
    ).first<{ cnt: number }>();
    expect(Number(eventsAfter429?.cnt ?? 0)).toBe(10);

    // Advance past 60s window: rate limit resets
    const rAfter = await callSignedAccess(
      door.id,
      alice,
      { requestId: `req-e1-rl-reset-${crypto.randomUUID()}`, action: 'zone:unlock' },
      {
        nowMs: nowMs + 65_000,
        overrideDeviceId: 'spoof-reset',
        overrideSignature: 'bad-sig',
      },
    );
    expect(rAfter.status).toBe(401);
  });

  it('P8-5: still records lock_access_history for cryptographically verified revoked devices', async () => {
    const nowMs = Date.now();
    const alice = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      nowMs,
    );
    // Use 120s relock TTL so automatic alarm relock does not trigger before +40s
    const door = await registerDoor(alice, 'zone-ns-cryo', nowMs, 120);

    // Revoke the enrolled device; ECDSA signature is still valid
    await typedEnv.DB.prepare(
      `UPDATE devices SET trust_status = 'revoked' WHERE id = ?`,
    )
      .bind(deviceId)
      .run();

    const res = await callSignedAccess(
      door.id,
      alice,
      { requestId: `req-e1-revoked-${crypto.randomUUID()}`, action: 'zone:unlock' },
      { nowMs: nowMs + 1000 },
    );
    expect(res.status).toBe(403);

    const historyRow = await typedEnv.DB.prepare(
      `SELECT device_id, reason_code FROM lock_access_history
       WHERE org_id = 'org-northstar' AND door_id = ? LIMIT 1`,
    )
      .bind(door.id)
      .first<{ device_id: string | null; reason_code: string }>();
    expect(historyRow).not.toBeNull();
    expect(historyRow?.device_id).toBe(deviceId);
    expect(historyRow?.reason_code).toBe('device_revoked');
  });

  it('Batch E1.1: does NOT falsely finalize stale PENDING intent merely because door already has matching state', async () => {
    const nowMs = Date.now();
    const nowSec = Math.floor(nowMs / 1000);
    const alice = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      nowMs,
    );
    // Door is registered and already in LOCKED state with updatedAt > nowSec
    // Use 120s relock TTL so automatic alarm relock does not trigger before +40s
    const door = await registerDoor(alice, 'zone-ns-cryo', nowMs, 120);

    const bogusIntentId = `lint-never-executed-${crypto.randomUUID()}`;
    await typedEnv.DB.prepare(
      `INSERT INTO lock_admin_action_intents (
         id, org_id, actor_admin_id, zone_id, door_id, action_type, reason,
         status, affected_doors_count, created_at, updated_at
       ) VALUES (?, 'org-northstar', 'adm-alice', 'zone-ns-cryo', ?, 'DOOR_MANUAL_LOCK',
         'Manual administrator relock', 'PENDING', 0, ?, ?)`,
    )
      .bind(bogusIntentId, door.id, nowSec, nowSec)
      .run();

    // At +15s (<30s), DO has no record of bogusIntentId -> stays PENDING, NOT finalized
    const rec15 = await reconcilePendingAdminActionAudits(
      makeTestEnv(),
      'org-northstar',
      nowSec + 15,
    );
    expect(rec15.finalizedCount).toBe(0);
    expect(rec15.failedCount).toBe(0);

    const auditBefore = await typedEnv.DB.prepare(
      `SELECT id FROM lock_admin_actions WHERE id = ?`,
    )
      .bind(`lact-${bogusIntentId}`)
      .first();
    expect(auditBefore).toBeNull();

    // At +35s (>=30s), reconciler cancels bogusIntentId in DO and marks D1 FAILED
    const rec35 = await reconcilePendingAdminActionAudits(
      makeTestEnv(),
      'org-northstar',
      nowSec + 35,
    );
    expect(rec35.finalizedCount).toBe(0);
    expect(rec35.failedCount).toBe(1);

    const intentAfter = await typedEnv.DB.prepare(
      `SELECT status FROM lock_admin_action_intents WHERE id = ?`,
    )
      .bind(bogusIntentId)
      .first<{ status: string }>();
    expect(intentAfter?.status).toBe('FAILED');
  });

  it('Batch E1.1: late worker attempting a cancelled intent is rejected by DO without mutating state', async () => {
    const nowMs = Date.now();
    const nowSec = Math.floor(nowMs / 1000);
    const alice = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      nowMs,
    );
    // Use 120s relock TTL so automatic alarm relock does not trigger before +40s
    const door = await registerDoor(alice, 'zone-ns-cryo', nowMs, 120);

    // Unlock the door first so manualRelockDoor would actually mutate state if not fenced
    await configureAllowPolicy(nowMs);
    await seedPosture(nowMs);
    const unlockRes = await callSignedAccess(
      door.id,
      alice,
      { requestId: `req-e11-cancel-${crypto.randomUUID()}`, action: 'zone:unlock' },
      { nowMs },
    );
    expect(unlockRes.status).toBe(200);

    const lateIntentId = `lint-late-${crypto.randomUUID()}`;
    await typedEnv.DB.prepare(
      `INSERT INTO lock_admin_action_intents (
         id, org_id, actor_admin_id, zone_id, door_id, action_type, reason,
         status, affected_doors_count, created_at, updated_at
       ) VALUES (?, 'org-northstar', 'adm-alice', 'zone-ns-cryo', ?, 'DOOR_MANUAL_LOCK',
         'Manual administrator relock', 'PENDING', 0, ?, ?)`,
    )
      .bind(lateIntentId, door.id, nowSec, nowSec)
      .run();

    // Reconciler cancels the stale intent in DO at +35s
    const rec = await reconcilePendingAdminActionAudits(
      makeTestEnv(),
      'org-northstar',
      nowSec + 35,
    );
    expect(rec.failedCount).toBe(1);

    // Late worker arrives and tries to execute manualRelockDoor with the cancelled intentId
    const stub = typedEnv.LOCK_COORDINATOR.get(
      typedEnv.LOCK_COORDINATOR.idFromName(
        getLockCoordinatorKey('org-northstar', 'zone-ns-cryo'),
      ),
    );
    const lateRes = await stub.manualRelockDoor({
      orgId: 'org-northstar',
      zoneId: 'zone-ns-cryo',
      doorId: door.id,
      actorAdminId: 'adm-alice',
      reason: 'manual_admin_relock',
      intentId: lateIntentId,
      nowMs: nowMs + 40_000,
    });
    expect(lateRes.ok).toBe(false);
    expect(lateRes.error).toBe('intent_cancelled');

    // Door must still be UNLOCKED (not mutated by cancelled intent)
    const statusRes = await stub.getDoorStatus(
      'org-northstar',
      'zone-ns-cryo',
      door.id,
      nowMs + 40_000,
    );
    expect(statusRes.door?.lockState).toBe('UNLOCKED');
  });

  it('Batch E1.1: FAILED intent cannot create a lock_admin_actions row and concurrent reconciliation creates no duplicates', async () => {
    const nowMs = Date.now();
    const nowSec = Math.floor(nowMs / 1000);
    const alice = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      nowMs,
    );
    // Use 120s relock TTL so automatic alarm relock does not trigger before +40s
    const door = await registerDoor(alice, 'zone-ns-cryo', nowMs, 120);

    // 1. FAILED intent cannot be finalized
    const failedIntentId = `lint-failed-${crypto.randomUUID()}`;
    await typedEnv.DB.prepare(
      `INSERT INTO lock_admin_action_intents (
         id, org_id, actor_admin_id, zone_id, door_id, action_type, reason,
         status, affected_doors_count, created_at, updated_at
       ) VALUES (?, 'org-northstar', 'adm-alice', 'zone-ns-cryo', ?, 'DOOR_MANUAL_LOCK',
         'Failed manual relock', 'FAILED', 0, ?, ?)`,
    )
      .bind(failedIntentId, door.id, nowSec, nowSec)
      .run();

    await expect(
      finalizeAdminActionWithAudit(typedEnv.DB, {
        orgId: 'org-northstar',
        intentId: failedIntentId,
        actorAdminId: 'adm-alice',
        zoneId: 'zone-ns-cryo',
        doorId: door.id,
        actionType: 'DOOR_MANUAL_LOCK',
        reason: 'Failed manual relock',
        affectedDoorsCount: 1,
        nowSec,
      }),
    ).rejects.toThrow();

    const failedAudit = await typedEnv.DB.prepare(
      `SELECT id FROM lock_admin_actions WHERE id = ?`,
    )
      .bind(`lact-${failedIntentId}`)
      .first();
    expect(failedAudit).toBeNull();

    // 2. Concurrent reconciliation via Promise.all produces exactly 1 audit row
    const committedIntentId = `lint-conc-${crypto.randomUUID()}`;
    await typedEnv.DB.prepare(
      `INSERT INTO lock_admin_action_intents (
         id, org_id, actor_admin_id, zone_id, door_id, action_type, reason,
         status, affected_doors_count, created_at, updated_at
       ) VALUES (?, 'org-northstar', 'adm-alice', 'zone-ns-cryo', ?, 'DOOR_MANUAL_LOCK',
         'Concurrent reconcile test', 'DO_COMMITTED', 1, ?, ?)`,
    )
      .bind(committedIntentId, door.id, nowSec, nowSec)
      .run();

    await Promise.all([
      reconcilePendingAdminActionAudits(makeTestEnv(), 'org-northstar', nowSec + 5),
      reconcilePendingAdminActionAudits(makeTestEnv(), 'org-northstar', nowSec + 5),
      reconcilePendingAdminActionAudits(makeTestEnv(), 'org-northstar', nowSec + 5),
    ]);

    const auditCount = await typedEnv.DB.prepare(
      `SELECT COUNT(*) AS cnt FROM lock_admin_actions WHERE id = ?`,
    )
      .bind(`lact-${committedIntentId}`)
      .first<{ cnt: number }>();
    expect(Number(auditCount?.cnt ?? 0)).toBe(1);
  });

  it('Batch E1.1: handleUpdateLock and handleDeactivateLock recover from post-DO audit batch failure', async () => {
    const nowMs = Date.now();
    const alice = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      nowMs,
    );
    // Use 120s relock TTL so automatic alarm relock does not trigger before +40s
    const door = await registerDoor(alice, 'zone-ns-cryo', nowMs, 120);

    // 1. handleUpdateLock audit failure -> 503 -> reconciled via GET /api/locks/admin-actions
    const faultyUpdateDb = createFaultyDb(typedEnv.DB, (sql) => sql === 'BATCH');

    const updateRes = await callApi('PATCH', `/api/locks/${door.id}`, alice, {
      orgId: 'org-northstar',
      nowMs: nowMs + 1000,
      body: { name: 'Updated E11 Door', relockTtlSec: 45 },
      envOverrides: { DB: faultyUpdateDb },
    });
    expect(updateRes.status).toBe(503);

    const actionsAfterUpdate = await callApi(
      'GET',
      '/api/locks/admin-actions',
      alice,
      { orgId: 'org-northstar', nowMs: nowMs + 2000 },
    );
    expect(actionsAfterUpdate.status).toBe(200);
    const updateActions = (
      (await actionsAfterUpdate.json()) as { actions: LockAdminActionRecord[] }
    ).actions;
    expect(
      updateActions.some(
        (a) => a.doorId === door.id && a.actionType === 'DOOR_UPDATED',
      ),
    ).toBe(true);

    // 2. handleDeactivateLock audit failure -> 503 -> reconciled via GET /api/locks/admin-actions
    const faultyDeactivateDb = createFaultyDb(typedEnv.DB, (sql) => sql === 'BATCH');

    const deactivateRes = await callApi(
      'POST',
      `/api/locks/${door.id}/deactivate`,
      alice,
      {
        orgId: 'org-northstar',
        nowMs: nowMs + 3000,
        envOverrides: { DB: faultyDeactivateDb },
      },
    );
    expect(deactivateRes.status).toBe(503);

    const actionsAfterDeactivate = await callApi(
      'GET',
      '/api/locks/admin-actions',
      alice,
      { orgId: 'org-northstar', nowMs: nowMs + 4000 },
    );
    expect(actionsAfterDeactivate.status).toBe(200);
    const deactivateActions = (
      (await actionsAfterDeactivate.json()) as { actions: LockAdminActionRecord[] }
    ).actions;
    expect(
      deactivateActions.some(
        (a) => a.doorId === door.id && a.actionType === 'DOOR_DEACTIVATED',
      ),
    ).toBe(true);
  });

  it('Batch E1.1: RiskWindowDO unavailable fails closed with 503 and writes nothing to D1', async () => {
    const nowMs = Date.now();
    const alice = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      nowMs,
    );
    // Use 120s relock TTL so automatic alarm relock does not trigger before +40s
    const door = await registerDoor(alice, 'zone-ns-cryo', nowMs, 120);

    const brokenRiskNs = {
      idFromName: (name: string) => typedEnv.RISK_WINDOW.idFromName(name),
      get: () => ({
        recordPreProofDenialRateLimit: async () => {
          throw new Error('RiskWindowDO unavailable');
        },
      }),
    } as unknown as Env['RISK_WINDOW'];

    const histBefore = await typedEnv.DB.prepare(
      `SELECT COUNT(*) AS cnt FROM lock_access_history WHERE org_id = 'org-northstar'`,
    ).first<{ cnt: number }>();

    const res = await callSignedAccess(
      door.id,
      alice,
      { requestId: `req-e11-rl-down-${crypto.randomUUID()}`, action: 'zone:unlock' },
      {
        nowMs: nowMs + 1000,
        overrideDeviceId: 'spoof-down',
        overrideSignature: 'bad-sig',
        envOverrides: { RISK_WINDOW: brokenRiskNs },
      },
    );
    expect(res.status).toBe(503);
    const body = (await res.json()) as LockAccessExecutionResponse;
    expect(body.reasonCode).toBe('rate_limit_unavailable');

    const secCount = await typedEnv.DB.prepare(
      `SELECT COUNT(*) AS cnt FROM security_events WHERE org_id = 'org-northstar'`,
    ).first<{ cnt: number }>();
    const histAfter = await typedEnv.DB.prepare(
      `SELECT COUNT(*) AS cnt FROM lock_access_history WHERE org_id = 'org-northstar'`,
    ).first<{ cnt: number }>();
    expect(Number(secCount?.cnt ?? 0)).toBe(0);
    expect(Number(histAfter?.cnt ?? 0)).toBe(Number(histBefore?.cnt ?? 0));
  });

  it('Batch E1.1: concurrent pre-proof bursts enforce 10/60s limit and isolate by org/actor', async () => {
    const nowMs = Date.now();
    const alice = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      nowMs,
    );
    const frank = await issueCfJwt(
      'frank.hale@northstar.example',
      'cf-sub-frank-005',
      nowMs,
    );
    // Use 120s relock TTL so automatic alarm relock does not trigger before +40s
    const door = await registerDoor(alice, 'zone-ns-cryo', nowMs, 120);

    for (const actor of ['adm-alice', 'adm-frank-owner']) {
      const rlStub = typedEnv.RISK_WINDOW.get(
        typedEnv.RISK_WINDOW.idFromName(`ratelimit:org-northstar:${actor}`),
      );
      await rlStub.ping();
      await runInDurableObject(rlStub, async (_inst, state) => {
        try {
          state.storage.sql.exec('DELETE FROM preproof_denials');
        } catch {
          // Not initialized yet
        }
      });
    }

    // Fire 15 concurrent pre-proof invalid-signature requests as Alice
    const responses = await Promise.all(
      Array.from({ length: 15 }, (_, i) =>
        callSignedAccess(
          door.id,
          alice,
          { requestId: `req-e11-burst-${i}-${crypto.randomUUID()}`, action: 'zone:unlock' },
          {
            nowMs: nowMs + 100 + i,
            overrideDeviceId: `burst-spoof-${i}`,
            overrideSignature: 'bad-sig',
          },
        ),
      ),
    );
    const statuses = responses.map((r) => r.status);
    expect(statuses.filter((s) => s === 401).length).toBe(10);
    expect(statuses.filter((s) => s === 429).length).toBe(5);

    const secCount = await typedEnv.DB.prepare(
      `SELECT COUNT(*) AS cnt FROM security_events WHERE org_id = 'org-northstar'`,
    ).first<{ cnt: number }>();
    expect(Number(secCount?.cnt ?? 0)).toBe(10);

    // Unrelated actor (Frank) in the same org still has his own fresh rate-limit allowance
    const frankRes = await callSignedAccess(
      door.id,
      frank,
      { requestId: `req-e11-frank-${crypto.randomUUID()}`, action: 'zone:unlock' },
      {
        nowMs: nowMs + 500,
        overrideDeviceId: 'frank-spoof',
        overrideSignature: 'bad-sig',
      },
    );
    expect(frankRes.status).toBe(401);
  });

  it('Batch E1.2: DO transactionSync rolls back locks_state if intent log insert fails, and succeeds atomically otherwise', async () => {
    const nowMs = Date.now();
    const alice = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      nowMs,
    );
    const door = await registerDoor(alice, 'zone-ns-cryo', nowMs, 120);
    await configureAllowPolicy(nowMs);
    await seedPosture(nowMs);
    await callSignedAccess(
      door.id,
      alice,
      { requestId: `req-e12-tx-${crypto.randomUUID()}`, action: 'zone:unlock' },
      { nowMs },
    );

    const stub = typedEnv.LOCK_COORDINATOR.get(
      typedEnv.LOCK_COORDINATOR.idFromName(
        getLockCoordinatorKey('org-northstar', 'zone-ns-cryo'),
      ),
    );

    // Inject a SQLite trigger that aborts lock_admin_intent_log insert -> transactionSync rolls back locks_state
    const rollbackIntentId = `lint-rollback-${crypto.randomUUID()}`;
    await runInDurableObject(stub, async (_inst, state) => {
      state.storage.sql.exec(`
        CREATE TRIGGER IF NOT EXISTS abort_intent_log_insert
        BEFORE INSERT ON lock_admin_intent_log
        WHEN NEW.intent_id LIKE 'lint-rollback-%'
        BEGIN
          SELECT RAISE(ABORT, 'injected_intent_log_failure');
        END;
      `);
    });

    const rollbackRes = await stub.manualRelockDoor({
      orgId: 'org-northstar',
      zoneId: 'zone-ns-cryo',
      doorId: door.id,
      actorAdminId: 'adm-alice',
      reason: 'rollback_test',
      intentId: rollbackIntentId,
      nowMs: nowMs + 1000,
    });
    expect(rollbackRes.ok).toBe(false);
    expect(rollbackRes.error).toBe('do_transaction_failed');

    await runInDurableObject(stub, async (_inst, state) => {
      state.storage.sql.exec('DROP TRIGGER IF EXISTS abort_intent_log_insert');
    });

    // Door must STILL be UNLOCKED because transactionSync rolled back locks_state
    const afterRollback = await stub.getDoorStatus(
      'org-northstar',
      'zone-ns-cryo',
      door.id,
      nowMs + 1000,
    );
    expect(afterRollback.door?.lockState).toBe('UNLOCKED');

    const commitIntentId = `lint-commit-${crypto.randomUUID()}`;
    const commitRes = await stub.manualRelockDoor({
      orgId: 'org-northstar',
      zoneId: 'zone-ns-cryo',
      doorId: door.id,
      actorAdminId: 'adm-alice',
      reason: 'commit_test',
      intentId: commitIntentId,
      nowMs: nowMs + 2000,
    });
    expect(commitRes.ok).toBe(true);
    expect(commitRes.door?.lockState).toBe('LOCKED');

    const outcome = await stub.getAdminIntentOutcome({
      orgId: 'org-northstar',
      zoneId: 'zone-ns-cryo',
      intentId: commitIntentId,
      nowMs: nowMs + 2000,
    });
    expect(outcome.found).toBe(true);
    expect(outcome.status).toBe('COMMITTED');
  });

  it('Batch E1.2: alarm scheduling failure after DO commit preserves committed state and returns ok: true', async () => {
    const nowMs = Date.now();
    const alice = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      nowMs,
    );
    const door = await registerDoor(alice, 'zone-ns-cryo', nowMs, 60);

    const stub = typedEnv.LOCK_COORDINATOR.get(
      typedEnv.LOCK_COORDINATOR.idFromName(
        getLockCoordinatorKey('org-northstar', 'zone-ns-cryo'),
      ),
    );

    // Override rescheduleNextRelockAlarm on the live DO instance to throw
    await runInDurableObject(stub, async (inst) => {
      (inst as unknown as { rescheduleNextRelockAlarm: () => Promise<void> }).rescheduleNextRelockAlarm =
        async () => {
          throw new Error('Injected alarm failure');
        };
    });

    const intentId = `lint-alarm-${crypto.randomUUID()}`;
    const res = await stub.syncRegisteredDoor({
      orgId: 'org-northstar',
      zoneId: 'zone-ns-cryo',
      doorId: door.id,
      name: 'Alarm Fail Door',
      registryStatus: 'active',
      relockTtlSec: 45,
      offlineMode: false,
      zoneInLockdown: false,
      actorAdminId: 'adm-alice',
      intentId,
      actionType: 'DOOR_UPDATED',
      nowMs: nowMs + 1000,
    });
    expect(res.ok).toBe(true);
    expect(res.door?.name).toBe('Alarm Fail Door');

    const outcome = await stub.getAdminIntentOutcome({
      orgId: 'org-northstar',
      zoneId: 'zone-ns-cryo',
      intentId,
      nowMs: nowMs + 1000,
    });
    expect(outcome.status).toBe('COMMITTED');
  });

  it('Batch E1.2: rejects intentId reuse with different actor, action, door, or configuration (intent_id_conflict)', async () => {
    const nowMs = Date.now();
    const alice = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      nowMs,
    );
    const doorA = await registerDoor(alice, 'zone-ns-cryo', nowMs);
    const doorB = await registerDoor(alice, 'zone-ns-cryo', nowMs);

    const stub = typedEnv.LOCK_COORDINATOR.get(
      typedEnv.LOCK_COORDINATOR.idFromName(
        getLockCoordinatorKey('org-northstar', 'zone-ns-cryo'),
      ),
    );

    const intentId = `lint-bind-${crypto.randomUUID()}`;
    const first = await stub.syncRegisteredDoor({
      orgId: 'org-northstar',
      zoneId: 'zone-ns-cryo',
      doorId: doorA.id,
      name: 'Bound Door A',
      registryStatus: 'active',
      relockTtlSec: 30,
      offlineMode: false,
      zoneInLockdown: false,
      actorAdminId: 'adm-alice',
      intentId,
      actionType: 'DOOR_UPDATED',
      nowMs,
    });
    expect(first.ok).toBe(true);

    // Same parameters replay idempotently
    const replay = await stub.syncRegisteredDoor({
      orgId: 'org-northstar',
      zoneId: 'zone-ns-cryo',
      doorId: doorA.id,
      name: 'Bound Door A',
      registryStatus: 'active',
      relockTtlSec: 30,
      offlineMode: false,
      zoneInLockdown: false,
      actorAdminId: 'adm-alice',
      intentId,
      actionType: 'DOOR_UPDATED',
      nowMs: nowMs + 100,
    });
    expect(replay.ok).toBe(true);

    // Different actor -> intent_id_conflict
    const diffActor = await stub.syncRegisteredDoor({
      orgId: 'org-northstar',
      zoneId: 'zone-ns-cryo',
      doorId: doorA.id,
      name: 'Bound Door A',
      registryStatus: 'active',
      relockTtlSec: 30,
      offlineMode: false,
      zoneInLockdown: false,
      actorAdminId: 'adm-frank-owner',
      intentId,
      actionType: 'DOOR_UPDATED',
      nowMs: nowMs + 200,
    });
    expect(diffActor.ok).toBe(false);
    expect(diffActor.error).toBe('intent_id_conflict');

    // Different action -> intent_id_conflict
    const diffAction = await stub.manualRelockDoor({
      orgId: 'org-northstar',
      zoneId: 'zone-ns-cryo',
      doorId: doorA.id,
      actorAdminId: 'adm-alice',
      reason: 'conflict_test',
      intentId,
      nowMs: nowMs + 300,
    });
    expect(diffAction.ok).toBe(false);
    expect(diffAction.error).toBe('intent_id_conflict');

    // Different door -> intent_id_conflict
    const diffDoor = await stub.syncRegisteredDoor({
      orgId: 'org-northstar',
      zoneId: 'zone-ns-cryo',
      doorId: doorB.id,
      name: 'Bound Door A',
      registryStatus: 'active',
      relockTtlSec: 30,
      offlineMode: false,
      zoneInLockdown: false,
      actorAdminId: 'adm-alice',
      intentId,
      actionType: 'DOOR_UPDATED',
      nowMs: nowMs + 400,
    });
    expect(diffDoor.ok).toBe(false);
    expect(diffDoor.error).toBe('intent_id_conflict');

    // Different configuration -> intent_id_conflict
    const diffConfig = await stub.syncRegisteredDoor({
      orgId: 'org-northstar',
      zoneId: 'zone-ns-cryo',
      doorId: doorA.id,
      name: 'Bound Door A',
      registryStatus: 'active',
      relockTtlSec: 99,
      offlineMode: false,
      zoneInLockdown: false,
      actorAdminId: 'adm-alice',
      intentId,
      actionType: 'DOOR_UPDATED',
      nowMs: nowMs + 500,
    });
    expect(diffConfig.ok).toBe(false);
    expect(diffConfig.error).toBe('intent_id_conflict');
  });

  it('Batch E1.2: failed registration never appears active, failed update/deactivate preserve previous valid D1 config, and D1 post-DO failure recovers', async () => {
    const nowMs = Date.now();
    const alice = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      nowMs,
    );

    // 1. Failed registration -> never active, omitted from GET /api/locks
    const failSyncNs = {
      idFromName: (name: string) => typedEnv.LOCK_COORDINATOR.idFromName(name),
      get: () => ({
        syncRegisteredDoor: async () => ({
          ok: false,
          error: 'injected_sync_failure',
        }),
        getDoorStatus: async () => ({
          ok: false,
          error: 'door_not_initialized_in_do',
        }),
      }),
    } as unknown as Env['LOCK_COORDINATOR'];

    const failRegName = `Failed Reg Door ${crypto.randomUUID()}`;
    const failRegRes = await callApi('POST', '/api/locks', alice, {
      orgId: 'org-northstar',
      nowMs,
      body: {
        zoneId: 'zone-ns-cryo',
        name: failRegName,
        relockTtlSec: 30,
      },
      envOverrides: { LOCK_COORDINATOR: failSyncNs },
    });
    expect(failRegRes.status).toBe(500);

    const failedRow = await typedEnv.DB.prepare(
      `SELECT id, status, sync_status FROM smart_locks WHERE org_id = 'org-northstar' AND name = ?`,
    )
      .bind(failRegName)
      .first<{ id: string; status: string; sync_status: string }>();
    expect(failedRow?.status).toBe('inactive');
    expect(failedRow?.sync_status).toBe('FAILED');

    const listRes = await callApi('GET', '/api/locks', alice, {
      orgId: 'org-northstar',
      nowMs: nowMs + 100,
    });
    const listBody = (await listRes.json()) as {
      locks: Array<{ door: SmartLockRecord }>;
    };
    expect(listBody.locks.some((l) => l.door.id === failedRow?.id)).toBe(false);

    // 2. Failed update preserves previous valid D1 configuration
    const validDoor = await registerDoor(alice, 'zone-ns-cryo', nowMs + 200, 25);
    const failUpdateRes = await callApi('PATCH', `/api/locks/${validDoor.id}`, alice, {
      orgId: 'org-northstar',
      nowMs: nowMs + 300,
      body: { name: 'Should Not Persist', relockTtlSec: 90 },
      envOverrides: { LOCK_COORDINATOR: failSyncNs },
    });
    expect(failUpdateRes.status).toBe(500);

    const rowAfterFailUpdate = await typedEnv.DB.prepare(
      `SELECT name, relock_ttl_sec FROM smart_locks WHERE id = ?`,
    )
      .bind(validDoor.id)
      .first<{ name: string; relock_ttl_sec: number }>();
    expect(rowAfterFailUpdate?.name).toBe(validDoor.name);
    expect(rowAfterFailUpdate?.relock_ttl_sec).toBe(25);

    // 3. Failed deactivation preserves active status in D1
    const failDeactRes = await callApi(
      'POST',
      `/api/locks/${validDoor.id}/deactivate`,
      alice,
      {
        orgId: 'org-northstar',
        nowMs: nowMs + 400,
        envOverrides: { LOCK_COORDINATOR: failSyncNs },
      },
    );
    expect(failDeactRes.status).toBe(500);

    const rowAfterFailDeact = await typedEnv.DB.prepare(
      `SELECT status FROM smart_locks WHERE id = ?`,
    )
      .bind(validDoor.id)
      .first<{ status: string }>();
    expect(rowAfterFailDeact?.status).toBe('active');

    // 4. Registration D1 post-DO failure -> 503 -> reconciled to active + SYNCED
    let regPreBatchPassed = false;
    const faultyRegDb = createFaultyDb(typedEnv.DB, (sql) => {
      if (sql === 'BATCH' && !regPreBatchPassed) {
        regPreBatchPassed = true;
        return false;
      }
      return sql === 'BATCH';
    });
    const recName = `Recover Reg Door ${crypto.randomUUID()}`;
    const recRegRes = await callApi('POST', '/api/locks', alice, {
      orgId: 'org-northstar',
      nowMs: nowMs + 500,
      body: { zoneId: 'zone-ns-cryo', name: recName, relockTtlSec: 30 },
      envOverrides: { DB: faultyRegDb },
    });
    expect(recRegRes.status).toBe(503);

    await callApi('GET', '/api/locks/admin-actions', alice, {
      orgId: 'org-northstar',
      nowMs: nowMs + 600,
    });
    const recoveredRow = await typedEnv.DB.prepare(
      `SELECT status, sync_status FROM smart_locks WHERE org_id = 'org-northstar' AND name = ?`,
    )
      .bind(recName)
      .first<{ status: string; sync_status: string }>();
    expect(recoveredRow?.status).toBe('active');
    expect(recoveredRow?.sync_status).toBe('SYNCED');
  });

  it('Batch E1.2: GET /api/locks/:doorId does not auto-initialize missing DO records or heal failed/cancelled registrations', async () => {
    const nowMs = Date.now();
    const nowSec = Math.floor(nowMs / 1000);
    const alice = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      nowMs,
    );

    // Insert a D1 smart_locks row with SYNCED status whose DO state does not exist,
    // and another with FAILED sync_status
    const missingDoId = `door-missing-do-${crypto.randomUUID()}`;
    const failedDoId = `door-failed-do-${crypto.randomUUID()}`;
    await typedEnv.DB.prepare(
      `INSERT INTO smart_locks (
         id, org_id, zone_id, name, description, do_instance_key,
         relock_ttl_sec, status, sync_status, offline_mode, created_by, updated_by, created_at, updated_at
       ) VALUES (?, 'org-northstar', 'zone-ns-cryo', ?, '', ?, 30, 'active', 'SYNCED', 0, 'adm-alice', 'adm-alice', ?, ?)`,
    )
      .bind(
        missingDoId,
        `Missing DO ${missingDoId}`,
        getLockCoordinatorKey('org-northstar', 'zone-ns-cryo'),
        nowSec,
        nowSec,
      )
      .run();

    await typedEnv.DB.prepare(
      `INSERT INTO smart_locks (
         id, org_id, zone_id, name, description, do_instance_key,
         relock_ttl_sec, status, sync_status, offline_mode, created_by, updated_by, created_at, updated_at
       ) VALUES (?, 'org-northstar', 'zone-ns-cryo', ?, '', ?, 30, 'inactive', 'FAILED', 0, 'adm-alice', 'adm-alice', ?, ?)`,
    )
      .bind(
        failedDoId,
        `Failed DO ${failedDoId}`,
        getLockCoordinatorKey('org-northstar', 'zone-ns-cryo'),
        nowSec,
        nowSec,
      )
      .run();

    const getMissing = await callApi('GET', `/api/locks/${missingDoId}`, alice, {
      orgId: 'org-northstar',
      nowMs,
    });
    expect(getMissing.status).toBe(200);
    const missingBody = (await getMissing.json()) as {
      liveStatus: LockLiveStatus;
    };
    expect(missingBody.liveStatus.lockState).toBe('OFFLINE');

    const getFailed = await callApi('GET', `/api/locks/${failedDoId}`, alice, {
      orgId: 'org-northstar',
      nowMs,
    });
    expect(getFailed.status).toBe(200);
    const failedBody = (await getFailed.json()) as {
      liveStatus: LockLiveStatus;
    };
    expect(failedBody.liveStatus.lockState).toBe('OFFLINE');

    // Verify DO still has NOT initialized either door
    const stub = typedEnv.LOCK_COORDINATOR.get(
      typedEnv.LOCK_COORDINATOR.idFromName(
        getLockCoordinatorKey('org-northstar', 'zone-ns-cryo'),
      ),
    );
    const doMissing = await stub.getDoorStatus(
      'org-northstar',
      'zone-ns-cryo',
      missingDoId,
      nowMs,
    );
    expect(doMissing.ok).toBe(false);
    expect(doMissing.error).toBe('door_not_initialized_in_do');

    const doFailed = await stub.getDoorStatus(
      'org-northstar',
      'zone-ns-cryo',
      failedDoId,
      nowMs,
    );
    expect(doFailed.ok).toBe(false);
    expect(doFailed.error).toBe('door_not_initialized_in_do');
  });

  it('Batch E1.3: alarm scheduling failure before unlock commit fails closed and leaves door LOCKED', async () => {
    const nowMs = Date.now();
    const alice = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      nowMs,
    );
    const door = await registerDoor(alice, 'zone-ns-cryo', nowMs, 30);

    const stub = typedEnv.LOCK_COORDINATOR.get(
      typedEnv.LOCK_COORDINATOR.idFromName(
        getLockCoordinatorKey('org-northstar', 'zone-ns-cryo'),
      ),
    );

    // Override setAlarm on the DO storage to throw before unlockDoor commits
    await runInDurableObject(stub, async (_inst, state) => {
      const origSetAlarm = state.storage.setAlarm.bind(state.storage);
      (state.storage as unknown as { setAlarm: (t: number | Date) => Promise<void>; __origSetAlarm?: typeof origSetAlarm }).__origSetAlarm = origSetAlarm;
      state.storage.setAlarm = async () => {
        throw new Error('Injected setAlarm failure');
      };
    });

    const unlockRes = await stub.unlockDoor({
      orgId: 'org-northstar',
      zoneId: 'zone-ns-cryo',
      doorId: door.id,
      requestId: `req-e13-alarm-fail-${crypto.randomUUID()}`,
      requestFingerprint: 'fp-alarm-fail',
      employeeId: 'emp-101',
      deviceId,
      decisionId: `dec-e13-${crypto.randomUUID()}`,
      relockTtlSec: 30,
      nowMs,
    });
    expect(unlockRes.ok).toBe(false);
    expect(unlockRes.lockTransition).toBe('NONE_FAILED_SAFE');
    expect(unlockRes.reasonCode).toBe('relock_alarm_unavailable');

    // Door must remain LOCKED (never committed as UNLOCKED without an armed alarm)
    const status = await stub.getDoorStatus(
      'org-northstar',
      'zone-ns-cryo',
      door.id,
      nowMs + 100,
    );
    expect(status.door?.lockState).toBe('LOCKED');

    // Restore setAlarm
    await runInDurableObject(stub, async (_inst, state) => {
      const s = state.storage as unknown as { setAlarm: (t: number | Date) => Promise<void>; __origSetAlarm?: (t: number | Date) => Promise<void> };
      if (s.__origSetAlarm) {
        s.setAlarm = s.__origSetAlarm;
      }
    });
  });

  it('Batch E1.3: preserves existing earlier alarm when unlocking a second door with a longer TTL', async () => {
    const nowMs = Date.now();
    const alice = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      nowMs,
    );
    const doorShort = await registerDoor(alice, 'zone-ns-cryo', nowMs, 15);
    const doorLong = await registerDoor(alice, 'zone-ns-cryo', nowMs, 120);

    const stub = typedEnv.LOCK_COORDINATOR.get(
      typedEnv.LOCK_COORDINATOR.idFromName(
        getLockCoordinatorKey('org-northstar', 'zone-ns-cryo'),
      ),
    );

    const u1 = await stub.unlockDoor({
      orgId: 'org-northstar',
      zoneId: 'zone-ns-cryo',
      doorId: doorShort.id,
      requestId: `req-e13-short-${crypto.randomUUID()}`,
      requestFingerprint: 'fp-short',
      employeeId: 'emp-101',
      deviceId,
      decisionId: `dec-e13-s-${crypto.randomUUID()}`,
      relockTtlSec: 15,
      nowMs,
    });
    expect(u1.ok).toBe(true);
    const expectedEarlierAlarm = nowMs + 15_000;

    const u2 = await stub.unlockDoor({
      orgId: 'org-northstar',
      zoneId: 'zone-ns-cryo',
      doorId: doorLong.id,
      requestId: `req-e13-long-${crypto.randomUUID()}`,
      requestFingerprint: 'fp-long',
      employeeId: 'emp-101',
      deviceId,
      decisionId: `dec-e13-l-${crypto.randomUUID()}`,
      relockTtlSec: 120,
      nowMs: nowMs + 1000,
    });
    expect(u2.ok).toBe(true);

    // Alarm must still be at doorShort's earlier deadline, NOT postponed to doorLong's!
    await runInDurableObject(stub, async (_inst, state) => {
      const alarm = await state.storage.getAlarm();
      expect(alarm).toBe(expectedEarlierAlarm);
    });
  });

  it('Batch E1.3: reconstructs missing alarm after DO restart, recovers expired deadline without duplicate AUTO_RELOCK, and tolerates post-commit admin alarm failure', async () => {
    // Advance clock past any previous test's relock TTL so only this test's door is UNLOCKED
    const nowMs = Date.now() + 300_000;
    const alice = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      nowMs,
    );
    const door = await registerDoor(alice, 'zone-ns-cryo', nowMs, 30);

    const stub = typedEnv.LOCK_COORDINATOR.get(
      typedEnv.LOCK_COORDINATOR.idFromName(
        getLockCoordinatorKey('org-northstar', 'zone-ns-cryo'),
      ),
    );
    // Flush any expired doors from prior tests
    await runInDurableObject(stub, async (inst) => {
      await (
        inst as unknown as {
          recoverExpiredAndMissingAlarms: (t: number) => Promise<unknown>;
        }
      ).recoverExpiredAndMissingAlarms(nowMs);
    });

    const u1 = await stub.unlockDoor({
      orgId: 'org-northstar',
      zoneId: 'zone-ns-cryo',
      doorId: door.id,
      requestId: `req-e13-rec-${crypto.randomUUID()}`,
      requestFingerprint: 'fp-rec',
      employeeId: 'emp-101',
      deviceId,
      decisionId: `dec-e13-r-${crypto.randomUUID()}`,
      relockTtlSec: 30,
      nowMs,
    });
    expect(u1.ok).toBe(true);
    const expectedRelockAt = nowMs + 30_000;

    // 1. Delete DO alarm to simulate lost alarm across DO restart
    await runInDurableObject(stub, async (_inst, state) => {
      await state.storage.deleteAlarm();
      expect(await state.storage.getAlarm()).toBeNull();
    });

    // Alarm recovery before deadline reconstructs the missing alarm (while GET stays read-only)
    await runInDurableObject(stub, async (inst, state) => {
      await (
        inst as unknown as {
          recoverExpiredAndMissingAlarms: (t: number) => Promise<unknown>;
        }
      ).recoverExpiredAndMissingAlarms(nowMs + 5_000);
      expect(await state.storage.getAlarm()).toBe(expectedRelockAt);
    });
    const beforeExp = await stub.getDoorStatus(
      'org-northstar',
      'zone-ns-cryo',
      door.id,
      nowMs + 5_000,
    );
    expect(beforeExp.door?.lockState).toBe('UNLOCKED');

    // 2. Advance past deadline -> alarm recovery commits relock cleanly with exactly 1 AUTO_RELOCK
    await runInDurableObject(stub, async (inst) => {
      const r = inst as unknown as {
        recoverExpiredAndMissingAlarms: (t: number) => Promise<unknown>;
      };
      await r.recoverExpiredAndMissingAlarms(expectedRelockAt + 1_000);
      await r.recoverExpiredAndMissingAlarms(expectedRelockAt + 2_000);
    });
    const afterExp = await stub.getDoorStatus(
      'org-northstar',
      'zone-ns-cryo',
      door.id,
      expectedRelockAt + 2_000,
    );
    expect(afterExp.door?.lockState).toBe('LOCKED');
    const eventsRes = await stub.getRecentEvents(
      'org-northstar',
      'zone-ns-cryo',
      20,
      expectedRelockAt + 2_000,
    );
    const autoRelocks = eventsRes.events.filter(
      (e) => e.door_id === door.id && e.event_type === 'AUTO_RELOCK',
    );
    expect(autoRelocks.length).toBe(1);

    // 3. Post-commit alarm failure during admin manualRelockDoor still returns ok: true with COMMITTED intent
    const u2 = await stub.unlockDoor({
      orgId: 'org-northstar',
      zoneId: 'zone-ns-cryo',
      doorId: door.id,
      requestId: `req-e13-admin-${crypto.randomUUID()}`,
      requestFingerprint: 'fp-admin',
      employeeId: 'emp-101',
      deviceId,
      decisionId: `dec-e13-a-${crypto.randomUUID()}`,
      relockTtlSec: 30,
      nowMs: expectedRelockAt + 5_000,
    });
    expect(u2.ok).toBe(true);

    await runInDurableObject(stub, async (inst) => {
      (inst as unknown as { rescheduleNextRelockAlarm: () => Promise<void> }).rescheduleNextRelockAlarm =
        async () => {
          throw new Error('Injected post-commit alarm failure');
        };
    });

    const adminIntentId = `lint-e13-admin-${crypto.randomUUID()}`;
    const relockAdminRes = await stub.manualRelockDoor({
      orgId: 'org-northstar',
      zoneId: 'zone-ns-cryo',
      doorId: door.id,
      actorAdminId: 'adm-alice',
      reason: 'manual_admin_relock',
      intentId: adminIntentId,
      nowMs: expectedRelockAt + 6_000,
    });
    expect(relockAdminRes.ok).toBe(true);
    expect(relockAdminRes.door?.lockState).toBe('LOCKED');

    const adminOutcome = await stub.getAdminIntentOutcome({
      orgId: 'org-northstar',
      zoneId: 'zone-ns-cryo',
      intentId: adminIntentId,
      nowMs: expectedRelockAt + 6_000,
    });
    expect(adminOutcome.status).toBe('COMMITTED');

    // Restore prototype rescheduleNextRelockAlarm on the live DO instance
    await runInDurableObject(stub, async (inst) => {
      delete (inst as unknown as { rescheduleNextRelockAlarm?: unknown })
        .rescheduleNextRelockAlarm;
    });
  });

  it('Batch E1.3.1: SQLite transaction failure after alarm arming rolls back unlock, leaves doors LOCKED, and cleans up orphaned alarm', async () => {
    const nowMs = Date.now() + 600_000;
    const alice = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      nowMs,
    );
    const door1 = await registerDoor(alice, 'zone-ns-cryo', nowMs, 30);
    const door2 = await registerDoor(alice, 'zone-ns-cryo', nowMs, 30);

    const stub = typedEnv.LOCK_COORDINATOR.get(
      typedEnv.LOCK_COORDINATOR.idFromName(
        getLockCoordinatorKey('org-northstar', 'zone-ns-cryo'),
      ),
    );
    // Flush any prior expired doors in this zone
    await runInDurableObject(stub, async (inst) => {
      await (
        inst as unknown as {
          recoverExpiredAndMissingAlarms: (t: number) => Promise<unknown>;
        }
      ).recoverExpiredAndMissingAlarms(nowMs);
    });

    // Inject SQLite failure on lock_command_log insert AFTER setAlarm succeeds
    await runInDurableObject(stub, async (_inst, state) => {
      state.storage.sql.exec(`
        CREATE TRIGGER IF NOT EXISTS abort_unlock_tx
        BEFORE INSERT ON lock_command_log
        WHEN NEW.request_id LIKE 'req-e131-txfail-%'
        BEGIN
          SELECT RAISE(ABORT, 'injected_unlock_tx_fail');
        END;
      `);
    });

    const failReqId = `req-e131-txfail-${crypto.randomUUID()}`;
    const unlockRes = await stub.unlockDoor({
      orgId: 'org-northstar',
      zoneId: 'zone-ns-cryo',
      doorId: door1.id,
      requestId: failReqId,
      requestFingerprint: 'fp-txfail',
      employeeId: 'emp-101',
      deviceId,
      decisionId: `dec-e131-${crypto.randomUUID()}`,
      relockTtlSec: 30,
      nowMs,
    });
    expect(unlockRes.ok).toBe(false);
    expect(unlockRes.lockTransition).toBe('NONE_FAILED_SAFE');
    expect(unlockRes.reasonCode).toBe('do_transaction_failed');

    await runInDurableObject(stub, async (_inst, state) => {
      state.storage.sql.exec('DROP TRIGGER IF EXISTS abort_unlock_tx');
      // Alarm was armed before transactionSync threw
      expect(await state.storage.getAlarm()).toBe(nowMs + 30_000);
    });

    // Both door1 and door2 remain LOCKED and no successful unlock command is recorded
    const d1Status = await stub.getDoorStatus(
      'org-northstar',
      'zone-ns-cryo',
      door1.id,
      nowMs + 100,
    );
    const d2Status = await stub.getDoorStatus(
      'org-northstar',
      'zone-ns-cryo',
      door2.id,
      nowMs + 100,
    );
    expect(d1Status.door?.lockState).toBe('LOCKED');
    expect(d2Status.door?.lockState).toBe('LOCKED');

    const cmdLookup = await stub.getCommandOutcome({
      orgId: 'org-northstar',
      zoneId: 'zone-ns-cryo',
      doorId: door1.id,
      requestId: failReqId,
      requestFingerprint: 'fp-txfail',
      nowMs: nowMs + 100,
    });
    expect(cmdLookup.found).toBe(false);

    // Firing alarm() after orphaned alarm time cleans up the orphaned alarm without affecting other doors
    await runInDurableObject(stub, async (inst, state) => {
      await inst.alarm();
      expect(await state.storage.getAlarm()).toBeNull();
    });

    const d2AfterAlarm = await stub.getDoorStatus(
      'org-northstar',
      'zone-ns-cryo',
      door2.id,
      nowMs + 35_000,
    );
    expect(d2AfterAlarm.door?.lockState).toBe('LOCKED');
  });

  it('Batch E1.3.1: second door setAlarm failure preserves first door earlier alarm and relocks first door once at deadline', async () => {
    const nowMs = Date.now() + 900_000;
    const alice = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      nowMs,
    );
    const doorA = await registerDoor(alice, 'zone-ns-cryo', nowMs, 60);
    const doorB = await registerDoor(alice, 'zone-ns-cryo', nowMs, 15);

    const stub = typedEnv.LOCK_COORDINATOR.get(
      typedEnv.LOCK_COORDINATOR.idFromName(
        getLockCoordinatorKey('org-northstar', 'zone-ns-cryo'),
      ),
    );
    await runInDurableObject(stub, async (inst) => {
      await (
        inst as unknown as {
          recoverExpiredAndMissingAlarms: (t: number) => Promise<unknown>;
        }
      ).recoverExpiredAndMissingAlarms(nowMs);
    });

    // 1. Unlock Door A (60s TTL) -> alarm armed at nowMs + 60_000
    const unlockA = await stub.unlockDoor({
      orgId: 'org-northstar',
      zoneId: 'zone-ns-cryo',
      doorId: doorA.id,
      requestId: `req-e131-a-${crypto.randomUUID()}`,
      requestFingerprint: 'fp-doorA',
      employeeId: 'emp-101',
      deviceId,
      decisionId: `dec-e131-a-${crypto.randomUUID()}`,
      relockTtlSec: 60,
      nowMs,
    });
    expect(unlockA.ok).toBe(true);
    const doorADeadline = nowMs + 60_000;

    // 2. Make setAlarm fail during Door B's unlock (15s TTL < 60s TTL, so setAlarm is invoked)
    await runInDurableObject(stub, async (_inst, state) => {
      const origSetAlarm = state.storage.setAlarm.bind(state.storage);
      (state.storage as unknown as { setAlarm: (t: number | Date) => Promise<void>; __origSetAlarm?: typeof origSetAlarm }).__origSetAlarm = origSetAlarm;
      state.storage.setAlarm = async () => {
        throw new Error('Injected setAlarm failure on Door B');
      };
    });

    const unlockB = await stub.unlockDoor({
      orgId: 'org-northstar',
      zoneId: 'zone-ns-cryo',
      doorId: doorB.id,
      requestId: `req-e131-b-${crypto.randomUUID()}`,
      requestFingerprint: 'fp-doorB',
      employeeId: 'emp-101',
      deviceId,
      decisionId: `dec-e131-b-${crypto.randomUUID()}`,
      relockTtlSec: 15,
      nowMs: nowMs + 1_000,
    });
    expect(unlockB.ok).toBe(false);
    expect(unlockB.lockTransition).toBe('NONE_FAILED_SAFE');
    expect(unlockB.reasonCode).toBe('relock_alarm_unavailable');

    // Restore setAlarm and verify Door B is LOCKED while Door A's original alarm is preserved
    await runInDurableObject(stub, async (_inst, state) => {
      const s = state.storage as unknown as { setAlarm: (t: number | Date) => Promise<void>; __origSetAlarm?: (t: number | Date) => Promise<void> };
      if (s.__origSetAlarm) {
        s.setAlarm = s.__origSetAlarm;
      }
      expect(await state.storage.getAlarm()).toBe(doorADeadline);
    });

    const doorBStatus = await stub.getDoorStatus(
      'org-northstar',
      'zone-ns-cryo',
      doorB.id,
      nowMs + 2_000,
    );
    expect(doorBStatus.door?.lockState).toBe('LOCKED');

    // 3. Door A relocks at its original deadline via alarm recovery with exactly 1 AUTO_RELOCK event
    await runInDurableObject(stub, async (inst) => {
      const r = inst as unknown as {
        recoverExpiredAndMissingAlarms: (t: number) => Promise<unknown>;
      };
      await r.recoverExpiredAndMissingAlarms(doorADeadline + 1_000);
      await r.recoverExpiredAndMissingAlarms(doorADeadline + 2_000);
    });
    const doorAAfterDeadline = await stub.getDoorStatus(
      'org-northstar',
      'zone-ns-cryo',
      doorA.id,
      doorADeadline + 2_000,
    );
    expect(doorAAfterDeadline.door?.lockState).toBe('LOCKED');
    const eventsRes = await stub.getRecentEvents(
      'org-northstar',
      'zone-ns-cryo',
      20,
      doorADeadline + 2_000,
    );
    const doorARelocks = eventsRes.events.filter(
      (e) => e.door_id === doorA.id && e.event_type === 'AUTO_RELOCK',
    );
    expect(doorARelocks.length).toBe(1);
  });

  it('Hardening A (MEDIUM-2): ambiguous DO RPC timeout preserves PENDING, recovers COMMITTED without re-execution, keeps PENDING while DO down, and handles deterministic rejections & concurrent reconciliation', async () => {
    const nowMs = Date.now() + 30_000;
    const nowSec = Math.floor(nowMs / 1000);
    const alice = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      nowMs,
    );
    const stub = typedEnv.LOCK_COORDINATOR.get(
      typedEnv.LOCK_COORDINATOR.idFromName(
        getLockCoordinatorKey('org-northstar', 'zone-ns-cryo'),
      ),
    );

    // 1. DO commits DOOR_REGISTERED, then RPC throws timeout -> 503 admin_action_ambiguous + intent stays PENDING
    let regSyncCalls = 0;
    const ambiguousRegName = `Ambiguous Reg Door ${crypto.randomUUID()}`;
    const timeoutAfterCommitRegNs = {
      idFromName: (name: string) => typedEnv.LOCK_COORDINATOR.idFromName(name),
      get: (id: DurableObjectId) => {
        const real = typedEnv.LOCK_COORDINATOR.get(id);
        return {
          syncRegisteredDoor: async (input: Parameters<typeof real.syncRegisteredDoor>[0]) => {
            regSyncCalls += 1;
            const res = await real.syncRegisteredDoor(input);
            expect(res.ok).toBe(true);
            throw new Error('Injected DO RPC timeout after DOOR_REGISTERED commit');
          },
        };
      },
    } as unknown as Env['LOCK_COORDINATOR'];

    const regTimeoutRes = await callApi('POST', '/api/locks', alice, {
      orgId: 'org-northstar',
      nowMs,
      body: {
        zoneId: 'zone-ns-cryo',
        name: ambiguousRegName,
        relockTtlSec: 45,
      },
      envOverrides: { LOCK_COORDINATOR: timeoutAfterCommitRegNs },
    });
    expect(regTimeoutRes.status).toBe(503);
    const regTimeoutBody = (await regTimeoutRes.json()) as { code?: string };
    expect(regTimeoutBody.code).toBe('admin_action_ambiguous');

    const pendingRegDoor = await typedEnv.DB.prepare(
      `SELECT id, status, sync_status FROM smart_locks WHERE org_id = 'org-northstar' AND name = ?`,
    )
      .bind(ambiguousRegName)
      .first<{ id: string; status: string; sync_status: string }>();
    expect(pendingRegDoor).not.toBeNull();
    expect(pendingRegDoor?.status).toBe('inactive');
    expect(pendingRegDoor?.sync_status).toBe('PENDING_SYNC');

    const pendingRegIntent = await typedEnv.DB.prepare(
      `SELECT id, status FROM lock_admin_action_intents WHERE org_id = 'org-northstar' AND door_id = ? AND action_type = 'DOOR_REGISTERED'`,
    )
      .bind(pendingRegDoor!.id)
      .first<{ id: string; status: string }>();
    expect(pendingRegIntent?.status).toBe('PENDING');

    // 2. While DO is unavailable during reconciliation, intent MUST remain PENDING
    const unavailableNs = {
      idFromName: (name: string) => typedEnv.LOCK_COORDINATOR.idFromName(name),
      get: () => ({
        getAdminIntentOutcome: async () => {
          throw new Error('DO unavailable during reconciliation');
        },
        cancelAdminIntent: async () => {
          throw new Error('DO unavailable');
        },
      }),
    } as unknown as Env['LOCK_COORDINATOR'];

    const recDown = await reconcilePendingAdminActionAudits(
      makeTestEnv({ LOCK_COORDINATOR: unavailableNs }),
      'org-northstar',
      nowSec + 60,
    );
    expect(recDown.finalizedCount).toBe(0);
    expect(recDown.failedCount).toBe(0);

    const stillPending = await typedEnv.DB.prepare(
      `SELECT status FROM lock_admin_action_intents WHERE id = ?`,
    )
      .bind(pendingRegIntent!.id)
      .first<{ status: string }>();
    expect(stillPending?.status).toBe('PENDING');

    // 3. Concurrent reconciliation finalizes DO_COMMITTED / COMMITTED once with zero duplicate audits & zero DO re-execution
    const regCallsBeforeRec = regSyncCalls;
    const [conc1, conc2, concListRes] = await Promise.all([
      reconcilePendingAdminActionAudits(makeTestEnv(), 'org-northstar', nowSec + 2),
      reconcilePendingAdminActionAudits(makeTestEnv(), 'org-northstar', nowSec + 2),
      callApi('GET', '/api/locks/admin-actions', alice, {
        orgId: 'org-northstar',
        nowMs: nowMs + 2_000,
      }),
    ]);
    expect(concListRes.status).toBe(200);
    expect(conc1.finalizedCount + conc2.finalizedCount).toBeGreaterThanOrEqual(0);
    expect(regSyncCalls).toBe(regCallsBeforeRec); // Never re-executed DO operation

    const syncedRegDoor = await typedEnv.DB.prepare(
      `SELECT status, sync_status FROM smart_locks WHERE id = ?`,
    )
      .bind(pendingRegDoor!.id)
      .first<{ status: string; sync_status: string }>();
    expect(syncedRegDoor?.status).toBe('active');
    expect(syncedRegDoor?.sync_status).toBe('SYNCED');

    const regAudits = await typedEnv.DB.prepare(
      `SELECT id, actor_admin_id, door_id, action_type FROM lock_admin_actions WHERE org_id = 'org-northstar' AND door_id = ? AND action_type = 'DOOR_REGISTERED'`,
    )
      .bind(pendingRegDoor!.id)
      .all<{ id: string; actor_admin_id: string; door_id: string; action_type: string }>();
    expect((regAudits.results ?? []).length).toBe(1);
    expect(regAudits.results?.[0]?.actor_admin_id).toBe('adm-alice');

    // 4. Ambiguous RPC timeouts on PATCH /update and POST /lock recover updated registry & audit cleanly
    const updatedName = `Recovered Updated Door ${crypto.randomUUID()}`;
    const timeoutAfterCommitUpdateNs = {
      idFromName: (name: string) => typedEnv.LOCK_COORDINATOR.idFromName(name),
      get: (id: DurableObjectId) => {
        const real = typedEnv.LOCK_COORDINATOR.get(id);
        return {
          syncRegisteredDoor: async (input: Parameters<typeof real.syncRegisteredDoor>[0]) => {
            const res = await real.syncRegisteredDoor(input);
            expect(res.ok).toBe(true);
            throw new Error('Injected DO RPC timeout after DOOR_UPDATED commit');
          },
          manualRelockDoor: async (input: Parameters<typeof real.manualRelockDoor>[0]) => {
            const res = await real.manualRelockDoor(input);
            expect(res.ok).toBe(true);
            throw new Error('Injected DO RPC timeout after DOOR_MANUAL_LOCK commit');
          },
        };
      },
    } as unknown as Env['LOCK_COORDINATOR'];

    const patchTimeoutRes = await callApi('PATCH', `/api/locks/${pendingRegDoor!.id}`, alice, {
      orgId: 'org-northstar',
      nowMs: nowMs + 3_000,
      body: { name: updatedName, relockTtlSec: 120 },
      envOverrides: { LOCK_COORDINATOR: timeoutAfterCommitUpdateNs },
    });
    expect(patchTimeoutRes.status).toBe(503);
    expect(((await patchTimeoutRes.json()) as { code?: string }).code).toBe(
      'admin_action_ambiguous',
    );

    const relockTimeoutRes = await callApi('POST', `/api/locks/${pendingRegDoor!.id}/lock`, alice, {
      orgId: 'org-northstar',
      nowMs: nowMs + 4_000,
      envOverrides: { LOCK_COORDINATOR: timeoutAfterCommitUpdateNs },
    });
    expect(relockTimeoutRes.status).toBe(503);

    // Immediate reconciliation recovers BOTH DOOR_UPDATED (including smart_locks fields) & DOOR_MANUAL_LOCK
    const actionsAfterRes = await callApi('GET', '/api/locks/admin-actions', alice, {
      orgId: 'org-northstar',
      nowMs: nowMs + 5_000,
    });
    expect(actionsAfterRes.status).toBe(200);
    const actionsList = ((await actionsAfterRes.json()) as { actions: LockAdminActionRecord[] }).actions;
    expect(
      actionsList.some((a) => a.doorId === pendingRegDoor!.id && a.actionType === 'DOOR_UPDATED'),
    ).toBe(true);
    expect(
      actionsList.some((a) => a.doorId === pendingRegDoor!.id && a.actionType === 'DOOR_MANUAL_LOCK'),
    ).toBe(true);

    const finalUpdatedDoor = await typedEnv.DB.prepare(
      `SELECT name, relock_ttl_sec, sync_status FROM smart_locks WHERE id = ?`,
    )
      .bind(pendingRegDoor!.id)
      .first<{ name: string; relock_ttl_sec: number; sync_status: string }>();
    expect(finalUpdatedDoor?.name).toBe(updatedName);
    expect(finalUpdatedDoor?.relock_ttl_sec).toBe(120);
    expect(finalUpdatedDoor?.sync_status).toBe('SYNCED');

    // 4b. Ambiguous RPC timeout on POST /deactivate leaves D1 active until reconciled -> inactive + audit
    const deactTimeoutRes = await callApi(
      'POST',
      `/api/locks/${pendingRegDoor!.id}/deactivate`,
      alice,
      {
        orgId: 'org-northstar',
        nowMs: nowMs + 5_500,
        envOverrides: { LOCK_COORDINATOR: timeoutAfterCommitUpdateNs },
      },
    );
    expect(deactTimeoutRes.status).toBe(503);
    expect(((await deactTimeoutRes.json()) as { code?: string }).code).toBe(
      'admin_action_ambiguous',
    );
    const doorBeforeDeactRec = await typedEnv.DB.prepare(
      `SELECT status FROM smart_locks WHERE id = ?`,
    )
      .bind(pendingRegDoor!.id)
      .first<{ status: string }>();
    expect(doorBeforeDeactRec?.status).toBe('active');

    const actionsAfterDeactRes = await callApi('GET', '/api/locks/admin-actions', alice, {
      orgId: 'org-northstar',
      nowMs: nowMs + 5_600,
    });
    expect(actionsAfterDeactRes.status).toBe(200);
    const deactActions = (
      (await actionsAfterDeactRes.json()) as { actions: LockAdminActionRecord[] }
    ).actions;
    expect(
      deactActions.some(
        (a) => a.doorId === pendingRegDoor!.id && a.actionType === 'DOOR_DEACTIVATED',
      ),
    ).toBe(true);
    const doorAfterDeactRec = await typedEnv.DB.prepare(
      `SELECT status, sync_status FROM smart_locks WHERE id = ?`,
    )
      .bind(pendingRegDoor!.id)
      .first<{ status: string; sync_status: string }>();
    expect(doorAfterDeactRec?.status).toBe('inactive');
    expect(doorAfterDeactRec?.sync_status).toBe('SYNCED');

    // 5. DO reports REJECTED on a PENDING intent -> reconciler marks intent FAILED with zero audit rows
    const rejIntentId = `lint-do-rejected-${crypto.randomUUID()}`;
    const rejRes = await stub.manualRelockDoor({
      orgId: 'org-northstar',
      zoneId: 'zone-ns-cryo',
      doorId: 'nonexistent-door-id',
      actorAdminId: 'adm-alice',
      reason: 'manual_admin_relock',
      intentId: rejIntentId,
      nowMs: nowMs + 6_000,
    });
    expect(rejRes.ok).toBe(false);

    await typedEnv.DB.prepare(
      `INSERT INTO lock_admin_action_intents (
         id, org_id, actor_admin_id, zone_id, door_id, action_type, reason,
         status, affected_doors_count, last_error, created_at, updated_at
       ) VALUES (?, 'org-northstar', 'adm-alice', 'zone-ns-cryo', 'nonexistent-door-id',
         'DOOR_MANUAL_LOCK', 'Manual administrator relock', 'PENDING', 0, 'ambiguous_do_rpc:timeout', ?, ?)`,
    )
      .bind(rejIntentId, nowSec + 6, nowSec + 6)
      .run();

    const recRej = await reconcilePendingAdminActionAudits(
      makeTestEnv(),
      'org-northstar',
      nowSec + 7,
    );
    expect(recRej.failedCount).toBe(1);
    const rejIntentRow = await typedEnv.DB.prepare(
      `SELECT status FROM lock_admin_action_intents WHERE id = ?`,
    )
      .bind(rejIntentId)
      .first<{ status: string }>();
    expect(rejIntentRow?.status).toBe('FAILED');
    const rejAuditRow = await typedEnv.DB.prepare(
      `SELECT id FROM lock_admin_actions WHERE id = ?`,
    )
      .bind(`lact-${rejIntentId}`)
      .first();
    expect(rejAuditRow).toBeNull();
  });

  it('Hardening A (MEDIUM-2): lockdown clears pending telemetry state after barrier failure and recovers ambiguous lockdown timeout cleanly', async () => {
    const nowMs = Date.now() + 50_000;
    const frank = await issueCfJwt(
      'frank.hale@northstar.example',
      'cf-sub-frank-005',
      nowMs,
    );
    const door = await registerDoor(frank, 'zone-ns-cryo', nowMs, 30);

    // Seed non-zero telemetry_lease_until_ms before lockdown
    await typedEnv.DB.prepare(
      `UPDATE zones SET telemetry_lease_until_ms = ? WHERE id = 'zone-ns-cryo' AND org_id = 'org-northstar'`,
    )
      .bind(nowMs + 4_000)
      .run();

    // 1. Barrier fails initially (setting D1 telemetry_revocation_pending = 1), then activateZoneLockdown succeeds
    const barrierFailOnlyNs = {
      idFromName: (name: string) => typedEnv.LOCK_COORDINATOR.idFromName(name),
      get: (id: DurableObjectId) => {
        const real = typedEnv.LOCK_COORDINATOR.get(id);
        return {
          beginTelemetryRevocationBarrier: async () => {
            throw new Error('Transient barrier failure before lockdown');
          },
          syncRegisteredDoor: (input: Parameters<typeof real.syncRegisteredDoor>[0]) =>
            real.syncRegisteredDoor(input),
          activateZoneLockdown: (input: Parameters<typeof real.activateZoneLockdown>[0]) =>
            real.activateZoneLockdown(input),
          closeTelemetryConnections: (
            ...args: Parameters<typeof real.closeTelemetryConnections>
          ) => real.closeTelemetryConnections(...args),
          getDoorStatus: (...args: Parameters<typeof real.getDoorStatus>) =>
            real.getDoorStatus(...args),
        };
      },
    } as unknown as Env['LOCK_COORDINATOR'];

    const lockRes = await callApi('POST', '/api/zones/zone-ns-cryo/lockdown', frank, {
      orgId: 'org-northstar',
      nowMs: nowMs + 100,
      body: { reason: 'Barrier fallback lockdown recovery test' },
      envOverrides: { LOCK_COORDINATOR: barrierFailOnlyNs },
    });
    expect(lockRes.status).toBe(200);

    const zoneAfterLock = await typedEnv.DB.prepare(
      `SELECT status, telemetry_revocation_pending, telemetry_lease_until_ms
       FROM zones WHERE id = 'zone-ns-cryo' AND org_id = 'org-northstar'`,
    ).first<{
      status: string;
      telemetry_revocation_pending: number;
      telemetry_lease_until_ms: number;
    }>();
    expect(zoneAfterLock?.status).toBe('lockdown');
    expect(zoneAfterLock?.telemetry_revocation_pending).toBe(0);
    expect(zoneAfterLock?.telemetry_lease_until_ms).toBe(0);

    // 2. Release lockdown ambiguously (DO commits release, RPC throws -> 503 -> reconciled to normal + audit)
    const releaseTimeoutNs = {
      idFromName: (name: string) => typedEnv.LOCK_COORDINATOR.idFromName(name),
      get: (id: DurableObjectId) => {
        const real = typedEnv.LOCK_COORDINATOR.get(id);
        return {
          releaseZoneLockdown: async (
            input: Parameters<typeof real.releaseZoneLockdown>[0],
          ) => {
            const r = await real.releaseZoneLockdown(input);
            expect(r.ok).toBe(true);
            throw new Error('Injected DO RPC timeout after releaseZoneLockdown commit');
          },
        };
      },
    } as unknown as Env['LOCK_COORDINATOR'];

    const relTimeoutRes = await callApi(
      'POST',
      '/api/zones/zone-ns-cryo/lockdown/release',
      frank,
      {
        orgId: 'org-northstar',
        nowMs: nowMs + 500,
        body: { reason: 'Ambiguous release recovery' },
        envOverrides: { LOCK_COORDINATOR: releaseTimeoutNs },
      },
    );
    expect(relTimeoutRes.status).toBe(503);
    expect(((await relTimeoutRes.json()) as { code?: string }).code).toBe(
      'admin_action_ambiguous',
    );

    const actionsRes = await callApi('GET', '/api/locks/admin-actions', frank, {
      orgId: 'org-northstar',
      nowMs: nowMs + 600,
    });
    expect(actionsRes.status).toBe(200);

    const zoneRecovered = await typedEnv.DB.prepare(
      `SELECT status FROM zones WHERE id = 'zone-ns-cryo' AND org_id = 'org-northstar'`,
    ).first<{ status: string }>();
    expect(zoneRecovered?.status).toBe('normal');

    // 3. Barrier fails AND activateZoneLockdown commits then RPC throws -> 503 -> reconciliation clears pending & finalizes audit
    await typedEnv.DB.prepare(
      `UPDATE zones SET telemetry_lease_until_ms = ? WHERE id = 'zone-ns-cryo' AND org_id = 'org-northstar'`,
    )
      .bind(nowMs + 8_000)
      .run();

    const lockdownTimeoutNs = {
      idFromName: (name: string) => typedEnv.LOCK_COORDINATOR.idFromName(name),
      get: (id: DurableObjectId) => {
        const real = typedEnv.LOCK_COORDINATOR.get(id);
        return {
          beginTelemetryRevocationBarrier: async () => {
            throw new Error('Barrier failed');
          },
          syncRegisteredDoor: (input: Parameters<typeof real.syncRegisteredDoor>[0]) =>
            real.syncRegisteredDoor(input),
          activateZoneLockdown: async (
            input: Parameters<typeof real.activateZoneLockdown>[0],
          ) => {
            const r = await real.activateZoneLockdown(input);
            expect(r.ok).toBe(true);
            throw new Error('Injected DO RPC timeout after activateZoneLockdown commit');
          },
          closeTelemetryConnections: (
            ...args: Parameters<typeof real.closeTelemetryConnections>
          ) => real.closeTelemetryConnections(...args),
        };
      },
    } as unknown as Env['LOCK_COORDINATOR'];

    const lockTimeoutRes = await callApi(
      'POST',
      '/api/zones/zone-ns-cryo/lockdown',
      frank,
      {
        orgId: 'org-northstar',
        nowMs: nowMs + 1_000,
        body: { reason: 'Ambiguous lockdown recovery' },
        envOverrides: { LOCK_COORDINATOR: lockdownTimeoutNs },
      },
    );
    expect(lockTimeoutRes.status).toBe(503);
    expect(((await lockTimeoutRes.json()) as { code?: string }).code).toBe(
      'admin_action_ambiguous',
    );

    const recActionsRes = await callApi('GET', '/api/locks/admin-actions', frank, {
      orgId: 'org-northstar',
      nowMs: nowMs + 1_100,
    });
    expect(recActionsRes.status).toBe(200);
    const zoneReconciled = await typedEnv.DB.prepare(
      `SELECT status, telemetry_revocation_pending, telemetry_lease_until_ms
       FROM zones WHERE id = 'zone-ns-cryo' AND org_id = 'org-northstar'`,
    ).first<{
      status: string;
      telemetry_revocation_pending: number;
      telemetry_lease_until_ms: number;
    }>();
    expect(zoneReconciled?.status).toBe('lockdown');
    expect(zoneReconciled?.telemetry_revocation_pending).toBe(0);
    expect(zoneReconciled?.telemetry_lease_until_ms).toBe(0);
    expect(door.id).toBeTruthy();
  });
});
