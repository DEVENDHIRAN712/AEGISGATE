import { beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { env, runInDurableObject } from 'cloudflare:test';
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
import { getRiskWindowStub } from '../../worker/do/keys';
import type { Env } from '../../worker/env';
import { handleWorkerFetch } from '../../worker/index';
import { getLockCoordinatorKey } from '../../worker/locks/service';

const migrationModules = (
  import.meta as unknown as {
    glob: (
      pattern: string,
      opts: { query: string; import: string; eager: boolean },
    ) => Record<string, string>;
  }
).glob('../../migrations/*.sql', {
  query: '?raw',
  import: 'default',
  eager: true,
});

const ORDERED_MIGRATIONS = Object.entries(migrationModules)
  .map(([path, sql]) => ({
    name: path.split('/').pop() ?? path,
    sql,
  }))
  .sort((a, b) => a.name.localeCompare(b.name));

const TEST_TEAM_DOMAIN = 'https://aegisgate-test.cloudflareaccess.com';
const TEST_AUD = 'aegisgate-test-aud-tag-001';
const TEST_ALLOWED_ORIGIN = 'https://console.northstar.example';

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

async function applyMigrationSql(
  db: D1Database,
  migrationName: string,
  rawSql: string,
): Promise<void> {
  if (migrationName.startsWith('0017_')) {
    const cleaned = stripSqlComments(rawSql)
      .replace(/\r?\n/g, ' ')
      .trim();
    if (cleaned.length > 0) {
      await db.exec(cleaned);
    }
    return;
  }
  await applySqlScript(db, rawSql);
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

describe('Final Hardening C: Fresh DB Install (0001-0018), Full E1/E2 Integration with 0017 Active & RiskWindowDO Compatibility', () => {
  let signingKey: Awaited<ReturnType<typeof generateRsaSigningPair>>;
  let deviceKeyPair: CryptoKeyPair;
  let deviceId: string;
  let nonceCounter = 0;
  let freshInstallObjectCount = 0;
  const typedEnv = env as unknown as Env;

  function makeTestEnv(overrides: Partial<Env> = {}): Env {
    return {
      ...typedEnv,
      ENVIRONMENT: 'production',
      SIMULATED_POSTURE_ENABLED: 'false',
      CF_ACCESS_TEAM_DOMAIN: TEST_TEAM_DOMAIN,
      CF_ACCESS_AUD: TEST_AUD,
      ALLOWED_ORIGIN: TEST_ALLOWED_ORIGIN,
      ...overrides,
    };
  }

  const getIdentityByTokenSub = new Map<string, Record<string, unknown>>();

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
      const headers = new Headers(
        init?.headers ?? (input instanceof Request ? input.headers : undefined),
      );
      const cookieMatch = /CF_Authorization=([^;]+)/.exec(
        headers.get('Cookie') ?? '',
      );
      const assertion =
        headers.get('Cf-Access-Jwt-Assertion') ?? cookieMatch?.[1] ?? '';
      const payloadSegment = assertion.split('.')[1];
      if (!payloadSegment) return new Response('Unauthorized', { status: 401 });
      const b64 = payloadSegment.replace(/-/g, '+').replace(/_/g, '/');
      const padded = b64 + '='.repeat((4 - (b64.length % 4)) % 4);
      const claims = JSON.parse(atob(padded)) as { sub: string };
      const identity = getIdentityByTokenSub.get(claims.sub);
      if (!identity) return new Response('Not Found', { status: 404 });
      return Response.json(identity);
    }
    throw new Error(`Unexpected fetch to ${url}`);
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

  async function configureUnlockPolicy(
    nowMs: number,
    options: { maxRiskScore?: number; status?: 'active' | 'inactive' } = {},
  ): Promise<void> {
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
        name: `HC Unlock Policy ${crypto.randomUUID()}`,
        zoneId: null,
        requiredRoleId: 'role-ns-it',
        requiredPermission: 'zone:unlock',
        requireZoneAccessGrant: false,
        maxRiskScore: options.maxRiskScore ?? 100,
        priority: 10,
      },
    });
    expect(createRes.status).toBe(201);
  }

  async function seedPosture(nowMs: number, pass = true): Promise<void> {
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
    const evaluatedAtIso = new Date(nowMs - 5_000).toISOString();
    getIdentityByTokenSub.set('cf-sub-emp-dana-101', {
      user_uuid: 'cf-sub-emp-dana-101',
      email: 'dana.reeves@northstar.example',
      device_id: 'cf-dev-hc-001',
      is_warp: pass,
      devicePosture: {
        'posture-warp': {
          type: 'warp',
          success: pass,
          timestamp: evaluatedAtIso,
        },
        'posture-disk': {
          type: 'disk_encryption',
          success: pass,
          timestamp: evaluatedAtIso,
        },
        'posture-fw': {
          type: 'firewall',
          success: pass,
          timestamp: evaluatedAtIso,
        },
        'posture-os': {
          type: 'os_version',
          success: pass,
          timestamp: evaluatedAtIso,
        },
      },
    });

    const evalRes = await callApi('POST', '/api/posture/evaluate', alice, {
      orgId: 'org-northstar',
      nowMs,
      body: { deviceId, deviceAccessJwt: danaJwt },
    });
    expect(evalRes.status).toBe(200);
  }

  async function callSignedAccess(
    doorId: string,
    token: string,
    body: { requestId: string; action: string },
    options: {
      nowMs?: number;
      overrideSignature?: string;
      envOverrides?: Partial<Env>;
    } = {},
  ): Promise<Response> {
    const nowMs = options.nowMs ?? Date.now();
    const bodyStr = JSON.stringify(body);
    const ts = String(nowMs);
    nonceCounter += 1;
    const nonce = `nonce-hc-${nonceCounter}-${crypto.randomUUID().slice(0, 8)}`;
    const bodyHash = await sha256Hex(new TextEncoder().encode(bodyStr));
    const path = `/api/locks/${doorId}/access`;
    const canonical = buildCanonicalRequestString({
      method: 'POST',
      requestPath: path,
      bodyHashHex: bodyHash,
      deviceId,
      orgId: 'org-northstar',
      host: 'aegisgate.example',
      environment: 'production',
      timestampMs: ts,
      nonce,
    });
    const sig =
      options.overrideSignature ??
      (await signEcPayload(deviceKeyPair.privateKey, canonical));

    return callApi('POST', path, token, {
      orgId: 'org-northstar',
      nowMs,
      body: bodyStr,
      envOverrides: options.envOverrides,
      headers: {
        'X-Device-Id': deviceId,
        'X-Device-Timestamp': ts,
        'X-Device-Nonce': nonce,
        'X-Device-Signature': sig,
        'X-Device-Signature-Version': 'v2',
      },
    });
  }

  beforeAll(async () => {
    // Verify DB starts completely empty before fresh 0001..0018 installation
    const preObjects = await typedEnv.DB.prepare(
      `SELECT name FROM sqlite_master WHERE type IN ('table', 'trigger') AND name NOT LIKE 'sqlite_%'`,
    ).all<{ name: string }>();
    freshInstallObjectCount = preObjects.results.length;

    for (const mig of ORDERED_MIGRATIONS) {
      await applyMigrationSql(typedEnv.DB, mig.name, mig.sql);
    }
    await applySqlScript(typedEnv.DB, seedSql);
    signingKey = await generateRsaSigningPair('hc-key-1');

    const nowMs = Date.now();
    const alice = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      nowMs,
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
        nowMs,
        body: {
          employeeId: 'emp-101',
          deviceName: 'Hardening C Test Device',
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
        nowMs,
        body: {
          challengeId: ch.challengeId,
          publicKeyJwk: pubJwk,
          signature: sig,
          cfDeviceId: 'cf-dev-hc-001',
        },
      })
    ).json()) as { device: DeviceRecord };
    deviceId = comp.device.id;
  });

  beforeEach(async () => {
    clearJwksCache();
    getIdentityByTokenSub.clear();
    await typedEnv.DB.prepare(
      `UPDATE zones SET status = 'normal', telemetry_revocation_pending = 0 WHERE org_id = 'org-northstar'`,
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
      reason: 'hc_test_reset',
      nowMs: Date.now(),
    });
  });

  it('installs cleanly from an empty D1 database across all 0001..0019 migrations with 0017 triggers, 0018 lease columns, and 0019 permissions active', async () => {
    expect(freshInstallObjectCount).toBe(0);
    expect(ORDERED_MIGRATIONS).toHaveLength(19);

    const leaseCol = await typedEnv.DB.prepare(
      `SELECT name, "notnull", dflt_value FROM pragma_table_info('zones') WHERE name = 'telemetry_lease_until_ms'`,
    ).first<{ name: string; notnull: number; dflt_value: string }>();
    expect(leaseCol).toEqual({
      name: 'telemetry_lease_until_ms',
      notnull: 1,
      dflt_value: '0',
    });

    const triggers = await typedEnv.DB.prepare(
      `SELECT name FROM sqlite_master WHERE type = 'trigger' ORDER BY name`,
    ).all<{ name: string }>();
    expect(triggers.results.map((r) => r.name)).toEqual([
      'prevent_lock_access_history_delete',
      'prevent_lock_access_history_update',
      'prevent_lock_admin_actions_delete',
      'prevent_lock_admin_actions_update',
    ]);

    const fkCheck = await typedEnv.DB.prepare('PRAGMA foreign_key_check').all();
    expect(fkCheck.results).toHaveLength(0);

    const smartLocksIndexes = await typedEnv.DB.prepare(
      `PRAGMA index_list('smart_locks')`,
    ).all<{ name: string }>();
    expect(smartLocksIndexes.results.some((r) => r.name === 'idx_smart_locks_org_zone')).toBe(
      true,
    );
  });

  it('executes full E1/E2 workflows with 0017 triggers enabled and verifies append-only immutability on real workflow rows', async () => {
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

    // 1. Register door -> DOOR_REGISTERED audit in lock_admin_actions
    const regRes = await callApi('POST', '/api/locks', alice, {
      orgId: 'org-northstar',
      nowMs,
      body: {
        zoneId: 'zone-ns-cryo',
        name: `HC Door ${crypto.randomUUID()}`,
        relockTtlSec: 30,
        offlineMode: false,
      },
    });
    expect(regRes.status).toBe(201);
    const door = ((await regRes.json()) as { door: SmartLockRecord }).door;

    // 2. Authorized door unlock + idempotent replay
    await configureUnlockPolicy(nowMs, { maxRiskScore: 100 });
    await seedPosture(nowMs, true);

    const allowReqId = `req-hc-allow-${crypto.randomUUID()}`;
    const allowRes = await callSignedAccess(
      door.id,
      alice,
      { requestId: allowReqId, action: 'zone:unlock' },
      { nowMs: nowMs + 100 },
    );
    expect(allowRes.status).toBe(200);
    const allowBody = (await allowRes.json()) as LockAccessExecutionResponse;
    expect(allowBody.decision).toBe('ALLOW');
    expect(allowBody.lockTransition).toBe('LOCKED_TO_UNLOCKED');

    const replayRes = await callSignedAccess(
      door.id,
      alice,
      { requestId: allowReqId, action: 'zone:unlock' },
      { nowMs: nowMs + 200 },
    );
    expect(replayRes.status).toBe(200);
    const replayBody = (await replayRes.json()) as LockAccessExecutionResponse;
    expect(replayBody.decision).toBe('ALLOW');

    // 3. Denied door access (posture FAIL) -> lock_access_history DENY + security_events
    await seedPosture(nowMs + 300, false);
    const denyReqId = `req-hc-deny-${crypto.randomUUID()}`;
    const denyRes = await callSignedAccess(
      door.id,
      alice,
      { requestId: denyReqId, action: 'zone:unlock' },
      { nowMs: nowMs + 400 },
    );
    expect(denyRes.status).toBe(403);
    const denyBody = (await denyRes.json()) as LockAccessExecutionResponse;
    expect(denyBody.decision).toBe('DENY');
    expect(denyBody.lockTransition).toBe('NONE_DENIED');

    // 4. Pre-proof invalid signature -> 401 security_events, no lock_access_history row
    const badSigRes = await callSignedAccess(
      door.id,
      alice,
      { requestId: `req-hc-badsig-${crypto.randomUUID()}`, action: 'zone:unlock' },
      { nowMs: nowMs + 500, overrideSignature: 'bad-sig-hc' },
    );
    expect(badSigRes.status).toBe(401);

    const histRows = await typedEnv.DB.prepare(
      `SELECT id, request_id, access_decision, lock_transition
       FROM lock_access_history
       WHERE org_id = 'org-northstar' AND door_id = ?
       ORDER BY recorded_at ASC, rowid ASC`,
    )
      .bind(door.id)
      .all<{
        id: string;
        request_id: string;
        access_decision: string;
        lock_transition: string;
      }>();
    expect(histRows.results).toHaveLength(2);
    const byReqId = new Map(histRows.results.map((r) => [r.request_id, r]));
    expect(byReqId.get(allowReqId)?.access_decision).toBe('ALLOW');
    expect(byReqId.get(allowReqId)?.lock_transition).toBe('LOCKED_TO_UNLOCKED');
    expect(byReqId.get(denyReqId)?.access_decision).toBe('DENY');
    expect(byReqId.get(denyReqId)?.lock_transition).toBe('NONE_DENIED');

    // 5. Failed D1 audit persistence -> 503 audit_persistence_pending -> reconciliation on GET /api/locks/admin-actions
    const failingAuditDb = {
      prepare: (sql: string) => typedEnv.DB.prepare(sql),
      batch: async (stmts: D1PreparedStatement[]) => {
        if (stmts.length >= 2) {
          throw new Error('Simulated D1 audit batch failure');
        }
        return typedEnv.DB.batch(stmts);
      },
      exec: (q: string) => typedEnv.DB.exec(q),
      dump: () => typedEnv.DB.dump(),
    } as unknown as D1Database;

    const lockRes = await callApi('POST', `/api/locks/${door.id}/lock`, alice, {
      orgId: 'org-northstar',
      nowMs: nowMs + 600,
      envOverrides: { DB: failingAuditDb },
    });
    expect(lockRes.status).toBe(503);

    const actionsRes = await callApi('GET', '/api/locks/admin-actions', alice, {
      orgId: 'org-northstar',
      nowMs: nowMs + 700,
    });
    expect(actionsRes.status).toBe(200);
    const actionsBody = (await actionsRes.json()) as {
      actions: LockAdminActionRecord[];
    };
    const reconciledLockAction = actionsBody.actions.find(
      (a) => a.doorId === door.id && a.actionType === 'DOOR_MANUAL_LOCK',
    );
    expect(reconciledLockAction).toBeDefined();

    // 6. Failed DO operation -> FAILED intent, zero spurious lock_admin_actions row
    const failLockNs = {
      idFromName: (name: string) => typedEnv.LOCK_COORDINATOR.idFromName(name),
      get: () => ({
        manualRelockDoor: async () => ({ ok: false, error: 'door_offline' }),
      }),
    } as unknown as Env['LOCK_COORDINATOR'];

    const failedOpRes = await callApi('POST', `/api/locks/${door.id}/lock`, alice, {
      orgId: 'org-northstar',
      nowMs: nowMs + 800,
      envOverrides: { LOCK_COORDINATOR: failLockNs },
    });
    expect(failedOpRes.status).toBe(409);

    const statusLive = await callApi('GET', `/api/locks/${door.id}`, alice, {
      orgId: 'org-northstar',
      nowMs: nowMs + 850,
    });
    expect(((await statusLive.json()) as { liveStatus: LockLiveStatus }).liveStatus.lockState).toBe('LOCKED');

    // 7. Telemetry WebSocket 101 + Lockdown activation/release + Telemetry revocation & audit
    const t1Res = await callApi('POST', '/api/ws/ticket', alice, {
      orgId: 'org-northstar',
      nowMs: nowMs + 900,
      body: { zoneId: 'zone-ns-cryo' },
    });
    expect(t1Res.status).toBe(201);
    const t1 = (await t1Res.json()) as WsTelemetryTicketResponse;

    const ws1Res = await callApi(
      'GET',
      `/ws/locks?ticket=${encodeURIComponent(t1.ticket)}&orgId=org-northstar`,
      alice,
      {
        orgId: 'org-northstar',
        nowMs: nowMs + 950,
        headers: { Upgrade: 'websocket', Origin: TEST_ALLOWED_ORIGIN },
      },
    );
    expect(ws1Res.status).toBe(101);
    const ws1 = ws1Res.webSocket!;
    ws1.accept();
    let ws1CloseCode: number | null = null;
    ws1.addEventListener('close', (ev) => {
      ws1CloseCode = ev.code;
    });

    const lockdownRes = await callApi(
      'POST',
      '/api/zones/zone-ns-cryo/lockdown',
      frank,
      { orgId: 'org-northstar', nowMs: nowMs + 1000, body: { reason: 'HC drill' } },
    );
    expect(lockdownRes.status).toBe(200);
    await new Promise((r) => setTimeout(r, 40));
    expect(ws1CloseCode).toBe(4003);

    const releaseRes = await callApi(
      'POST',
      '/api/zones/zone-ns-cryo/lockdown/release',
      frank,
      { orgId: 'org-northstar', nowMs: nowMs + 1100, body: { reason: 'HC clear' } },
    );
    expect(releaseRes.status).toBe(200);

    const t2Res = await callApi('POST', '/api/ws/ticket', alice, {
      orgId: 'org-northstar',
      nowMs: nowMs + 1200,
      body: { zoneId: 'zone-ns-cryo' },
    });
    expect(t2Res.status).toBe(201);
    const t2 = (await t2Res.json()) as WsTelemetryTicketResponse;
    const ws2Res = await callApi(
      'GET',
      `/ws/locks?ticket=${encodeURIComponent(t2.ticket)}&orgId=org-northstar`,
      alice,
      {
        orgId: 'org-northstar',
        nowMs: nowMs + 1250,
        headers: { Upgrade: 'websocket', Origin: TEST_ALLOWED_ORIGIN },
      },
    );
    expect(ws2Res.status).toBe(101);
    const ws2 = ws2Res.webSocket!;
    ws2.accept();
    let ws2CloseCode: number | null = null;
    ws2.addEventListener('close', (ev) => {
      ws2CloseCode = ev.code;
    });

    const revokeRes = await callApi(
      'POST',
      '/api/zones/zone-ns-cryo/telemetry/revoke',
      frank,
      { orgId: 'org-northstar', nowMs: nowMs + 1300 },
    );
    expect(revokeRes.status).toBe(200);
    await new Promise((r) => setTimeout(r, 40));
    expect(ws2CloseCode).toBe(4003);

    const revokeEvent = await typedEnv.DB.prepare(
      `SELECT reason_code FROM security_events WHERE org_id = 'org-northstar' AND reason_code = 'telemetry_access_revoked' LIMIT 1`,
    ).first<{ reason_code: string }>();
    expect(revokeEvent?.reason_code).toBe('telemetry_access_revoked');

    // 8. 0017 append-only triggers reject UPDATE, DELETE, and ON DELETE CASCADE on real E1/E2 rows
    await expect(
      typedEnv.DB.prepare(
        `UPDATE lock_access_history SET reason_code = 'tampered' WHERE id = ?`,
      )
        .bind(histRows.results[0].id)
        .run(),
    ).rejects.toThrow(/append-only/);
    await expect(
      typedEnv.DB.prepare(`DELETE FROM lock_access_history WHERE id = ?`)
        .bind(histRows.results[0].id)
        .run(),
    ).rejects.toThrow(/append-only/);
    await expect(
      typedEnv.DB.prepare(
        `UPDATE lock_admin_actions SET reason = 'tampered' WHERE id = ?`,
      )
        .bind(reconciledLockAction!.id)
        .run(),
    ).rejects.toThrow(/append-only/);
    await expect(
      typedEnv.DB.prepare(`DELETE FROM lock_admin_actions WHERE id = ?`)
        .bind(reconciledLockAction!.id)
        .run(),
    ).rejects.toThrow(/append-only/);
    await expect(
      typedEnv.DB.prepare(`DELETE FROM organizations WHERE id = 'org-northstar'`).run(),
    ).rejects.toThrow(/append-only/);
  });

  it('preserves existing nonce/risk bindings and active replay/risk state across RiskWindowDO upgrade while blocking cross-namespace ratelimit reset', async () => {
    const nowMs = Date.UTC(2026, 11, 2, 9, 0, 0);

    // 1. Pre-seed legacy nonce DO ('nonce', 'risk') with active nonce still valid for +30s
    const legacyNonceStub = getRiskWindowStub(typedEnv, 'nonce', 'org-hc', 'dev-legacy');
    await runInDurableObject(legacyNonceStub, async (_inst, state) => {
      state.storage.sql.exec(`
        CREATE TABLE do_identity_binding (
          id INTEGER PRIMARY KEY CHECK (id = 1),
          namespace_kind TEXT NOT NULL CHECK (namespace_kind IN ('nonce', 'risk')),
          org_id TEXT NOT NULL,
          actor_id TEXT NOT NULL,
          bound_at INTEGER NOT NULL
        );
        CREATE TABLE used_nonces (
          nonce_key TEXT PRIMARY KEY,
          expires_at INTEGER NOT NULL
        );
        INSERT INTO do_identity_binding (id, namespace_kind, org_id, actor_id, bound_at)
        VALUES (1, 'nonce', 'org-hc', 'dev-legacy', 1700000000);
      `);
      state.storage.sql.exec(
        'INSERT INTO used_nonces (nonce_key, expires_at) VALUES (?, ?)',
        'org-hc:dev-legacy:nonce-in-flight',
        nowMs + 30_000,
      );
    });

    // Active replay protection must remain enforced after schema upgrade
    const replayCheck = await legacyNonceStub.consumeNonce({
      orgId: 'org-hc',
      deviceId: 'dev-legacy',
      nonceKey: 'org-hc:dev-legacy:nonce-in-flight',
      ttlMs: 30_000,
      nowMs,
    });
    expect(replayCheck.accepted).toBe(false);
    expect(replayCheck.rejectedReason).toBeUndefined();

    // 2. Pre-seed legacy risk DO ('nonce', 'risk') with prior denied risk events preserved
    const legacyRiskStub = getRiskWindowStub(typedEnv, 'risk', 'org-hc', 'emp-legacy');
    await runInDurableObject(legacyRiskStub, async (_inst, state) => {
      state.storage.sql.exec(`
        CREATE TABLE do_identity_binding (
          id INTEGER PRIMARY KEY CHECK (id = 1),
          namespace_kind TEXT NOT NULL CHECK (namespace_kind IN ('nonce', 'risk')),
          org_id TEXT NOT NULL,
          actor_id TEXT NOT NULL,
          bound_at INTEGER NOT NULL
        );
        CREATE TABLE risk_events (
          event_id TEXT PRIMARY KEY,
          org_id TEXT NOT NULL,
          employee_id TEXT NOT NULL,
          device_id TEXT NOT NULL,
          zone_id TEXT,
          outcome TEXT NOT NULL CHECK (outcome IN ('allow', 'deny')),
          occurred_at INTEGER NOT NULL,
          expires_at INTEGER NOT NULL
        );
        INSERT INTO do_identity_binding (id, namespace_kind, org_id, actor_id, bound_at)
        VALUES (1, 'risk', 'org-hc', 'emp-legacy', 1700000000);
      `);
      state.storage.sql.exec(
        `INSERT INTO risk_events (
           event_id, org_id, employee_id, device_id, zone_id, outcome, occurred_at, expires_at
         ) VALUES ('evt-legacy-1', 'org-hc', 'emp-legacy', 'dev-legacy', 'z1', 'deny', ?, ?)`,
        nowMs - 10_000,
        nowMs + 15 * 60 * 1000,
      );
    });

    const snap = await legacyRiskStub.getRiskWindowSnapshot('org-hc', 'emp-legacy', nowMs);
    expect(snap.rejected).toBeUndefined();
    expect(snap.recentFailuresCount).toBe(1);
    expect(snap.recentRequestCount).toBe(1);

    // 3. Cross-namespace reuse cannot silently reset a pre-Hardening-B ratelimit binding ('risk' -> 'ratelimit' fails closed)
    const legacyRatelimitStub = getRiskWindowStub(
      typedEnv,
      'ratelimit',
      'org-hc',
      'adm-legacy',
    );
    await runInDurableObject(legacyRatelimitStub, async (_inst, state) => {
      state.storage.sql.exec(`
        CREATE TABLE do_identity_binding (
          id INTEGER PRIMARY KEY CHECK (id = 1),
          namespace_kind TEXT NOT NULL CHECK (namespace_kind IN ('nonce', 'risk')),
          org_id TEXT NOT NULL,
          actor_id TEXT NOT NULL,
          bound_at INTEGER NOT NULL
        );
        INSERT INTO do_identity_binding (id, namespace_kind, org_id, actor_id, bound_at)
        VALUES (1, 'risk', 'org-hc', 'adm-legacy', 1700000000);
      `);
    });

    const legacyRlAttempt = await legacyRatelimitStub.recordPreProofDenialRateLimit({
      orgId: 'org-hc',
      actorId: 'adm-legacy',
      nowMs,
      windowMs: 60_000,
      maxAttempts: 10,
    });
    expect(legacyRlAttempt.allowed).toBe(false);
    expect(legacyRlAttempt.error).toContain("do_namespace_mismatch: expected 'risk', got 'ratelimit'");

    // Fresh ratelimit DO binds cleanly under 'ratelimit' and cannot cross into 'risk' or 'nonce'
    const freshRlStub = getRiskWindowStub(typedEnv, 'ratelimit', 'org-hc', 'adm-fresh');
    const freshOk = await freshRlStub.recordPreProofDenialRateLimit({
      orgId: 'org-hc',
      actorId: 'adm-fresh',
      nowMs,
      windowMs: 60_000,
      maxAttempts: 10,
    });
    expect(freshOk.allowed).toBe(true);
    expect(freshOk.count).toBe(1);

    const crossRisk = await freshRlStub.getRiskWindowSnapshot('org-hc', 'adm-fresh', nowMs);
    expect(crossRisk.rejected).toBe(true);
    expect(crossRisk.error).toContain("do_namespace_mismatch: expected 'ratelimit', got 'risk'");
  });
});
