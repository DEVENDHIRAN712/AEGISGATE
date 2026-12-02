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
  LockLiveStatus,
  SmartLockRecord,
  WsTelemetryTicketResponse,
} from '../../shared/types/locks';
import { clearJwksCache } from '../../worker/auth/cfAccess';
import { encodeBytesToBase64Url } from '../../worker/auth/jwt';
import type { Env } from '../../worker/env';
import { handleWorkerFetch } from '../../worker/index';
import { getLockCoordinatorKey } from '../../worker/locks/service';
import { purgeExpiredWsTelemetryTickets } from '../../worker/routes/telemetry';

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

describe('Phase 8 Security Remediation Batch E2: WebSocket, Telemetry & Read-Only GET Hardening', () => {
  let signingKey: Awaited<ReturnType<typeof generateRsaSigningPair>>;
  const getIdentityByTokenSub = new Map<string, Record<string, unknown>>();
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
      return Response.json(getIdentityByTokenSub.get('default') ?? {});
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

  async function issueTicket(
    token: string,
    zoneId: string,
    nowMs: number,
  ): Promise<WsTelemetryTicketResponse> {
    const res = await callApi('POST', '/api/ws/ticket', token, {
      orgId: 'org-northstar',
      nowMs,
      body: { zoneId },
    });
    expect(res.status).toBe(201);
    return (await res.json()) as WsTelemetryTicketResponse;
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
        name: `E2 Door ${crypto.randomUUID()}`,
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
    signingKey = await generateRsaSigningPair('e2-key-1');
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
      reason: 'test_reset',
      nowMs: Date.now(),
    });
    await typedEnv.DB.prepare(
      `DELETE FROM ws_telemetry_tickets WHERE org_id = 'org-northstar'`,
    ).run();
    await typedEnv.DB.prepare(
      `DELETE FROM security_events WHERE org_id = 'org-northstar'`,
    ).run();
  });

  it('P8-6: allows same-origin, configured ALLOWED_ORIGIN, and Origin-less CLI upgrades; rejects foreign origins with 403', async () => {
    const nowMs = Date.now();
    const alice = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      nowMs,
    );

    // 1. Foreign origin rejected with 403 without consuming ticket
    const t1 = await issueTicket(alice, 'zone-ns-cryo', nowMs);
    const foreignRes = await callApi(
      'GET',
      `/ws/locks?ticket=${encodeURIComponent(t1.ticket)}&orgId=org-northstar`,
      alice,
      {
        orgId: 'org-northstar',
        nowMs,
        headers: {
          Upgrade: 'websocket',
          Origin: 'https://evil.attacker.example',
        },
      },
    );
    expect(foreignRes.status).toBe(403);

    // 2. Same-origin succeeds (101) using the still-unused ticket
    const sameOriginRes = await callApi(
      'GET',
      `/ws/locks?ticket=${encodeURIComponent(t1.ticket)}&orgId=org-northstar`,
      alice,
      {
        orgId: 'org-northstar',
        nowMs,
        headers: {
          Upgrade: 'websocket',
          Origin: 'https://aegisgate.example',
        },
      },
    );
    expect(sameOriginRes.status).toBe(101);
    sameOriginRes.webSocket?.accept();
    sameOriginRes.webSocket?.close();

    // 3. Configured ALLOWED_ORIGIN succeeds (101)
    const t2 = await issueTicket(alice, 'zone-ns-cryo', nowMs);
    const allowedRes = await callApi(
      'GET',
      `/ws/locks?ticket=${encodeURIComponent(t2.ticket)}&orgId=org-northstar`,
      alice,
      {
        orgId: 'org-northstar',
        nowMs,
        envOverrides: { ALLOWED_ORIGIN: 'https://console.aegisgate.example' },
        headers: {
          Upgrade: 'websocket',
          Origin: 'https://console.aegisgate.example',
        },
      },
    );
    expect(allowedRes.status).toBe(101);
    allowedRes.webSocket?.accept();
    allowedRes.webSocket?.close();

    // 4. Origin-less CLI upgrade succeeds (101)
    const t3 = await issueTicket(alice, 'zone-ns-cryo', nowMs);
    const cliRes = await callApi(
      'GET',
      `/ws/locks?ticket=${encodeURIComponent(t3.ticket)}&orgId=org-northstar`,
      alice,
      {
        orgId: 'org-northstar',
        nowMs,
        headers: { Upgrade: 'websocket' },
      },
    );
    expect(cliRes.status).toBe(101);
    cliRes.webSocket?.accept();
    cliRes.webSocket?.close();
  });

  it('P8-7: DO enforces ticket expiry using its own clock, and rejects upgrades during lockdown or after revocation', async () => {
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
    await registerDoor(alice, 'zone-ns-cryo', nowMs);
    const stub = typedEnv.LOCK_COORDINATOR.get(
      typedEnv.LOCK_COORDINATOR.idFromName(
        getLockCoordinatorKey('org-northstar', 'zone-ns-cryo'),
      ),
    );

    // 1. Expired ticket rejected directly inside DO using DO clock (Date.now())
    const pastSec = Math.floor(Date.now() / 1000) - 60;
    const doExpiredRes = await stub.fetch(
      new Request('https://do.internal/ws/locks', {
        method: 'GET',
        headers: {
          Upgrade: 'websocket',
          'X-Aegis-Org-Id': 'org-northstar',
          'X-Aegis-Zone-Id': 'zone-ns-cryo',
          'X-Aegis-Admin-Id': 'adm-alice',
          'X-Aegis-Ticket-Id': 'wst-expired-in-do',
          'X-Aegis-Expires-At': String(pastSec),
        },
      }),
    );
    expect(doExpiredRes.status).toBe(401);

    // 2. Upgrade racing with telemetry revocation:
    // Capture generation before revocation, revoke telemetry, then attempt DO upgrade with stale generation
    const genBefore = await stub.getTelemetryGeneration(
      'org-northstar',
      'zone-ns-cryo',
      nowMs,
    );
    expect(genBefore.ok).toBe(true);

    const tOpen = await issueTicket(alice, 'zone-ns-cryo', nowMs);
    const wsOpen = await callApi(
      'GET',
      `/ws/locks?ticket=${encodeURIComponent(tOpen.ticket)}&orgId=org-northstar`,
      alice,
      {
        orgId: 'org-northstar',
        nowMs,
        headers: { Upgrade: 'websocket' },
      },
    );
    expect(wsOpen.status).toBe(101);
    const openSock = wsOpen.webSocket!;
    openSock.accept();
    let closeCode: number | null = null;
    openSock.addEventListener('close', (ev) => {
      closeCode = ev.code;
    });

    const tRevoked = await issueTicket(alice, 'zone-ns-cryo', nowMs);
    const revokeRes = await callApi(
      'POST',
      '/api/zones/zone-ns-cryo/telemetry/revoke',
      frank,
      { orgId: 'org-northstar', nowMs: nowMs + 100 },
    );
    expect(revokeRes.status).toBe(200);
    await new Promise((r) => setTimeout(r, 40));
    expect(closeCode).toBe(4003);

    // Revoked D1 ticket rejected at Worker
    const revokedUpgrade = await callApi(
      'GET',
      `/ws/locks?ticket=${encodeURIComponent(tRevoked.ticket)}&orgId=org-northstar`,
      alice,
      {
        orgId: 'org-northstar',
        nowMs: nowMs + 200,
        headers: { Upgrade: 'websocket' },
      },
    );
    expect(revokedUpgrade.status).toBe(403);

    // Stale generation upgrade racing directly into DO rejected with 403
    const raceRevokeRes = await stub.fetch(
      new Request('https://do.internal/ws/locks', {
        method: 'GET',
        headers: {
          Upgrade: 'websocket',
          'X-Aegis-Org-Id': 'org-northstar',
          'X-Aegis-Zone-Id': 'zone-ns-cryo',
          'X-Aegis-Admin-Id': 'adm-alice',
          'X-Aegis-Ticket-Id': 'wst-race-revoked',
          'X-Aegis-Expires-At': String(Math.floor(Date.now() / 1000) + 60),
          'X-Aegis-Expected-Generation': String(genBefore.telemetryGeneration),
        },
      }),
    );
    expect(raceRevokeRes.status).toBe(403);

    // 3. Open socket closed on lockdown, and upgrade during lockdown rejected
    const tLock = await issueTicket(alice, 'zone-ns-cryo', nowMs + 300);
    const wsLock = await callApi(
      'GET',
      `/ws/locks?ticket=${encodeURIComponent(tLock.ticket)}&orgId=org-northstar`,
      alice,
      {
        orgId: 'org-northstar',
        nowMs: nowMs + 300,
        headers: { Upgrade: 'websocket' },
      },
    );
    expect(wsLock.status).toBe(101);
    const sockLock = wsLock.webSocket!;
    sockLock.accept();
    let lockCloseCode: number | null = null;
    sockLock.addEventListener('close', (ev) => {
      lockCloseCode = ev.code;
    });

    const lockRes = await callApi(
      'POST',
      '/api/zones/zone-ns-cryo/lockdown',
      frank,
      {
        orgId: 'org-northstar',
        nowMs: nowMs + 400,
        body: { reason: 'E2 lockdown test' },
      },
    );
    expect(lockRes.status).toBe(200);
    await new Promise((r) => setTimeout(r, 40));
    expect(lockCloseCode).toBe(4003);

    // Racing upgrade into DO during lockdown rejected with 403
    const raceLockRes = await stub.fetch(
      new Request('https://do.internal/ws/locks', {
        method: 'GET',
        headers: {
          Upgrade: 'websocket',
          'X-Aegis-Org-Id': 'org-northstar',
          'X-Aegis-Zone-Id': 'zone-ns-cryo',
          'X-Aegis-Admin-Id': 'adm-alice',
          'X-Aegis-Ticket-Id': 'wst-race-lockdown',
          'X-Aegis-Expires-At': String(Math.floor(Date.now() / 1000) + 60),
        },
      }),
    );
    expect(raceLockRes.status).toBe(403);
  });

  it('P8-8: GET /api/locks, /api/locks/:doorId, and /api/locks/:doorId/status are strictly read-only and report expired relock safely without DO mutation', async () => {
    const nowMs = Date.now();
    const nowSec = Math.floor(nowMs / 1000);
    const alice = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      nowMs,
    );
    const door = await registerDoor(alice, 'zone-ns-cryo', nowMs, 20);
    const stub = typedEnv.LOCK_COORDINATOR.get(
      typedEnv.LOCK_COORDINATOR.idFromName(
        getLockCoordinatorKey('org-northstar', 'zone-ns-cryo'),
      ),
    );

    // Unlock door in DO
    const u = await stub.unlockDoor({
      orgId: 'org-northstar',
      zoneId: 'zone-ns-cryo',
      doorId: door.id,
      requestId: `req-e2-ro-${crypto.randomUUID()}`,
      requestFingerprint: 'fp-ro',
      employeeId: 'emp-101',
      deviceId: 'dev-e2-ro',
      decisionId: `dec-e2-ro-${crypto.randomUUID()}`,
      relockTtlSec: 20,
      nowMs,
    });
    expect(u.ok).toBe(true);
    const versionAfterUnlock = u.door!.version;

    // Insert a D1 row missing in DO to verify GET does not initialize it
    const missingDoorId = `door-e2-missing-${crypto.randomUUID()}`;
    await typedEnv.DB.prepare(
      `INSERT INTO smart_locks (
         id, org_id, zone_id, name, description, do_instance_key,
         relock_ttl_sec, status, sync_status, offline_mode, created_by, updated_by, created_at, updated_at
       ) VALUES (?, 'org-northstar', 'zone-ns-cryo', ?, '', ?, 30, 'active', 'SYNCED', 0, 'adm-alice', 'adm-alice', ?, ?)`,
    )
      .bind(
        missingDoorId,
        `Missing ${missingDoorId}`,
        getLockCoordinatorKey('org-northstar', 'zone-ns-cryo'),
        nowSec,
        nowSec,
      )
      .run();

    // Call GET endpoints AFTER relock_at has passed
    const afterDeadlineMs = nowMs + 25_000;
    const listRes = await callApi('GET', '/api/locks', alice, {
      orgId: 'org-northstar',
      nowMs: afterDeadlineMs,
    });
    expect(listRes.status).toBe(200);

    const getDoorRes = await callApi('GET', `/api/locks/${door.id}`, alice, {
      orgId: 'org-northstar',
      nowMs: afterDeadlineMs,
    });
    expect(getDoorRes.status).toBe(200);
    const getDoorBody = (await getDoorRes.json()) as {
      liveStatus: LockLiveStatus;
    };
    // Safe effective status reported as LOCKED without mutating DO SQLite version!
    expect(getDoorBody.liveStatus.lockState).toBe('LOCKED');
    expect(getDoorBody.liveStatus.version).toBe(versionAfterUnlock);

    const getStatusRes = await callApi(
      'GET',
      `/api/locks/${door.id}/status`,
      alice,
      { orgId: 'org-northstar', nowMs: afterDeadlineMs },
    );
    expect(getStatusRes.status).toBe(200);
    const statusBody = (await getStatusRes.json()) as {
      status: LockLiveStatus;
    };
    expect(statusBody.status.lockState).toBe('LOCKED');
    expect(statusBody.status.version).toBe(versionAfterUnlock);

    // Verify DO SQLite row was NOT mutated by GET calls and missingDoorId was NOT initialized
    await runInDurableObject(stub, async (_inst, state) => {
      const row = state.storage.sql
        .exec<{ lock_state: string; version: number }>(
          'SELECT lock_state, version FROM locks_state WHERE door_id = ? LIMIT 1',
          door.id,
        )
        .toArray()[0];
      expect(row.lock_state).toBe('UNLOCKED');
      expect(row.version).toBe(versionAfterUnlock);

      const missingRow = state.storage.sql
        .exec<{ door_id: string }>(
          'SELECT door_id FROM locks_state WHERE door_id = ? LIMIT 1',
          missingDoorId,
        )
        .toArray();
      expect(missingRow.length).toBe(0);
    });
  });

  it('P8-11: telemetry revocation records security_events + DO ring event even if DO fails, and ticket cleanup enforces 24h retention', async () => {
    const nowMs = Date.now();
    const nowSec = Math.floor(nowMs / 1000);
    const frank = await issueCfJwt(
      'frank.hale@northstar.example',
      'cf-sub-frank-005',
      nowMs,
    );

    // 1. Audit record preserved even if DO socket closure throws
    const failingLockNs = {
      idFromName: (name: string) => typedEnv.LOCK_COORDINATOR.idFromName(name),
      get: () => ({
        closeTelemetryConnections: async () => {
          throw new Error('DO unavailable');
        },
      }),
    } as unknown as Env['LOCK_COORDINATOR'];

    const failRevokeRes = await callApi(
      'POST',
      '/api/zones/zone-ns-cryo/telemetry/revoke',
      frank,
      {
        orgId: 'org-northstar',
        nowMs,
        envOverrides: { LOCK_COORDINATOR: failingLockNs },
      },
    );
    expect(failRevokeRes.status).toBe(503);
    const failRevokeBody = (await failRevokeRes.json()) as {
      revoked: boolean;
      pendingReconciliation: boolean;
      code: string;
    };
    expect(failRevokeBody.revoked).toBe(false);
    expect(failRevokeBody.pendingReconciliation).toBe(true);
    expect(failRevokeBody.code).toBe('telemetry_revocation_incomplete');

    const secEv = await typedEnv.DB.prepare(
      `SELECT event_type, actor_admin_id, zone_id FROM security_events
       WHERE org_id = 'org-northstar' AND event_type = 'zone_telemetry_revoked'
       ORDER BY created_at DESC LIMIT 1`,
    ).first<{
      event_type: string;
      actor_admin_id: string;
      zone_id: string;
    }>();
    expect(secEv?.event_type).toBe('zone_telemetry_revoked');
    expect(secEv?.actor_admin_id).toBe('adm-frank-owner');
    expect(secEv?.zone_id).toBe('zone-ns-cryo');

    // 2. Healthy revocation records TELEMETRY_REVOKED in DO event ring
    const okRevokeRes = await callApi(
      'POST',
      '/api/zones/zone-ns-cryo/telemetry/revoke',
      frank,
      { orgId: 'org-northstar', nowMs: nowMs + 1000 },
    );
    expect(okRevokeRes.status).toBe(200);

    const stub = typedEnv.LOCK_COORDINATOR.get(
      typedEnv.LOCK_COORDINATOR.idFromName(
        getLockCoordinatorKey('org-northstar', 'zone-ns-cryo'),
      ),
    );
    const ringRes = await stub.getRecentEvents(
      'org-northstar',
      'zone-ns-cryo',
      10,
      nowMs + 1000,
    );
    expect(
      ringRes.events.some(
        (e) =>
          e.event_type === 'TELEMETRY_REVOKED' &&
          e.actor_id === 'adm-frank-owner',
      ),
    ).toBe(true);

    // 3. 24-hour ticket retention cleanup:
    // - Old expired (>24h), old used (>24h), old revoked (>24h) -> PURGED
    // - Recent expired (<24h), valid unused -> PRESERVED
    const oldCutoff = nowSec - 90_000; // >24h ago
    const recentSec = nowSec - 3_600; // 1h ago
    await typedEnv.DB.batch([
      typedEnv.DB.prepare(
        `INSERT INTO ws_telemetry_tickets (id, org_id, admin_id, zone_id, token_hash, expires_at, used_at, revoked_at, created_at)
         VALUES ('wst-old-exp', 'org-northstar', 'adm-frank-owner', 'zone-ns-cryo', 'h-old-exp', ?, NULL, NULL, ?)`,
      ).bind(oldCutoff, oldCutoff - 30),
      typedEnv.DB.prepare(
        `INSERT INTO ws_telemetry_tickets (id, org_id, admin_id, zone_id, token_hash, expires_at, used_at, revoked_at, created_at)
         VALUES ('wst-old-used', 'org-northstar', 'adm-frank-owner', 'zone-ns-cryo', 'h-old-used', ?, ?, NULL, ?)`,
      ).bind(oldCutoff + 30, oldCutoff, oldCutoff - 30),
      typedEnv.DB.prepare(
        `INSERT INTO ws_telemetry_tickets (id, org_id, admin_id, zone_id, token_hash, expires_at, used_at, revoked_at, created_at)
         VALUES ('wst-old-rev', 'org-northstar', 'adm-frank-owner', 'zone-ns-cryo', 'h-old-rev', ?, NULL, ?, ?)`,
      ).bind(oldCutoff + 30, oldCutoff, oldCutoff - 30),
      typedEnv.DB.prepare(
        `INSERT INTO ws_telemetry_tickets (id, org_id, admin_id, zone_id, token_hash, expires_at, used_at, revoked_at, created_at)
         VALUES ('wst-recent-exp', 'org-northstar', 'adm-frank-owner', 'zone-ns-cryo', 'h-rec-exp', ?, NULL, NULL, ?)`,
      ).bind(recentSec, recentSec - 30),
      typedEnv.DB.prepare(
        `INSERT INTO ws_telemetry_tickets (id, org_id, admin_id, zone_id, token_hash, expires_at, used_at, revoked_at, created_at)
         VALUES ('wst-valid-unused', 'org-northstar', 'adm-frank-owner', 'zone-ns-cryo', 'h-valid', ?, NULL, NULL, ?)`,
      ).bind(nowSec + 30, nowSec),
    ]);

    const purgedCount = await purgeExpiredWsTelemetryTickets(
      typedEnv.DB,
      'org-northstar',
      nowSec,
    );
    expect(purgedCount).toBe(3);

    const remaining = await typedEnv.DB.prepare(
      `SELECT id FROM ws_telemetry_tickets WHERE org_id = 'org-northstar'`,
    ).all<{ id: string }>();
    const remainingIds = new Set((remaining.results ?? []).map((r) => r.id));
    expect(remainingIds.has('wst-old-exp')).toBe(false);
    expect(remainingIds.has('wst-old-used')).toBe(false);
    expect(remainingIds.has('wst-old-rev')).toBe(false);
    expect(remainingIds.has('wst-recent-exp')).toBe(true);
    expect(remainingIds.has('wst-valid-unused')).toBe(true);
  });

  it('Batch E2.1: rejects empty Origin and Origin: null without consuming ticket, and upgrades without DO door mutations', async () => {
    const nowMs = Date.now();
    const alice = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      nowMs,
    );
    const door = await registerDoor(alice, 'zone-ns-cryo', nowMs);
    const stub = typedEnv.LOCK_COORDINATOR.get(
      typedEnv.LOCK_COORDINATOR.idFromName(
        getLockCoordinatorKey('org-northstar', 'zone-ns-cryo'),
      ),
    );
    const beforeStatus = await stub.getDoorStatus(
      'org-northstar',
      'zone-ns-cryo',
      door.id,
      nowMs,
    );
    const initialVersion = beforeStatus.door!.version;

    // 1. Empty Origin rejected with 403 without consuming ticket
    const ticket = await issueTicket(alice, 'zone-ns-cryo', nowMs);
    const emptyOriginRes = await callApi(
      'GET',
      `/ws/locks?ticket=${encodeURIComponent(ticket.ticket)}&orgId=org-northstar`,
      alice,
      {
        orgId: 'org-northstar',
        nowMs,
        headers: { Upgrade: 'websocket', Origin: '' },
      },
    );
    expect(emptyOriginRes.status).toBe(403);

    // 2. Origin: null rejected with 403 without consuming ticket
    const nullOriginRes = await callApi(
      'GET',
      `/ws/locks?ticket=${encodeURIComponent(ticket.ticket)}&orgId=org-northstar`,
      alice,
      {
        orgId: 'org-northstar',
        nowMs,
        headers: { Upgrade: 'websocket', Origin: 'null' },
      },
    );
    expect(nullOriginRes.status).toBe(403);

    // 3. Same ticket still succeeds on valid CLI upgrade and does NOT increment door version in DO
    const okRes = await callApi(
      'GET',
      `/ws/locks?ticket=${encodeURIComponent(ticket.ticket)}&orgId=org-northstar`,
      alice,
      {
        orgId: 'org-northstar',
        nowMs,
        headers: { Upgrade: 'websocket' },
      },
    );
    expect(okRes.status).toBe(101);
    okRes.webSocket?.accept();
    okRes.webSocket?.close();

    const afterStatus = await stub.getDoorStatus(
      'org-northstar',
      'zone-ns-cryo',
      door.id,
      nowMs + 100,
    );
    expect(afterStatus.door?.version).toBe(initialVersion);
  });

  it('Batch E2.1: durable revocation reconciles after DO outage & restart, blocks subsequent telemetry, and issuance/retries are idempotent', async () => {
    const nowMs = Date.now() + 5_000;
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
    const door = await registerDoor(alice, 'zone-ns-cryo', nowMs, 30);
    const stub = typedEnv.LOCK_COORDINATOR.get(
      typedEnv.LOCK_COORDINATOR.idFromName(
        getLockCoordinatorKey('org-northstar', 'zone-ns-cryo'),
      ),
    );

    // 1. Open legitimate WebSocket stream and capture frames
    const t1 = await issueTicket(alice, 'zone-ns-cryo', nowMs);
    const wsRes1 = await callApi(
      'GET',
      `/ws/locks?ticket=${encodeURIComponent(t1.ticket)}&orgId=org-northstar`,
      alice,
      { orgId: 'org-northstar', nowMs, headers: { Upgrade: 'websocket' } },
    );
    expect(wsRes1.status).toBe(101);
    const sock1 = wsRes1.webSocket!;
    sock1.accept();
    const frames1: Array<Record<string, unknown>> = [];
    let sock1CloseCode: number | null = null;
    sock1.addEventListener('message', (ev) => {
      frames1.push(JSON.parse(String(ev.data)) as Record<string, unknown>);
    });
    sock1.addEventListener('close', (ev) => {
      sock1CloseCode = ev.code;
    });

    // 2. D1 revocation succeeds while DO closeTelemetryConnections fails (500)
    const outageLockNs = {
      idFromName: (name: string) => typedEnv.LOCK_COORDINATOR.idFromName(name),
      get: () => ({
        closeTelemetryConnections: async () => {
          throw new Error('DO temporarily unavailable');
        },
      }),
    } as unknown as Env['LOCK_COORDINATOR'];

    const outageRevokeRes = await callApi(
      'POST',
      '/api/zones/zone-ns-cryo/telemetry/revoke',
      frank,
      {
        orgId: 'org-northstar',
        nowMs: nowMs + 100,
        envOverrides: { LOCK_COORDINATOR: outageLockNs },
      },
    );
    expect(outageRevokeRes.status).toBe(503);
    const outageRevokeBody = (await outageRevokeRes.json()) as {
      revoked: boolean;
      pendingReconciliation: boolean;
      code: string;
    };
    expect(outageRevokeBody.revoked).toBe(false);
    expect(outageRevokeBody.pendingReconciliation).toBe(true);
    expect(outageRevokeBody.code).toBe('telemetry_revocation_incomplete');

    // 3. Subsequent DO broadcast reconciles against D1 -> closes surviving socket and delivers ZERO DOOR_UNLOCKED frames
    const unlockAfterOutage = await stub.unlockDoor({
      orgId: 'org-northstar',
      zoneId: 'zone-ns-cryo',
      doorId: door.id,
      requestId: `req-e21-outage-${crypto.randomUUID()}`,
      requestFingerprint: 'fp-e21-outage',
      employeeId: 'emp-101',
      deviceId: 'dev-e21',
      decisionId: `dec-e21-${crypto.randomUUID()}`,
      relockTtlSec: 30,
      nowMs: nowMs + 200,
    });
    expect(unlockAfterOutage.ok).toBe(true);
    await new Promise((r) => setTimeout(r, 50));
    expect(sock1CloseCode).toBe(4003);
    expect(frames1.some((f) => f.event === 'DOOR_UNLOCKED')).toBe(false);

    // 4. Simulated DO restart preserves d1_revocation_gen and telemetry_generation in SQLite
    await runInDurableObject(stub, async (inst, state) => {
      (inst as unknown as { initialized: boolean }).initialized = false;
      const ctrl = state.storage.sql
        .exec<{ telemetry_generation: number; d1_revocation_gen: number }>(
          'SELECT telemetry_generation, d1_revocation_gen FROM telemetry_control WHERE id = 1',
        )
        .toArray()[0];
      expect(ctrl.telemetry_generation).toBeGreaterThan(1);
      expect(ctrl.d1_revocation_gen).toBeGreaterThan(1);
    });

    // 5. Issuing a new ticket reconciles pending revocation and repeated reconciliation is idempotent
    const t2 = await issueTicket(alice, 'zone-ns-cryo', nowMs + 300);
    expect(t2.ticket).toBeTruthy();

    // Another outage revocation followed immediately by new ticket issuance closes open socket on issuance
    const wsRes2 = await callApi(
      'GET',
      `/ws/locks?ticket=${encodeURIComponent(t2.ticket)}&orgId=org-northstar`,
      alice,
      { orgId: 'org-northstar', nowMs: nowMs + 400, headers: { Upgrade: 'websocket' } },
    );
    expect(wsRes2.status).toBe(101);
    const sock2 = wsRes2.webSocket!;
    sock2.accept();
    let sock2Closed: number | null = null;
    sock2.addEventListener('close', (ev) => {
      sock2Closed = ev.code;
    });

    await callApi('POST', '/api/zones/zone-ns-cryo/telemetry/revoke', frank, {
      orgId: 'org-northstar',
      nowMs: nowMs + 500,
      envOverrides: { LOCK_COORDINATOR: outageLockNs },
    });

    // Issuing t3 triggers reconcileTelemetryRevocation on the DO and closes sock2
    await issueTicket(alice, 'zone-ns-cryo', nowMs + 600);
    await new Promise((r) => setTimeout(r, 50));
    expect(sock2Closed).toBe(4003);

    // Repeated reconciliation calls are idempotent
    const r1 = await stub.reconcileTelemetryRevocation(
      'org-northstar',
      'zone-ns-cryo',
      nowMs + 700,
    );
    const r2 = await stub.reconcileTelemetryRevocation(
      'org-northstar',
      'zone-ns-cryo',
      nowMs + 800,
    );
    expect(r1.ok).toBe(true);
    expect(r2.ok).toBe(true);
    expect(r1.telemetryGeneration).toBe(r2.telemetryGeneration);
    expect(r2.closedCount).toBe(0);
  });

  it('Batch E2.1: fails closed when D1 is unavailable during telemetry broadcast and under concurrent revocation/broadcast', async () => {
    const nowMs = Date.now() + 15_000;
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
    const door1 = await registerDoor(alice, 'zone-ns-cryo', nowMs, 30);
    const door2 = await registerDoor(alice, 'zone-ns-cryo', nowMs, 30);
    const stub = typedEnv.LOCK_COORDINATOR.get(
      typedEnv.LOCK_COORDINATOR.idFromName(
        getLockCoordinatorKey('org-northstar', 'zone-ns-cryo'),
      ),
    );

    // 1. Open WebSocket and inject D1 failure inside DO env -> broadcastTelemetry fails closed
    const t1 = await issueTicket(alice, 'zone-ns-cryo', nowMs);
    const ws1Res = await callApi(
      'GET',
      `/ws/locks?ticket=${encodeURIComponent(t1.ticket)}&orgId=org-northstar`,
      alice,
      { orgId: 'org-northstar', nowMs, headers: { Upgrade: 'websocket' } },
    );
    expect(ws1Res.status).toBe(101);
    const sock1 = ws1Res.webSocket!;
    sock1.accept();
    const frames1: Array<Record<string, unknown>> = [];
    let sock1CloseCode: number | null = null;
    sock1.addEventListener('message', (ev) => {
      frames1.push(JSON.parse(String(ev.data)) as Record<string, unknown>);
    });
    sock1.addEventListener('close', (ev) => {
      sock1CloseCode = ev.code;
    });

    await runInDurableObject(stub, async (inst) => {
      const targetEnv = (inst as unknown as { env: { DB: unknown } }).env;
      const origDb = targetEnv.DB;
      (targetEnv as { __origDb?: unknown }).__origDb = origDb;
      targetEnv.DB = {
        prepare: () => {
          throw new Error('Injected D1 outage in DO');
        },
      };
    });

    await stub.unlockDoor({
      orgId: 'org-northstar',
      zoneId: 'zone-ns-cryo',
      doorId: door1.id,
      requestId: `req-e21-d1fail-${crypto.randomUUID()}`,
      requestFingerprint: 'fp-d1fail',
      employeeId: 'emp-101',
      deviceId: 'dev-e21',
      decisionId: `dec-e21-d1-${crypto.randomUUID()}`,
      relockTtlSec: 30,
      nowMs: nowMs + 100,
    });
    await new Promise((r) => setTimeout(r, 50));
    expect(sock1CloseCode).toBe(1011);
    expect(frames1.some((f) => f.event === 'DOOR_UNLOCKED')).toBe(false);

    // Restore DB on DO instance
    await runInDurableObject(stub, async (inst) => {
      const targetEnv = (inst as unknown as { env: { DB: unknown; __origDb?: unknown } }).env;
      if (targetEnv.__origDb) {
        targetEnv.DB = targetEnv.__origDb;
      }
    });

    // 2. Concurrent revocation and broadcast do not leak telemetry after revocation
    const t2 = await issueTicket(alice, 'zone-ns-cryo', nowMs + 200);
    const ws2Res = await callApi(
      'GET',
      `/ws/locks?ticket=${encodeURIComponent(t2.ticket)}&orgId=org-northstar`,
      alice,
      { orgId: 'org-northstar', nowMs: nowMs + 200, headers: { Upgrade: 'websocket' } },
    );
    expect(ws2Res.status).toBe(101);
    const sock2 = ws2Res.webSocket!;
    sock2.accept();
    const frames2: Array<Record<string, unknown>> = [];
    let sock2CloseCode: number | null = null;
    sock2.addEventListener('message', (ev) => {
      frames2.push(JSON.parse(String(ev.data)) as Record<string, unknown>);
    });
    sock2.addEventListener('close', (ev) => {
      sock2CloseCode = ev.code;
    });

    const [revokeRes, unlock2Res] = await Promise.all([
      callApi('POST', '/api/zones/zone-ns-cryo/telemetry/revoke', frank, {
        orgId: 'org-northstar',
        nowMs: nowMs + 300,
      }),
      stub.unlockDoor({
        orgId: 'org-northstar',
        zoneId: 'zone-ns-cryo',
        doorId: door2.id,
        requestId: `req-e21-conc-${crypto.randomUUID()}`,
        requestFingerprint: 'fp-conc',
        employeeId: 'emp-101',
        deviceId: 'dev-e21',
        decisionId: `dec-e21-conc-${crypto.randomUUID()}`,
        relockTtlSec: 30,
        nowMs: nowMs + 300,
      }),
    ]);
    expect(revokeRes.status).toBe(200);
    expect(unlock2Res.ok).toBe(true);
    await new Promise((r) => setTimeout(r, 50));
    expect(sock2CloseCode).toBe(4003);

    // After revocation, any subsequent mutation emits nothing to sock2
    frames2.length = 0;
    await stub.manualRelockDoor({
      orgId: 'org-northstar',
      zoneId: 'zone-ns-cryo',
      doorId: door2.id,
      actorAdminId: 'adm-alice',
      reason: 'post_revoke_relock',
      nowMs: nowMs + 400,
    });
    await new Promise((r) => setTimeout(r, 50));
    expect(frames2.length).toBe(0);
  });

  it('Batch E2.2 (Race 1): deterministic pause after broadcast D1 read while revocation commits delivers ZERO stale frames', async () => {
    const nowMs = Date.now() + 20_000;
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
    const door = await registerDoor(alice, 'zone-ns-cryo', nowMs, 30);
    const stub = typedEnv.LOCK_COORDINATOR.get(
      typedEnv.LOCK_COORDINATOR.idFromName(
        getLockCoordinatorKey('org-northstar', 'zone-ns-cryo'),
      ),
    );

    const t1 = await issueTicket(alice, 'zone-ns-cryo', nowMs);
    const wsRes = await callApi(
      'GET',
      `/ws/locks?ticket=${encodeURIComponent(t1.ticket)}&orgId=org-northstar`,
      alice,
      { orgId: 'org-northstar', nowMs, headers: { Upgrade: 'websocket' } },
    );
    expect(wsRes.status).toBe(101);
    const sock = wsRes.webSocket!;
    sock.accept();
    const frames: Array<Record<string, unknown>> = [];
    let sockCloseCode: number | null = null;
    sock.addEventListener('message', (ev) => {
      frames.push(JSON.parse(String(ev.data)) as Record<string, unknown>);
    });
    sock.addEventListener('close', (ev) => {
      sockCloseCode = ev.code;
    });

    // Controlled deferred promises to deterministically pause broadcastTelemetry between D1 read and Phase 3 send
    let resolveD1Read!: () => void;
    const d1ReadCompleted = new Promise<void>((r) => {
      resolveD1Read = r;
    });
    let resolveResume!: () => void;
    const resumeBroadcast = new Promise<void>((r) => {
      resolveResume = r;
    });
    let armed = true;

    await runInDurableObject(stub, async (inst) => {
      const target = inst as unknown as {
        fetchD1ZoneTelemetryAuth: (
          orgId: string,
          zoneId: string,
        ) => Promise<{
          ok: boolean;
          zoneStatus?: string;
          telemetryRevocationGen: number;
          telemetryRevocationPending: boolean;
        }>;
      };
      const protoMethod = Object.getPrototypeOf(target)
        .fetchD1ZoneTelemetryAuth as typeof target.fetchD1ZoneTelemetryAuth;
      target.fetchD1ZoneTelemetryAuth = async function (
        orgId: string,
        zoneId: string,
      ) {
        const res = await protoMethod.call(this, orgId, zoneId);
        if (armed) {
          armed = false;
          delete (this as unknown as { fetchD1ZoneTelemetryAuth?: unknown })
            .fetchD1ZoneTelemetryAuth;
          resolveD1Read();
          await resumeBroadcast;
        }
        return res;
      };
    });

    // Step 1: Start unlock; DO commits unlock then pauses in broadcastTelemetry Phase 2 AFTER reading pre-revocation D1 gen
    const unlockPromise = stub.unlockDoor({
      orgId: 'org-northstar',
      zoneId: 'zone-ns-cryo',
      doorId: door.id,
      requestId: `req-e22-race1-${crypto.randomUUID()}`,
      requestFingerprint: 'fp-e22-race1',
      employeeId: 'emp-101',
      deviceId: 'dev-e22',
      decisionId: `dec-e22-race1-${crypto.randomUUID()}`,
      relockTtlSec: 30,
      nowMs: nowMs + 100,
    });

    try {
      await d1ReadCompleted;

      // Step 2: Administrator commits telemetry revocation WHILE broadcast holds the stale pre-revocation D1 read!
      const revokeRes = await callApi(
        'POST',
        '/api/zones/zone-ns-cryo/telemetry/revoke',
        frank,
        { orgId: 'org-northstar', nowMs: nowMs + 150 },
      );
      expect(revokeRes.status).toBe(200);

      // Step 3: Resume broadcast Phase 3 -> DO generation barrier has already bumped -> MUST abort with ZERO frames!
      resolveResume();
      const unlockOut = await unlockPromise;
      expect(unlockOut.ok).toBe(true);
    } finally {
      resolveResume();
      await unlockPromise.catch(() => undefined);
      if (armed) {
        await runInDurableObject(stub, async (inst) => {
          delete (inst as unknown as { fetchD1ZoneTelemetryAuth?: unknown })
            .fetchD1ZoneTelemetryAuth;
        });
      }
    }

    await new Promise((r) => setTimeout(r, 50));
    expect(sockCloseCode).toBe(4003);
    expect(frames.some((f) => f.event === 'DOOR_UNLOCKED')).toBe(false);
    expect(frames.some((f) => f.type === 'lock_state_changed')).toBe(false);
  });

  it('Batch E2.2 (Race 2): deterministic pause after broadcast D1 read while zone lockdown commits delivers ZERO stale frames', async () => {
    const nowMs = Date.now() + 25_000;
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
    const door = await registerDoor(alice, 'zone-ns-cryo', nowMs, 30);
    const stub = typedEnv.LOCK_COORDINATOR.get(
      typedEnv.LOCK_COORDINATOR.idFromName(
        getLockCoordinatorKey('org-northstar', 'zone-ns-cryo'),
      ),
    );

    const t1 = await issueTicket(alice, 'zone-ns-cryo', nowMs);
    const wsRes = await callApi(
      'GET',
      `/ws/locks?ticket=${encodeURIComponent(t1.ticket)}&orgId=org-northstar`,
      alice,
      { orgId: 'org-northstar', nowMs, headers: { Upgrade: 'websocket' } },
    );
    expect(wsRes.status).toBe(101);
    const sock = wsRes.webSocket!;
    sock.accept();
    const frames: Array<Record<string, unknown>> = [];
    let sockCloseCode: number | null = null;
    sock.addEventListener('message', (ev) => {
      frames.push(JSON.parse(String(ev.data)) as Record<string, unknown>);
    });
    sock.addEventListener('close', (ev) => {
      sockCloseCode = ev.code;
    });

    let resolveD1Read!: () => void;
    const d1ReadCompleted = new Promise<void>((r) => {
      resolveD1Read = r;
    });
    let resolveResume!: () => void;
    const resumeBroadcast = new Promise<void>((r) => {
      resolveResume = r;
    });
    let armed = true;

    await runInDurableObject(stub, async (inst) => {
      const target = inst as unknown as {
        fetchD1ZoneTelemetryAuth: (
          orgId: string,
          zoneId: string,
        ) => Promise<{
          ok: boolean;
          zoneStatus?: string;
          telemetryRevocationGen: number;
          telemetryRevocationPending: boolean;
        }>;
      };
      const protoMethod = Object.getPrototypeOf(target)
        .fetchD1ZoneTelemetryAuth as typeof target.fetchD1ZoneTelemetryAuth;
      target.fetchD1ZoneTelemetryAuth = async function (
        orgId: string,
        zoneId: string,
      ) {
        const res = await protoMethod.call(this, orgId, zoneId);
        if (armed) {
          armed = false;
          delete (this as unknown as { fetchD1ZoneTelemetryAuth?: unknown })
            .fetchD1ZoneTelemetryAuth;
          resolveD1Read();
          await resumeBroadcast;
        }
        return res;
      };
    });

    const unlockPromise = stub.unlockDoor({
      orgId: 'org-northstar',
      zoneId: 'zone-ns-cryo',
      doorId: door.id,
      requestId: `req-e22-lockdown-race-${crypto.randomUUID()}`,
      requestFingerprint: 'fp-e22-lockdown-race',
      employeeId: 'emp-101',
      deviceId: 'dev-e22',
      decisionId: `dec-e22-ld-${crypto.randomUUID()}`,
      relockTtlSec: 30,
      nowMs: nowMs + 100,
    });

    try {
      await d1ReadCompleted;

      const lockdownRes = await callApi(
        'POST',
        '/api/zones/zone-ns-cryo/lockdown',
        frank,
        { orgId: 'org-northstar', body: { reason: 'race_test_lockdown' }, nowMs: nowMs + 150 },
      );
      expect(lockdownRes.status).toBe(200);

      resolveResume();
      await unlockPromise;
    } finally {
      resolveResume();
      await unlockPromise.catch(() => undefined);
      if (armed) {
        await runInDurableObject(stub, async (inst) => {
          delete (inst as unknown as { fetchD1ZoneTelemetryAuth?: unknown })
            .fetchD1ZoneTelemetryAuth;
        });
      }
    }

    await new Promise((r) => setTimeout(r, 50));
    expect(sockCloseCode).toBe(4003);
    expect(frames.some((f) => f.event === 'DOOR_UNLOCKED')).toBe(false);
  });

  it('Batch E2.2 (Outage & Pending Recovery): DO unavailable before barrier returns 503 pending, fails closed, and recovers cleanly without duplicate audits', async () => {
    const nowMs = Date.now() + 30_000;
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
    const stub = typedEnv.LOCK_COORDINATOR.get(
      typedEnv.LOCK_COORDINATOR.idFromName(
        getLockCoordinatorKey('org-northstar', 'zone-ns-cryo'),
      ),
    );

    const unusedTicket = await issueTicket(alice, 'zone-ns-cryo', nowMs);
    const beforeZone = await typedEnv.DB.prepare(
      'SELECT telemetry_revocation_gen FROM zones WHERE id = ? AND org_id = ?',
    )
      .bind('zone-ns-cryo', 'org-northstar')
      .first<{ telemetry_revocation_gen: number }>();
    const beforeAuditCount = await typedEnv.DB.prepare(
      `SELECT COUNT(*) AS cnt FROM security_events WHERE org_id = 'org-northstar' AND zone_id = 'zone-ns-cryo' AND event_type = 'zone_telemetry_revoked'`,
    ).first<{ cnt: number }>();

    const outageLockNs = {
      idFromName: (name: string) => typedEnv.LOCK_COORDINATOR.idFromName(name),
      get: () => ({
        beginTelemetryRevocationBarrier: async () => {
          throw new Error('DO unreachable before barrier');
        },
        reconcileTelemetryRevocation: async () => {
          throw new Error('DO unreachable');
        },
        getTelemetryGeneration: async () => {
          throw new Error('DO unreachable');
        },
      }),
    } as unknown as Env['LOCK_COORDINATOR'];

    // 1. DO down before barrier -> persists pending revocation in D1 and returns 503 (never claims closed)
    const outageRes = await callApi(
      'POST',
      '/api/zones/zone-ns-cryo/telemetry/revoke',
      frank,
      {
        orgId: 'org-northstar',
        nowMs: nowMs + 100,
        envOverrides: { LOCK_COORDINATOR: outageLockNs },
      },
    );
    expect(outageRes.status).toBe(503);
    const outageBody = (await outageRes.json()) as {
      revoked: boolean;
      pendingReconciliation: boolean;
      code: string;
    };
    expect(outageBody.revoked).toBe(false);
    expect(outageBody.pendingReconciliation).toBe(true);
    expect(outageBody.code).toBe('telemetry_revocation_incomplete');

    const pendingZone = await typedEnv.DB.prepare(
      'SELECT telemetry_revocation_gen, telemetry_revocation_pending FROM zones WHERE id = ? AND org_id = ?',
    )
      .bind('zone-ns-cryo', 'org-northstar')
      .first<{ telemetry_revocation_gen: number; telemetry_revocation_pending: number }>();
    expect(pendingZone?.telemetry_revocation_gen).toBe(
      (beforeZone?.telemetry_revocation_gen ?? 1) + 1,
    );
    expect(pendingZone?.telemetry_revocation_pending).toBe(1);

    // 2. While DO remains unreachable with pending revocation, ticket issuance & WS upgrade fail closed
    const pendingTicketRes = await callApi('POST', '/api/ws/ticket', alice, {
      orgId: 'org-northstar',
      body: { zoneId: 'zone-ns-cryo' },
      nowMs: nowMs + 150,
      envOverrides: { LOCK_COORDINATOR: outageLockNs },
    });
    expect(pendingTicketRes.status).toBe(503);

    const pendingUpgradeRes = await callApi(
      'GET',
      `/ws/locks?ticket=${encodeURIComponent(unusedTicket.ticket)}&orgId=org-northstar`,
      alice,
      {
        orgId: 'org-northstar',
        nowMs: nowMs + 150,
        headers: { Upgrade: 'websocket' },
        envOverrides: { LOCK_COORDINATOR: outageLockNs },
      },
    );
    expect(pendingUpgradeRes.status).toBe(403); // Already marked revoked_at / superseded in D1!

    // 3. DO recovers -> retrying revoke succeeds without duplicate security_events or generation rollback
    const ringBefore = await stub.getRecentEvents('org-northstar', 'zone-ns-cryo', 50, nowMs + 200);
    const ringRevokedBefore = ringBefore.events.filter((e) => e.event_type === 'TELEMETRY_REVOKED').length;

    const retryRes = await callApi(
      'POST',
      '/api/zones/zone-ns-cryo/telemetry/revoke',
      frank,
      { orgId: 'org-northstar', nowMs: nowMs + 250 },
    );
    expect(retryRes.status).toBe(200);

    const afterZone = await typedEnv.DB.prepare(
      'SELECT telemetry_revocation_gen, telemetry_revocation_pending FROM zones WHERE id = ? AND org_id = ?',
    )
      .bind('zone-ns-cryo', 'org-northstar')
      .first<{ telemetry_revocation_gen: number; telemetry_revocation_pending: number }>();
    expect(afterZone?.telemetry_revocation_pending).toBe(0);
    expect(afterZone?.telemetry_revocation_gen).toBeGreaterThanOrEqual(
      pendingZone?.telemetry_revocation_gen ?? 2,
    );

    const afterAuditCount = await typedEnv.DB.prepare(
      `SELECT COUNT(*) AS cnt FROM security_events WHERE org_id = 'org-northstar' AND zone_id = 'zone-ns-cryo' AND event_type = 'zone_telemetry_revoked'`,
    ).first<{ cnt: number }>();
    expect(afterAuditCount?.cnt).toBe((beforeAuditCount?.cnt ?? 0) + 1);

    const ringAfter = await stub.getRecentEvents('org-northstar', 'zone-ns-cryo', 50, nowMs + 260);
    const ringRevokedAfter = ringAfter.events.filter((e) => e.event_type === 'TELEMETRY_REVOKED').length;
    expect(ringRevokedAfter).toBe(ringRevokedBefore + 1);
  });

  it('Batch E2.2 (D1 Failure After Barrier + DO Restart): DO stays fail-closed across restart and retry recovers cleanly', async () => {
    const nowMs = Date.now() + 35_000;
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
    const stub = typedEnv.LOCK_COORDINATOR.get(
      typedEnv.LOCK_COORDINATOR.idFromName(
        getLockCoordinatorKey('org-northstar', 'zone-ns-cryo'),
      ),
    );

    const preTicket = await issueTicket(alice, 'zone-ns-cryo', nowMs);
    const t1 = await issueTicket(alice, 'zone-ns-cryo', nowMs);
    const wsRes = await callApi(
      'GET',
      `/ws/locks?ticket=${encodeURIComponent(t1.ticket)}&orgId=org-northstar`,
      alice,
      { orgId: 'org-northstar', nowMs, headers: { Upgrade: 'websocket' } },
    );
    expect(wsRes.status).toBe(101);
    const sock = wsRes.webSocket!;
    sock.accept();
    let sockCloseCode: number | null = null;
    sock.addEventListener('close', (ev) => {
      sockCloseCode = ev.code;
    });

    const beforeAuditCount = await typedEnv.DB.prepare(
      `SELECT COUNT(*) AS cnt FROM security_events WHERE org_id = 'org-northstar' AND zone_id = 'zone-ns-cryo' AND event_type = 'zone_telemetry_revoked'`,
    ).first<{ cnt: number }>();
    const ringBefore = await stub.getRecentEvents('org-northstar', 'zone-ns-cryo', 50, nowMs);
    const ringRevokedBefore = ringBefore.events.filter((e) => e.event_type === 'TELEMETRY_REVOKED').length;

    // 1. DO barrier succeeds & closes sockets, then D1 batch throws -> returns 503 and leaves DO fail-closed
    const failD1BatchDb = {
      prepare: (sql: string) => typedEnv.DB.prepare(sql),
      exec: (sql: string) => typedEnv.DB.exec(sql),
      dump: () => typedEnv.DB.dump(),
      withSession: (c?: string) => typedEnv.DB.withSession(c),
      batch: async () => {
        throw new Error('Injected D1 batch failure after DO barrier');
      },
    } as unknown as Env['DB'];

    const d1FailRevoke = await callApi(
      'POST',
      '/api/zones/zone-ns-cryo/telemetry/revoke',
      frank,
      {
        orgId: 'org-northstar',
        nowMs: nowMs + 100,
        envOverrides: { DB: failD1BatchDb },
      },
    );
    expect(d1FailRevoke.status).toBe(503);
    await new Promise((r) => setTimeout(r, 30));
    expect(sockCloseCode).toBe(4003);

    // 2. Simulate DO restart while pending_revocation = 1 -> DO remains fail-closed!
    await runInDurableObject(stub, async (inst, state) => {
      (inst as unknown as { initialized: boolean }).initialized = false;
      const ctrl = state.storage.sql
        .exec<{ pending_revocation: number }>(
          'SELECT pending_revocation FROM telemetry_control WHERE id = 1',
        )
        .toArray()[0];
      expect(ctrl.pending_revocation).toBe(1);
    });

    const blockedIssue = await callApi('POST', '/api/ws/ticket', alice, {
      orgId: 'org-northstar',
      body: { zoneId: 'zone-ns-cryo' },
      nowMs: nowMs + 200,
    });
    expect(blockedIssue.status).toBe(503);

    const blockedUpgrade = await callApi(
      'GET',
      `/ws/locks?ticket=${encodeURIComponent(preTicket.ticket)}&orgId=org-northstar`,
      alice,
      {
        orgId: 'org-northstar',
        nowMs: nowMs + 200,
        headers: { Upgrade: 'websocket' },
      },
    );
    expect(blockedUpgrade.status).toBe(503);

    // 3. Retry revocation with healthy D1 -> clears DO pending_revocation = 0 and records single audit + single DO ring event
    const recoveryRes = await callApi(
      'POST',
      '/api/zones/zone-ns-cryo/telemetry/revoke',
      frank,
      { orgId: 'org-northstar', nowMs: nowMs + 300 },
    );
    expect(recoveryRes.status).toBe(200);

    await runInDurableObject(stub, async (_inst, state) => {
      const ctrl = state.storage.sql
        .exec<{ pending_revocation: number }>(
          'SELECT pending_revocation FROM telemetry_control WHERE id = 1',
        )
        .toArray()[0];
      expect(ctrl.pending_revocation).toBe(0);
    });

    const afterAuditCount = await typedEnv.DB.prepare(
      `SELECT COUNT(*) AS cnt FROM security_events WHERE org_id = 'org-northstar' AND zone_id = 'zone-ns-cryo' AND event_type = 'zone_telemetry_revoked'`,
    ).first<{ cnt: number }>();
    expect(afterAuditCount?.cnt).toBe((beforeAuditCount?.cnt ?? 0) + 1);

    const ringAfter = await stub.getRecentEvents('org-northstar', 'zone-ns-cryo', 50, nowMs + 310);
    const ringRevokedAfter = ringAfter.events.filter((e) => e.event_type === 'TELEMETRY_REVOKED').length;
    expect(ringRevokedAfter).toBe(ringRevokedBefore + 1);

    // Fresh ticket after full recovery connects cleanly
    const tFresh = await issueTicket(alice, 'zone-ns-cryo', nowMs + 400);
    const wsFresh = await callApi(
      'GET',
      `/ws/locks?ticket=${encodeURIComponent(tFresh.ticket)}&orgId=org-northstar`,
      alice,
      { orgId: 'org-northstar', nowMs: nowMs + 400, headers: { Upgrade: 'websocket' } },
    );
    expect(wsFresh.status).toBe(101);
    wsFresh.webSocket?.accept();
    wsFresh.webSocket?.close(1000, 'test_done');
  });

  it('Batch E2.3 (Lease Outage Race): paused broadcast emits zero frames after lease expiry while DO is unavailable, tickets remain blocked until DO recovery, and retry completes cleanly', async () => {
    const baseMs = Date.now();
    const alice = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      baseMs,
    );
    const frank = await issueCfJwt(
      'frank.hale@northstar.example',
      'cf-sub-frank-005',
      baseMs,
    );
    const door = await registerDoor(alice, 'zone-ns-cryo', baseMs, 30);
    const stub = typedEnv.LOCK_COORDINATOR.get(
      typedEnv.LOCK_COORDINATOR.idFromName(
        getLockCoordinatorKey('org-northstar', 'zone-ns-cryo'),
      ),
    );

    await stub.setTestClockMs(baseMs);
    let unlockPromise: Promise<unknown> | null = null;
    let resolveD1Read!: () => void;
    const d1ReadCompleted = new Promise<void>((r) => {
      resolveD1Read = r;
    });
    let resolveResume!: () => void;
    const resumeBroadcast = new Promise<void>((r) => {
      resolveResume = r;
    });
    let armed = true;

    try {
      // 1. Open telemetry socket -> acquires bounded D1 + DO lease
      const t1 = await issueTicket(alice, 'zone-ns-cryo', baseMs);
      const wsRes = await callApi(
        'GET',
        `/ws/locks?ticket=${encodeURIComponent(t1.ticket)}&orgId=org-northstar`,
        alice,
        { orgId: 'org-northstar', nowMs: baseMs, headers: { Upgrade: 'websocket' } },
      );
      expect(wsRes.status).toBe(101);
      const sock = wsRes.webSocket!;
      sock.accept();
      const frames: Array<Record<string, unknown>> = [];
      let sockCloseCode: number | null = null;
      sock.addEventListener('message', (ev) => {
        frames.push(JSON.parse(String(ev.data)) as Record<string, unknown>);
      });
      sock.addEventListener('close', (ev) => {
        sockCloseCode = ev.code;
      });

      const d1Before = await typedEnv.DB.prepare(
        'SELECT telemetry_revocation_gen, telemetry_lease_until_ms FROM zones WHERE id = ? AND org_id = ?',
      )
        .bind('zone-ns-cryo', 'org-northstar')
        .first<{ telemetry_revocation_gen: number; telemetry_lease_until_ms: number }>();
      expect(d1Before?.telemetry_lease_until_ms).toBeGreaterThan(baseMs);

      await runInDurableObject(stub, async (inst, state) => {
        const ctrl = state.storage.sql
          .exec<{ lease_until_ms: number }>(
            'SELECT lease_until_ms FROM telemetry_control WHERE id = 1',
          )
          .toArray()[0];
        expect(ctrl.lease_until_ms).toBe(d1Before?.telemetry_lease_until_ms);

        const target = inst as unknown as {
          fetchD1ZoneTelemetryAuth: (
            orgId: string,
            zoneId: string,
            leaseOpts?: {
              renewLease?: boolean;
              expectedD1Gen?: number;
              leaseTargetMs?: number;
            },
          ) => Promise<{
            ok: boolean;
            zoneStatus?: string;
            telemetryRevocationGen: number;
            telemetryRevocationPending: boolean;
            telemetryLeaseUntilMs: number;
          }>;
        };
        const protoMethod = Object.getPrototypeOf(target)
          .fetchD1ZoneTelemetryAuth as typeof target.fetchD1ZoneTelemetryAuth;
        target.fetchD1ZoneTelemetryAuth = async function (...args) {
          const res = await protoMethod.call(this, ...args);
          if (armed) {
            armed = false;
            delete (this as unknown as { fetchD1ZoneTelemetryAuth?: unknown })
              .fetchD1ZoneTelemetryAuth;
            resolveD1Read();
            await resumeBroadcast;
          }
          return res;
        };
      });

      // 2. Broadcast reads old D1 authorization and pauses right before Phase 3
      unlockPromise = stub.unlockDoor({
        orgId: 'org-northstar',
        zoneId: 'zone-ns-cryo',
        doorId: door.id,
        requestId: `req-e23-outage-${crypto.randomUUID()}`,
        requestFingerprint: 'fp-e23-outage',
        employeeId: 'emp-101',
        deviceId: 'dev-e23',
        decisionId: `dec-e23-outage-${crypto.randomUUID()}`,
        relockTtlSec: 30,
        nowMs: baseMs + 50,
      });
      await d1ReadCompleted;

      // 3. DO barrier unavailable -> D1 commits pending revocation and stops lease renewal (503)
      const beforeAuditCount = await typedEnv.DB.prepare(
        `SELECT COUNT(*) AS cnt FROM security_events WHERE org_id = 'org-northstar' AND zone_id = 'zone-ns-cryo' AND event_type = 'zone_telemetry_revoked'`,
      ).first<{ cnt: number }>();

      const outageLockNs = {
        idFromName: (name: string) => typedEnv.LOCK_COORDINATOR.idFromName(name),
        get: () => ({
          beginTelemetryRevocationBarrier: async () => {
            throw new Error('DO barrier unavailable');
          },
          reconcileTelemetryRevocation: async () => {
            throw new Error('DO unreachable');
          },
        }),
      } as unknown as Env['LOCK_COORDINATOR'];

      const outageRevokeRes = await callApi(
        'POST',
        '/api/zones/zone-ns-cryo/telemetry/revoke',
        frank,
        {
          orgId: 'org-northstar',
          nowMs: baseMs + 100,
          envOverrides: { LOCK_COORDINATOR: outageLockNs },
        },
      );
      expect(outageRevokeRes.status).toBe(503);
      const outageBody = (await outageRevokeRes.json()) as {
        revoked: boolean;
        pendingReconciliation: boolean;
        code: string;
      };
      expect(outageBody.revoked).toBe(false);
      expect(outageBody.pendingReconciliation).toBe(true);
      expect(outageBody.code).toBe('telemetry_revocation_incomplete');

      const pendingZone = await typedEnv.DB.prepare(
        'SELECT telemetry_revocation_gen, telemetry_revocation_pending, telemetry_lease_until_ms FROM zones WHERE id = ? AND org_id = ?',
      )
        .bind('zone-ns-cryo', 'org-northstar')
        .first<{
          telemetry_revocation_gen: number;
          telemetry_revocation_pending: number;
          telemetry_lease_until_ms: number;
        }>();
      expect(pendingZone?.telemetry_revocation_gen).toBe(
        (d1Before?.telemetry_revocation_gen ?? 1) + 1,
      );
      expect(pendingZone?.telemetry_revocation_pending).toBe(1);
      expect(pendingZone?.telemetry_lease_until_ms).toBe(baseMs + 4_000);

      // 4. Advance DO clock past lease expiry (4s TTL) BEFORE broadcast resumes
      const expiredMs = baseMs + 4_500;
      await stub.setTestClockMs(expiredMs);

      // New ticket issuance remains blocked until DO reconciliation even after lease expiry
      const blockedTicketRes = await callApi('POST', '/api/ws/ticket', alice, {
        orgId: 'org-northstar',
        body: { zoneId: 'zone-ns-cryo' },
        nowMs: expiredMs,
        envOverrides: { LOCK_COORDINATOR: outageLockNs },
      });
      expect(blockedTicketRes.status).toBe(503);

      // 5. Old broadcast resumes after lease expiry -> MUST emit ZERO stale frames and close sockets!
      resolveResume();
      await unlockPromise;
      await new Promise((r) => setTimeout(r, 40));
      expect(sockCloseCode).toBe(4003);
      expect(frames.some((f) => f.event === 'DOOR_UNLOCKED')).toBe(false);
      expect(frames.some((f) => f.type === 'lock_state_changed')).toBe(false);

      await runInDurableObject(stub, async (_inst, state) => {
        const ctrl = state.storage.sql
          .exec<{ lease_until_ms: number }>(
            'SELECT lease_until_ms FROM telemetry_control WHERE id = 1',
          )
          .toArray()[0];
        expect(ctrl.lease_until_ms).toBe(0);
      });

      // 6. DO recovers -> retrying revocation completes cleanly with zero duplicate audits & no gen rollback
      const recoverMs = baseMs + 5_000;
      await stub.setTestClockMs(recoverMs);
      const retryRes = await callApi(
        'POST',
        '/api/zones/zone-ns-cryo/telemetry/revoke',
        frank,
        { orgId: 'org-northstar', nowMs: recoverMs },
      );
      expect(retryRes.status).toBe(200);

      const finalZone = await typedEnv.DB.prepare(
        'SELECT telemetry_revocation_gen, telemetry_revocation_pending, telemetry_lease_until_ms FROM zones WHERE id = ? AND org_id = ?',
      )
        .bind('zone-ns-cryo', 'org-northstar')
        .first<{
          telemetry_revocation_gen: number;
          telemetry_revocation_pending: number;
          telemetry_lease_until_ms: number;
        }>();
      expect(finalZone?.telemetry_revocation_pending).toBe(0);
      expect(finalZone?.telemetry_lease_until_ms).toBe(0);
      expect(finalZone?.telemetry_revocation_gen).toBe(
        pendingZone?.telemetry_revocation_gen,
      );

      const afterAuditCount = await typedEnv.DB.prepare(
        `SELECT COUNT(*) AS cnt FROM security_events WHERE org_id = 'org-northstar' AND zone_id = 'zone-ns-cryo' AND event_type = 'zone_telemetry_revoked'`,
      ).first<{ cnt: number }>();
      expect(afterAuditCount?.cnt).toBe((beforeAuditCount?.cnt ?? 0) + 1);

      // New ticket issuance and WS connection succeed after reconciliation
      await stub.setTestClockMs(null);
      const recoveredTicket = await issueTicket(alice, 'zone-ns-cryo', Date.now());
      const recoveredWs = await callApi(
        'GET',
        `/ws/locks?ticket=${encodeURIComponent(recoveredTicket.ticket)}&orgId=org-northstar`,
        alice,
        { orgId: 'org-northstar', nowMs: Date.now(), headers: { Upgrade: 'websocket' } },
      );
      expect(recoveredWs.status).toBe(101);
      recoveredWs.webSocket?.accept();
      recoveredWs.webSocket?.close(1000, 'test_done');
    } finally {
      resolveResume();
      await unlockPromise?.catch(() => undefined);
      await stub.setTestClockMs(null);
      if (armed) {
        await runInDurableObject(stub, async (inst) => {
          delete (inst as unknown as { fetchD1ZoneTelemetryAuth?: unknown })
            .fetchD1ZoneTelemetryAuth;
        });
      }
    }
  });

  it('Batch E2.3 (Lease Recovery & Concurrency): persists lease across DO restart, fails closed on D1 lease renewal failure, and linearizes concurrent renewal with simultaneous revocations', async () => {
    const nowMs = Date.now() + 40_000;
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
    const door1 = await registerDoor(alice, 'zone-ns-cryo', nowMs, 30);
    const door2 = await registerDoor(alice, 'zone-ns-cryo', nowMs, 30);
    const stub = typedEnv.LOCK_COORDINATOR.get(
      typedEnv.LOCK_COORDINATOR.idFromName(
        getLockCoordinatorKey('org-northstar', 'zone-ns-cryo'),
      ),
    );

    // 1. DO restart preserves active lease_until_ms; D1 failure during lease renewal closes socket cleanly
    const t1 = await issueTicket(alice, 'zone-ns-cryo', nowMs);
    const ws1 = await callApi(
      'GET',
      `/ws/locks?ticket=${encodeURIComponent(t1.ticket)}&orgId=org-northstar`,
      alice,
      { orgId: 'org-northstar', nowMs, headers: { Upgrade: 'websocket' } },
    );
    expect(ws1.status).toBe(101);
    const sock1 = ws1.webSocket!;
    sock1.accept();
    const frames1: Array<Record<string, unknown>> = [];
    let sock1CloseCode: number | null = null;
    sock1.addEventListener('message', (ev) => {
      frames1.push(JSON.parse(String(ev.data)) as Record<string, unknown>);
    });
    sock1.addEventListener('close', (ev) => {
      sock1CloseCode = ev.code;
    });

    await runInDurableObject(stub, async (inst, state) => {
      // Simulate DO restart and inject D1 failure during Phase 2 lease renewal
      (inst as unknown as { initialized: boolean }).initialized = false;
      const ctrl = state.storage.sql
        .exec<{ lease_until_ms: number }>(
          'SELECT lease_until_ms FROM telemetry_control WHERE id = 1',
        )
        .toArray()[0];
      expect(ctrl.lease_until_ms).toBeGreaterThan(0);

      const targetEnv = (inst as unknown as { env: { DB: unknown; __origDb?: unknown } }).env;
      targetEnv.__origDb = targetEnv.DB;
      targetEnv.DB = {
        prepare: () => {
          throw new Error('Injected D1 failure during lease renewal');
        },
        batch: async () => {
          throw new Error('Injected D1 batch failure during lease renewal');
        },
      };
    });

    try {
      await stub.unlockDoor({
        orgId: 'org-northstar',
        zoneId: 'zone-ns-cryo',
        doorId: door1.id,
        requestId: `req-e23-renew-fail-${crypto.randomUUID()}`,
        requestFingerprint: 'fp-e23-renew-fail',
        employeeId: 'emp-101',
        deviceId: 'dev-e23',
        decisionId: `dec-e23-rf-${crypto.randomUUID()}`,
        relockTtlSec: 30,
        nowMs: nowMs + 100,
      });
    } finally {
      await runInDurableObject(stub, async (inst) => {
        const targetEnv = (inst as unknown as { env: { DB: unknown; __origDb?: unknown } }).env;
        if (targetEnv.__origDb) {
          targetEnv.DB = targetEnv.__origDb;
        }
      });
    }

    await new Promise((r) => setTimeout(r, 40));
    expect(sock1CloseCode).toBe(1011);
    expect(frames1.some((f) => f.event === 'DOOR_UNLOCKED')).toBe(false);

    // 2. Concurrent lease renewal vs two simultaneous administrator revocations
    const t2 = await issueTicket(alice, 'zone-ns-cryo', nowMs + 200);
    const ws2 = await callApi(
      'GET',
      `/ws/locks?ticket=${encodeURIComponent(t2.ticket)}&orgId=org-northstar`,
      alice,
      { orgId: 'org-northstar', nowMs: nowMs + 200, headers: { Upgrade: 'websocket' } },
    );
    expect(ws2.status).toBe(101);
    const sock2 = ws2.webSocket!;
    sock2.accept();
    const frames2: Array<Record<string, unknown>> = [];
    let sock2CloseCode: number | null = null;
    sock2.addEventListener('message', (ev) => {
      frames2.push(JSON.parse(String(ev.data)) as Record<string, unknown>);
    });
    sock2.addEventListener('close', (ev) => {
      sock2CloseCode = ev.code;
    });

    const genBeforeRow = await typedEnv.DB.prepare(
      'SELECT telemetry_revocation_gen FROM zones WHERE id = ? AND org_id = ?',
    )
      .bind('zone-ns-cryo', 'org-northstar')
      .first<{ telemetry_revocation_gen: number }>();
    const auditBeforeCount = await typedEnv.DB.prepare(
      `SELECT COUNT(*) AS cnt FROM security_events WHERE org_id = 'org-northstar' AND zone_id = 'zone-ns-cryo' AND event_type = 'zone_telemetry_revoked'`,
    ).first<{ cnt: number }>();
    const ringBefore = await stub.getRecentEvents('org-northstar', 'zone-ns-cryo', 50, nowMs + 200);
    const ringRevokedBefore = ringBefore.events.filter((e) => e.event_type === 'TELEMETRY_REVOKED').length;

    let resolveD1Renewed!: () => void;
    const d1Renewed = new Promise<void>((r) => {
      resolveD1Renewed = r;
    });
    let resolveConcResume!: () => void;
    const concResume = new Promise<void>((r) => {
      resolveConcResume = r;
    });
    let armedConc = true;

    await runInDurableObject(stub, async (inst) => {
      const target = inst as unknown as {
        fetchD1ZoneTelemetryAuth: (...args: unknown[]) => Promise<unknown>;
      };
      const protoMethod = Object.getPrototypeOf(target)
        .fetchD1ZoneTelemetryAuth as (...args: unknown[]) => Promise<unknown>;
      target.fetchD1ZoneTelemetryAuth = async function (...args: unknown[]) {
        const res = await protoMethod.call(this, ...args);
        if (armedConc) {
          armedConc = false;
          delete (this as unknown as { fetchD1ZoneTelemetryAuth?: unknown })
            .fetchD1ZoneTelemetryAuth;
          resolveD1Renewed();
          await concResume;
        }
        return res;
      };
    });

    const unlockConc = stub.unlockDoor({
      orgId: 'org-northstar',
      zoneId: 'zone-ns-cryo',
      doorId: door2.id,
      requestId: `req-e23-conc-${crypto.randomUUID()}`,
      requestFingerprint: 'fp-e23-conc',
      employeeId: 'emp-101',
      deviceId: 'dev-e23',
      decisionId: `dec-e23-conc-${crypto.randomUUID()}`,
      relockTtlSec: 30,
      nowMs: nowMs + 300,
    });

    try {
      await d1Renewed;
      const [revAlice, revFrank] = await Promise.all([
        callApi('POST', '/api/zones/zone-ns-cryo/telemetry/revoke', alice, {
          orgId: 'org-northstar',
          nowMs: nowMs + 350,
        }),
        callApi('POST', '/api/zones/zone-ns-cryo/telemetry/revoke', frank, {
          orgId: 'org-northstar',
          nowMs: nowMs + 350,
        }),
      ]);
      expect(revAlice.status).toBe(200);
      expect(revFrank.status).toBe(200);

      resolveConcResume();
      await unlockConc;
    } finally {
      resolveConcResume();
      await unlockConc.catch(() => undefined);
      if (armedConc) {
        await runInDurableObject(stub, async (inst) => {
          delete (inst as unknown as { fetchD1ZoneTelemetryAuth?: unknown })
            .fetchD1ZoneTelemetryAuth;
        });
      }
    }

    await new Promise((r) => setTimeout(r, 40));
    expect(sock2CloseCode).toBe(4003);
    expect(frames2.some((f) => f.event === 'DOOR_UNLOCKED')).toBe(false);

    const genAfterRow = await typedEnv.DB.prepare(
      'SELECT telemetry_revocation_gen, telemetry_revocation_pending, telemetry_lease_until_ms FROM zones WHERE id = ? AND org_id = ?',
    )
      .bind('zone-ns-cryo', 'org-northstar')
      .first<{
        telemetry_revocation_gen: number;
        telemetry_revocation_pending: number;
        telemetry_lease_until_ms: number;
      }>();
    expect(genAfterRow?.telemetry_revocation_pending).toBe(0);
    expect(genAfterRow?.telemetry_lease_until_ms).toBe(0);
    expect(genAfterRow?.telemetry_revocation_gen).toBeGreaterThanOrEqual(
      (genBeforeRow?.telemetry_revocation_gen ?? 1) + 1,
    );

    const auditAfterCount = await typedEnv.DB.prepare(
      `SELECT COUNT(*) AS cnt FROM security_events WHERE org_id = 'org-northstar' AND zone_id = 'zone-ns-cryo' AND event_type = 'zone_telemetry_revoked'`,
    ).first<{ cnt: number }>();
    expect(auditAfterCount?.cnt).toBe((auditBeforeCount?.cnt ?? 0) + 1);

    const ringAfter = await stub.getRecentEvents('org-northstar', 'zone-ns-cryo', 50, nowMs + 400);
    const ringRevokedAfter = ringAfter.events.filter((e) => e.event_type === 'TELEMETRY_REVOKED').length;
    expect(ringRevokedAfter).toBe(ringRevokedBefore + 1);
  });

  it('Hardening A (MEDIUM-1): idle WebSocket past 4s re-authorizes via D1 and delivers unlock and default 10s AUTO_RELOCK events', async () => {
    const baseMs = Date.now() + 60_000;
    const alice = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      baseMs,
    );
    const door = await registerDoor(alice, 'zone-ns-cryo', baseMs, 10);
    const stub = typedEnv.LOCK_COORDINATOR.get(
      typedEnv.LOCK_COORDINATOR.idFromName(
        getLockCoordinatorKey('org-northstar', 'zone-ns-cryo'),
      ),
    );

    await stub.setTestClockMs(baseMs);
    try {
      const ticket = await issueTicket(alice, 'zone-ns-cryo', baseMs);
      const wsRes = await callApi(
        'GET',
        `/ws/locks?ticket=${encodeURIComponent(ticket.ticket)}&orgId=org-northstar`,
        alice,
        { orgId: 'org-northstar', nowMs: baseMs, headers: { Upgrade: 'websocket' } },
      );
      expect(wsRes.status).toBe(101);
      const sock = wsRes.webSocket!;
      sock.accept();
      const frames: Array<Record<string, unknown>> = [];
      let closeCode: number | null = null;
      sock.addEventListener('message', (ev) => {
        frames.push(JSON.parse(String(ev.data)) as Record<string, unknown>);
      });
      sock.addEventListener('close', (ev) => {
        closeCode = ev.code;
      });

      // 1. Advance DO clock past the 4s lease without sending any telemetry (idle for 5.5s)
      const unlockMs = baseMs + 5_500;
      await stub.setTestClockMs(unlockMs);

      const unlockRes = await stub.unlockDoor({
        orgId: 'org-northstar',
        zoneId: 'zone-ns-cryo',
        doorId: door.id,
        requestId: `req-idle-unlock-${crypto.randomUUID()}`,
        requestFingerprint: 'fp-idle-unlock',
        employeeId: 'emp-101',
        deviceId: 'dev-idle-1',
        decisionId: `dec-idle-unlock-${crypto.randomUUID()}`,
        relockTtlSec: 10,
        nowMs: unlockMs,
      });
      expect(unlockRes.ok).toBe(true);

      await new Promise((r) => setTimeout(r, 40));
      expect(closeCode).toBeNull();
      expect(
        frames.some(
          (f) => f.type === 'lock_state_changed' && f.event === 'DOOR_UNLOCKED',
        ),
      ).toBe(true);

      // Lease renewed in both D1 and DO SQLite
      const zoneAfterUnlock = await typedEnv.DB.prepare(
        'SELECT telemetry_lease_until_ms FROM zones WHERE id = ? AND org_id = ?',
      )
        .bind('zone-ns-cryo', 'org-northstar')
        .first<{ telemetry_lease_until_ms: number }>();
      expect(zoneAfterUnlock?.telemetry_lease_until_ms).toBe(unlockMs + 4_000);

      // 2. Advance past the 4s unlock lease AND default 10s relock deadline (+10.5s after unlock, inside 30s ticket TTL)
      const relockAlarmMs = unlockMs + 10_500;
      await stub.setTestClockMs(relockAlarmMs);
      await runInDurableObject(stub, async (inst) => {
        await inst.alarm();
      });

      await new Promise((r) => setTimeout(r, 40));
      expect(closeCode).toBeNull();
      expect(
        frames.some(
          (f) => f.type === 'lock_state_changed' && f.event === 'AUTO_RELOCK',
        ),
      ).toBe(true);

      const zoneAfterRelock = await typedEnv.DB.prepare(
        'SELECT telemetry_lease_until_ms FROM zones WHERE id = ? AND org_id = ?',
      )
        .bind('zone-ns-cryo', 'org-northstar')
        .first<{ telemetry_lease_until_ms: number }>();
      expect(zoneAfterRelock?.telemetry_lease_until_ms).toBe(relockAlarmMs + 4_000);
      sock.close(1000, 'test_done');
    } finally {
      await stub.setTestClockMs(null);
    }
  });

  it('Hardening A (MEDIUM-1 & MEDIUM-3): idle lease renewal fails closed on revocation or D1 outage and distinguishes pending vs completed revocation states', async () => {
    const baseMs = Date.now() + 80_000;
    const alice = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      baseMs,
    );
    const frank = await issueCfJwt(
      'frank.hale@northstar.example',
      'cf-sub-frank-005',
      baseMs,
    );
    const door = await registerDoor(alice, 'zone-ns-cryo', baseMs, 30);
    const stub = typedEnv.LOCK_COORDINATOR.get(
      typedEnv.LOCK_COORDINATOR.idFromName(
        getLockCoordinatorKey('org-northstar', 'zone-ns-cryo'),
      ),
    );

    await stub.setTestClockMs(baseMs);
    try {
      // 1. Open subscriber at baseMs -> lease expires at baseMs + 4_000
      const t1 = await issueTicket(alice, 'zone-ns-cryo', baseMs);
      const ws1 = await callApi(
        'GET',
        `/ws/locks?ticket=${encodeURIComponent(t1.ticket)}&orgId=org-northstar`,
        alice,
        { orgId: 'org-northstar', nowMs: baseMs, headers: { Upgrade: 'websocket' } },
      );
      expect(ws1.status).toBe(101);
      const sock1 = ws1.webSocket!;
      sock1.accept();
      const frames1: Array<Record<string, unknown>> = [];
      let close1: number | null = null;
      sock1.addEventListener('message', (ev) => {
        frames1.push(JSON.parse(String(ev.data)) as Record<string, unknown>);
      });
      sock1.addEventListener('close', (ev) => {
        close1 = ev.code;
      });

      // Asymmetric DO barrier outage: D1 sets pending_do_reconciliation & freezes lease renewals
      const outageLockNs = {
        idFromName: (name: string) => typedEnv.LOCK_COORDINATOR.idFromName(name),
        get: () => ({
          beginTelemetryRevocationBarrier: async () => {
            throw new Error('DO barrier unreachable');
          },
        }),
      } as unknown as Env['LOCK_COORDINATOR'];

      const pendingDoRes = await callApi(
        'POST',
        '/api/zones/zone-ns-cryo/telemetry/revoke',
        frank,
        {
          orgId: 'org-northstar',
          nowMs: baseMs + 100,
          envOverrides: { LOCK_COORDINATOR: outageLockNs },
        },
      );
      expect(pendingDoRes.status).toBe(503);
      const pendingDoBody = (await pendingDoRes.json()) as {
        revoked: boolean;
        pendingReconciliation: boolean;
        revocationState: string;
        leaseTtlMs: number;
        maxBroadcastAuthAgeMs: number;
        leaseExpiresAtMs: number;
        code: string;
      };
      expect(pendingDoBody.revoked).toBe(false);
      expect(pendingDoBody.pendingReconciliation).toBe(true);
      expect(pendingDoBody.revocationState).toBe('pending_do_reconciliation');
      expect(pendingDoBody.leaseTtlMs).toBe(4_000);
      expect(pendingDoBody.maxBroadcastAuthAgeMs).toBe(2_000);
      expect(pendingDoBody.leaseExpiresAtMs).toBe(baseMs + 4_000);
      expect(pendingDoBody.code).toBe('telemetry_revocation_incomplete');

      // Advance DO past idle 4s lease; next broadcast re-checks D1 -> refuses renewal & closes socket 4003
      await stub.setTestClockMs(baseMs + 5_000);
      await stub.unlockDoor({
        orgId: 'org-northstar',
        zoneId: 'zone-ns-cryo',
        doorId: door.id,
        requestId: `req-idle-rev-${crypto.randomUUID()}`,
        requestFingerprint: 'fp-idle-rev',
        employeeId: 'emp-101',
        deviceId: 'dev-idle-2',
        decisionId: `dec-idle-rev-${crypto.randomUUID()}`,
        relockTtlSec: 30,
        nowMs: baseMs + 5_000,
      });

      await new Promise((r) => setTimeout(r, 40));
      expect(close1).toBe(4003);
      expect(frames1.some((f) => f.event === 'DOOR_UNLOCKED')).toBe(false);

      // 2. Verify pending_d1_reconciliation vs completed revocation response payloads
      const failBatchDb = {
        prepare: (sql: string) => typedEnv.DB.prepare(sql),
        exec: (sql: string) => typedEnv.DB.exec(sql),
        dump: () => typedEnv.DB.dump(),
        withSession: (c?: string) => typedEnv.DB.withSession(c),
        batch: async () => {
          throw new Error('Injected D1 failure after DO barrier');
        },
      } as unknown as Env['DB'];

      const pendingD1Res = await callApi(
        'POST',
        '/api/zones/zone-ns-cryo/telemetry/revoke',
        frank,
        {
          orgId: 'org-northstar',
          nowMs: baseMs + 5_100,
          envOverrides: { DB: failBatchDb },
        },
      );
      expect(pendingD1Res.status).toBe(503);
      const pendingD1Body = (await pendingD1Res.json()) as {
        revoked: boolean;
        pendingReconciliation: boolean;
        revocationState: string;
        doBarrierActive: boolean;
        code: string;
      };
      expect(pendingD1Body.revoked).toBe(false);
      expect(pendingD1Body.pendingReconciliation).toBe(true);
      expect(pendingD1Body.revocationState).toBe('pending_d1_reconciliation');
      expect(pendingD1Body.doBarrierActive).toBe(true);
      expect(pendingD1Body.code).toBe('telemetry_revocation_pending');

      const completedRes = await callApi(
        'POST',
        '/api/zones/zone-ns-cryo/telemetry/revoke',
        frank,
        { orgId: 'org-northstar', nowMs: baseMs + 5_200 },
      );
      expect(completedRes.status).toBe(200);
      const completedBody = (await completedRes.json()) as {
        revoked: boolean;
        pendingReconciliation: boolean;
        revocationState: string;
      };
      expect(completedBody.revoked).toBe(true);
      expect(completedBody.pendingReconciliation).toBe(false);
      expect(completedBody.revocationState).toBe('completed');

      // 3. D1 unavailable during >4s idle renewal delivers zero telemetry frames and closes 1011
      const t2 = await issueTicket(alice, 'zone-ns-cryo', baseMs + 5_300);
      await stub.setTestClockMs(baseMs + 5_300);
      const ws2 = await callApi(
        'GET',
        `/ws/locks?ticket=${encodeURIComponent(t2.ticket)}&orgId=org-northstar`,
        alice,
        { orgId: 'org-northstar', nowMs: baseMs + 5_300, headers: { Upgrade: 'websocket' } },
      );
      expect(ws2.status).toBe(101);
      const sock2 = ws2.webSocket!;
      sock2.accept();
      const frames2: Array<Record<string, unknown>> = [];
      let close2: number | null = null;
      sock2.addEventListener('message', (ev) => {
        frames2.push(JSON.parse(String(ev.data)) as Record<string, unknown>);
      });
      sock2.addEventListener('close', (ev) => {
        close2 = ev.code;
      });

      await stub.setTestClockMs(baseMs + 10_500);
      await runInDurableObject(stub, async (inst) => {
        const targetEnv = (inst as unknown as { env: { DB: unknown; __origDb?: unknown } }).env;
        targetEnv.__origDb = targetEnv.DB;
        targetEnv.DB = {
          prepare: () => {
            throw new Error('Injected D1 failure during idle renewal');
          },
          batch: async () => {
            throw new Error('Injected D1 batch failure during idle renewal');
          },
        };
      });

      try {
        await stub.manualRelockDoor({
          orgId: 'org-northstar',
          zoneId: 'zone-ns-cryo',
          doorId: door.id,
          actorAdminId: 'adm-alice',
          reason: 'idle_d1_failure_test',
          nowMs: baseMs + 10_500,
        });
      } finally {
        await runInDurableObject(stub, async (inst) => {
          const targetEnv = (inst as unknown as { env: { DB: unknown; __origDb?: unknown } }).env;
          if (targetEnv.__origDb) {
            targetEnv.DB = targetEnv.__origDb;
            delete targetEnv.__origDb;
          }
        });
      }

      await new Promise((r) => setTimeout(r, 40));
      expect(close2).toBe(1011);
      expect(frames2.some((f) => f.event === 'DOOR_MANUAL_LOCK')).toBe(false);
    } finally {
      await stub.setTestClockMs(null);
    }
  });
});
