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
  SmartLockRecord,
  WsTelemetryTicketResponse,
} from '../../shared/types/locks';
import { clearJwksCache } from '../../worker/auth/cfAccess';
import { encodeBytesToBase64Url } from '../../worker/auth/jwt';
import {
  encodeDoKey,
  getRiskWindowStub,
  validateDoIdentifier,
} from '../../worker/do/keys';
import type { Env } from '../../worker/env';
import { handleWorkerFetch } from '../../worker/index';
import { getLockCoordinatorKey } from '../../worker/locks/service';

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

describe('Final Hardening B: RiskWindowDO Security & HTTP Security Headers (LOW-1, LOW-2)', () => {
  let signingKey: Awaited<ReturnType<typeof generateRsaSigningPair>>;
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
    throw new Error(`Unexpected external fetch to ${url}`);
  };

  async function issueCfJwt(
    email: string,
    sub: string,
    nowMs: number,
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
    signingKey = await generateRsaSigningPair('hb-key-1');
  });

  beforeEach(() => {
    clearJwksCache();
  });

  it('LOW-1 (DO Keys): encodes lock, nonce, risk, and ratelimit keys collision-safely while preserving legacy IDs', () => {
    // 1. Legacy alphanumeric/hyphen/underscore IDs preserve exact 2-colon format
    expect(encodeDoKey('lock', 'org-northstar', 'zone-ns-cryo')).toBe(
      'lock:org-northstar:zone-ns-cryo',
    );
    expect(getLockCoordinatorKey('org-northstar', 'zone-ns-cryo')).toBe(
      'lock:org-northstar:zone-ns-cryo',
    );
    expect(encodeDoKey('nonce', 'org-northstar', 'dev_01')).toBe(
      'nonce:org-northstar:dev_01',
    );
    expect(encodeDoKey('risk', 'org-northstar', 'emp-101')).toBe(
      'risk:org-northstar:emp-101',
    );
    expect(encodeDoKey('ratelimit', 'org-northstar', 'adm-alice')).toBe(
      'ratelimit:org-northstar:adm-alice',
    );

    // 2. Colon delimiter collisions become impossible
    const pairA = encodeDoKey('risk', 'org:sub', 'actor');
    const pairB = encodeDoKey('risk', 'org', 'sub:actor');
    expect(pairA).toBe('risk:v2:org%3Asub:actor');
    expect(pairB).toBe('risk:v2:org:sub%3Aactor');
    expect(pairA).not.toBe(pairB);

    // Percent-literal vs encoded characters also remain distinct
    expect(encodeDoKey('nonce', 'org%3Asub', 'dev')).not.toBe(
      encodeDoKey('nonce', 'org:sub', 'dev'),
    );

    // 'v2' org literal with colon vs legacy 'v2' org without colon remain distinct
    expect(encodeDoKey('ratelimit', 'v2', 'a:b')).toBe(
      'ratelimit:v2:v2:a%3Ab',
    );
    expect(encodeDoKey('ratelimit', 'v2:a', 'b')).toBe(
      'ratelimit:v2:v2%3Aa:b',
    );
    expect(encodeDoKey('ratelimit', 'v2', 'a')).toBe('ratelimit:v2:a');

    // Namespaces never collide for identical org/actor
    const distinctKeys = new Set([
      encodeDoKey('lock', 'org-1', 'actor-1'),
      encodeDoKey('nonce', 'org-1', 'actor-1'),
      encodeDoKey('risk', 'org-1', 'actor-1'),
      encodeDoKey('ratelimit', 'org-1', 'actor-1'),
    ]);
    expect(distinctKeys.size).toBe(4);

    // 3. Invalid identifiers fail closed
    for (const bad of ['', ' org', 'org ', 'bad\nline', 'null\x00byte', 'x'.repeat(129)]) {
      expect(() => validateDoIdentifier(bad, 'actorId')).toThrowError(
        /Invalid actorId/,
      );
      expect(() => encodeDoKey('risk', 'org-1', bad)).toThrowError(
        /Invalid actorId/,
      );
    }
  });

  it('LOW-1 (RiskWindowDO Clock Trust): rejects invalid timestamps, preserves dev test clock, and ignores overrides + forbids test clock mutation in production', async () => {
    const nonceStub = getRiskWindowStub(typedEnv, 'nonce', 'org-hb', 'dev-clock');
    const riskStub = getRiskWindowStub(typedEnv, 'risk', 'org-hb', 'emp-clock');
    const rlStub = getRiskWindowStub(typedEnv, 'ratelimit', 'org-hb', 'adm-clock');

    // 1. Reject invalid timestamps everywhere
    for (const badNow of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY, 0, -500]) {
      const setRes = await riskStub.setTestClockMs(badNow);
      expect(setRes.ok).toBe(false);
      expect(setRes.error).toBe('invalid_clock_timestamp');

      const nonceRes = await nonceStub.consumeNonce({
        orgId: 'org-hb',
        deviceId: 'dev-clock',
        nonceKey: `org-hb:dev-clock:${crypto.randomUUID()}`,
        ttlMs: 30_000,
        nowMs: badNow,
      });
      expect(nonceRes.accepted).toBe(false);
      expect(nonceRes.rejectedReason).toBe('invalid_clock_timestamp');

      const snapRes = await riskStub.getRiskWindowSnapshot(
        'org-hb',
        'emp-clock',
        badNow,
      );
      expect(snapRes.rejected).toBe(true);
      expect(snapRes.error).toBe('invalid_clock_timestamp');

      const reserveRes = await riskStub.reserveRiskAttempt({
        eventId: `evt-bad-${crypto.randomUUID()}`,
        orgId: 'org-hb',
        employeeId: 'emp-clock',
        deviceId: 'dev-clock',
        zoneId: 'zone-1',
        nowMs: badNow,
      });
      expect(reserveRes.rejected).toBe(true);
      expect(reserveRes.error).toBe('invalid_clock_timestamp');

      const finalizeRes = await riskStub.finalizeRiskEvent({
        eventId: `evt-fin-bad-${crypto.randomUUID()}`,
        orgId: 'org-hb',
        employeeId: 'emp-clock',
        deviceId: 'dev-clock',
        zoneId: 'zone-1',
        outcome: 'deny',
        nowMs: badNow,
      });
      expect(finalizeRes.rejected).toBe(true);
      expect(finalizeRes.error).toBe('invalid_clock_timestamp');

      const recRes = await riskStub.recordRiskEvent({
        eventId: `evt-rec-bad-${crypto.randomUUID()}`,
        orgId: 'org-hb',
        employeeId: 'emp-clock',
        deviceId: 'dev-clock',
        zoneId: 'zone-1',
        outcome: 'allow',
        nowMs: badNow,
      });
      expect(recRes.rejected).toBe(true);
      expect(recRes.error).toBe('invalid_clock_timestamp');

      const rlRes = await rlStub.recordPreProofDenialRateLimit({
        orgId: 'org-hb',
        actorId: 'adm-clock',
        nowMs: badNow,
        windowMs: 60_000,
        maxAttempts: 5,
      });
      expect(rlRes.allowed).toBe(false);
      expect(rlRes.error).toBe('invalid_clock_timestamp');
    }

    // 2. Non-production deterministic test clock works across RPCs when nowMs is omitted
    const devBaseMs = Date.UTC(2026, 11, 1, 10, 0, 0);
    expect((await nonceStub.setTestClockMs(devBaseMs)).ok).toBe(true);
    const replayNonceKey = 'org-hb:dev-clock:nonce-dev-clock-1';
    expect(
      (
        await nonceStub.consumeNonce({
          orgId: 'org-hb',
          deviceId: 'dev-clock',
          nonceKey: replayNonceKey,
          ttlMs: 10_000,
        })
      ).accepted,
    ).toBe(true);
    // At +5s still within TTL -> replay rejected
    expect((await nonceStub.setTestClockMs(devBaseMs + 5_000)).ok).toBe(true);
    expect(
      (
        await nonceStub.consumeNonce({
          orgId: 'org-hb',
          deviceId: 'dev-clock',
          nonceKey: replayNonceKey,
          ttlMs: 10_000,
        })
      ).accepted,
    ).toBe(false);
    // Past +11s expires deterministically under test clock
    expect((await nonceStub.setTestClockMs(devBaseMs + 11_000)).ok).toBe(true);
    expect(
      (
        await nonceStub.consumeNonce({
          orgId: 'org-hb',
          deviceId: 'dev-clock',
          nonceKey: replayNonceKey,
          ttlMs: 10_000,
        })
      ).accepted,
    ).toBe(true);
    expect((await nonceStub.setTestClockMs(null)).ok).toBe(true);

    // 3. In production DO environment: setTestClockMs forbidden & caller-supplied nowMs ignored
    for (const stub of [nonceStub, riskStub, rlStub]) {
      await runInDurableObject(stub, async (inst) => {
        const targetEnv = (
          inst as unknown as { env: { ENVIRONMENT: string; __origEnv?: string } }
        ).env;
        targetEnv.__origEnv = targetEnv.ENVIRONMENT;
        targetEnv.ENVIRONMENT = 'production';
      });
    }

    try {
      const prodClockAttempt = await riskStub.setTestClockMs(devBaseMs + 999_000);
      expect(prodClockAttempt.ok).toBe(false);
      expect(prodClockAttempt.error).toBe('test_clock_forbidden_in_production');

      // Supply bogus future timestamp (+600_000ms) -> DO must use real Date.now()
      const prodNonceKey = `org-hb:dev-clock:prod-${crypto.randomUUID()}`;
      const beforeNonce = Date.now();
      const prodNonceRes = await nonceStub.consumeNonce({
        orgId: 'org-hb',
        deviceId: 'dev-clock',
        nonceKey: prodNonceKey,
        ttlMs: 25_000,
        nowMs: beforeNonce + 600_000,
      });
      const afterNonce = Date.now();
      expect(prodNonceRes.accepted).toBe(true);
      await runInDurableObject(nonceStub, async (_inst, state) => {
        const row = state.storage.sql
          .exec<{ expires_at: number }>(
            'SELECT expires_at FROM used_nonces WHERE nonce_key = ? LIMIT 1',
            prodNonceKey,
          )
          .toArray()[0];
        expect(row.expires_at).toBeGreaterThanOrEqual(beforeNonce + 25_000);
        expect(row.expires_at).toBeLessThanOrEqual(afterNonce + 25_000);
      });

      const prodRiskEvtId = `evt-prod-${crypto.randomUUID()}`;
      const beforeRisk = Date.now();
      const prodReserve = await riskStub.reserveRiskAttempt({
        eventId: prodRiskEvtId,
        orgId: 'org-hb',
        employeeId: 'emp-clock',
        deviceId: 'dev-clock',
        zoneId: 'zone-1',
        nowMs: beforeRisk + 600_000,
      });
      const afterRisk = Date.now();
      expect(prodReserve.rejected).toBeUndefined();
      await runInDurableObject(riskStub, async (_inst, state) => {
        const row = state.storage.sql
          .exec<{ occurred_at: number }>(
            'SELECT occurred_at FROM risk_events WHERE event_id = ? LIMIT 1',
            prodRiskEvtId,
          )
          .toArray()[0];
        expect(row.occurred_at).toBeGreaterThanOrEqual(beforeRisk);
        expect(row.occurred_at).toBeLessThanOrEqual(afterRisk);
      });

      const beforeRl = Date.now();
      const prodRl = await rlStub.recordPreProofDenialRateLimit({
        orgId: 'org-hb',
        actorId: 'adm-clock',
        nowMs: beforeRl + 600_000,
        windowMs: 60_000,
        maxAttempts: 5,
      });
      const afterRl = Date.now();
      expect(prodRl.allowed).toBe(true);
      await runInDurableObject(rlStub, async (_inst, state) => {
        const row = state.storage.sql
          .exec<{ occurred_at: number }>(
            'SELECT occurred_at FROM preproof_denials ORDER BY id DESC LIMIT 1',
          )
          .toArray()[0];
        expect(row.occurred_at).toBeGreaterThanOrEqual(beforeRl);
        expect(row.occurred_at).toBeLessThanOrEqual(afterRl);
      });
    } finally {
      for (const stub of [nonceStub, riskStub, rlStub]) {
        await runInDurableObject(stub, async (inst) => {
          const targetEnv = (
            inst as unknown as { env: { ENVIRONMENT: string; __origEnv?: string } }
          ).env;
          if (targetEnv.__origEnv !== undefined) {
            targetEnv.ENVIRONMENT = targetEnv.__origEnv;
          }
        });
      }
    }
  });

  it('LOW-1 (RiskWindowDO Namespace & Schema Migration): isolates ratelimit from risk/nonce, isolates colon-delimiter actors, and migrates pre-ratelimit CHECK constraint', async () => {
    const nowMs = Date.UTC(2026, 11, 1, 11, 0, 0);

    // 1. Bind ratelimit DO cleanly under 'ratelimit' namespace & reject cross-namespace/org/actor access
    const rlStub = getRiskWindowStub(typedEnv, 'ratelimit', 'org-ns-a', 'adm-1');
    const okRl = await rlStub.recordPreProofDenialRateLimit({
      orgId: 'org-ns-a',
      actorId: 'adm-1',
      nowMs,
      windowMs: 60_000,
      maxAttempts: 5,
    });
    expect(okRl.allowed).toBe(true);
    expect(okRl.count).toBe(1);

    // Calling risk or nonce methods on a ratelimit-bound DO must fail closed
    const wrongRiskCall = await rlStub.getRiskWindowSnapshot('org-ns-a', 'adm-1', nowMs);
    expect(wrongRiskCall.rejected).toBe(true);
    expect(wrongRiskCall.error).toContain("do_namespace_mismatch: expected 'ratelimit', got 'risk'");

    const wrongNonceCall = await rlStub.consumeNonce({
      orgId: 'org-ns-a',
      deviceId: 'adm-1',
      nonceKey: 'org-ns-a:adm-1:n1',
      ttlMs: 30_000,
      nowMs,
    });
    expect(wrongNonceCall.accepted).toBe(false);
    expect(wrongNonceCall.rejectedReason).toContain("do_namespace_mismatch: expected 'ratelimit', got 'nonce'");

    // Calling ratelimit on a risk-bound DO must also fail closed
    const riskStub = getRiskWindowStub(typedEnv, 'risk', 'org-ns-a', 'adm-1');
    expect((await riskStub.getRiskWindowSnapshot('org-ns-a', 'adm-1', nowMs)).rejected).toBeUndefined();
    const rlOnRisk = await riskStub.recordPreProofDenialRateLimit({
      orgId: 'org-ns-a',
      actorId: 'adm-1',
      nowMs,
    });
    expect(rlOnRisk.allowed).toBe(false);
    expect(rlOnRisk.error).toContain("do_namespace_mismatch: expected 'risk', got 'ratelimit'");

    // Cross-org / cross-actor mismatch fails closed on ratelimit DO
    const badOrgRl = await rlStub.recordPreProofDenialRateLimit({
      orgId: 'org-ns-b',
      actorId: 'adm-1',
      nowMs,
    });
    expect(badOrgRl.allowed).toBe(false);
    expect(badOrgRl.error).toContain('do_tenant_mismatch');

    const badActorRl = await rlStub.recordPreProofDenialRateLimit({
      orgId: 'org-ns-a',
      actorId: 'adm-2',
      nowMs,
    });
    expect(badActorRl.allowed).toBe(false);
    expect(badActorRl.error).toContain('do_identity_mismatch');

    // 2. Colon-containing identifiers route to distinct DO instances via encodeDoKey
    const stubColonA = getRiskWindowStub(typedEnv, 'ratelimit', 'org:part', 'actor');
    const stubColonB = getRiskWindowStub(typedEnv, 'ratelimit', 'org', 'part:actor');
    for (let i = 0; i < 3; i++) {
      const r = await stubColonA.recordPreProofDenialRateLimit({
        orgId: 'org:part',
        actorId: 'actor',
        nowMs: nowMs + i,
        maxAttempts: 5,
      });
      expect(r.count).toBe(i + 1);
    }
    const rB = await stubColonB.recordPreProofDenialRateLimit({
      orgId: 'org',
      actorId: 'part:actor',
      nowMs,
      maxAttempts: 5,
    });
    expect(rB.count).toBe(1);

    // 3. Inline DO SQLite migration from pre-Hardening-B ('nonce', 'risk') table preserves rows and enables 'ratelimit'
    const migratedStub = getRiskWindowStub(typedEnv, 'risk', 'org-mig', 'emp-mig');
    await runInDurableObject(migratedStub, async (_inst, state) => {
      state.storage.sql.exec(`
        CREATE TABLE do_identity_binding (
          id INTEGER PRIMARY KEY CHECK (id = 1),
          namespace_kind TEXT NOT NULL CHECK (namespace_kind IN ('nonce', 'risk')),
          org_id TEXT NOT NULL,
          actor_id TEXT NOT NULL,
          bound_at INTEGER NOT NULL
        );
        INSERT INTO do_identity_binding (id, namespace_kind, org_id, actor_id, bound_at)
        VALUES (1, 'risk', 'org-mig', 'emp-mig', 1700000000);
      `);
    });
    const postMigSnap = await migratedStub.getRiskWindowSnapshot(
      'org-mig',
      'emp-mig',
      nowMs,
    );
    expect(postMigSnap.rejected).toBeUndefined();
    await runInDurableObject(migratedStub, async (_inst, state) => {
      const ddl = state.storage.sql
        .exec<{ sql: string }>(
          "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'do_identity_binding' LIMIT 1",
        )
        .toArray()[0]?.sql;
      expect(ddl).toContain("'ratelimit'");
      const row = state.storage.sql
        .exec<{ org_id: string; actor_id: string }>(
          'SELECT org_id, actor_id FROM do_identity_binding WHERE id = 1',
        )
        .toArray()[0];
      expect(row).toEqual({ org_id: 'org-mig', actor_id: 'emp-mig' });
    });
  });

  it('LOW-2 (CORS Preflight): includes X-Device-Signature-Version and X-Device-Access-Jwt for explicit ALLOWED_ORIGIN only', async () => {
    // 1. Exact matching ALLOWED_ORIGIN gets explicit origin and expanded Allow-Headers
    const okPreflight = await handleWorkerFetch(
      new Request('https://aegisgate.example/api/locks/access', {
        method: 'OPTIONS',
        headers: {
          Origin: TEST_ALLOWED_ORIGIN,
          'Access-Control-Request-Method': 'POST',
          'Access-Control-Request-Headers':
            'Cf-Access-Jwt-Assertion, X-Device-Signature-Version, X-Device-Access-Jwt',
        },
      }),
      makeTestEnv(),
      { fetcher: mockFetcher },
    );
    expect(okPreflight.status).toBe(204);
    expect(okPreflight.headers.get('Access-Control-Allow-Origin')).toBe(
      TEST_ALLOWED_ORIGIN,
    );
    expect(okPreflight.headers.get('Access-Control-Allow-Origin')).not.toBe('*');
    expect(okPreflight.headers.get('Vary')).toBe('Origin');
    const allowHeaders =
      okPreflight.headers.get('Access-Control-Allow-Headers') ?? '';
    expect(allowHeaders).toContain('X-Device-Signature-Version');
    expect(allowHeaders).toContain('X-Device-Access-Jwt');
    expect(allowHeaders).toContain('Cf-Access-Jwt-Assertion');
    expect(allowHeaders).toContain('X-Device-Signature');
    expect(okPreflight.headers.get('X-Content-Type-Options')).toBe('nosniff');

    // 2. Foreign Origin, missing Origin, and unset ALLOWED_ORIGIN omit CORS headers
    for (const [origin, allowed] of [
      ['https://evil.example', TEST_ALLOWED_ORIGIN],
      [null, TEST_ALLOWED_ORIGIN],
      [TEST_ALLOWED_ORIGIN, ''],
    ] as Array<[string | null, string]>) {
      const headers = new Headers();
      if (origin) headers.set('Origin', origin);
      const res = await handleWorkerFetch(
        new Request('https://aegisgate.example/api/locks/access', {
          method: 'OPTIONS',
          headers,
        }),
        makeTestEnv({ ALLOWED_ORIGIN: allowed }),
        { fetcher: mockFetcher },
      );
      expect(res.status).toBe(204);
      expect(res.headers.get('Access-Control-Allow-Origin')).toBeNull();
      expect(res.headers.get('Access-Control-Allow-Headers')).toBeNull();
    }
  });

  it('LOW-2 (WebSocket Headers & 101 Upgrade): applies SECURITY_HEADERS to all non-101 /ws/locks error responses and preserves working 101 upgrades', async () => {
    const nowMs = Date.now();
    const alice = await issueCfJwt(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      nowMs,
    );

    const assertSecurityHeaders = (res: Response) => {
      expect(res.headers.get('X-Content-Type-Options')).toBe('nosniff');
      expect(res.headers.get('X-Frame-Options')).toBe('DENY');
      expect(res.headers.get('Referrer-Policy')).toBe(
        'strict-origin-when-cross-origin',
      );
    };

    // 1. Missing Upgrade header -> 426 with SECURITY_HEADERS
    const missingUpgrade = await handleWorkerFetch(
      new Request('https://aegisgate.example/ws/locks?ticket=abc', {
        method: 'GET',
      }),
      makeTestEnv(),
      { fetcher: mockFetcher, nowMs },
    );
    expect(missingUpgrade.status).toBe(426);
    assertSecurityHeaders(missingUpgrade);

    // 2. Foreign Origin -> 403 with SECURITY_HEADERS
    const foreignOrigin = await handleWorkerFetch(
      new Request('https://aegisgate.example/ws/locks?ticket=abc', {
        method: 'GET',
        headers: {
          Upgrade: 'websocket',
          Origin: 'https://attacker.example',
        },
      }),
      makeTestEnv(),
      { fetcher: mockFetcher, nowMs },
    );
    expect(foreignOrigin.status).toBe(403);
    assertSecurityHeaders(foreignOrigin);

    // 3. Invalid/missing ticket -> 401 with SECURITY_HEADERS
    const badTicket = await handleWorkerFetch(
      new Request('https://aegisgate.example/ws/locks?ticket=nonexistent&orgId=org-northstar', {
        method: 'GET',
        headers: {
          Upgrade: 'websocket',
          Origin: TEST_ALLOWED_ORIGIN,
          'Cf-Access-Jwt-Assertion': alice,
          'X-Org-Id': 'org-northstar',
        },
      }),
      makeTestEnv(),
      { fetcher: mockFetcher, nowMs },
    );
    expect(badTicket.status).toBe(401);
    assertSecurityHeaders(badTicket);

    // 4. Unexpected thrown error inside /ws/locks -> sanitized 500 with SECURITY_HEADERS and no stack trace
    const throwingDb = {
      prepare: () => {
        throw new Error('D1 connection refused: internal-host:5432');
      },
    } as unknown as D1Database;
    const thrownRes = await handleWorkerFetch(
      new Request(
        'https://aegisgate.example/ws/locks?ticket=wst-throw-test&orgId=org-northstar',
        {
          method: 'GET',
          headers: {
            Upgrade: 'websocket',
            Origin: TEST_ALLOWED_ORIGIN,
            'Cf-Access-Jwt-Assertion': alice,
            'X-Org-Id': 'org-northstar',
          },
        },
      ),
      makeTestEnv({ DB: throwingDb }),
      { fetcher: mockFetcher, nowMs },
    );
    expect(thrownRes.status).toBe(500);
    assertSecurityHeaders(thrownRes);
    const errBody = await thrownRes.text();
    expect(errBody).not.toContain('internal-host');
    expect(errBody).not.toContain('at ');

    // 5. Valid 101 WebSocket Upgrade still succeeds and streams live telemetry frames
    const doorRes = await callApi('POST', '/api/locks', alice, {
      orgId: 'org-northstar',
      nowMs,
      body: {
        zoneId: 'zone-ns-cryo',
        name: `HB Door ${crypto.randomUUID()}`,
        relockTtlSec: 30,
        offlineMode: false,
      },
    });
    expect(doorRes.status).toBe(201);
    const door = ((await doorRes.json()) as { door: SmartLockRecord }).door;

    const ticketRes = await callApi('POST', '/api/ws/ticket', alice, {
      orgId: 'org-northstar',
      nowMs,
      body: { zoneId: 'zone-ns-cryo' },
    });
    expect(ticketRes.status).toBe(201);
    const ticket = (await ticketRes.json()) as WsTelemetryTicketResponse;

    const wsRes = await handleWorkerFetch(
      new Request(
        `https://aegisgate.example/ws/locks?ticket=${encodeURIComponent(ticket.ticket)}&orgId=org-northstar`,
        {
          method: 'GET',
          headers: {
            Upgrade: 'websocket',
            Origin: TEST_ALLOWED_ORIGIN,
            'Cf-Access-Jwt-Assertion': alice,
            'X-Org-Id': 'org-northstar',
          },
        },
      ),
      makeTestEnv(),
      { fetcher: mockFetcher, nowMs },
    );
    expect(wsRes.status).toBe(101);
    expect(wsRes.webSocket).toBeDefined();

    const sock = wsRes.webSocket!;
    sock.accept();
    const received: Array<{ event: string; door?: { id: string } }> = [];
    sock.addEventListener('message', (ev) => {
      if (typeof ev.data === 'string') {
        received.push(
          JSON.parse(ev.data) as { event: string; door?: { id: string } },
        );
      }
    });

    const door2Res = await callApi('POST', '/api/locks', alice, {
      orgId: 'org-northstar',
      nowMs: nowMs + 50,
      body: {
        zoneId: 'zone-ns-cryo',
        name: `HB Door 2 ${crypto.randomUUID()}`,
        relockTtlSec: 30,
        offlineMode: false,
      },
    });
    expect(door2Res.status).toBe(201);
    await new Promise((r) => setTimeout(r, 40));
    expect(received.some((m) => m.event === 'DOOR_REGISTERED')).toBe(true);
    sock.close();
    expect(door.id).toBeTruthy();
  });
});
