import { DurableObject } from 'cloudflare:workers';
import type { Env } from '../env';

export interface RiskWindowSnapshot {
  recentFailuresCount: number;
  recentRequestCount: number;
  distinctZonesCount: number;
  distinctDevicesCount: number;
}

export interface RiskEventInput {
  eventId: string;
  orgId: string;
  employeeId: string;
  deviceId: string;
  zoneId: string | null;
  outcome: 'allow' | 'deny';
  nowMs?: number;
}

export interface ConsumeNonceInput {
  orgId: string;
  deviceId: string;
  nonceKey: string;
  ttlMs: number;
  nowMs?: number;
}

export type DoScopeCheckResult =
  | { ok: true }
  | { ok: false; error: string };

export interface PreProofRateLimitResult {
  allowed: boolean;
  count: number;
  retryAfterSec: number;
  error?: string;
}

const SHORT_WINDOW_MS = 5 * 60 * 1000; // 5 min for failures & request frequency
const LONG_WINDOW_MS = 15 * 60 * 1000; // 15 min for multi-zone / multi-device activity

/**
 * Per-tenant, per-actor Durable Object backing:
 *  1) `nonce:<orgId>:<deviceId>` (`nonce:v2:...`) — cryptographic replay protection (`used_nonces`)
 *  2) `risk:<orgId>:<employeeId>` (`risk:v2:...`) — rolling-window risk counters (`risk_events`)
 *  3) `ratelimit:<orgId>:<actorId>` (`ratelimit:v2:...`) — pre-proof denial rate limiting (`preproof_denials`)
 *
 * Each DO instance binds immutably on first use to `(namespace_kind, org_id, actor_id)`
 * in `do_identity_binding` and fails closed on any tenant, namespace, or identity mismatch.
 */
type RiskWindowNamespaceKind = 'nonce' | 'risk' | 'ratelimit';

export class RiskWindowDO extends DurableObject<Env> {
  private initialized = false;
  private testClockOverrideMs: number | null = null;

  private isProductionEnvironment(): boolean {
    return (this.env.ENVIRONMENT ?? '').trim().toLowerCase() === 'production';
  }

  private isValidTimestampMs(value: unknown): value is number {
    return typeof value === 'number' && Number.isFinite(value) && value > 0;
  }

  /**
   * Resolves the clock timestamp for RiskWindowDO operations:
   * - Always fails closed if a supplied `nowMs` is non-finite, zero, negative, or non-number.
   * - In production, ignores caller-supplied `nowMs` and enforces the trusted DO clock (`Date.now()`).
   * - In non-production tests, honors finite positive `suppliedNowMs` or `setTestClockMs`.
   */
  private resolveTrustedNowMs(
    suppliedNowMs?: number,
  ): { ok: true; nowMs: number } | { ok: false; error: string } {
    if (suppliedNowMs !== undefined && !this.isValidTimestampMs(suppliedNowMs)) {
      return { ok: false, error: 'invalid_clock_timestamp' };
    }
    if (this.isProductionEnvironment()) {
      return { ok: true, nowMs: Date.now() };
    }
    return {
      ok: true,
      nowMs: suppliedNowMs ?? this.testClockOverrideMs ?? Date.now(),
    };
  }

  async setTestClockMs(
    nowMs: number | null,
  ): Promise<{ ok: boolean; error?: string; nowMs?: number | null }> {
    return this.ctx.blockConcurrencyWhile(async () => {
      if (this.isProductionEnvironment()) {
        return { ok: false, error: 'test_clock_forbidden_in_production' };
      }
      if (nowMs !== null && !this.isValidTimestampMs(nowMs)) {
        return { ok: false, error: 'invalid_clock_timestamp' };
      }
      this.testClockOverrideMs = nowMs;
      return { ok: true, nowMs: this.testClockOverrideMs };
    });
  }

  private ensureSchema(): void {
    if (this.initialized) return;
    this.ctx.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS do_identity_binding (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        namespace_kind TEXT NOT NULL CHECK (namespace_kind IN ('nonce', 'risk', 'ratelimit')),
        org_id TEXT NOT NULL,
        actor_id TEXT NOT NULL,
        bound_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS used_nonces (
        nonce_key TEXT PRIMARY KEY,
        expires_at INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_used_nonces_exp
        ON used_nonces(expires_at);

      CREATE TABLE IF NOT EXISTS risk_events (
        event_id TEXT PRIMARY KEY,
        org_id TEXT NOT NULL,
        employee_id TEXT NOT NULL,
        device_id TEXT NOT NULL,
        zone_id TEXT,
        outcome TEXT NOT NULL CHECK (outcome IN ('allow', 'deny')),
        occurred_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_risk_events_scope_time
        ON risk_events(org_id, employee_id, occurred_at);
      CREATE INDEX IF NOT EXISTS idx_risk_events_exp
        ON risk_events(expires_at);

      CREATE TABLE IF NOT EXISTS preproof_denials (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        occurred_at INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_preproof_denials_time
        ON preproof_denials(occurred_at);
    `);

    const schemaRow = this.ctx.storage.sql
      .exec<{ sql: string }>(
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'do_identity_binding' LIMIT 1",
      )
      .toArray();
    if (schemaRow[0]?.sql && !schemaRow[0].sql.includes("'ratelimit'")) {
      this.ctx.storage.transactionSync(() => {
        this.ctx.storage.sql.exec(`
          CREATE TABLE do_identity_binding_v2 (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            namespace_kind TEXT NOT NULL CHECK (namespace_kind IN ('nonce', 'risk', 'ratelimit')),
            org_id TEXT NOT NULL,
            actor_id TEXT NOT NULL,
            bound_at INTEGER NOT NULL
          );
          INSERT INTO do_identity_binding_v2 (id, namespace_kind, org_id, actor_id, bound_at)
            SELECT id, namespace_kind, org_id, actor_id, bound_at FROM do_identity_binding;
          DROP TABLE do_identity_binding;
          ALTER TABLE do_identity_binding_v2 RENAME TO do_identity_binding;
        `);
      });
    }

    this.initialized = true;
  }

  private verifyBoundScope(
    expectedKind: RiskWindowNamespaceKind,
    orgId: string,
    actorId: string,
    nowMs: number,
  ): DoScopeCheckResult {
    if (
      typeof orgId !== 'string' ||
      typeof actorId !== 'string' ||
      orgId.length === 0 ||
      orgId.length > 128 ||
      orgId.trim() !== orgId ||
      /[\x00-\x1f\x7f]/.test(orgId) ||
      actorId.length === 0 ||
      actorId.length > 128 ||
      actorId.trim() !== actorId ||
      /[\x00-\x1f\x7f]/.test(actorId)
    ) {
      return {
        ok: false,
        error: 'do_identity_missing: orgId and actorId must be valid non-empty identifiers',
      };
    }

    const existing = this.ctx.storage.sql
      .exec<{
        namespace_kind: RiskWindowNamespaceKind;
        org_id: string;
        actor_id: string;
      }>('SELECT namespace_kind, org_id, actor_id FROM do_identity_binding WHERE id = 1 LIMIT 1')
      .toArray();

    if (existing.length === 0) {
      this.ctx.storage.sql.exec(
        `INSERT INTO do_identity_binding (id, namespace_kind, org_id, actor_id, bound_at)
         VALUES (1, ?, ?, ?, ?)`,
        expectedKind,
        orgId,
        actorId,
        nowMs,
      );
      return { ok: true };
    }

    const bound = existing[0];
    if (bound.namespace_kind !== expectedKind) {
      return {
        ok: false,
        error: `do_namespace_mismatch: expected '${bound.namespace_kind}', got '${expectedKind}'`,
      };
    }
    if (bound.org_id !== orgId) {
      return {
        ok: false,
        error: 'do_tenant_mismatch: organization identity mismatch',
      };
    }
    if (bound.actor_id !== actorId) {
      return {
        ok: false,
        error: 'do_identity_mismatch: actor identity mismatch',
      };
    }
    return { ok: true };
  }

  async ping(): Promise<{ ok: boolean; kind: string }> {
    return { ok: true, kind: 'RiskWindowDO' };
  }

  /**
   * Atomically records a request nonce inside `nonce:<orgId>:<deviceId>` if not yet seen.
   * Returns { accepted: false } on replay or tenant/device identity mismatch.
   */
  async consumeNonce(
    input: ConsumeNonceInput,
  ): Promise<{ accepted: boolean; rejectedReason?: string }> {
    this.ensureSchema();
    const clock = this.resolveTrustedNowMs(input.nowMs);
    if (!clock.ok) {
      return { accepted: false, rejectedReason: clock.error };
    }
    const nowMs = clock.nowMs;
    const scope = this.verifyBoundScope('nonce', input.orgId, input.deviceId, nowMs);
    if (!scope.ok) {
      return { accepted: false, rejectedReason: scope.error };
    }

    const expectedPrefix = `${input.orgId}:${input.deviceId}:`;
    if (!input.nonceKey.startsWith(expectedPrefix)) {
      return {
        accepted: false,
        rejectedReason: 'do_nonce_scope_mismatch: nonce key outside bound device scope',
      };
    }

    // Use strict `<` cleanup so a nonce at its exact expiration boundary is not purged prematurely.
    this.ctx.storage.sql.exec(
      'DELETE FROM used_nonces WHERE expires_at < ?',
      nowMs,
    );

    const existing = this.ctx.storage.sql
      .exec<{ nonce_key: string }>(
        'SELECT nonce_key FROM used_nonces WHERE nonce_key = ? LIMIT 1',
        input.nonceKey,
      )
      .toArray();

    if (existing.length > 0) {
      return { accepted: false };
    }

    this.ctx.storage.sql.exec(
      'INSERT INTO used_nonces (nonce_key, expires_at) VALUES (?, ?)',
      input.nonceKey,
      nowMs + input.ttlMs,
    );

    return { accepted: true };
  }

  private readRiskWindowSnapshotLocked(
    orgId: string,
    employeeId: string,
    nowMs: number,
  ): RiskWindowSnapshot {
    this.ctx.storage.sql.exec(
      'DELETE FROM risk_events WHERE expires_at < ?',
      nowMs,
    );

    const shortCutoff = nowMs - SHORT_WINDOW_MS;
    const longCutoff = nowMs - LONG_WINDOW_MS;

    const shortRows = this.ctx.storage.sql
      .exec<{ outcome: string }>(
        `SELECT outcome FROM risk_events
         WHERE org_id = ? AND employee_id = ? AND occurred_at >= ?`,
        orgId,
        employeeId,
        shortCutoff,
      )
      .toArray();

    let recentFailuresCount = 0;
    for (const r of shortRows) {
      if (r.outcome === 'deny') recentFailuresCount += 1;
    }

    const longStats = this.ctx.storage.sql
      .exec<{ distinct_zones: number; distinct_devices: number }>(
        `SELECT
           COUNT(DISTINCT zone_id) AS distinct_zones,
           COUNT(DISTINCT device_id) AS distinct_devices
         FROM risk_events
         WHERE org_id = ? AND employee_id = ? AND occurred_at >= ?`,
        orgId,
        employeeId,
        longCutoff,
      )
      .toArray();

    return {
      recentFailuresCount,
      recentRequestCount: shortRows.length,
      distinctZonesCount: longStats[0]?.distinct_zones ?? 0,
      distinctDevicesCount: longStats[0]?.distinct_devices ?? 0,
    };
  }

  /**
   * Queries current bounded rolling-window risk metrics without mutating counters.
   */
  async getRiskWindowSnapshot(
    orgId: string,
    employeeId: string,
    suppliedNowMs?: number,
  ): Promise<RiskWindowSnapshot & { rejected?: boolean; error?: string }> {
    this.ensureSchema();
    const clock = this.resolveTrustedNowMs(suppliedNowMs);
    if (!clock.ok) {
      return {
        recentFailuresCount: 0,
        recentRequestCount: 0,
        distinctZonesCount: 0,
        distinctDevicesCount: 0,
        rejected: true,
        error: clock.error,
      };
    }
    const nowMs = clock.nowMs;
    const scope = this.verifyBoundScope('risk', orgId, employeeId, nowMs);
    if (!scope.ok) {
      return {
        recentFailuresCount: 0,
        recentRequestCount: 0,
        distinctZonesCount: 0,
        distinctDevicesCount: 0,
        rejected: true,
        error: scope.error,
      };
    }
    return this.readRiskWindowSnapshotLocked(orgId, employeeId, nowMs);
  }

  /**
   * Atomically reads the current rolling risk snapshot AND reserves/records this attempt
   * in one synchronous Durable Object turn so concurrent bursts cannot race past velocity checks.
   */
  async reserveRiskAttempt(input: {
    eventId: string;
    orgId: string;
    employeeId: string;
    deviceId: string;
    zoneId: string | null;
    nowMs?: number;
  }): Promise<{
    snapshot?: RiskWindowSnapshot;
    deduplicated: boolean;
    rejected?: boolean;
    error?: string;
  }> {
    this.ensureSchema();
    const clock = this.resolveTrustedNowMs(input.nowMs);
    if (!clock.ok) {
      return { deduplicated: false, rejected: true, error: clock.error };
    }
    const nowMs = clock.nowMs;
    const scope = this.verifyBoundScope('risk', input.orgId, input.employeeId, nowMs);
    if (!scope.ok) {
      return { deduplicated: false, rejected: true, error: scope.error };
    }

    const snapshot = this.readRiskWindowSnapshotLocked(
      input.orgId,
      input.employeeId,
      nowMs,
    );

    const existing = this.ctx.storage.sql
      .exec<{ event_id: string }>(
        'SELECT event_id FROM risk_events WHERE event_id = ? LIMIT 1',
        input.eventId,
      )
      .toArray();

    if (existing.length > 0) {
      return { snapshot, deduplicated: true };
    }

    this.ctx.storage.sql.exec(
      `INSERT INTO risk_events (
         event_id, org_id, employee_id, device_id, zone_id, outcome, occurred_at, expires_at
       ) VALUES (?, ?, ?, ?, ?, 'allow', ?, ?)`,
      input.eventId,
      input.orgId,
      input.employeeId,
      input.deviceId,
      input.zoneId,
      nowMs,
      nowMs + LONG_WINDOW_MS,
    );

    return { snapshot, deduplicated: false };
  }

  /**
   * Updates a previously reserved risk attempt with its final ALLOW/DENY outcome.
   */
  async finalizeRiskEvent(input: {
    eventId: string;
    orgId: string;
    employeeId: string;
    deviceId: string;
    zoneId: string | null;
    outcome: 'allow' | 'deny';
    nowMs?: number;
  }): Promise<{ rejected?: boolean; error?: string }> {
    this.ensureSchema();
    const clock = this.resolveTrustedNowMs(input.nowMs);
    if (!clock.ok) {
      return { rejected: true, error: clock.error };
    }
    const nowMs = clock.nowMs;
    const scope = this.verifyBoundScope('risk', input.orgId, input.employeeId, nowMs);
    if (!scope.ok) {
      return { rejected: true, error: scope.error };
    }

    const updated = this.ctx.storage.sql.exec(
      'UPDATE risk_events SET outcome = ? WHERE event_id = ? AND org_id = ? AND employee_id = ?',
      input.outcome,
      input.eventId,
      input.orgId,
      input.employeeId,
    );
    if (updated.rowsWritten === 0) {
      this.ctx.storage.sql.exec(
        `INSERT OR IGNORE INTO risk_events (
           event_id, org_id, employee_id, device_id, zone_id, outcome, occurred_at, expires_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
        input.eventId,
        input.orgId,
        input.employeeId,
        input.deviceId,
        input.zoneId,
        input.outcome,
        nowMs,
        nowMs + LONG_WINDOW_MS,
      );
    }
    return {};
  }

  /**
   * Records an access evaluation outcome idempotently (keyed by unique eventId)
   * so duplicate events never inflate risk scores.
   */
  async recordRiskEvent(
    input: RiskEventInput,
  ): Promise<{ deduplicated: boolean; rejected?: boolean; error?: string }> {
    this.ensureSchema();
    const clock = this.resolveTrustedNowMs(input.nowMs);
    if (!clock.ok) {
      return { deduplicated: false, rejected: true, error: clock.error };
    }
    const nowMs = clock.nowMs;
    const scope = this.verifyBoundScope('risk', input.orgId, input.employeeId, nowMs);
    if (!scope.ok) {
      return { deduplicated: false, rejected: true, error: scope.error };
    }

    this.ctx.storage.sql.exec(
      'DELETE FROM risk_events WHERE expires_at < ?',
      nowMs,
    );

    const existing = this.ctx.storage.sql
      .exec<{ event_id: string }>(
        'SELECT event_id FROM risk_events WHERE event_id = ? LIMIT 1',
        input.eventId,
      )
      .toArray();

    if (existing.length > 0) {
      return { deduplicated: true };
    }

    this.ctx.storage.sql.exec(
      `INSERT INTO risk_events (
         event_id, org_id, employee_id, device_id, zone_id, outcome, occurred_at, expires_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      input.eventId,
      input.orgId,
      input.employeeId,
      input.deviceId,
      input.zoneId,
      input.outcome,
      nowMs,
      nowMs + LONG_WINDOW_MS,
    );

    return { deduplicated: false };
  }

  /**
   * Sliding-window rate limiter for pre-proof authentication failures
   * (e.g., invalid/missing ECDSA signatures or unknown device IDs) to prevent
   * D1 `security_events` write flooding.
   */
  async recordPreProofDenialRateLimit(input: {
    orgId: string;
    actorId: string;
    nowMs?: number;
    windowMs?: number;
    maxAttempts?: number;
  }): Promise<PreProofRateLimitResult> {
    this.ensureSchema();
    const windowMs = Math.max(1_000, Math.floor(input.windowMs ?? 60_000));
    const maxAttempts = Math.max(1, Math.floor(input.maxAttempts ?? 10));
    const clock = this.resolveTrustedNowMs(input.nowMs);
    if (!clock.ok) {
      return {
        allowed: false,
        count: maxAttempts,
        retryAfterSec: Math.ceil(windowMs / 1000),
        error: clock.error,
      };
    }
    const nowMs = clock.nowMs;

    const scopeCheck = this.verifyBoundScope('ratelimit', input.orgId, input.actorId, nowMs);
    if (!scopeCheck.ok) {
      return {
        allowed: false,
        count: maxAttempts,
        retryAfterSec: Math.ceil(windowMs / 1000),
        error: scopeCheck.error,
      };
    }

    const cutoff = nowMs - windowMs;
    this.ctx.storage.sql.exec('DELETE FROM preproof_denials WHERE occurred_at < ?', cutoff);

    const rows = this.ctx.storage.sql
      .exec<{ cnt: number; oldest: number | null }>(
        'SELECT COUNT(*) AS cnt, MIN(occurred_at) AS oldest FROM preproof_denials',
      )
      .toArray();
    const currentCount = Number(rows[0]?.cnt ?? 0);
    const oldest = rows[0]?.oldest !== null && rows[0]?.oldest !== undefined
      ? Number(rows[0].oldest)
      : nowMs;

    if (currentCount >= maxAttempts) {
      const retryAfterMs = Math.max(1_000, oldest + windowMs - nowMs);
      return {
        allowed: false,
        count: currentCount,
        retryAfterSec: Math.ceil(retryAfterMs / 1000),
      };
    }

    this.ctx.storage.sql.exec(
      'INSERT INTO preproof_denials (occurred_at) VALUES (?)',
      nowMs,
    );

    return {
      allowed: true,
      count: currentCount + 1,
      retryAfterSec: 0,
    };
  }

  override async fetch(): Promise<Response> {
    return Response.json(await this.ping());
  }
}
