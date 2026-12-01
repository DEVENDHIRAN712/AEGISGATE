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

const SHORT_WINDOW_MS = 5 * 60 * 1000; // 5 min for failures & request frequency
const LONG_WINDOW_MS = 15 * 60 * 1000; // 15 min for multi-zone / multi-device activity

/**
 * Per-device/actor sliding-window velocity and replay-nonce tracker.
 * Maintains separate SQLite tables for:
 *  1) `used_nonces`: cryptographic replay protection
 *  2) `risk_events`: bounded rolling-window risk counters with duplicate event protection
 */
export class RiskWindowDO extends DurableObject<Env> {
  private initialized = false;

  private ensureSchema(): void {
    if (this.initialized) return;
    this.ctx.storage.sql.exec(`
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
    `);
    this.initialized = true;
  }

  async ping(): Promise<{ ok: boolean; kind: string }> {
    return { ok: true, kind: 'RiskWindowDO' };
  }

  /**
   * Atomically records a request nonce if not yet seen within its TTL window.
   * Returns { accepted: false } on replay.
   */
  async consumeNonce(
    nonceKey: string,
    ttlMs: number,
    nowMs = Date.now(),
  ): Promise<{ accepted: boolean }> {
    this.ensureSchema();
    // Use strict `<` cleanup so a nonce at its exact expiration boundary is not purged prematurely.
    this.ctx.storage.sql.exec(
      'DELETE FROM used_nonces WHERE expires_at < ?',
      nowMs,
    );

    const existing = this.ctx.storage.sql
      .exec<{ nonce_key: string }>(
        'SELECT nonce_key FROM used_nonces WHERE nonce_key = ? LIMIT 1',
        nonceKey,
      )
      .toArray();

    if (existing.length > 0) {
      return { accepted: false };
    }

    this.ctx.storage.sql.exec(
      'INSERT INTO used_nonces (nonce_key, expires_at) VALUES (?, ?)',
      nonceKey,
      nowMs + ttlMs,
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
    nowMs = Date.now(),
  ): Promise<RiskWindowSnapshot> {
    this.ensureSchema();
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
  }): Promise<{ snapshot: RiskWindowSnapshot; deduplicated: boolean }> {
    this.ensureSchema();
    const nowMs = input.nowMs ?? Date.now();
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
  }): Promise<void> {
    this.ensureSchema();
    const nowMs = input.nowMs ?? Date.now();
    const updated = this.ctx.storage.sql.exec(
      'UPDATE risk_events SET outcome = ? WHERE event_id = ?',
      input.outcome,
      input.eventId,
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
  }

  /**
   * Records an access evaluation outcome idempotently (keyed by unique eventId)
   * so duplicate events never inflate risk scores.
   */
  async recordRiskEvent(
    input: RiskEventInput,
  ): Promise<{ deduplicated: boolean }> {
    this.ensureSchema();
    const nowMs = input.nowMs ?? Date.now();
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

  override async fetch(): Promise<Response> {
    return Response.json(await this.ping());
  }
}
