import { DurableObject } from 'cloudflare:workers';
import type {
  LockAdminActionType,
  LockLiveStatus,
  LockTransitionOutcome,
  LockTwinState,
  SmartLockRegistryStatus,
} from '../../shared/types/locks';
import type { Env } from '../env';

interface LockStateRow extends Record<string, SqlStorageValue> {
  door_id: string;
  name: string;
  registry_status: SmartLockRegistryStatus;
  lock_state: LockTwinState;
  relock_ttl_sec: number;
  offline_mode: number;
  unlocked_by: string | null;
  unlocked_decision_id: string | null;
  unlocked_at: number | null;
  relock_at: number | null;
  lockdown_reason: string | null;
  version: number;
  updated_at: number;
}

interface CommandLogRow extends Record<string, SqlStorageValue> {
  request_id: string;
  door_id: string;
  command_type: string;
  transition: LockTransitionOutcome;
  resulting_state: LockTwinState;
  reason_code: string;
  decision_id: string | null;
  request_fingerprint: string | null;
  command_ok: number;
  relock_at: number | null;
  created_at: number;
}

interface WsTelemetryAttachment {
  orgId: string;
  zoneId: string;
  adminId: string;
  ticketId: string;
  expiresAtSec: number;
  d1RevocationGen: number;
  doGeneration: number;
}

export interface LockMutationResult {
  ok: boolean;
  conflict?: boolean;
  staleAttempt?: boolean;
  idempotentReplay?: boolean;
  lockTransition: LockTransitionOutcome;
  resultingState: LockTwinState;
  reasonCode: string;
  relockAt: number | null;
  door?: LockLiveStatus;
}

export interface LockCommandLookupResult {
  found: boolean;
  conflict?: boolean;
  ok?: boolean;
  lockTransition?: LockTransitionOutcome;
  resultingState?: LockTwinState;
  reasonCode?: string;
  decisionId?: string | null;
  relockAt?: number | null;
  door?: LockLiveStatus;
  error?: string;
}

function mapDoorStatus(
  orgId: string,
  zoneId: string,
  row: LockStateRow,
  effectiveNowMs?: number,
): LockLiveStatus {
  const expiredRelock =
    effectiveNowMs !== undefined &&
    row.lock_state === 'UNLOCKED' &&
    row.relock_at !== null &&
    row.relock_at <= effectiveNowMs;

  return {
    doorId: row.door_id,
    orgId,
    zoneId,
    name: row.name,
    registryStatus: row.registry_status,
    lockState: expiredRelock ? 'LOCKED' : row.lock_state,
    relockTtlSec: row.relock_ttl_sec,
    unlockedBy: expiredRelock ? null : row.unlocked_by,
    unlockedDecisionId: expiredRelock ? null : row.unlocked_decision_id,
    unlockedAt: expiredRelock ? null : row.unlocked_at,
    relockAt: expiredRelock ? null : row.relock_at,
    lockdownReason: row.lockdown_reason,
    version: row.version,
    updatedAt: row.updated_at,
  };
}

/**
 * Single-writer digital twin for smart locks within an organization zone
 * (`lock:<orgId>:<zoneId>`).
 *
 * Responsibilities:
 * - Immutable `(orgId, zoneId)` tenant isolation verified on every operation.
 * - Serialized transitions across `LOCKED`, `UNLOCKED`, `LOCKDOWN`, and `OFFLINE`.
 * - Request-level idempotency (`lock_command_log`) & duplicate-unlock prevention.
 * - Automatic relocking scheduled via Durable Object Alarms (`alarm()`).
 * - Strictly read-only WebSocket Hibernation telemetry push & lockdown disconnect.
 */
export class LockCoordinatorDO extends DurableObject<Env> {
  private static readonly MIN_RELOCK_TTL_SEC = 1;
  private static readonly MAX_RELOCK_TTL_SEC = 300;
  static readonly TELEMETRY_LEASE_TTL_MS = 4_000;
  static readonly MAX_BROADCAST_D1_AUTH_AGE_MS = 2_000;
  private initialized = false;
  private testClockOverrideMs: number | null = null;

  private isProductionEnvironment(): boolean {
    return (this.env.ENVIRONMENT ?? '').trim().toLowerCase() === 'production';
  }

  private isValidRelockTtlSec(value: unknown): value is number {
    return (
      typeof value === 'number' &&
      Number.isFinite(value) &&
      Number.isInteger(value) &&
      value >= LockCoordinatorDO.MIN_RELOCK_TTL_SEC &&
      value <= LockCoordinatorDO.MAX_RELOCK_TTL_SEC
    );
  }

  private isValidTimestampMs(value: unknown): value is number {
    return typeof value === 'number' && Number.isFinite(value) && value > 0;
  }

  private getAuthoritativeNowMs(): number {
    if (!this.isProductionEnvironment() && this.testClockOverrideMs !== null) {
      return this.testClockOverrideMs;
    }
    return Date.now();
  }

  /**
   * Resolves the clock timestamp for DO operations:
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
        org_id TEXT NOT NULL,
        zone_id TEXT NOT NULL,
        bound_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS locks_state (
        door_id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        registry_status TEXT NOT NULL CHECK (registry_status IN ('active', 'inactive')),
        lock_state TEXT NOT NULL CHECK (lock_state IN ('LOCKED', 'UNLOCKED', 'LOCKDOWN', 'OFFLINE')),
        relock_ttl_sec INTEGER NOT NULL DEFAULT 10,
        offline_mode INTEGER NOT NULL DEFAULT 0 CHECK (offline_mode IN (0, 1)),
        unlocked_by TEXT,
        unlocked_decision_id TEXT,
        unlocked_at INTEGER,
        relock_at INTEGER,
        lockdown_reason TEXT,
        version INTEGER NOT NULL DEFAULT 1,
        updated_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS lock_command_log (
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

      CREATE TABLE IF NOT EXISTS lock_request_fences (
        request_id TEXT PRIMARY KEY,
        door_id TEXT NOT NULL,
        min_generation INTEGER NOT NULL,
        fence_state TEXT NOT NULL DEFAULT 'ACTIVE',
        updated_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS lock_events_ring (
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

      CREATE TABLE IF NOT EXISTS lock_admin_intent_log (
        intent_id TEXT PRIMARY KEY,
        org_id TEXT NOT NULL,
        zone_id TEXT NOT NULL,
        door_id TEXT,
        actor_admin_id TEXT NOT NULL,
        action_type TEXT NOT NULL,
        op_fingerprint TEXT,
        status TEXT NOT NULL CHECK (status IN ('COMMITTED', 'REJECTED', 'CANCELLED')),
        affected_doors_count INTEGER NOT NULL DEFAULT 0,
        error_code TEXT,
        recorded_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS telemetry_control (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        telemetry_generation INTEGER NOT NULL DEFAULT 1,
        d1_revocation_gen INTEGER NOT NULL DEFAULT 1,
        pending_revocation INTEGER NOT NULL DEFAULT 0,
        lease_until_ms INTEGER NOT NULL DEFAULT 0,
        last_revoked_at_ms INTEGER,
        last_revoked_reason TEXT
      );
      INSERT OR IGNORE INTO telemetry_control (id, telemetry_generation, d1_revocation_gen, pending_revocation, lease_until_ms) VALUES (1, 1, 1, 0, 0);
    `);
    this.ctx.storage.transactionSync(() => {
      const cmdCols = new Set(
        this.ctx.storage.sql
          .exec<{ name: string }>('PRAGMA table_info(lock_command_log)')
          .toArray()
          .map((c) => c.name),
      );
      if (!cmdCols.has('request_fingerprint')) {
        this.ctx.storage.sql.exec(
          'ALTER TABLE lock_command_log ADD COLUMN request_fingerprint TEXT',
        );
      }
      if (!cmdCols.has('command_ok')) {
        this.ctx.storage.sql.exec(
          'ALTER TABLE lock_command_log ADD COLUMN command_ok INTEGER NOT NULL DEFAULT 0',
        );
      }
      if (!cmdCols.has('relock_at')) {
        this.ctx.storage.sql.exec(
          'ALTER TABLE lock_command_log ADD COLUMN relock_at INTEGER',
        );
      }
      // Atomic self-healing backfill: preserves legacy unlocks even after an interrupted migration
      // while leaving all rejected commands (NONE_*) at command_ok = 0.
      this.ctx.storage.sql.exec(
        "UPDATE lock_command_log SET command_ok = 1 WHERE transition = 'LOCKED_TO_UNLOCKED' AND command_ok = 0",
      );

      const fenceCols = new Set(
        this.ctx.storage.sql
          .exec<{ name: string }>('PRAGMA table_info(lock_request_fences)')
          .toArray()
          .map((c) => c.name),
      );
      if (!fenceCols.has('fence_state')) {
        this.ctx.storage.sql.exec(
          "ALTER TABLE lock_request_fences ADD COLUMN fence_state TEXT NOT NULL DEFAULT 'ACTIVE'",
        );
      }

      const adminIntentCols = new Set(
        this.ctx.storage.sql
          .exec<{ name: string }>('PRAGMA table_info(lock_admin_intent_log)')
          .toArray()
          .map((c) => c.name),
      );
      if (!adminIntentCols.has('op_fingerprint')) {
        this.ctx.storage.sql.exec(
          'ALTER TABLE lock_admin_intent_log ADD COLUMN op_fingerprint TEXT',
        );
      }

      const telemetryCols = new Set(
        this.ctx.storage.sql
          .exec<{ name: string }>('PRAGMA table_info(telemetry_control)')
          .toArray()
          .map((c) => c.name),
      );
      if (!telemetryCols.has('d1_revocation_gen')) {
        this.ctx.storage.sql.exec(
          'ALTER TABLE telemetry_control ADD COLUMN d1_revocation_gen INTEGER NOT NULL DEFAULT 1',
        );
      }
      if (!telemetryCols.has('pending_revocation')) {
        this.ctx.storage.sql.exec(
          'ALTER TABLE telemetry_control ADD COLUMN pending_revocation INTEGER NOT NULL DEFAULT 0',
        );
      }
      if (!telemetryCols.has('lease_until_ms')) {
        this.ctx.storage.sql.exec(
          'ALTER TABLE telemetry_control ADD COLUMN lease_until_ms INTEGER NOT NULL DEFAULT 0',
        );
      }
    });
    this.initialized = true;
  }

  private verifyBoundScope(
    orgId: string,
    zoneId: string,
    nowMs: number,
  ): { ok: true; orgId: string; zoneId: string } | { ok: false; error: string } {
    if (
      typeof orgId !== 'string' ||
      typeof zoneId !== 'string' ||
      orgId.trim() !== orgId ||
      zoneId.trim() !== zoneId ||
      orgId.length === 0 ||
      zoneId.length === 0 ||
      orgId.length > 128 ||
      zoneId.length > 128 ||
      /[\x00-\x1f\x7f]/.test(orgId) ||
      /[\x00-\x1f\x7f]/.test(zoneId)
    ) {
      return { ok: false, error: 'do_identity_missing' };
    }
    if (!this.isValidTimestampMs(nowMs)) {
      return { ok: false, error: 'invalid_clock_timestamp' };
    }
    const cleanOrg = orgId;
    const cleanZone = zoneId;

    const existing = this.ctx.storage.sql
      .exec<{ org_id: string; zone_id: string }>(
        'SELECT org_id, zone_id FROM do_identity_binding WHERE id = 1 LIMIT 1',
      )
      .toArray();

    if (existing.length === 0) {
      this.ctx.storage.sql.exec(
        'INSERT INTO do_identity_binding (id, org_id, zone_id, bound_at) VALUES (1, ?, ?, ?)',
        cleanOrg,
        cleanZone,
        nowMs,
      );
      return { ok: true, orgId: cleanOrg, zoneId: cleanZone };
    }

    const bound = existing[0];
    if (bound.org_id !== cleanOrg) {
      return { ok: false, error: 'do_tenant_mismatch' };
    }
    if (bound.zone_id !== cleanZone) {
      return { ok: false, error: 'do_zone_mismatch' };
    }
    return { ok: true, orgId: cleanOrg, zoneId: cleanZone };
  }

  private getBoundIdentity(): { orgId: string; zoneId: string } | null {
    const existing = this.ctx.storage.sql
      .exec<{ org_id: string; zone_id: string }>(
        'SELECT org_id, zone_id FROM do_identity_binding WHERE id = 1 LIMIT 1',
      )
      .toArray();
    if (existing.length === 0) return null;
    return { orgId: existing[0].org_id, zoneId: existing[0].zone_id };
  }

  private appendRingEvent(params: {
    doorId: string | null;
    eventType: string;
    prevState: LockTwinState | null;
    nextState: string;
    actorId: string | null;
    decisionId: string | null;
    reasonCode: string;
    occurredAt: number;
  }): void {
    this.ctx.storage.sql.exec(
      `INSERT INTO lock_events_ring (
         door_id, event_type, prev_state, next_state, actor_id, decision_id, reason_code, occurred_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      params.doorId,
      params.eventType,
      params.prevState,
      params.nextState,
      params.actorId,
      params.decisionId,
      params.reasonCode,
      params.occurredAt,
    );
    // Keep ring bounded to latest 200 events
    this.ctx.storage.sql.exec(
      `DELETE FROM lock_events_ring
       WHERE id NOT IN (SELECT id FROM lock_events_ring ORDER BY id DESC LIMIT 200)`,
    );
  }

  private getNextRelockDeadlineMs(): number | null {
    const nextRows = this.ctx.storage.sql
      .exec<{ next_relock: number | null }>(
        `SELECT MIN(relock_at) AS next_relock
         FROM locks_state
         WHERE lock_state = 'UNLOCKED' AND relock_at IS NOT NULL`,
      )
      .toArray();
    return nextRows[0]?.next_relock ?? null;
  }

  /**
   * Arms the DO alarm at `targetMs` (or preserves an earlier existing alarm)
   * without ever deleting a valid existing alarm. Throws if alarm storage fails.
   */
  private async ensureAlarmArmedForDeadline(targetMs: number): Promise<void> {
    const currentAlarm = await this.ctx.storage.getAlarm();
    if (currentAlarm === null || targetMs < currentAlarm) {
      await this.ctx.storage.setAlarm(targetMs);
    }
  }

  private async rescheduleNextRelockAlarm(nowMs = Date.now()): Promise<void> {
    const nextRelock = this.getNextRelockDeadlineMs();
    if (nextRelock === null) {
      await this.ctx.storage.deleteAlarm();
      return;
    }
    // Clamp to at least nowMs + 1 to prevent infinite immediate-retry loops if called at boundary
    const safeTarget = Math.max(nextRelock, nowMs + 1);
    const currentAlarm = await this.ctx.storage.getAlarm();
    if (currentAlarm === null || currentAlarm !== safeTarget) {
      // Overwrite atomically without deleting first; never postpone an earlier valid deadline
      const chosenTarget =
        currentAlarm !== null && currentAlarm > nowMs && currentAlarm < safeTarget
          ? currentAlarm
          : safeTarget;
      await this.ctx.storage.setAlarm(chosenTarget);
    }
  }

  private async recoverExpiredAndMissingAlarms(nowMs: number): Promise<{
    relocked: LockLiveStatus[];
    broadcasts: Array<Record<string, unknown>>;
  }> {
    let relocked: LockLiveStatus[] = [];
    let broadcasts: Array<Record<string, unknown>> = [];
    this.ctx.storage.transactionSync(() => {
      const res = this.processExpiredRelocks(nowMs);
      relocked = res.relocked;
      broadcasts = res.broadcasts;
    });
    const nextRelock = this.getNextRelockDeadlineMs();
    if (nextRelock !== null) {
      await this.ensureAlarmArmedForDeadline(Math.max(nextRelock, nowMs + 1));
    } else if (relocked.length > 0 || (await this.ctx.storage.getAlarm()) !== null) {
      await this.ctx.storage.deleteAlarm();
    }
    return { relocked, broadcasts };
  }

  private processExpiredRelocks(nowMs: number): {
    relocked: LockLiveStatus[];
    broadcasts: Array<Record<string, unknown>>;
  } {
    const bound = this.getBoundIdentity();
    if (!bound) return { relocked: [], broadcasts: [] };

    const dueRows = this.ctx.storage.sql
      .exec<LockStateRow>(
        `SELECT * FROM locks_state
         WHERE lock_state = 'UNLOCKED' AND relock_at IS NOT NULL AND relock_at <= ?`,
        nowMs,
      )
      .toArray();

    const relocked: LockLiveStatus[] = [];
    const broadcasts: Array<Record<string, unknown>> = [];
    for (const row of dueRows) {
      const nextVer = row.version + 1;
      this.ctx.storage.sql.exec(
        `UPDATE locks_state
         SET lock_state = 'LOCKED',
             unlocked_by = NULL,
             unlocked_decision_id = NULL,
             unlocked_at = NULL,
             relock_at = NULL,
             version = ?,
             updated_at = ?
         WHERE door_id = ? AND lock_state = 'UNLOCKED'`,
        nextVer,
        nowMs,
        row.door_id,
      );
      this.appendRingEvent({
        doorId: row.door_id,
        eventType: 'AUTO_RELOCK',
        prevState: 'UNLOCKED',
        nextState: 'LOCKED',
        actorId: row.unlocked_by,
        decisionId: row.unlocked_decision_id,
        reasonCode: 'auto_relock_alarm',
        occurredAt: nowMs,
      });

      const updated = this.ctx.storage.sql
        .exec<LockStateRow>(
          'SELECT * FROM locks_state WHERE door_id = ? LIMIT 1',
          row.door_id,
        )
        .toArray()[0];
      if (updated) {
        const mapped = mapDoorStatus(bound.orgId, bound.zoneId, updated);
        relocked.push(mapped);
        broadcasts.push({
          type: 'lock_state_changed',
          event: 'AUTO_RELOCK',
          door: mapped,
          timestamp: nowMs,
        });
      }
    }
    return { relocked, broadcasts };
  }

  private async fetchD1ZoneTelemetryAuth(
    orgId: string,
    zoneId: string,
    leaseOpts?: {
      renewLease?: boolean;
      expectedD1Gen?: number;
      leaseTargetMs?: number;
    },
  ): Promise<{
    ok: boolean;
    zoneStatus?: string;
    telemetryRevocationGen: number;
    telemetryRevocationPending: boolean;
    telemetryLeaseUntilMs: number;
  }> {
    try {
      type ZoneAuthRow = {
        status: string;
        telemetry_revocation_gen: number;
        telemetry_revocation_pending: number | null;
        telemetry_lease_until_ms: number | null;
      };
      let row: ZoneAuthRow | null = null;
      if (leaseOpts?.renewLease && leaseOpts.leaseTargetMs !== undefined) {
        const results = await this.env.DB.batch([
          this.env.DB.prepare(
            `UPDATE zones
             SET telemetry_lease_until_ms = CASE
                   WHEN telemetry_lease_until_ms < ? THEN ?
                   ELSE telemetry_lease_until_ms
                 END
             WHERE id = ?
               AND org_id = ?
               AND status = 'normal'
               AND telemetry_revocation_pending = 0
               AND (? IS NULL OR telemetry_revocation_gen = ?)`,
          ).bind(
            leaseOpts.leaseTargetMs,
            leaseOpts.leaseTargetMs,
            zoneId,
            orgId,
            leaseOpts.expectedD1Gen ?? null,
            leaseOpts.expectedD1Gen ?? null,
          ),
          this.env.DB.prepare(
            `SELECT status, telemetry_revocation_gen, telemetry_revocation_pending, telemetry_lease_until_ms
             FROM zones WHERE id = ? AND org_id = ? LIMIT 1`,
          ).bind(zoneId, orgId),
        ]);
        const selectRes = results[1] as D1Result<ZoneAuthRow> | undefined;
        row = selectRes?.results?.[0] ?? null;
      } else {
        row = await this.env.DB.prepare(
          `SELECT status, telemetry_revocation_gen, telemetry_revocation_pending, telemetry_lease_until_ms
           FROM zones WHERE id = ? AND org_id = ? LIMIT 1`,
        )
          .bind(zoneId, orgId)
          .first<ZoneAuthRow>();
      }
      if (!row) {
        return {
          ok: false,
          telemetryRevocationGen: 0,
          telemetryRevocationPending: false,
          telemetryLeaseUntilMs: 0,
        };
      }
      return {
        ok: true,
        zoneStatus: row.status,
        telemetryRevocationGen: Number(row.telemetry_revocation_gen ?? 1),
        telemetryRevocationPending: Number(row.telemetry_revocation_pending ?? 0) === 1,
        telemetryLeaseUntilMs: Number(row.telemetry_lease_until_ms ?? 0),
      };
    } catch {
      return {
        ok: false,
        telemetryRevocationGen: 0,
        telemetryRevocationPending: false,
        telemetryLeaseUntilMs: 0,
      };
    }
  }

  private updateDoTelemetryLease(leaseUntilMs: number): void {
    this.ctx.storage.sql.exec(
      'UPDATE telemetry_control SET lease_until_ms = ? WHERE id = 1',
      leaseUntilMs,
    );
  }

  private applyD1ReconciliationInTx(
    d1Gen: number,
    nowMs: number,
    clearPendingIfBarrierMatches = true,
  ): { reconciled: boolean; ctrl: ReturnType<LockCoordinatorDO['getTelemetryControlRow']> } {
    const ctrl = this.getTelemetryControlRow();
    let reconciled = false;
    if (d1Gen > ctrl.d1_revocation_gen) {
      this.ctx.storage.transactionSync(() => {
        if (ctrl.pending_revocation === 1) {
          this.ctx.storage.sql.exec(
            `UPDATE telemetry_control
             SET d1_revocation_gen = ?,
                 pending_revocation = CASE WHEN ? THEN 0 ELSE pending_revocation END,
                 lease_until_ms = 0
             WHERE id = 1`,
            d1Gen,
            clearPendingIfBarrierMatches ? 1 : 0,
          );
        } else {
          this.bumpTelemetryGeneration('d1_revocation_reconciled', nowMs, d1Gen);
          this.appendRingEvent({
            doorId: null,
            eventType: 'TELEMETRY_REVOKED',
            prevState: null,
            nextState: 'LOCKED',
            actorId: null,
            decisionId: null,
            reasonCode: 'd1_revocation_reconciled',
            occurredAt: nowMs,
          });
        }
      });
      reconciled = true;
    }
    return { reconciled, ctrl: this.getTelemetryControlRow() };
  }

  private async reconcileAuthoritativeRevocation(
    orgId: string,
    zoneId: string,
    nowMs: number,
    options: { renewLease?: boolean } = {},
  ): Promise<{
    ok: boolean;
    error?: string;
    zoneStatus?: string;
    d1RevocationGen: number;
    doGeneration: number;
    leaseUntilMs: number;
    reconciled?: boolean;
  }> {
    const renewLease = options.renewLease === true;
    let d1Res = await this.fetchD1ZoneTelemetryAuth(
      orgId,
      zoneId,
      renewLease
        ? {
            renewLease: true,
            leaseTargetMs: nowMs + LockCoordinatorDO.TELEMETRY_LEASE_TTL_MS,
          }
        : undefined,
    );
    const curCtrl = this.getTelemetryControlRow();
    if (!d1Res.ok) {
      this.updateDoTelemetryLease(0);
      return {
        ok: false,
        error: 'authorization_unavailable',
        d1RevocationGen: curCtrl.d1_revocation_gen,
        doGeneration: curCtrl.telemetry_generation,
        leaseUntilMs: 0,
      };
    }

    const { reconciled, ctrl } = this.applyD1ReconciliationInTx(
      d1Res.telemetryRevocationGen,
      nowMs,
      true,
    );

    if (ctrl.pending_revocation === 1) {
      // DO barrier was established, but matching D1 revocation has not committed yet -> fail closed!
      this.updateDoTelemetryLease(0);
      return {
        ok: false,
        error: 'telemetry_revocation_pending',
        d1RevocationGen: ctrl.d1_revocation_gen,
        doGeneration: ctrl.telemetry_generation,
        leaseUntilMs: 0,
        reconciled,
      };
    }

    if (d1Res.telemetryRevocationPending) {
      try {
        await this.env.DB.prepare(
          `UPDATE zones SET telemetry_revocation_pending = 0, telemetry_lease_until_ms = 0
           WHERE id = ? AND org_id = ? AND telemetry_revocation_gen <= ?`,
        )
          .bind(zoneId, orgId, ctrl.d1_revocation_gen)
          .run();
        if (renewLease && d1Res.zoneStatus === 'normal') {
          d1Res = await this.fetchD1ZoneTelemetryAuth(orgId, zoneId, {
            renewLease: true,
            expectedD1Gen: ctrl.d1_revocation_gen,
            leaseTargetMs: nowMs + LockCoordinatorDO.TELEMETRY_LEASE_TTL_MS,
          });
        } else {
          d1Res = { ...d1Res, telemetryRevocationPending: false, telemetryLeaseUntilMs: 0 };
        }
      } catch {
        // Best-effort clear; DO state is already authoritative
      }
    }

    if (!d1Res.ok) {
      this.updateDoTelemetryLease(0);
      return {
        ok: false,
        error: 'authorization_unavailable',
        d1RevocationGen: ctrl.d1_revocation_gen,
        doGeneration: ctrl.telemetry_generation,
        leaseUntilMs: 0,
        reconciled,
      };
    }

    const effectiveLeaseUntilMs =
      d1Res.zoneStatus === 'normal' && !d1Res.telemetryRevocationPending
        ? d1Res.telemetryLeaseUntilMs
        : 0;
    this.updateDoTelemetryLease(effectiveLeaseUntilMs);

    return {
      ok: true,
      zoneStatus: d1Res.zoneStatus,
      d1RevocationGen: ctrl.d1_revocation_gen,
      doGeneration: ctrl.telemetry_generation,
      leaseUntilMs: effectiveLeaseUntilMs,
      reconciled,
    };
  }

  private async broadcastTelemetry(payload: Record<string, unknown>): Promise<void> {
    // Phase 1 (inside blockConcurrencyWhile): snapshot barrier & lease state without blocking during D1 RTT
    const pre = await this.ctx.blockConcurrencyWhile(async () => {
      this.ensureSchema();
      const nowMs = this.getAuthoritativeNowMs();
      const sockets = this.ctx.getWebSockets();
      if (sockets.length === 0) return { shouldQuery: false as const };

      const bound = this.getBoundIdentity();
      if (!bound) {
        this.updateDoTelemetryLease(0);
        this.closeAllTelemetry(1011, 'authorization_unavailable');
        return { shouldQuery: false as const };
      }

      const ctrl = this.getTelemetryControlRow();
      if (ctrl.pending_revocation === 1) {
        this.updateDoTelemetryLease(0);
        this.closeAllTelemetry(4003, 'telemetry_access_revoked');
        return { shouldQuery: false as const };
      }

      // Do not close idle sockets merely because the cached DO lease expired; proceed to Phase 2
      // to obtain fresh D1 authorization & conditional lease renewal (failing closed in Phase 3 on error/revocation).
      return {
        shouldQuery: true as const,
        orgId: bound.orgId,
        zoneId: bound.zoneId,
        startDoGen: ctrl.telemetry_generation,
        startD1Gen: ctrl.d1_revocation_gen,
        authStartedAtMs: nowMs,
      };
    });

    if (!pre.shouldQuery) return;

    // Phase 2 (OUTSIDE blockConcurrencyWhile): renew/fetch authoritative D1 revocation & lease state.
    // Releasing blockConcurrencyWhile here prevents deadlock if a revocation barrier races with D1 I/O.
    const d1Res = await this.fetchD1ZoneTelemetryAuth(pre.orgId, pre.zoneId, {
      renewLease: true,
      expectedD1Gen: pre.startD1Gen,
      leaseTargetMs: pre.authStartedAtMs + LockCoordinatorDO.TELEMETRY_LEASE_TTL_MS,
    });

    // Phase 3 (re-acquire blockConcurrencyWhile): revalidate DO barrier, lease, and D1 auth age BEFORE sending any frame!
    let clearD1PendingGen: number | null = null;
    await this.ctx.blockConcurrencyWhile(async () => {
      const nowMs = this.getAuthoritativeNowMs();
      const nowSec = Math.floor(nowMs / 1000);
      const currentSockets = this.ctx.getWebSockets();
      let ctrl = this.getTelemetryControlRow();

      // Guard 1: A DO revocation barrier executed while we awaited D1 -> ABORT DELIVERY (zero stale frames)
      if (
        ctrl.telemetry_generation !== pre.startDoGen ||
        ctrl.pending_revocation === 1
      ) {
        if (d1Res.ok && d1Res.telemetryRevocationGen > ctrl.d1_revocation_gen) {
          this.applyD1ReconciliationInTx(d1Res.telemetryRevocationGen, nowMs, true);
        }
        this.updateDoTelemetryLease(0);
        this.closeAllTelemetry(4003, 'telemetry_access_revoked');
        return;
      }

      // Guard 2: D1 unavailable or lease renewal failed -> FAIL CLOSED
      if (!d1Res.ok) {
        this.updateDoTelemetryLease(0);
        this.closeAllTelemetry(1011, 'authorization_unavailable');
        return;
      }

      // Guard 3: D1 advanced revocation generation, flagged pending disconnect, or left 'normal'
      if (
        d1Res.zoneStatus !== 'normal' ||
        d1Res.telemetryRevocationPending ||
        d1Res.telemetryRevocationGen > ctrl.d1_revocation_gen
      ) {
        if (d1Res.telemetryRevocationGen > ctrl.d1_revocation_gen) {
          ctrl = this.applyD1ReconciliationInTx(
            d1Res.telemetryRevocationGen,
            nowMs,
            true,
          ).ctrl;
        }
        if (d1Res.telemetryRevocationPending) {
          clearD1PendingGen = ctrl.d1_revocation_gen;
        }
        this.updateDoTelemetryLease(0);
        this.closeAllTelemetry(
          4003,
          d1Res.zoneStatus !== 'normal'
            ? 'zone_unavailable'
            : 'telemetry_access_revoked',
        );
        return;
      }

      // Guard 3b: Enforce bounded telemetry lease and maximum age of the D1 authorization snapshot
      const authAgeMs = nowMs - pre.authStartedAtMs;
      if (
        authAgeMs < 0 ||
        authAgeMs > LockCoordinatorDO.MAX_BROADCAST_D1_AUTH_AGE_MS ||
        !Number.isFinite(d1Res.telemetryLeaseUntilMs) ||
        d1Res.telemetryLeaseUntilMs <= nowMs
      ) {
        this.updateDoTelemetryLease(0);
        this.closeAllTelemetry(4003, 'telemetry_lease_expired');
        return;
      }

      // Sync renewed D1 lease into DO SQLite before sending frames
      this.updateDoTelemetryLease(d1Res.telemetryLeaseUntilMs);

      // Guard 4: Synchronously validate every socket attachment and send without any further await
      const frame = JSON.stringify(payload);
      for (const ws of currentSockets) {
        const att = ws.deserializeAttachment() as WsTelemetryAttachment | null;
        if (!att) {
          try {
            ws.close(4003, 'invalid_telemetry_session');
          } catch {
            // Ignore close error
          }
          continue;
        }
        if (nowSec > att.expiresAtSec) {
          try {
            ws.send(
              JSON.stringify({
                type: 'telemetry_closed',
                reason: 'ticket_expired',
              }),
            );
          } catch {
            // Ignore send error
          }
          try {
            ws.close(4001, 'ticket_expired');
          } catch {
            // Ignore close error
          }
          continue;
        }
        if (
          att.d1RevocationGen < ctrl.d1_revocation_gen ||
          att.doGeneration < ctrl.telemetry_generation
        ) {
          try {
            ws.send(
              JSON.stringify({
                type: 'telemetry_closed',
                reason: 'telemetry_access_revoked',
              }),
            );
          } catch {
            // Ignore send error
          }
          try {
            ws.close(4003, 'telemetry_access_revoked');
          } catch {
            // Ignore close error
          }
          continue;
        }
        try {
          ws.send(frame);
        } catch {
          // Ignore stale client socket errors
        }
      }
    });

    if (clearD1PendingGen !== null) {
      try {
        await this.env.DB.prepare(
          `UPDATE zones SET telemetry_revocation_pending = 0, telemetry_lease_until_ms = 0
           WHERE id = ? AND org_id = ? AND telemetry_revocation_gen <= ?`,
        )
          .bind(pre.zoneId, pre.orgId, clearD1PendingGen)
          .run();
      } catch {
        // Non-fatal
      }
    }
  }

  private closeStaleTelemetrySockets(
    d1RevocationGen: number,
    doGeneration: number,
    forceCloseAll = false,
  ): number {
    let closedCount = 0;
    for (const ws of this.ctx.getWebSockets()) {
      const att = ws.deserializeAttachment() as WsTelemetryAttachment | null;
      if (
        forceCloseAll ||
        !att ||
        att.d1RevocationGen < d1RevocationGen ||
        att.doGeneration < doGeneration
      ) {
        try {
          ws.send(
            JSON.stringify({
              type: 'telemetry_closed',
              reason: 'telemetry_access_revoked',
            }),
          );
        } catch {
          // Ignore send error
        }
        try {
          ws.close(4003, 'telemetry_access_revoked');
        } catch {
          // Ignore close error
        }
        closedCount += 1;
      }
    }
    return closedCount;
  }

  private closeAllTelemetry(code: number, reason: string): void {
    const closeMsg = JSON.stringify({ type: 'telemetry_closed', reason });
    for (const ws of this.ctx.getWebSockets()) {
      try {
        ws.send(closeMsg);
      } catch {
        // Ignore send errors
      }
      try {
        ws.close(code, reason);
      } catch {
        // Ignore close errors
      }
    }
  }

  async ping(): Promise<{ ok: boolean; kind: string }> {
    return { ok: true, kind: 'LockCoordinatorDO' };
  }

  async getAdminIntentOutcome(input: {
    orgId: string;
    zoneId: string;
    intentId: string;
    nowMs?: number;
  }): Promise<{
    ok: boolean;
    error?: string;
    found: boolean;
    status?: 'COMMITTED' | 'REJECTED' | 'CANCELLED';
    actionType?: LockAdminActionType;
    doorId?: string | null;
    actorAdminId?: string;
    opFingerprint?: string | null;
    affectedDoorsCount?: number;
    errorCode?: string | null;
  }> {
    return this.ctx.blockConcurrencyWhile(async () => {
      this.ensureSchema();
      const clock = this.resolveTrustedNowMs(input.nowMs);
      if (!clock.ok) return { ok: false, error: clock.error, found: false };
      const nowMs = clock.nowMs;
      const scope = this.verifyBoundScope(input.orgId, input.zoneId, nowMs);
      if (!scope.ok) return { ok: false, error: scope.error, found: false };

      const row = this.ctx.storage.sql
        .exec<{
          intent_id: string;
          org_id: string;
          zone_id: string;
          door_id: string | null;
          actor_admin_id: string;
          action_type: LockAdminActionType;
          op_fingerprint: string | null;
          status: 'COMMITTED' | 'REJECTED' | 'CANCELLED';
          affected_doors_count: number;
          error_code: string | null;
        }>(
          'SELECT * FROM lock_admin_intent_log WHERE intent_id = ? LIMIT 1',
          input.intentId,
        )
        .toArray()[0];

      if (!row) {
        return { ok: true, found: false };
      }
      if (row.org_id !== scope.orgId || row.zone_id !== scope.zoneId) {
        return { ok: false, error: 'do_tenant_mismatch', found: false };
      }
      return {
        ok: true,
        found: true,
        status: row.status,
        actionType: row.action_type,
        doorId: row.door_id,
        actorAdminId: row.actor_admin_id,
        opFingerprint: row.op_fingerprint,
        affectedDoorsCount: row.affected_doors_count,
        errorCode: row.error_code,
      };
    });
  }

  async cancelAdminIntent(input: {
    orgId: string;
    zoneId: string;
    intentId: string;
    actorAdminId: string;
    actionType: LockAdminActionType;
    doorId?: string | null;
    nowMs?: number;
  }): Promise<{
    ok: boolean;
    error?: string;
    outcome?: 'COMMITTED' | 'REJECTED' | 'CANCELLED';
    affectedDoorsCount?: number;
    errorCode?: string | null;
  }> {
    return this.ctx.blockConcurrencyWhile(async () => {
      this.ensureSchema();
      const clock = this.resolveTrustedNowMs(input.nowMs);
      if (!clock.ok) return { ok: false, error: clock.error };
      const nowMs = clock.nowMs;
      const scope = this.verifyBoundScope(input.orgId, input.zoneId, nowMs);
      if (!scope.ok) return { ok: false, error: scope.error };

      const existing = this.ctx.storage.sql
        .exec<{
          org_id: string;
          zone_id: string;
          door_id: string | null;
          actor_admin_id: string;
          action_type: LockAdminActionType;
          status: 'COMMITTED' | 'REJECTED' | 'CANCELLED';
          affected_doors_count: number;
          error_code: string | null;
        }>(
          `SELECT org_id, zone_id, door_id, actor_admin_id, action_type, status, affected_doors_count, error_code
           FROM lock_admin_intent_log WHERE intent_id = ? LIMIT 1`,
          input.intentId,
        )
        .toArray()[0];

      if (existing) {
        if (existing.org_id !== scope.orgId || existing.zone_id !== scope.zoneId) {
          return { ok: false, error: 'do_tenant_mismatch' };
        }
        if (
          (existing.door_id ?? null) !== (input.doorId ?? null) ||
          existing.actor_admin_id !== input.actorAdminId ||
          existing.action_type !== input.actionType
        ) {
          return { ok: false, error: 'intent_id_conflict' };
        }
        return {
          ok: true,
          outcome: existing.status,
          affectedDoorsCount: existing.affected_doors_count,
          errorCode: existing.error_code,
        };
      }

      this.ctx.storage.sql.exec(
        `INSERT INTO lock_admin_intent_log (
           intent_id, org_id, zone_id, door_id, actor_admin_id, action_type,
           status, affected_doors_count, error_code, recorded_at
         ) VALUES (?, ?, ?, ?, ?, ?, 'CANCELLED', 0, 'intent_cancelled', ?)`,
        input.intentId,
        scope.orgId,
        scope.zoneId,
        input.doorId ?? null,
        input.actorAdminId,
        input.actionType,
        nowMs,
      );

      return { ok: true, outcome: 'CANCELLED', errorCode: 'intent_cancelled' };
    });
  }

  private lookupAndValidateAdminIntent(expected: {
    intentId?: string;
    orgId: string;
    zoneId: string;
    doorId: string | null;
    actorAdminId: string;
    actionType: LockAdminActionType;
    opFingerprint: string;
  }): {
    found: boolean;
    conflict: boolean;
    status?: 'COMMITTED' | 'REJECTED' | 'CANCELLED';
    errorCode?: string | null;
  } {
    if (!expected.intentId) return { found: false, conflict: false };
    const row = this.ctx.storage.sql
      .exec<{
        org_id: string;
        zone_id: string;
        door_id: string | null;
        actor_admin_id: string;
        action_type: LockAdminActionType;
        op_fingerprint: string | null;
        status: 'COMMITTED' | 'REJECTED' | 'CANCELLED';
        error_code: string | null;
      }>(
        `SELECT org_id, zone_id, door_id, actor_admin_id, action_type, op_fingerprint, status, error_code
         FROM lock_admin_intent_log WHERE intent_id = ? LIMIT 1`,
        expected.intentId,
      )
      .toArray()[0];

    if (!row) return { found: false, conflict: false };

    const bindingMatches =
      row.org_id === expected.orgId &&
      row.zone_id === expected.zoneId &&
      (row.door_id ?? null) === expected.doorId &&
      row.actor_admin_id === expected.actorAdminId &&
      row.action_type === expected.actionType &&
      (row.status === 'CANCELLED' ||
        row.op_fingerprint === null ||
        row.op_fingerprint === expected.opFingerprint);

    if (!bindingMatches) {
      return { found: true, conflict: true };
    }

    return {
      found: true,
      conflict: false,
      status: row.status,
      errorCode: row.error_code,
    };
  }

  private recordAdminIntentOutcome(input: {
    intentId?: string;
    orgId: string;
    zoneId: string;
    doorId: string | null;
    actorAdminId: string;
    actionType: LockAdminActionType;
    opFingerprint: string;
    status: 'COMMITTED' | 'REJECTED';
    affectedDoorsCount: number;
    errorCode?: string | null;
    nowMs: number;
  }): void {
    if (!input.intentId) return;
    this.ctx.storage.sql.exec(
      `INSERT OR IGNORE INTO lock_admin_intent_log (
         intent_id, org_id, zone_id, door_id, actor_admin_id, action_type, op_fingerprint,
         status, affected_doors_count, error_code, recorded_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      input.intentId,
      input.orgId,
      input.zoneId,
      input.doorId,
      input.actorAdminId,
      input.actionType,
      input.opFingerprint,
      input.status,
      input.affectedDoorsCount,
      input.errorCode ?? null,
      input.nowMs,
    );
  }

  async syncRegisteredDoor(input: {
    orgId: string;
    zoneId: string;
    doorId: string;
    name: string;
    registryStatus: SmartLockRegistryStatus;
    relockTtlSec: number;
    offlineMode: boolean;
    zoneInLockdown: boolean;
    actorAdminId: string;
    intentId?: string;
    actionType?: LockAdminActionType;
    nowMs?: number;
  }): Promise<{ ok: boolean; error?: string; door?: LockLiveStatus }> {
    const syncRes: {
      ok: boolean;
      error?: string;
      door?: LockLiveStatus;
      _broadcast?: Record<string, unknown>;
    } = await this.ctx.blockConcurrencyWhile(async () => {
      this.ensureSchema();
      const clock = this.resolveTrustedNowMs(input.nowMs);
      if (!clock.ok) {
        return { ok: false, error: clock.error };
      }
      const nowMs = clock.nowMs;
      const scope = this.verifyBoundScope(input.orgId, input.zoneId, nowMs);
      if (!scope.ok) {
        return { ok: false, error: scope.error };
      }
      const opFingerprint = `${input.name}|${input.registryStatus}|${input.relockTtlSec}|${input.offlineMode ? 1 : 0}|${input.zoneInLockdown ? 1 : 0}`;
      const existingRows = this.ctx.storage.sql
        .exec<LockStateRow>(
          'SELECT * FROM locks_state WHERE door_id = ? LIMIT 1',
          input.doorId,
        )
        .toArray();
      const resolvedActionType: LockAdminActionType =
        input.actionType ??
        (existingRows.length === 0 ? 'DOOR_REGISTERED' : 'DOOR_UPDATED');

      const existingIntent = this.lookupAndValidateAdminIntent({
        intentId: input.intentId,
        orgId: scope.orgId,
        zoneId: scope.zoneId,
        doorId: input.doorId,
        actorAdminId: input.actorAdminId,
        actionType: resolvedActionType,
        opFingerprint,
      });
      if (existingIntent.conflict) {
        return { ok: false, error: 'intent_id_conflict' };
      }
      if (existingIntent.status === 'CANCELLED') {
        return { ok: false, error: 'intent_cancelled' };
      }
      if (existingIntent.status === 'REJECTED') {
        return { ok: false, error: existingIntent.errorCode ?? 'intent_rejected' };
      }
      if (existingIntent.status === 'COMMITTED') {
        if (existingRows.length > 0) {
          return { ok: true, door: mapDoorStatus(scope.orgId, scope.zoneId, existingRows[0]) };
        }
      }

      if (!this.isValidRelockTtlSec(input.relockTtlSec)) {
        this.recordAdminIntentOutcome({
          intentId: input.intentId,
          orgId: scope.orgId,
          zoneId: scope.zoneId,
          doorId: input.doorId,
          actorAdminId: input.actorAdminId,
          actionType: resolvedActionType,
          opFingerprint,
          status: 'REJECTED',
          affectedDoorsCount: 0,
          errorCode: 'invalid_relock_ttl',
          nowMs,
        });
        return { ok: false, error: 'invalid_relock_ttl' };
      }

      let needAlarmReschedule = false;
      try {
        this.ctx.storage.transactionSync(() => {
          if (existingRows.length === 0) {
            const initialState: LockTwinState = input.zoneInLockdown
              ? 'LOCKDOWN'
              : input.offlineMode
                ? 'OFFLINE'
                : 'LOCKED';
            this.ctx.storage.sql.exec(
              `INSERT INTO locks_state (
                 door_id, name, registry_status, lock_state, relock_ttl_sec, offline_mode,
                 unlocked_by, unlocked_decision_id, unlocked_at, relock_at, lockdown_reason,
                 version, updated_at
               ) VALUES (?, ?, ?, ?, ?, ?, NULL, NULL, NULL, NULL, ?, 1, ?)`,
              input.doorId,
              input.name,
              input.registryStatus,
              initialState,
              input.relockTtlSec,
              input.offlineMode ? 1 : 0,
              input.zoneInLockdown ? 'Zone lockdown active' : null,
              nowMs,
            );
            this.appendRingEvent({
              doorId: input.doorId,
              eventType: 'DOOR_REGISTERED',
              prevState: null,
              nextState: initialState,
              actorId: input.actorAdminId,
              decisionId: null,
              reasonCode: 'door_registered',
              occurredAt: nowMs,
            });
          } else {
            const current = existingRows[0];
            let nextState: LockTwinState = current.lock_state;
            let unlockedBy = current.unlocked_by;
            let unlockedDecisionId = current.unlocked_decision_id;
            let unlockedAt = current.unlocked_at;
            let relockAt = current.relock_at;

            if (input.zoneInLockdown) {
              nextState = 'LOCKDOWN';
              unlockedBy = null;
              unlockedDecisionId = null;
              unlockedAt = null;
              relockAt = null;
            } else if (input.offlineMode && current.lock_state !== 'LOCKDOWN') {
              nextState = 'OFFLINE';
              unlockedBy = null;
              unlockedDecisionId = null;
              unlockedAt = null;
              relockAt = null;
            } else if (!input.offlineMode && current.lock_state === 'OFFLINE') {
              nextState = 'LOCKED';
            }

            if (input.registryStatus === 'inactive' && nextState === 'UNLOCKED') {
              nextState = 'LOCKED';
              unlockedBy = null;
              unlockedDecisionId = null;
              unlockedAt = null;
              relockAt = null;
            }

            const nextVer = current.version + 1;
            this.ctx.storage.sql.exec(
              `UPDATE locks_state
               SET name = ?,
                   registry_status = ?,
                   lock_state = ?,
                   relock_ttl_sec = ?,
                   offline_mode = ?,
                   unlocked_by = ?,
                   unlocked_decision_id = ?,
                   unlocked_at = ?,
                   relock_at = ?,
                   version = ?,
                   updated_at = ?
               WHERE door_id = ?`,
              input.name,
              input.registryStatus,
              nextState,
              input.relockTtlSec,
              input.offlineMode ? 1 : 0,
              unlockedBy,
              unlockedDecisionId,
              unlockedAt,
              relockAt,
              nextVer,
              nowMs,
              input.doorId,
            );
            needAlarmReschedule = true;
          }

          this.recordAdminIntentOutcome({
            intentId: input.intentId,
            orgId: scope.orgId,
            zoneId: scope.zoneId,
            doorId: input.doorId,
            actorAdminId: input.actorAdminId,
            actionType: resolvedActionType,
            opFingerprint,
            status: 'COMMITTED',
            affectedDoorsCount: 1,
            nowMs,
          });
        });
      } catch {
        return { ok: false, error: 'do_transaction_failed' };
      }

    if (needAlarmReschedule) {
      try {
        await this.rescheduleNextRelockAlarm(nowMs);
      } catch {
        // Alarm scheduling is best-effort post-commit; committed state & intent are durable.
      }
    }

    const row = this.ctx.storage.sql
      .exec<LockStateRow>(
        'SELECT * FROM locks_state WHERE door_id = ? LIMIT 1',
        input.doorId,
      )
      .toArray()[0];
    const door = mapDoorStatus(scope.orgId, scope.zoneId, row);
    return {
      ok: true,
      door,
      _broadcast: {
        type: 'lock_state_changed',
        event: existingRows.length === 0 ? 'DOOR_REGISTERED' : 'DOOR_UPDATED',
        door,
        timestamp: nowMs,
      } as Record<string, unknown>,
    };
  });
  if (syncRes._broadcast) {
    await this.broadcastTelemetry(syncRes._broadcast);
  }
  return { ok: syncRes.ok, error: syncRes.error, door: syncRes.door };
}

  private getTelemetryControlRow(): {
    telemetry_generation: number;
    d1_revocation_gen: number;
    pending_revocation: number;
    lease_until_ms: number;
    last_revoked_at_ms: number | null;
    last_revoked_reason: string | null;
  } {
    return (
      this.ctx.storage.sql
        .exec<{
          telemetry_generation: number;
          d1_revocation_gen: number;
          pending_revocation: number;
          lease_until_ms: number;
          last_revoked_at_ms: number | null;
          last_revoked_reason: string | null;
        }>(
          'SELECT telemetry_generation, d1_revocation_gen, pending_revocation, lease_until_ms, last_revoked_at_ms, last_revoked_reason FROM telemetry_control WHERE id = 1 LIMIT 1',
        )
        .toArray()[0] ?? {
        telemetry_generation: 1,
        d1_revocation_gen: 1,
        pending_revocation: 0,
        lease_until_ms: 0,
        last_revoked_at_ms: null,
        last_revoked_reason: null,
      }
    );
  }

  private bumpTelemetryGeneration(
    reason: string,
    nowMs: number,
    d1RevocationGen?: number,
    pendingRevocation?: 0 | 1,
  ): number {
    this.ctx.storage.sql.exec(
      `UPDATE telemetry_control
       SET telemetry_generation = telemetry_generation + 1,
           d1_revocation_gen = CASE
             WHEN ? IS NOT NULL AND ? > d1_revocation_gen THEN ?
             ELSE d1_revocation_gen
           END,
           pending_revocation = COALESCE(?, pending_revocation),
           lease_until_ms = 0,
           last_revoked_at_ms = ?,
           last_revoked_reason = ?
       WHERE id = 1`,
      d1RevocationGen ?? null,
      d1RevocationGen ?? null,
      d1RevocationGen ?? null,
      pendingRevocation ?? null,
      nowMs,
      reason,
    );
    return this.getTelemetryControlRow().telemetry_generation;
  }

  async beginTelemetryRevocationBarrier(
    orgId: string,
    zoneId: string,
    reason: string,
    nowMs?: number,
    actorAdminId?: string,
  ): Promise<{
    ok: boolean;
    error?: string;
    closedCount: number;
    barrierGeneration: number;
    d1RevocationGen: number;
  }> {
    return this.ctx.blockConcurrencyWhile(async () => {
      this.ensureSchema();
      const clock = this.resolveTrustedNowMs(nowMs);
      if (!clock.ok) {
        return {
          ok: false,
          error: clock.error,
          closedCount: 0,
          barrierGeneration: 0,
          d1RevocationGen: 0,
        };
      }
      const effectiveNowMs = clock.nowMs;
      const scope = this.verifyBoundScope(orgId, zoneId, effectiveNowMs);
      if (!scope.ok) {
        return {
          ok: false,
          error: scope.error,
          closedCount: 0,
          barrierGeneration: 0,
          d1RevocationGen: 0,
        };
      }

      let ctrl = this.getTelemetryControlRow();
      this.ctx.storage.transactionSync(() => {
        if (ctrl.pending_revocation === 0) {
          this.bumpTelemetryGeneration(reason, effectiveNowMs, undefined, 1);
          this.appendRingEvent({
            doorId: null,
            eventType: 'TELEMETRY_REVOKED',
            prevState: null,
            nextState: 'LOCKED',
            actorId: actorAdminId ?? null,
            decisionId: null,
            reasonCode: reason,
            occurredAt: effectiveNowMs,
          });
        }
      });

      ctrl = this.getTelemetryControlRow();
      const closedCount = this.ctx.getWebSockets().length;
      this.closeAllTelemetry(4003, reason);
      return {
        ok: true,
        closedCount,
        barrierGeneration: ctrl.telemetry_generation,
        d1RevocationGen: ctrl.d1_revocation_gen,
      };
    });
  }

  async completeTelemetryRevocation(
    orgId: string,
    zoneId: string,
    d1RevocationGen: number,
    barrierGeneration: number,
    _nowMs?: number,
  ): Promise<{
    ok: boolean;
    error?: string;
    telemetryGeneration?: number;
    d1RevocationGen?: number;
  }> {
    return this.ctx.blockConcurrencyWhile(async () => {
      this.ensureSchema();
      const clock = this.resolveTrustedNowMs(_nowMs);
      if (!clock.ok) return { ok: false, error: clock.error };
      const scope = this.verifyBoundScope(orgId, zoneId, clock.nowMs);
      if (!scope.ok) return { ok: false, error: scope.error };

      this.ctx.storage.transactionSync(() => {
        this.ctx.storage.sql.exec(
          `UPDATE telemetry_control
           SET d1_revocation_gen = CASE
                 WHEN ? > d1_revocation_gen THEN ?
                 ELSE d1_revocation_gen
               END,
               pending_revocation = CASE
                 WHEN telemetry_generation <= ? THEN 0
                 ELSE pending_revocation
               END,
               lease_until_ms = 0
           WHERE id = 1`,
          d1RevocationGen,
          d1RevocationGen,
          barrierGeneration,
        );
      });

      const ctrl = this.getTelemetryControlRow();
      this.closeStaleTelemetrySockets(
        ctrl.d1_revocation_gen,
        ctrl.telemetry_generation,
      );

      return {
        ok: true,
        telemetryGeneration: ctrl.telemetry_generation,
        d1RevocationGen: ctrl.d1_revocation_gen,
      };
    });
  }

  async reconcileTelemetryRevocation(
    orgId: string,
    zoneId: string,
    nowMs?: number,
  ): Promise<{
    ok: boolean;
    error?: string;
    d1RevocationGen?: number;
    telemetryGeneration?: number;
    closedCount: number;
  }> {
    return this.ctx.blockConcurrencyWhile(async () => {
      this.ensureSchema();
      const clock = this.resolveTrustedNowMs(nowMs);
      if (!clock.ok) return { ok: false, error: clock.error, closedCount: 0 };
      const trustedNowMs = clock.nowMs;
      const scope = this.verifyBoundScope(orgId, zoneId, trustedNowMs);
      if (!scope.ok) return { ok: false, error: scope.error, closedCount: 0 };

      const auth = await this.reconcileAuthoritativeRevocation(
        scope.orgId,
        scope.zoneId,
        trustedNowMs,
      );
      if (!auth.ok) {
        this.closeAllTelemetry(
          auth.error === 'telemetry_revocation_pending' ? 4003 : 1011,
          auth.error ?? 'authorization_unavailable',
        );
        return {
          ok: false,
          error: auth.error ?? 'authorization_unavailable',
          closedCount: 0,
        };
      }

      const closedCount = this.closeStaleTelemetrySockets(
        auth.d1RevocationGen,
        auth.doGeneration,
        auth.zoneStatus !== 'normal',
      );

      return {
        ok: true,
        d1RevocationGen: auth.d1RevocationGen,
        telemetryGeneration: auth.doGeneration,
        closedCount,
      };
    });
  }

  async getTelemetryGeneration(
    orgId: string,
    zoneId: string,
    nowMs?: number,
  ): Promise<{
    ok: boolean;
    error?: string;
    telemetryGeneration?: number;
    d1RevocationGen?: number;
    zoneInLockdown?: boolean;
  }> {
    return this.ctx.blockConcurrencyWhile(async () => {
      this.ensureSchema();
      const clock = this.resolveTrustedNowMs(nowMs);
      if (!clock.ok) return { ok: false, error: clock.error };
      const trustedNowMs = clock.nowMs;
      const scope = this.verifyBoundScope(orgId, zoneId, trustedNowMs);
      if (!scope.ok) return { ok: false, error: scope.error };

      const auth = await this.reconcileAuthoritativeRevocation(
        scope.orgId,
        scope.zoneId,
        trustedNowMs,
      );
      if (!auth.ok) {
        return { ok: false, error: auth.error ?? 'authorization_unavailable' };
      }

      const lockdownRow = this.ctx.storage.sql
        .exec<{ found: number }>(
          "SELECT 1 AS found FROM locks_state WHERE lock_state = 'LOCKDOWN' LIMIT 1",
        )
        .toArray()[0];

      return {
        ok: true,
        telemetryGeneration: auth.doGeneration,
        d1RevocationGen: auth.d1RevocationGen,
        zoneInLockdown: Boolean(lockdownRow) || auth.zoneStatus !== 'normal',
      };
    });
  }

  async getDoorStatus(
    orgId: string,
    zoneId: string,
    doorId: string,
    nowMs?: number,
  ): Promise<{ ok: boolean; error?: string; door?: LockLiveStatus }> {
    return this.ctx.blockConcurrencyWhile(async () => {
      this.ensureSchema();
      const clock = this.resolveTrustedNowMs(nowMs);
      if (!clock.ok) return { ok: false, error: clock.error };
      const trustedNowMs = clock.nowMs;
      const scope = this.verifyBoundScope(orgId, zoneId, trustedNowMs);
      if (!scope.ok) return { ok: false, error: scope.error };

      // P8-8: Strictly read-only GET — no SQLite/alarm mutations; report effective relock if deadline passed.
      const rows = this.ctx.storage.sql
        .exec<LockStateRow>(
          'SELECT * FROM locks_state WHERE door_id = ? LIMIT 1',
          doorId,
        )
        .toArray();
      if (rows.length === 0) {
        return { ok: false, error: 'door_not_initialized_in_do' };
      }
      return {
        ok: true,
        door: mapDoorStatus(scope.orgId, scope.zoneId, rows[0], trustedNowMs),
      };
    });
  }

  async listZoneDoorStatuses(
    orgId: string,
    zoneId: string,
    nowMs?: number,
  ): Promise<{ ok: boolean; error?: string; doors: LockLiveStatus[] }> {
    return this.ctx.blockConcurrencyWhile(async () => {
      this.ensureSchema();
      const clock = this.resolveTrustedNowMs(nowMs);
      if (!clock.ok) return { ok: false, error: clock.error, doors: [] };
      const trustedNowMs = clock.nowMs;
      const scope = this.verifyBoundScope(orgId, zoneId, trustedNowMs);
      if (!scope.ok) return { ok: false, error: scope.error, doors: [] };

      // P8-8: Strictly read-only GET — no SQLite/alarm mutations; report effective relock if deadline passed.
      const rows = this.ctx.storage.sql
        .exec<LockStateRow>('SELECT * FROM locks_state ORDER BY name ASC')
        .toArray();
      return {
        ok: true,
        doors: rows.map((r) => mapDoorStatus(scope.orgId, scope.zoneId, r, trustedNowMs)),
      };
    });
  }

  /**
   * Serialized, idempotent unlock execution after Zero Trust PDP returned ALLOW.
   */
  async unlockDoor(input: {
    orgId: string;
    zoneId: string;
    doorId: string;
    requestId: string;
    decisionId: string;
    employeeId: string;
    deviceId: string;
    requestFingerprint: string;
    attemptGeneration?: number;
    relockTtlSec?: number;
    nowMs?: number;
  }): Promise<LockMutationResult> {
    const out:
      | LockMutationResult
      | { result: LockMutationResult; broadcasts: Record<string, unknown>[] } =
      await this.ctx.blockConcurrencyWhile(async () => {
        this.ensureSchema();
        const clock = this.resolveTrustedNowMs(input.nowMs);
        if (!clock.ok) {
          return {
            ok: false,
            lockTransition: 'NONE_FAILED_SAFE',
            resultingState: 'LOCKED',
            reasonCode: clock.error,
            relockAt: null,
          };
        }
        const nowMs = clock.nowMs;
        const scope = this.verifyBoundScope(input.orgId, input.zoneId, nowMs);
        if (!scope.ok) {
          return {
            ok: false,
            lockTransition: 'NONE_FAILED_SAFE',
            resultingState: 'LOCKED',
            reasonCode: scope.error,
            relockAt: null,
          };
        }
        if (
          input.relockTtlSec !== undefined &&
          !this.isValidRelockTtlSec(input.relockTtlSec)
        ) {
          return {
            ok: false,
            lockTransition: 'NONE_FAILED_SAFE',
            resultingState: 'LOCKED',
            reasonCode: 'invalid_relock_ttl',
            relockAt: null,
          };
        }

      const cleanFingerprint =
        typeof input.requestFingerprint === 'string'
          ? input.requestFingerprint.trim()
          : '';
      if (!cleanFingerprint) {
        return {
          ok: false,
          conflict: true,
          lockTransition: 'NONE_DENIED',
          resultingState: 'LOCKED',
          reasonCode: 'missing_request_fingerprint',
          relockAt: null,
        };
      }

      // Apply any due relocks before evaluating current lock state
      const relockRes = this.processExpiredRelocks(nowMs);

      const priorCmdRows = this.ctx.storage.sql
        .exec<CommandLogRow>(
          'SELECT * FROM lock_command_log WHERE request_id = ? LIMIT 1',
          input.requestId,
        )
        .toArray();
      if (priorCmdRows.length > 0) {
        const prev = priorCmdRows[0];
        const doorRow = this.ctx.storage.sql
          .exec<LockStateRow>(
            'SELECT * FROM locks_state WHERE door_id = ? LIMIT 1',
            input.doorId,
          )
          .toArray()[0];

        const doorMismatch = prev.door_id !== input.doorId;
        const fpMismatch =
          prev.request_fingerprint !== null &&
          prev.request_fingerprint !== cleanFingerprint;
        if (doorMismatch || fpMismatch) {
          return {
            ok: false,
            conflict: true,
            lockTransition: 'NONE_DENIED',
            resultingState: doorRow?.lock_state ?? 'LOCKED',
            reasonCode: 'request_id_conflict',
            relockAt: null,
            door: doorRow
              ? mapDoorStatus(scope.orgId, scope.zoneId, doorRow)
              : undefined,
          };
        }

        const originalSucceeded =
          prev.command_ok === 1 && prev.transition === 'LOCKED_TO_UNLOCKED';
        if (!originalSucceeded) {
          return {
            ok: false,
            idempotentReplay: true,
            lockTransition: prev.transition,
            resultingState: prev.resulting_state,
            reasonCode: prev.reason_code,
            relockAt: prev.relock_at ?? null,
            door: doorRow
              ? mapDoorStatus(scope.orgId, scope.zoneId, doorRow)
              : undefined,
          };
        }

        return {
          ok: true,
          idempotentReplay: true,
          lockTransition: 'NONE_DUPLICATE_IDEMPOTENT',
          resultingState: doorRow?.lock_state ?? prev.resulting_state,
          reasonCode: 'idempotent_request_replay',
          relockAt: doorRow?.relock_at ?? prev.relock_at ?? null,
          door: doorRow
            ? mapDoorStatus(scope.orgId, scope.zoneId, doorRow)
            : undefined,
        };
      }

      const doorRows = this.ctx.storage.sql
        .exec<LockStateRow>(
          'SELECT * FROM locks_state WHERE door_id = ? LIMIT 1',
          input.doorId,
        )
        .toArray();
      if (doorRows.length === 0) {
        return {
          ok: false,
          lockTransition: 'NONE_FAILED_SAFE',
          resultingState: 'LOCKED',
          reasonCode: 'door_not_registered_in_coordinator',
          relockAt: null,
        };
      }

      const current = doorRows[0];
      const mappedCurrent = mapDoorStatus(scope.orgId, scope.zoneId, current);

      // Enforce monotonic attempt generation fence before mutating lock state
      const attemptGen = input.attemptGeneration ?? 1;
      const fenceRows = this.ctx.storage.sql
        .exec<{ min_generation: number; door_id: string; fence_state: string }>(
          'SELECT min_generation, door_id, fence_state FROM lock_request_fences WHERE request_id = ? LIMIT 1',
          input.requestId,
        )
        .toArray();
      if (fenceRows.length > 0) {
        if (fenceRows[0].door_id !== input.doorId) {
          return {
            ok: false,
            conflict: true,
            lockTransition: 'NONE_DENIED',
            resultingState: current.lock_state,
            reasonCode: 'request_id_conflict',
            relockAt: null,
            door: mappedCurrent,
          };
        }
        if (
          attemptGen < fenceRows[0].min_generation ||
          (fenceRows[0].fence_state === 'D1_FAILED' &&
            attemptGen <= fenceRows[0].min_generation)
        ) {
          return {
            ok: false,
            staleAttempt: true,
            lockTransition: 'NONE_DENIED',
            resultingState: current.lock_state,
            reasonCode: 'stale_request_attempt_fenced',
            relockAt: null,
            door: mappedCurrent,
          };
        }
      }

      const recordCmdAndReject = (
        transition: LockTransitionOutcome,
        reasonCode: string,
      ): LockMutationResult => {
        this.ctx.storage.sql.exec(
          `INSERT INTO lock_command_log (
             request_id, door_id, command_type, transition, resulting_state, reason_code,
             decision_id, request_fingerprint, command_ok, relock_at, created_at
           ) VALUES (?, ?, 'UNLOCK', ?, ?, ?, ?, ?, 0, ?, ?)`,
          input.requestId,
          input.doorId,
          transition,
          current.lock_state,
          reasonCode,
          input.decisionId,
          cleanFingerprint,
          current.relock_at,
          nowMs,
        );
        return {
          ok: false,
          lockTransition: transition,
          resultingState: current.lock_state,
          reasonCode,
          relockAt: current.relock_at,
          door: mappedCurrent,
        };
      };

      if (current.registry_status !== 'active') {
        return recordCmdAndReject('NONE_DOOR_INACTIVE', 'door_inactive');
      }
      if (current.lock_state === 'LOCKDOWN') {
        return recordCmdAndReject('NONE_LOCKDOWN', 'zone_lockdown_active');
      }
      if (current.lock_state === 'OFFLINE' || current.offline_mode === 1) {
        return recordCmdAndReject('NONE_OFFLINE', 'door_offline');
      }
      if (current.lock_state === 'UNLOCKED') {
        return recordCmdAndReject(
          'NONE_ALREADY_UNLOCKED',
          'duplicate_unlock_prevented',
        );
      }

      // Transition LOCKED -> UNLOCKED: arm relock alarm BEFORE committing UNLOCKED state
      const effectiveTtl = input.relockTtlSec ?? current.relock_ttl_sec;
      if (!this.isValidRelockTtlSec(effectiveTtl)) {
        return recordCmdAndReject('NONE_FAILED_SAFE', 'invalid_relock_ttl');
      }
      const relockAtMs = nowMs + effectiveTtl * 1000;
      if (!Number.isFinite(relockAtMs) || relockAtMs <= nowMs) {
        return recordCmdAndReject('NONE_FAILED_SAFE', 'invalid_relock_ttl');
      }
      const existingMin = this.getNextRelockDeadlineMs();
      const targetAlarmMs =
        existingMin !== null ? Math.min(existingMin, relockAtMs) : relockAtMs;

      try {
        await this.ensureAlarmArmedForDeadline(targetAlarmMs);
      } catch {
        return recordCmdAndReject('NONE_FAILED_SAFE', 'relock_alarm_unavailable');
      }

      const nextVer = current.version + 1;
      try {
        this.ctx.storage.transactionSync(() => {
          this.ctx.storage.sql.exec(
            `UPDATE locks_state
             SET lock_state = 'UNLOCKED',
                 unlocked_by = ?,
                 unlocked_decision_id = ?,
                 unlocked_at = ?,
                 relock_at = ?,
                 version = ?,
                 updated_at = ?
             WHERE door_id = ? AND lock_state = 'LOCKED'`,
            input.employeeId,
            input.decisionId,
            nowMs,
            relockAtMs,
            nextVer,
            nowMs,
            input.doorId,
          );

          this.ctx.storage.sql.exec(
            `INSERT INTO lock_command_log (
               request_id, door_id, command_type, transition, resulting_state, reason_code,
               decision_id, request_fingerprint, command_ok, relock_at, created_at
             ) VALUES (?, ?, 'UNLOCK', 'LOCKED_TO_UNLOCKED', 'UNLOCKED', 'authorized_unlock', ?, ?, 1, ?, ?)`,
            input.requestId,
            input.doorId,
            input.decisionId,
            cleanFingerprint,
            relockAtMs,
            nowMs,
          );

          this.appendRingEvent({
            doorId: input.doorId,
            eventType: 'DOOR_UNLOCKED',
            prevState: 'LOCKED',
            nextState: 'UNLOCKED',
            actorId: input.employeeId,
            decisionId: input.decisionId,
            reasonCode: 'authorized_unlock',
            occurredAt: nowMs,
          });
        });
      } catch {
        return {
          ok: false,
          lockTransition: 'NONE_FAILED_SAFE',
          resultingState: current.lock_state,
          reasonCode: 'do_transaction_failed',
          relockAt: null,
          door: mapDoorStatus(scope.orgId, scope.zoneId, current),
        };
      }

      const updatedRow = this.ctx.storage.sql
        .exec<LockStateRow>(
          'SELECT * FROM locks_state WHERE door_id = ? LIMIT 1',
          input.doorId,
        )
        .toArray()[0];
      const updatedDoor = mapDoorStatus(scope.orgId, scope.zoneId, updatedRow);

      return {
        result: {
          ok: true,
          lockTransition: 'LOCKED_TO_UNLOCKED',
          resultingState: 'UNLOCKED',
          reasonCode: 'authorized_unlock',
          relockAt: relockAtMs,
          door: updatedDoor,
        } as LockMutationResult,
        broadcasts: [
          ...relockRes.broadcasts,
          {
            type: 'lock_state_changed',
            event: 'DOOR_UNLOCKED',
            door: updatedDoor,
            relockAt: relockAtMs,
            timestamp: nowMs,
          } as Record<string, unknown>,
        ],
      };
    });
    if ('result' in out) {
      for (const b of out.broadcasts) {
        await this.broadcastTelemetry(b);
      }
      return out.result;
    }
    return out;
  }

  /**
   * Establishes the authoritative monotonic generation fence in DO storage
   * (linearization point for stale-request takeover).
   * - If the command already executed, returns its outcome instead of fencing.
   * - If another non-stale recovery already owns an active fence, returns
   *   `request_in_progress` to prevent concurrent takeovers.
   * - If a prior fence failed D1 persistence (`D1_FAILED`) or timed out,
   *   advances `min_generation` monotonically so old generations stay fenced.
   */
  async fenceRequestAttempt(input: {
    orgId: string;
    zoneId: string;
    doorId: string;
    requestId: string;
    expectedCurrentGeneration?: number;
    attemptGeneration?: number;
    staleThresholdMs?: number;
    requestFingerprint: string;
    nowMs?: number;
  }): Promise<{
    ok: boolean;
    fenced: boolean;
    attemptGeneration?: number;
    existingOutcome?: LockCommandLookupResult;
    error?: string;
  }> {
    return this.ctx.blockConcurrencyWhile(async () => {
      this.ensureSchema();
      const clock = this.resolveTrustedNowMs(input.nowMs);
      if (!clock.ok) return { ok: false, fenced: false, error: clock.error };
      const nowMs = clock.nowMs;
      const scope = this.verifyBoundScope(input.orgId, input.zoneId, nowMs);
      if (!scope.ok) {
        return { ok: false, fenced: false, error: scope.error };
      }

      const cleanFingerprint =
        typeof input.requestFingerprint === 'string'
          ? input.requestFingerprint.trim()
          : '';
      if (!cleanFingerprint) {
        return {
          ok: false,
          fenced: false,
          error: 'missing_request_fingerprint',
        };
      }
      if (
        input.attemptGeneration !== undefined &&
        (!Number.isInteger(input.attemptGeneration) || input.attemptGeneration < 1)
      ) {
        return {
          ok: false,
          fenced: false,
          error: 'invalid_attempt_generation',
        };
      }

      const priorCmdRows = this.ctx.storage.sql
        .exec<CommandLogRow>(
          'SELECT * FROM lock_command_log WHERE request_id = ? LIMIT 1',
          input.requestId,
        )
        .toArray();
      if (priorCmdRows.length > 0) {
        const prev = priorCmdRows[0];
        const doorRow = this.ctx.storage.sql
          .exec<LockStateRow>(
            'SELECT * FROM locks_state WHERE door_id = ? LIMIT 1',
            input.doorId,
          )
          .toArray()[0];

        const doorMismatch = prev.door_id !== input.doorId;
        const fpMismatch =
          prev.request_fingerprint !== null &&
          prev.request_fingerprint !== cleanFingerprint;
        if (doorMismatch || fpMismatch) {
          return {
            ok: false,
            fenced: false,
            existingOutcome: {
              found: true,
              conflict: true,
              error: 'request_id_conflict',
            },
            error: 'request_id_conflict',
          };
        }

        const commandOk =
          prev.command_ok === 1 && prev.transition === 'LOCKED_TO_UNLOCKED';
        return {
          ok: true,
          fenced: false,
          existingOutcome: {
            found: true,
            conflict: false,
            ok: commandOk,
            lockTransition: prev.transition,
            resultingState: prev.resulting_state,
            reasonCode: prev.reason_code,
            decisionId: prev.decision_id,
            relockAt: prev.relock_at ?? null,
            door: doorRow
              ? mapDoorStatus(scope.orgId, scope.zoneId, doorRow)
              : undefined,
          },
        };
      }

      const baseGen = input.expectedCurrentGeneration ?? 0;
      const staleWindowMs = input.staleThresholdMs ?? 30_000;
      const existingFence = this.ctx.storage.sql
        .exec<{
          min_generation: number;
          door_id: string;
          fence_state: string;
          updated_at: number;
        }>(
          'SELECT min_generation, door_id, fence_state, updated_at FROM lock_request_fences WHERE request_id = ? LIMIT 1',
          input.requestId,
        )
        .toArray();

      let grantedGeneration: number;
      if (existingFence.length > 0) {
        const curFence = existingFence[0];
        if (curFence.door_id !== input.doorId) {
          return { ok: false, fenced: false, error: 'request_id_conflict' };
        }
        if (
          input.attemptGeneration !== undefined &&
          curFence.min_generation >= input.attemptGeneration &&
          curFence.fence_state !== 'D1_FAILED'
        ) {
          return {
            ok: false,
            fenced: false,
            error: 'stale_request_attempt_fenced',
          };
        }

        const isReclaimable =
          curFence.fence_state === 'D1_FAILED' ||
          nowMs - curFence.updated_at >= staleWindowMs ||
          baseGen >= curFence.min_generation;
        if (!isReclaimable) {
          return {
            ok: false,
            fenced: false,
            error: 'request_in_progress',
          };
        }

        grantedGeneration =
          input.attemptGeneration !== undefined &&
          input.attemptGeneration > curFence.min_generation
            ? input.attemptGeneration
            : Math.max(baseGen + 1, curFence.min_generation + 1);
      } else {
        grantedGeneration = input.attemptGeneration ?? baseGen + 1;
      }

      this.ctx.storage.sql.exec(
        `INSERT INTO lock_request_fences (request_id, door_id, min_generation, fence_state, updated_at)
         VALUES (?, ?, ?, 'ACTIVE', ?)
         ON CONFLICT(request_id) DO UPDATE SET
           min_generation = excluded.min_generation,
           fence_state = 'ACTIVE',
           updated_at = excluded.updated_at`,
        input.requestId,
        input.doorId,
        grantedGeneration,
        nowMs,
      );

      return {
        ok: true,
        fenced: true,
        attemptGeneration: grantedGeneration,
      };
    });
  }

  /**
   * Marks the current active fence as D1_FAILED while keeping min_generation
   * in place so older attempts remain blocked and retries can recover immediately.
   */
  async markFenceD1Failed(input: {
    orgId: string;
    zoneId: string;
    doorId: string;
    requestId: string;
    attemptGeneration: number;
    nowMs?: number;
  }): Promise<{ ok: boolean }> {
    return this.ctx.blockConcurrencyWhile(async () => {
      this.ensureSchema();
      const clock = this.resolveTrustedNowMs(input.nowMs);
      if (!clock.ok) return { ok: false };
      const nowMs = clock.nowMs;
      const scope = this.verifyBoundScope(input.orgId, input.zoneId, nowMs);
      if (!scope.ok) return { ok: false };

      this.ctx.storage.sql.exec(
        `UPDATE lock_request_fences
         SET fence_state = 'D1_FAILED', updated_at = ?
         WHERE request_id = ? AND door_id = ? AND min_generation = ?`,
        nowMs,
        input.requestId,
        input.doorId,
        input.attemptGeneration,
      );
      return { ok: true };
    });
  }

  /**
   * Read-only command outcome reconciliation for ambiguous RPC/timeout recovery.
   */
  async getCommandOutcome(input: {
    orgId: string;
    zoneId: string;
    doorId: string;
    requestId: string;
    requestFingerprint: string;
    nowMs?: number;
  }): Promise<LockCommandLookupResult> {
    return this.ctx.blockConcurrencyWhile(async () => {
      this.ensureSchema();
      const clock = this.resolveTrustedNowMs(input.nowMs);
      if (!clock.ok) return { found: false, error: clock.error };
      const nowMs = clock.nowMs;
      const scope = this.verifyBoundScope(input.orgId, input.zoneId, nowMs);
      if (!scope.ok) {
        return { found: false, error: scope.error };
      }

      const cleanFingerprint =
        typeof input.requestFingerprint === 'string'
          ? input.requestFingerprint.trim()
          : '';
      if (!cleanFingerprint) {
        return {
          found: false,
          conflict: true,
          error: 'missing_request_fingerprint',
        };
      }

      const priorCmdRows = this.ctx.storage.sql
        .exec<CommandLogRow>(
          'SELECT * FROM lock_command_log WHERE request_id = ? LIMIT 1',
          input.requestId,
        )
        .toArray();
      if (priorCmdRows.length === 0) {
        return { found: false };
      }

      const prev = priorCmdRows[0];
      const doorRow = this.ctx.storage.sql
        .exec<LockStateRow>(
          'SELECT * FROM locks_state WHERE door_id = ? LIMIT 1',
          input.doorId,
        )
        .toArray()[0];

      const doorMismatch = prev.door_id !== input.doorId;
      const fpMismatch =
        prev.request_fingerprint !== null &&
        prev.request_fingerprint !== cleanFingerprint;
      if (doorMismatch || fpMismatch) {
        return {
          found: true,
          conflict: true,
          error: 'request_id_conflict',
        };
      }

      const commandOk =
        prev.command_ok === 1 && prev.transition === 'LOCKED_TO_UNLOCKED';
      return {
        found: true,
        conflict: false,
        ok: commandOk,
        lockTransition: prev.transition,
        resultingState: prev.resulting_state,
        reasonCode: prev.reason_code,
        decisionId: prev.decision_id,
        relockAt: prev.relock_at ?? null,
        door: doorRow
          ? mapDoorStatus(scope.orgId, scope.zoneId, doorRow)
          : undefined,
      };
    });
  }

  async manualRelockDoor(input: {
    orgId: string;
    zoneId: string;
    doorId: string;
    actorAdminId: string;
    reason: string;
    intentId?: string;
    nowMs?: number;
  }): Promise<{ ok: boolean; error?: string; door?: LockLiveStatus }> {
    const out: {
      ok: boolean;
      error?: string;
      door?: LockLiveStatus;
      _broadcast?: Record<string, unknown>;
    } = await this.ctx.blockConcurrencyWhile(async () => {
      this.ensureSchema();
      const clock = this.resolveTrustedNowMs(input.nowMs);
      if (!clock.ok) return { ok: false, error: clock.error };
      const nowMs = clock.nowMs;
      const scope = this.verifyBoundScope(input.orgId, input.zoneId, nowMs);
      if (!scope.ok) return { ok: false, error: scope.error };

      const opFingerprint = `${input.doorId}|manual_relock`;
      const existingIntent = this.lookupAndValidateAdminIntent({
        intentId: input.intentId,
        orgId: scope.orgId,
        zoneId: scope.zoneId,
        doorId: input.doorId,
        actorAdminId: input.actorAdminId,
        actionType: 'DOOR_MANUAL_LOCK',
        opFingerprint,
      });
      if (existingIntent.conflict) {
        return { ok: false, error: 'intent_id_conflict' };
      }
      if (existingIntent.status === 'CANCELLED') {
        return { ok: false, error: 'intent_cancelled' };
      }
      if (existingIntent.status === 'REJECTED') {
        return { ok: false, error: existingIntent.errorCode ?? 'intent_rejected' };
      }

      const rows = this.ctx.storage.sql
        .exec<LockStateRow>(
          'SELECT * FROM locks_state WHERE door_id = ? LIMIT 1',
          input.doorId,
        )
        .toArray();
      if (rows.length === 0) {
        this.recordAdminIntentOutcome({
          intentId: input.intentId,
          orgId: scope.orgId,
          zoneId: scope.zoneId,
          doorId: input.doorId,
          actorAdminId: input.actorAdminId,
          actionType: 'DOOR_MANUAL_LOCK',
          opFingerprint,
          status: 'REJECTED',
          affectedDoorsCount: 0,
          errorCode: 'door_not_found',
          nowMs,
        });
        return { ok: false, error: 'door_not_found' };
      }

      const cur = rows[0];
      if (existingIntent.status === 'COMMITTED') {
        return { ok: true, door: mapDoorStatus(scope.orgId, scope.zoneId, cur) };
      }

      if (cur.lock_state === 'LOCKDOWN') {
        this.recordAdminIntentOutcome({
          intentId: input.intentId,
          orgId: scope.orgId,
          zoneId: scope.zoneId,
          doorId: input.doorId,
          actorAdminId: input.actorAdminId,
          actionType: 'DOOR_MANUAL_LOCK',
          opFingerprint,
          status: 'REJECTED',
          affectedDoorsCount: 0,
          errorCode: 'zone_lockdown_active',
          nowMs,
        });
        return {
          ok: false,
          error: 'zone_lockdown_active',
          door: mapDoorStatus(scope.orgId, scope.zoneId, cur),
        };
      }
      if (cur.lock_state === 'OFFLINE') {
        this.recordAdminIntentOutcome({
          intentId: input.intentId,
          orgId: scope.orgId,
          zoneId: scope.zoneId,
          doorId: input.doorId,
          actorAdminId: input.actorAdminId,
          actionType: 'DOOR_MANUAL_LOCK',
          opFingerprint,
          status: 'REJECTED',
          affectedDoorsCount: 0,
          errorCode: 'door_offline',
          nowMs,
        });
        return {
          ok: false,
          error: 'door_offline',
          door: mapDoorStatus(scope.orgId, scope.zoneId, cur),
        };
      }

      const nextVer = cur.version + 1;
      try {
        this.ctx.storage.transactionSync(() => {
          this.ctx.storage.sql.exec(
            `UPDATE locks_state
             SET lock_state = 'LOCKED',
                 unlocked_by = NULL,
                 unlocked_decision_id = NULL,
                 unlocked_at = NULL,
                 relock_at = NULL,
                 version = ?,
                 updated_at = ?
             WHERE door_id = ?`,
            nextVer,
            nowMs,
            input.doorId,
          );

          this.appendRingEvent({
            doorId: input.doorId,
            eventType: 'DOOR_MANUAL_LOCK',
            prevState: cur.lock_state,
            nextState: 'LOCKED',
            actorId: input.actorAdminId,
            decisionId: null,
            reasonCode: input.reason,
            occurredAt: nowMs,
          });

          this.recordAdminIntentOutcome({
            intentId: input.intentId,
            orgId: scope.orgId,
            zoneId: scope.zoneId,
            doorId: input.doorId,
            actorAdminId: input.actorAdminId,
            actionType: 'DOOR_MANUAL_LOCK',
            opFingerprint,
            status: 'COMMITTED',
            affectedDoorsCount: 1,
            nowMs,
          });
        });
      } catch {
        return { ok: false, error: 'do_transaction_failed' };
      }

      try {
        await this.rescheduleNextRelockAlarm(nowMs);
      } catch {
        // Alarm scheduling is best-effort post-commit; committed state & intent are durable.
      }

      const updated = this.ctx.storage.sql
        .exec<LockStateRow>(
          'SELECT * FROM locks_state WHERE door_id = ? LIMIT 1',
          input.doorId,
        )
        .toArray()[0];
      const mapped = mapDoorStatus(scope.orgId, scope.zoneId, updated);
      return {
        ok: true,
        door: mapped,
        _broadcast: {
          type: 'lock_state_changed',
          event: 'DOOR_MANUAL_LOCK',
          door: mapped,
          timestamp: nowMs,
        } as Record<string, unknown>,
      };
    });
    if (out._broadcast) {
      await this.broadcastTelemetry(out._broadcast);
    }
    return { ok: out.ok, error: out.error, door: out.door };
  }

  async activateZoneLockdown(input: {
    orgId: string;
    zoneId: string;
    actorAdminId: string;
    reason: string;
    intentId?: string;
    d1RevocationGen?: number;
    nowMs?: number;
  }): Promise<{ ok: boolean; error?: string; doors: LockLiveStatus[] }> {
    return this.ctx.blockConcurrencyWhile(async () => {
      this.ensureSchema();
      const clock = this.resolveTrustedNowMs(input.nowMs);
      if (!clock.ok) return { ok: false, error: clock.error, doors: [] };
      const nowMs = clock.nowMs;
      const scope = this.verifyBoundScope(input.orgId, input.zoneId, nowMs);
      if (!scope.ok) return { ok: false, error: scope.error, doors: [] };

      const opFingerprint = 'zone_lockdown';
      const existingIntent = this.lookupAndValidateAdminIntent({
        intentId: input.intentId,
        orgId: scope.orgId,
        zoneId: scope.zoneId,
        doorId: null,
        actorAdminId: input.actorAdminId,
        actionType: 'ZONE_LOCKDOWN_ACTIVATED',
        opFingerprint,
      });
      if (existingIntent.conflict) {
        return { ok: false, error: 'intent_id_conflict', doors: [] };
      }
      if (existingIntent.status === 'CANCELLED') {
        return { ok: false, error: 'intent_cancelled', doors: [] };
      }
      if (existingIntent.status === 'REJECTED') {
        return { ok: false, error: existingIntent.errorCode ?? 'intent_rejected', doors: [] };
      }
      if (existingIntent.status === 'COMMITTED') {
        const curRows = this.ctx.storage.sql
          .exec<LockStateRow>('SELECT * FROM locks_state ORDER BY name ASC')
          .toArray();
        return {
          ok: true,
          doors: curRows.map((r) => mapDoorStatus(scope.orgId, scope.zoneId, r)),
        };
      }

      let doors: LockLiveStatus[] = [];
      try {
        this.ctx.storage.transactionSync(() => {
          this.ctx.storage.sql.exec(
            `UPDATE locks_state
             SET lock_state = 'LOCKDOWN',
                 unlocked_by = NULL,
                 unlocked_decision_id = NULL,
                 unlocked_at = NULL,
                 relock_at = NULL,
                 lockdown_reason = ?,
                 version = version + 1,
                 updated_at = ?`,
            input.reason,
            nowMs,
          );

          this.appendRingEvent({
            doorId: null,
            eventType: 'ZONE_LOCKDOWN_ACTIVATED',
            prevState: null,
            nextState: 'LOCKDOWN',
            actorId: input.actorAdminId,
            decisionId: null,
            reasonCode: input.reason,
            occurredAt: nowMs,
          });

          const rows = this.ctx.storage.sql
            .exec<LockStateRow>('SELECT * FROM locks_state ORDER BY name ASC')
            .toArray();
          doors = rows.map((r) => mapDoorStatus(scope.orgId, scope.zoneId, r));

          this.recordAdminIntentOutcome({
            intentId: input.intentId,
            orgId: scope.orgId,
            zoneId: scope.zoneId,
            doorId: null,
            actorAdminId: input.actorAdminId,
            actionType: 'ZONE_LOCKDOWN_ACTIVATED',
            opFingerprint,
            status: 'COMMITTED',
            affectedDoorsCount: doors.length,
            nowMs,
          });

          this.bumpTelemetryGeneration(
            'zone_lockdown',
            nowMs,
            input.d1RevocationGen,
            input.d1RevocationGen !== undefined ? 0 : undefined,
          );
        });
      } catch {
        return { ok: false, error: 'do_transaction_failed', doors: [] };
      }

      try {
        await this.rescheduleNextRelockAlarm(nowMs);
      } catch {
        // Alarm scheduling is best-effort post-commit; committed state & intent are durable.
      }

      this.closeAllTelemetry(4003, 'zone_lockdown');

      return { ok: true, doors };
    });
  }

  async releaseZoneLockdown(input: {
    orgId: string;
    zoneId: string;
    actorAdminId: string;
    reason: string;
    intentId?: string;
    nowMs?: number;
  }): Promise<{ ok: boolean; error?: string; doors: LockLiveStatus[] }> {
      const out = await this.ctx.blockConcurrencyWhile(async () => {
        this.ensureSchema();
        const clock = this.resolveTrustedNowMs(input.nowMs);
        if (!clock.ok) return { ok: false, error: clock.error, doors: [] as LockLiveStatus[] };
        const nowMs = clock.nowMs;
        const scope = this.verifyBoundScope(input.orgId, input.zoneId, nowMs);
        if (!scope.ok) return { ok: false, error: scope.error, doors: [] as LockLiveStatus[] };

        const opFingerprint = 'zone_release';
        const existingIntent = this.lookupAndValidateAdminIntent({
          intentId: input.intentId,
          orgId: scope.orgId,
          zoneId: scope.zoneId,
          doorId: null,
          actorAdminId: input.actorAdminId,
          actionType: 'ZONE_LOCKDOWN_RELEASED',
          opFingerprint,
        });
        if (existingIntent.conflict) {
          return { ok: false, error: 'intent_id_conflict', doors: [] as LockLiveStatus[] };
        }
        if (existingIntent.status === 'CANCELLED') {
          return { ok: false, error: 'intent_cancelled', doors: [] as LockLiveStatus[] };
        }
        if (existingIntent.status === 'REJECTED') {
          return { ok: false, error: existingIntent.errorCode ?? 'intent_rejected', doors: [] as LockLiveStatus[] };
        }
        if (existingIntent.status === 'COMMITTED') {
          const curRows = this.ctx.storage.sql
            .exec<LockStateRow>('SELECT * FROM locks_state ORDER BY name ASC')
            .toArray();
          return {
            ok: true,
            doors: curRows.map((r) => mapDoorStatus(scope.orgId, scope.zoneId, r)),
          };
        }

        let doors: LockLiveStatus[] = [];
        try {
          this.ctx.storage.transactionSync(() => {
            this.ctx.storage.sql.exec(
              `UPDATE locks_state
               SET lock_state = CASE WHEN offline_mode = 1 THEN 'OFFLINE' ELSE 'LOCKED' END,
                   lockdown_reason = NULL,
                   version = version + 1,
                   updated_at = ?
               WHERE lock_state = 'LOCKDOWN'`,
              nowMs,
            );

            this.appendRingEvent({
              doorId: null,
              eventType: 'ZONE_LOCKDOWN_RELEASED',
              prevState: 'LOCKDOWN',
              nextState: 'LOCKED',
              actorId: input.actorAdminId,
              decisionId: null,
              reasonCode: input.reason,
              occurredAt: nowMs,
            });

            const rows = this.ctx.storage.sql
              .exec<LockStateRow>('SELECT * FROM locks_state ORDER BY name ASC')
              .toArray();
            doors = rows.map((r) => mapDoorStatus(scope.orgId, scope.zoneId, r));

            this.recordAdminIntentOutcome({
              intentId: input.intentId,
              orgId: scope.orgId,
              zoneId: scope.zoneId,
              doorId: null,
              actorAdminId: input.actorAdminId,
              actionType: 'ZONE_LOCKDOWN_RELEASED',
              opFingerprint,
              status: 'COMMITTED',
              affectedDoorsCount: doors.length,
              nowMs,
            });
          });
        } catch {
          return { ok: false, error: 'do_transaction_failed', doors: [] as LockLiveStatus[] };
        }

        try {
          await this.rescheduleNextRelockAlarm(nowMs);
        } catch {
          // Alarm scheduling is best-effort post-commit; committed state & intent are durable.
        }

        return {
          ok: true,
          doors,
          _broadcast: {
            type: 'zone_lockdown_released',
            event: 'ZONE_LOCKDOWN_RELEASED',
            orgId: scope.orgId,
            zoneId: scope.zoneId,
            reason: input.reason,
            doors,
            timestamp: nowMs,
          } as Record<string, unknown>,
        };
      });
      if (out._broadcast) {
        await this.broadcastTelemetry(out._broadcast);
      }
      return { ok: out.ok, error: out.error, doors: out.doors };
  }

  async closeTelemetryConnections(
    orgId: string,
    zoneId: string,
    reason: string,
    nowMs?: number,
    actorAdminId?: string,
    d1RevocationGen?: number,
  ): Promise<{
    ok: boolean;
    error?: string;
    closedCount: number;
    telemetryGeneration?: number;
  }> {
    return this.ctx.blockConcurrencyWhile(async () => {
      this.ensureSchema();
      const clock = this.resolveTrustedNowMs(nowMs);
      if (!clock.ok) return { ok: false, error: clock.error, closedCount: 0 };
      const trustedNowMs = clock.nowMs;
      const scope = this.verifyBoundScope(orgId, zoneId, trustedNowMs);
      if (!scope.ok) return { ok: false, error: scope.error, closedCount: 0 };

      let telemetryGeneration = 1;
      this.ctx.storage.transactionSync(() => {
        telemetryGeneration = this.bumpTelemetryGeneration(
          reason,
          trustedNowMs,
          d1RevocationGen,
          0,
        );
        this.appendRingEvent({
          doorId: null,
          eventType: 'TELEMETRY_REVOKED',
          prevState: null,
          nextState: 'LOCKED',
          actorId: actorAdminId ?? null,
          decisionId: null,
          reasonCode: reason,
          occurredAt: trustedNowMs,
        });
      });

      const count = this.ctx.getWebSockets().length;
      this.closeAllTelemetry(4003, reason);
      return { ok: true, closedCount: count, telemetryGeneration };
    });
  }

  async getRecentEvents(
    orgId: string,
    zoneId: string,
    limit = 50,
    nowMs?: number,
  ): Promise<{
    ok: boolean;
    error?: string;
    events: Record<string, SqlStorageValue>[];
  }> {
    this.ensureSchema();
    const clock = this.resolveTrustedNowMs(nowMs);
    if (!clock.ok) return { ok: false, error: clock.error, events: [] };
    const scope = this.verifyBoundScope(orgId, zoneId, clock.nowMs);
    if (!scope.ok) return { ok: false, error: scope.error, events: [] };

    const safeLimit = Math.min(Math.max(limit, 1), 200);
    const rows = this.ctx.storage.sql
      .exec<Record<string, SqlStorageValue>>(
        'SELECT * FROM lock_events_ring ORDER BY id DESC LIMIT ?',
        safeLimit,
      )
      .toArray();
    return { ok: true, events: rows };
  }

  override async alarm(): Promise<void> {
    const broadcasts = await this.ctx.blockConcurrencyWhile(async () => {
      this.ensureSchema();
      const res = await this.recoverExpiredAndMissingAlarms(
        this.getAuthoritativeNowMs(),
      );
      return res.broadcasts;
    });
    for (const payload of broadcasts) {
      await this.broadcastTelemetry(payload);
    }
  }

  override async webSocketMessage(
    ws: WebSocket,
    _message: string | ArrayBuffer,
  ): Promise<void> {
    // Telemetry sockets are strictly read-only: refuse all client-initiated messages
    // and never alter lock state over WebSockets.
    try {
      ws.send(
        JSON.stringify({
          type: 'error',
          code: 'read_only_telemetry',
          message: 'Telemetry WebSocket connections are strictly read-only',
        }),
      );
    } catch {
      // Ignore send errors
    }
    try {
      ws.close(1008, 'read_only_telemetry');
    } catch {
      // Ignore already closed
    }
  }

  override async webSocketClose(
    ws: WebSocket,
    code: number,
    reason: string,
  ): Promise<void> {
    try {
      ws.close(code, reason);
    } catch {
      // Already closed
    }
  }

  override async webSocketError(ws: WebSocket): Promise<void> {
    try {
      ws.close(1011, 'websocket_error');
    } catch {
      // Already closed
    }
  }

  override async fetch(request: Request): Promise<Response> {
    return this.ctx.blockConcurrencyWhile(async () => {
      this.ensureSchema();
      const upgradeHeader = request.headers.get('Upgrade')?.toLowerCase();
      if (upgradeHeader !== 'websocket') {
        return Response.json(await this.ping());
      }

      const orgId = request.headers.get('X-Aegis-Org-Id')?.trim() ?? '';
      const zoneId = request.headers.get('X-Aegis-Zone-Id')?.trim() ?? '';
      const adminId = request.headers.get('X-Aegis-Admin-Id')?.trim() ?? '';
      const ticketId = request.headers.get('X-Aegis-Ticket-Id')?.trim() ?? '';
      const expiresAtSec = Number(request.headers.get('X-Aegis-Expires-At') ?? '0');
      const expectedGenRaw = request.headers.get('X-Aegis-Expected-Generation');
      const expectedGeneration =
        expectedGenRaw !== null ? Number(expectedGenRaw) : null;
      const ticketRevGenRaw = request.headers.get('X-Aegis-Ticket-Revocation-Gen');
      const ticketRevocationGen =
        ticketRevGenRaw !== null ? Number(ticketRevGenRaw) : null;

      // P8-7: Enforce ticket expiry inside the DO using its own trusted clock
      const nowMs = this.getAuthoritativeNowMs();
      const nowSec = Math.floor(nowMs / 1000);
      const scope = this.verifyBoundScope(orgId, zoneId, nowMs);
      if (
        !scope.ok ||
        !adminId ||
        !ticketId ||
        !Number.isFinite(expiresAtSec) ||
        expiresAtSec <= 0
      ) {
        return Response.json(
          { error: 'Forbidden WebSocket telemetry context', code: 'forbidden' },
          { status: 403 },
        );
      }

      if (nowSec > expiresAtSec) {
        return Response.json(
          { error: 'WebSocket telemetry ticket has expired', code: 'ws_ticket_expired' },
          { status: 401 },
        );
      }

      // P8-7 / E2.3: Reconcile authoritative D1 revocation state and acquire bounded telemetry lease
      const auth = await this.reconcileAuthoritativeRevocation(
        scope.orgId,
        scope.zoneId,
        nowMs,
        { renewLease: true },
      );
      if (!auth.ok) {
        return Response.json(
          { error: 'Telemetry authorization unavailable', code: 'authorization_unavailable' },
          { status: 503 },
        );
      }
      if (auth.reconciled) {
        this.closeStaleTelemetrySockets(
          auth.d1RevocationGen,
          auth.doGeneration,
        );
      }

      // Reject upgrades during lockdown (DO state or D1 status)
      const lockdownRow = this.ctx.storage.sql
        .exec<{ found: number }>(
          "SELECT 1 AS found FROM locks_state WHERE lock_state = 'LOCKDOWN' LIMIT 1",
        )
        .toArray()[0];
      if (lockdownRow || auth.zoneStatus !== 'normal') {
        this.updateDoTelemetryLease(0);
        return Response.json(
          { error: 'Telemetry unavailable during zone lockdown', code: 'zone_unavailable' },
          { status: 403 },
        );
      }

      if (!Number.isFinite(auth.leaseUntilMs) || auth.leaseUntilMs <= nowMs) {
        this.updateDoTelemetryLease(0);
        return Response.json(
          { error: 'Telemetry authorization lease unavailable', code: 'telemetry_lease_unavailable' },
          { status: 503 },
        );
      }

      if (
        ticketRevocationGen !== null &&
        (!Number.isFinite(ticketRevocationGen) ||
          ticketRevocationGen < auth.d1RevocationGen)
      ) {
        return Response.json(
          { error: 'WebSocket telemetry ticket has been revoked', code: 'ws_ticket_revoked' },
          { status: 403 },
        );
      }

      if (
        expectedGeneration !== null &&
        (!Number.isFinite(expectedGeneration) ||
          auth.doGeneration !== expectedGeneration)
      ) {
        return Response.json(
          { error: 'WebSocket telemetry ticket has been revoked', code: 'ws_ticket_revoked' },
          { status: 403 },
        );
      }

      const pair = new WebSocketPair();
      const [client, server] = Object.values(pair) as [WebSocket, WebSocket];

      const attachment: WsTelemetryAttachment = {
        orgId: scope.orgId,
        zoneId: scope.zoneId,
        adminId,
        ticketId,
        expiresAtSec,
        d1RevocationGen: auth.d1RevocationGen,
        doGeneration: auth.doGeneration,
      };
      this.ctx.acceptWebSocket(server, [`zone:${scope.zoneId}`, `admin:${adminId}`]);
      server.serializeAttachment(attachment);

      const doorRows = this.ctx.storage.sql
        .exec<LockStateRow>('SELECT * FROM locks_state ORDER BY name ASC')
        .toArray();
      server.send(
        JSON.stringify({
          type: 'telemetry_snapshot',
          orgId: scope.orgId,
          zoneId: scope.zoneId,
          readOnly: true,
          locks: doorRows.map((r) => mapDoorStatus(scope.orgId, scope.zoneId, r, nowMs)),
          timestamp: nowMs,
        }),
      );

      return new Response(null, { status: 101, webSocket: client });
    });
  }
}
