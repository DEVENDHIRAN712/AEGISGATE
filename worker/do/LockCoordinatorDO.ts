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
): LockLiveStatus {
  return {
    doorId: row.door_id,
    orgId,
    zoneId,
    name: row.name,
    registryStatus: row.registry_status,
    lockState: row.lock_state,
    relockTtlSec: row.relock_ttl_sec,
    unlockedBy: row.unlocked_by,
    unlockedDecisionId: row.unlocked_decision_id,
    unlockedAt: row.unlocked_at,
    relockAt: row.relock_at,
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
  private initialized = false;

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
    });
    this.initialized = true;
  }

  private verifyBoundScope(
    orgId: string,
    zoneId: string,
    nowMs: number,
  ): { ok: true; orgId: string; zoneId: string } | { ok: false; error: string } {
    const cleanOrg = orgId.trim();
    const cleanZone = zoneId.trim();
    if (!cleanOrg || !cleanZone) {
      return { ok: false, error: 'do_identity_missing' };
    }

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

  private async recoverExpiredAndMissingAlarms(nowMs: number): Promise<LockLiveStatus[]> {
    let relocked: LockLiveStatus[] = [];
    this.ctx.storage.transactionSync(() => {
      relocked = this.processExpiredRelocks(nowMs);
    });
    const nextRelock = this.getNextRelockDeadlineMs();
    if (nextRelock !== null) {
      await this.ensureAlarmArmedForDeadline(Math.max(nextRelock, nowMs + 1));
    } else if (relocked.length > 0 || (await this.ctx.storage.getAlarm()) !== null) {
      await this.ctx.storage.deleteAlarm();
    }
    return relocked;
  }

  private processExpiredRelocks(nowMs: number): LockLiveStatus[] {
    const bound = this.getBoundIdentity();
    if (!bound) return [];

    const dueRows = this.ctx.storage.sql
      .exec<LockStateRow>(
        `SELECT * FROM locks_state
         WHERE lock_state = 'UNLOCKED' AND relock_at IS NOT NULL AND relock_at <= ?`,
        nowMs,
      )
      .toArray();

    const relocked: LockLiveStatus[] = [];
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
        this.broadcastTelemetry({
          type: 'lock_state_changed',
          event: 'AUTO_RELOCK',
          door: mapped,
          timestamp: nowMs,
        });
      }
    }
    return relocked;
  }

  private broadcastTelemetry(payload: Record<string, unknown>): void {
    const nowSec = Math.floor(Date.now() / 1000);
    const frame = JSON.stringify(payload);
    for (const ws of this.ctx.getWebSockets()) {
      const att = ws.deserializeAttachment() as WsTelemetryAttachment | null;
      if (att && nowSec > att.expiresAtSec) {
        try {
          ws.send(
            JSON.stringify({
              type: 'telemetry_closed',
              reason: 'ticket_expired',
            }),
          );
        } catch {
          // Ignore send errors on closing socket
        }
        try {
          ws.close(4001, 'ticket_expired');
        } catch {
          // Ignore already closed
        }
        continue;
      }
      try {
        ws.send(frame);
      } catch {
        // Ignore stale client socket errors
      }
    }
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
    affectedDoorsCount?: number;
    errorCode?: string | null;
  }> {
    return this.ctx.blockConcurrencyWhile(async () => {
      this.ensureSchema();
      const nowMs = input.nowMs ?? Date.now();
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
      const nowMs = input.nowMs ?? Date.now();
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
    return this.ctx.blockConcurrencyWhile(async () => {
      this.ensureSchema();
      const nowMs = input.nowMs ?? Date.now();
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
          await this.rescheduleNextRelockAlarm();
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
      this.broadcastTelemetry({
        type: 'lock_state_changed',
        event: existingRows.length === 0 ? 'DOOR_REGISTERED' : 'DOOR_UPDATED',
        door,
        timestamp: nowMs,
      });
      return { ok: true, door };
    });
  }

  async getDoorStatus(
    orgId: string,
    zoneId: string,
    doorId: string,
    nowMs = Date.now(),
  ): Promise<{ ok: boolean; error?: string; door?: LockLiveStatus }> {
    return this.ctx.blockConcurrencyWhile(async () => {
      this.ensureSchema();
      const scope = this.verifyBoundScope(orgId, zoneId, nowMs);
      if (!scope.ok) return { ok: false, error: scope.error };

      try {
        await this.recoverExpiredAndMissingAlarms(nowMs);
      } catch {
        // Best-effort alarm recovery on status read; processExpiredRelocks already committed
      }

      const rows = this.ctx.storage.sql
        .exec<LockStateRow>(
          'SELECT * FROM locks_state WHERE door_id = ? LIMIT 1',
          doorId,
        )
        .toArray();
      if (rows.length === 0) {
        return { ok: false, error: 'door_not_initialized_in_do' };
      }
      return { ok: true, door: mapDoorStatus(scope.orgId, scope.zoneId, rows[0]) };
    });
  }

  async listZoneDoorStatuses(
    orgId: string,
    zoneId: string,
    nowMs = Date.now(),
  ): Promise<{ ok: boolean; error?: string; doors: LockLiveStatus[] }> {
    return this.ctx.blockConcurrencyWhile(async () => {
      this.ensureSchema();
      const scope = this.verifyBoundScope(orgId, zoneId, nowMs);
      if (!scope.ok) return { ok: false, error: scope.error, doors: [] };

      try {
        await this.recoverExpiredAndMissingAlarms(nowMs);
      } catch {
        // Best-effort alarm recovery on status read; processExpiredRelocks already committed
      }

      const rows = this.ctx.storage.sql
        .exec<LockStateRow>('SELECT * FROM locks_state ORDER BY name ASC')
        .toArray();
      return {
        ok: true,
        doors: rows.map((r) => mapDoorStatus(scope.orgId, scope.zoneId, r)),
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
    return this.ctx.blockConcurrencyWhile(async () => {
      this.ensureSchema();
      const nowMs = input.nowMs ?? Date.now();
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
      this.processExpiredRelocks(nowMs);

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
      const relockAtMs = nowMs + effectiveTtl * 1000;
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

      this.broadcastTelemetry({
        type: 'lock_state_changed',
        event: 'DOOR_UNLOCKED',
        door: updatedDoor,
        relockAt: relockAtMs,
        timestamp: nowMs,
      });

      return {
        ok: true,
        lockTransition: 'LOCKED_TO_UNLOCKED',
        resultingState: 'UNLOCKED',
        reasonCode: 'authorized_unlock',
        relockAt: relockAtMs,
        door: updatedDoor,
      };
    });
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
      const nowMs = input.nowMs ?? Date.now();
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
      const nowMs = input.nowMs ?? Date.now();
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
      const nowMs = input.nowMs ?? Date.now();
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
    return this.ctx.blockConcurrencyWhile(async () => {
      this.ensureSchema();
      const nowMs = input.nowMs ?? Date.now();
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
        await this.rescheduleNextRelockAlarm();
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
      this.broadcastTelemetry({
        type: 'lock_state_changed',
        event: 'DOOR_MANUAL_LOCK',
        door: mapped,
        timestamp: nowMs,
      });
      return { ok: true, door: mapped };
    });
  }

  async activateZoneLockdown(input: {
    orgId: string;
    zoneId: string;
    actorAdminId: string;
    reason: string;
    intentId?: string;
    nowMs?: number;
  }): Promise<{ ok: boolean; error?: string; doors: LockLiveStatus[] }> {
    return this.ctx.blockConcurrencyWhile(async () => {
      this.ensureSchema();
      const nowMs = input.nowMs ?? Date.now();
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
        });
      } catch {
        return { ok: false, error: 'do_transaction_failed', doors: [] };
      }

      try {
        await this.rescheduleNextRelockAlarm();
      } catch {
        // Alarm scheduling is best-effort post-commit; committed state & intent are durable.
      }

      this.broadcastTelemetry({
        type: 'zone_lockdown',
        event: 'ZONE_LOCKDOWN_ACTIVATED',
        orgId: scope.orgId,
        zoneId: scope.zoneId,
        reason: input.reason,
        doors,
        timestamp: nowMs,
      });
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
    return this.ctx.blockConcurrencyWhile(async () => {
      this.ensureSchema();
      const nowMs = input.nowMs ?? Date.now();
      const scope = this.verifyBoundScope(input.orgId, input.zoneId, nowMs);
      if (!scope.ok) return { ok: false, error: scope.error, doors: [] };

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
        return { ok: false, error: 'do_transaction_failed', doors: [] };
      }

      try {
        await this.rescheduleNextRelockAlarm();
      } catch {
        // Alarm scheduling is best-effort post-commit; committed state & intent are durable.
      }

      this.broadcastTelemetry({
        type: 'zone_lockdown_released',
        event: 'ZONE_LOCKDOWN_RELEASED',
        orgId: scope.orgId,
        zoneId: scope.zoneId,
        reason: input.reason,
        doors,
        timestamp: nowMs,
      });

      return { ok: true, doors };
    });
  }

  async closeTelemetryConnections(
    orgId: string,
    zoneId: string,
    reason: string,
    nowMs = Date.now(),
  ): Promise<{ ok: boolean; error?: string; closedCount: number }> {
    this.ensureSchema();
    const scope = this.verifyBoundScope(orgId, zoneId, nowMs);
    if (!scope.ok) return { ok: false, error: scope.error, closedCount: 0 };

    const count = this.ctx.getWebSockets().length;
    this.closeAllTelemetry(4003, reason);
    return { ok: true, closedCount: count };
  }

  async getRecentEvents(
    orgId: string,
    zoneId: string,
    limit = 50,
    nowMs = Date.now(),
  ): Promise<{
    ok: boolean;
    error?: string;
    events: Record<string, SqlStorageValue>[];
  }> {
    this.ensureSchema();
    const scope = this.verifyBoundScope(orgId, zoneId, nowMs);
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
    await this.ctx.blockConcurrencyWhile(async () => {
      this.ensureSchema();
      const nowMs = Date.now();
      this.ctx.storage.transactionSync(() => {
        this.processExpiredRelocks(nowMs);
      });
      await this.rescheduleNextRelockAlarm(nowMs);
    });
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

    const nowMs = Date.now();
    const scope = this.verifyBoundScope(orgId, zoneId, nowMs);
    if (!scope.ok || !adminId || !ticketId || !Number.isFinite(expiresAtSec)) {
      return Response.json(
        { error: 'Forbidden WebSocket telemetry context', code: 'forbidden' },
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
        locks: doorRows.map((r) => mapDoorStatus(scope.orgId, scope.zoneId, r)),
        timestamp: nowMs,
      }),
    );

    return new Response(null, { status: 101, webSocket: client });
  }
}
