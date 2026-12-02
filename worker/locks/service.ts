import type {
  LockAccessExecutionResponse,
  LockAccessHistoryRecord,
  LockAdminActionRecord,
  LockAdminActionType,
  LockLiveStatus,
  LockTransitionOutcome,
  LockTwinState,
  SmartLockRecord,
  SmartLockRegistryStatus,
  SmartLockWithStatus,
} from '../../shared/types/locks';
import type { ZoneStatus } from '../../shared/types/rbac';
import { AuthError } from '../auth/jwt';
import {
  encodeDoKey,
  getRiskWindowStub,
  validateDoIdentifier,
} from '../do/keys';
import type { Env } from '../env';
import { sha256Hex } from '../devices/crypto';
import { verifySignedDeviceRequest } from '../devices/requestAuth';
import { evaluateZeroTrustPolicy } from '../policy/pdp';
import { assertNoForgedPostureHeaders } from '../posture/engine';
import {
  classifySecurityEventSeverity,
  recordSecurityEvent,
} from '../security/events';
import { HttpError, optionalString } from '../utils/http';

export interface SmartLockDbRow {
  id: string;
  org_id: string;
  zone_id: string;
  name: string;
  description: string;
  do_instance_key: string;
  relock_ttl_sec: number;
  status: SmartLockRegistryStatus;
  sync_status?: 'PENDING_SYNC' | 'SYNCED' | 'FAILED';
  offline_mode: number;
  created_by: string;
  updated_by: string;
  created_at: number;
  updated_at: number;
}

interface LockHistoryDbRow {
  id: string;
  org_id: string;
  request_id: string;
  decision_id: string;
  actor_admin_id: string | null;
  employee_id: string | null;
  device_id: string | null;
  door_id: string;
  zone_id: string;
  access_decision: 'ALLOW' | 'DENY';
  lock_transition: LockTransitionOutcome;
  resulting_state: LockTwinState;
  reason_code: string;
  recorded_at: number;
}

interface LockAdminActionDbRow {
  id: string;
  org_id: string;
  actor_admin_id: string;
  zone_id: string;
  door_id: string | null;
  action_type: LockAdminActionType;
  reason: string;
  affected_doors_count: number;
  created_at: number;
}

export { validateDoIdentifier };

export function getLockCoordinatorKey(orgId: string, zoneId: string): string {
  return encodeDoKey('lock', orgId, zoneId);
}

export function getLockCoordinatorStub(env: Env, orgId: string, zoneId: string) {
  const id = env.LOCK_COORDINATOR.idFromName(getLockCoordinatorKey(orgId, zoneId));
  return env.LOCK_COORDINATOR.get(id);
}

export function mapSmartLockRow(row: SmartLockDbRow): SmartLockRecord {
  return {
    id: row.id,
    orgId: row.org_id,
    zoneId: row.zone_id,
    name: row.name,
    description: row.description,
    doInstanceKey: row.do_instance_key,
    relockTtlSec: row.relock_ttl_sec,
    status: row.status,
    offlineMode: row.offline_mode === 1,
    createdBy: row.created_by,
    updatedBy: row.updated_by,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function defaultFailSafeStatus(door: SmartLockDbRow, zoneStatus?: ZoneStatus): LockLiveStatus {
  const state: LockTwinState =
    zoneStatus === 'lockdown'
      ? 'LOCKDOWN'
      : door.offline_mode === 1
        ? 'OFFLINE'
        : 'LOCKED';
  return {
    doorId: door.id,
    orgId: door.org_id,
    zoneId: door.zone_id,
    name: door.name,
    registryStatus: door.status,
    lockState: state,
    relockTtlSec: door.relock_ttl_sec,
    unlockedBy: null,
    unlockedDecisionId: null,
    unlockedAt: null,
    relockAt: null,
    lockdownReason: zoneStatus === 'lockdown' ? 'Zone lockdown active' : null,
    version: 0,
    updatedAt: door.updated_at,
  };
}

export async function recordLockAdminAction(
  db: D1Database,
  params: {
    orgId: string;
    actorAdminId: string;
    zoneId: string;
    doorId?: string | null;
    actionType: LockAdminActionType;
    reason: string;
    affectedDoorsCount: number;
    createdAtSec: number;
  },
): Promise<string> {
  const id = `lact-${crypto.randomUUID()}`;
  await db
    .prepare(
      `INSERT INTO lock_admin_actions (
         id, org_id, actor_admin_id, zone_id, door_id, action_type, reason, affected_doors_count, created_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      id,
      params.orgId,
      params.actorAdminId,
      params.zoneId,
      params.doorId ?? null,
      params.actionType,
      params.reason,
      params.affectedDoorsCount,
      params.createdAtSec,
    )
    .run();
  return id;
}

export function sanitizeUntrustedHeader(
  raw: string | null,
  maxLength = 64,
): string | null {
  if (!raw) return null;
  const cleaned = raw
    .replace(/[\x00-\x1f\x7f]/g, '')
    .trim()
    .slice(0, maxLength);
  return cleaned.length > 0 ? cleaned : null;
}

export interface AdminActionIntentParams {
  intentId: string;
  orgId: string;
  actorAdminId: string;
  zoneId: string;
  doorId?: string | null;
  actionType: LockAdminActionType;
  reason: string;
  payloadJson?: string | null;
  nowSec: number;
}

interface AdminActionIntentDbRow {
  id: string;
  org_id: string;
  actor_admin_id: string;
  zone_id: string;
  door_id: string | null;
  action_type: LockAdminActionType;
  reason: string;
  payload_json: string | null;
  status: 'PENDING' | 'DO_COMMITTED' | 'FAILED' | 'FINALIZED';
  affected_doors_count: number;
  audit_action_id: string | null;
  last_error: string | null;
  created_at: number;
  updated_at: number;
}

export function buildInsertAdminActionIntentStmt(
  db: D1Database,
  params: AdminActionIntentParams,
): D1PreparedStatement {
  return db
    .prepare(
      `INSERT INTO lock_admin_action_intents (
         id, org_id, actor_admin_id, zone_id, door_id, action_type, reason, payload_json,
         status, affected_doors_count, audit_action_id, last_error, created_at, updated_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'PENDING', 0, NULL, NULL, ?, ?)`,
    )
    .bind(
      params.intentId,
      params.orgId,
      params.actorAdminId,
      params.zoneId,
      params.doorId ?? null,
      params.actionType,
      params.reason,
      params.payloadJson ?? null,
      params.nowSec,
      params.nowSec,
    );
}

export async function createAdminActionIntent(
  db: D1Database,
  params: Omit<AdminActionIntentParams, 'intentId'>,
): Promise<string> {
  const intentId = `lint-${crypto.randomUUID()}`;
  await buildInsertAdminActionIntentStmt(db, { ...params, intentId }).run();
  return intentId;
}

export class CoordinatorRejectionError extends HttpError {
  constructor(status: number, code: string, message: string) {
    super(status, code, message);
    this.name = 'CoordinatorRejectionError';
  }
}

const AMBIGUOUS_ADMIN_RPC_PREFIX = 'ambiguous_do_rpc:';

export async function markAdminActionIntentCommitted(
  db: D1Database,
  params: {
    orgId: string;
    intentId: string;
    affectedDoorsCount: number;
    nowSec: number;
    lastError?: string | null;
    payloadJson?: string | null;
  },
): Promise<void> {
  await db
    .prepare(
      `UPDATE lock_admin_action_intents
       SET status = 'DO_COMMITTED',
           affected_doors_count = ?,
           payload_json = COALESCE(?, payload_json),
           last_error = ?,
           updated_at = ?
       WHERE org_id = ? AND id = ? AND status IN ('PENDING', 'DO_COMMITTED')`,
    )
    .bind(
      params.affectedDoorsCount,
      params.payloadJson ?? null,
      params.lastError ? params.lastError.slice(0, 256) : null,
      params.nowSec,
      params.orgId,
      params.intentId,
    )
    .run();
}

export async function markAdminActionIntentAmbiguousPending(
  db: D1Database,
  params: {
    orgId: string;
    intentId: string;
    nowSec: number;
    lastError?: string | null;
    payloadJson?: string | null;
  },
): Promise<void> {
  const marker = `${AMBIGUOUS_ADMIN_RPC_PREFIX}${params.lastError ?? 'rpc_timeout'}`.slice(
    0,
    256,
  );
  await db
    .prepare(
      `UPDATE lock_admin_action_intents
       SET payload_json = COALESCE(?, payload_json),
           last_error = ?,
           updated_at = ?
       WHERE org_id = ? AND id = ? AND status = 'PENDING'`,
    )
    .bind(
      params.payloadJson ?? null,
      marker,
      params.nowSec,
      params.orgId,
      params.intentId,
    )
    .run();
}

export async function markAdminActionIntentFailed(
  db: D1Database,
  params: {
    orgId: string;
    intentId: string;
    nowSec: number;
    lastError?: string | null;
  },
): Promise<void> {
  await db
    .prepare(
      `UPDATE lock_admin_action_intents
       SET status = 'FAILED',
           last_error = ?,
           updated_at = ?
       WHERE org_id = ? AND id = ? AND status = 'PENDING'`,
    )
    .bind(
      params.lastError ? params.lastError.slice(0, 256) : null,
      params.nowSec,
      params.orgId,
      params.intentId,
    )
    .run();
}

export async function handleAdminCoordinatorError(
  db: D1Database,
  params: {
    err: unknown;
    orgId: string;
    intentId: string;
    nowSec: number;
    ambiguousMessage: string;
    payloadJson?: string | null;
    onDeterministicRejection?: () => Promise<void>;
  },
): Promise<never> {
  if (params.err instanceof CoordinatorRejectionError) {
    try {
      await params.onDeterministicRejection?.();
      await markAdminActionIntentFailed(db, {
        orgId: params.orgId,
        intentId: params.intentId,
        nowSec: params.nowSec,
        lastError: params.err.code,
      });
    } catch {
      // Preserve primary error
    }
    throw params.err;
  }

  try {
    await markAdminActionIntentAmbiguousPending(db, {
      orgId: params.orgId,
      intentId: params.intentId,
      nowSec: params.nowSec,
      lastError:
        params.err instanceof Error ? params.err.message : 'do_rpc_exception',
      payloadJson: params.payloadJson,
    });
  } catch {
    // Keep PENDING intact even if error annotation fails
  }
  throw new HttpError(503, 'admin_action_ambiguous', params.ambiguousMessage);
}

export async function finalizeAdminActionWithAudit(
  db: D1Database,
  params: {
    orgId: string;
    intentId: string;
    actorAdminId: string;
    zoneId: string;
    doorId?: string | null;
    actionType: LockAdminActionType;
    reason: string;
    affectedDoorsCount: number;
    nowSec: number;
    extraStatements?: D1PreparedStatement[];
  },
): Promise<string> {
  const auditActionId = `lact-${params.intentId}`;
  const statements: D1PreparedStatement[] = [
    ...(params.extraStatements ?? []),
    db
      .prepare(
        `INSERT INTO lock_admin_actions (
           id, org_id, actor_admin_id, zone_id, door_id, action_type, reason, affected_doors_count, created_at
         )
         SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?
         WHERE EXISTS (
           SELECT 1 FROM lock_admin_action_intents
           WHERE id = ? AND org_id = ? AND status IN ('PENDING', 'DO_COMMITTED')
         )
         AND NOT EXISTS (
           SELECT 1 FROM lock_admin_actions WHERE id = ?
         )`,
      )
      .bind(
        auditActionId,
        params.orgId,
        params.actorAdminId,
        params.zoneId,
        params.doorId ?? null,
        params.actionType,
        params.reason,
        params.affectedDoorsCount,
        params.nowSec,
        params.intentId,
        params.orgId,
        auditActionId,
      ),
    db
      .prepare(
        `UPDATE lock_admin_action_intents
         SET status = 'FINALIZED',
             affected_doors_count = ?,
             audit_action_id = ?,
             last_error = NULL,
             updated_at = ?
         WHERE org_id = ? AND id = ? AND status IN ('PENDING', 'DO_COMMITTED')`,
      )
      .bind(
        params.affectedDoorsCount,
        auditActionId,
        params.nowSec,
        params.orgId,
        params.intentId,
      ),
  ];

  const batchResults = await db.batch(statements);
  const updateResult = batchResults[batchResults.length - 1];
  if ((updateResult?.meta?.changes ?? 0) === 0) {
    const current = await db
      .prepare(
        'SELECT status, audit_action_id FROM lock_admin_action_intents WHERE id = ? AND org_id = ? LIMIT 1',
      )
      .bind(params.intentId, params.orgId)
      .first<{ status: string; audit_action_id: string | null }>();
    if (current?.status === 'FINALIZED') {
      return current.audit_action_id ?? auditActionId;
    }
    throw new HttpError(
      409,
      'intent_not_finalizable',
      `Admin action intent '${params.intentId}' is in '${current?.status ?? 'MISSING'}' state and cannot be finalized`,
    );
  }
  return auditActionId;
}

function buildIntentFinalizationExtraStatements(
  db: D1Database,
  intent: AdminActionIntentDbRow,
): D1PreparedStatement[] {
  const statements: D1PreparedStatement[] = [];
  const activeIntentGuardSql = `EXISTS (
    SELECT 1 FROM lock_admin_action_intents
    WHERE id = ? AND org_id = ? AND status IN ('PENDING', 'DO_COMMITTED')
  )`;

  if (intent.action_type === 'ZONE_LOCKDOWN_RELEASED') {
    statements.push(
      db
        .prepare(
          `UPDATE zones SET status = 'normal'
           WHERE id = ? AND org_id = ? AND status = 'lockdown'
             AND ${activeIntentGuardSql}`,
        )
        .bind(intent.zone_id, intent.org_id, intent.id, intent.org_id),
    );
  } else if (
    intent.action_type === 'ZONE_LOCKDOWN_ACTIVATED' &&
    intent.payload_json
  ) {
    try {
      const payload = JSON.parse(intent.payload_json) as {
        d1RevocationGen?: number | null;
      };
      if (
        typeof payload.d1RevocationGen === 'number' &&
        Number.isFinite(payload.d1RevocationGen)
      ) {
        statements.push(
          db
            .prepare(
              `UPDATE zones
               SET telemetry_revocation_pending = 0,
                   telemetry_lease_until_ms = 0
               WHERE id = ? AND org_id = ? AND telemetry_revocation_gen <= ?
                 AND ${activeIntentGuardSql}`,
            )
            .bind(
              intent.zone_id,
              intent.org_id,
              payload.d1RevocationGen,
              intent.id,
              intent.org_id,
            ),
        );
      }
    } catch {
      // Malformed payload_json falls through safely
    }
  } else if (intent.action_type === 'DOOR_REGISTERED' && intent.door_id) {
    statements.push(
      db
        .prepare(
          `UPDATE smart_locks
           SET status = 'active', sync_status = 'SYNCED', updated_at = ?
           WHERE id = ? AND org_id = ?
             AND ${activeIntentGuardSql}`,
        )
        .bind(
          intent.created_at,
          intent.door_id,
          intent.org_id,
          intent.id,
          intent.org_id,
        ),
    );
  } else if (
    intent.action_type === 'DOOR_UPDATED' &&
    intent.door_id &&
    intent.payload_json
  ) {
    const payload = JSON.parse(intent.payload_json) as {
      name: string;
      description: string;
      relockTtlSec: number;
      offlineMode: boolean;
      updatedBy: string;
      updatedAt: number;
    };
    statements.push(
      db
        .prepare(
          `UPDATE smart_locks
           SET name = ?, description = ?, relock_ttl_sec = ?, offline_mode = ?,
               sync_status = 'SYNCED', updated_by = ?, updated_at = ?
           WHERE id = ? AND org_id = ?
             AND ${activeIntentGuardSql}`,
        )
        .bind(
          payload.name,
          payload.description,
          payload.relockTtlSec,
          payload.offlineMode ? 1 : 0,
          payload.updatedBy,
          payload.updatedAt,
          intent.door_id,
          intent.org_id,
          intent.id,
          intent.org_id,
        ),
    );
  } else if (
    intent.action_type === 'DOOR_DEACTIVATED' &&
    intent.door_id &&
    intent.payload_json
  ) {
    const payload = JSON.parse(intent.payload_json) as {
      updatedBy: string;
      updatedAt: number;
    };
    statements.push(
      db
        .prepare(
          `UPDATE smart_locks
           SET status = 'inactive', sync_status = 'SYNCED', updated_by = ?, updated_at = ?
           WHERE id = ? AND org_id = ?
             AND ${activeIntentGuardSql}`,
        )
        .bind(
          payload.updatedBy,
          payload.updatedAt,
          intent.door_id,
          intent.org_id,
          intent.id,
          intent.org_id,
        ),
    );
  }
  return statements;
}

function doesReconciledOpFingerprintMatch(
  intent: AdminActionIntentDbRow,
  actualOpFingerprint: string | null | undefined,
): boolean {
  if (actualOpFingerprint == null) return true;
  if (intent.action_type === 'DOOR_MANUAL_LOCK') {
    return actualOpFingerprint === `${intent.door_id}|manual_relock`;
  }
  if (intent.action_type === 'ZONE_LOCKDOWN_ACTIVATED') {
    return actualOpFingerprint === 'zone_lockdown';
  }
  if (intent.action_type === 'ZONE_LOCKDOWN_RELEASED') {
    return actualOpFingerprint === 'zone_release';
  }
  if (intent.action_type === 'DOOR_UPDATED' && intent.payload_json) {
    try {
      const p = JSON.parse(intent.payload_json) as {
        name: string;
        relockTtlSec: number;
        offlineMode: boolean;
      };
      const ttlOffline = `${p.relockTtlSec}|${p.offlineMode ? 1 : 0}`;
      return (
        actualOpFingerprint.startsWith(`${p.name}|`) &&
        (actualOpFingerprint.endsWith(`|${ttlOffline}|0`) ||
          actualOpFingerprint.endsWith(`|${ttlOffline}|1`))
      );
    } catch {
      return false;
    }
  }
  if (intent.action_type === 'DOOR_DEACTIVATED') {
    return actualOpFingerprint.includes('|inactive|');
  }
  return true;
}

export async function reconcilePendingAdminActionAudits(
  env: Env,
  orgId: string,
  nowSec = Math.floor(Date.now() / 1000),
  options: { includeFreshPending?: boolean } = {},
): Promise<{ finalizedCount: number; failedCount: number }> {
  const pendingRes = await env.DB.prepare(
    `SELECT * FROM lock_admin_action_intents
     WHERE org_id = ? AND status IN ('DO_COMMITTED', 'PENDING')
     ORDER BY created_at ASC
     LIMIT 50`,
  )
    .bind(orgId)
    .all<AdminActionIntentDbRow>();

  const intents = pendingRes.results ?? [];
  let finalizedCount = 0;
  let failedCount = 0;
  const nowMs = nowSec * 1000;

  for (const intent of intents) {
    if (intent.status === 'DO_COMMITTED') {
      const extraStatements = buildIntentFinalizationExtraStatements(
        env.DB,
        intent,
      );
      await finalizeAdminActionWithAudit(env.DB, {
        orgId: intent.org_id,
        intentId: intent.id,
        actorAdminId: intent.actor_admin_id,
        zoneId: intent.zone_id,
        doorId: intent.door_id,
        actionType: intent.action_type,
        reason: intent.reason,
        affectedDoorsCount: intent.affected_doors_count,
        nowSec: intent.created_at,
        extraStatements,
      });
      finalizedCount += 1;
      continue;
    }

    // PENDING intent: skip fresh in-flight intents unless already marked ambiguous RPC or explicitly requested
    const isAmbiguousRpc =
      intent.last_error?.startsWith(AMBIGUOUS_ADMIN_RPC_PREFIX) === true;
    if (
      !options.includeFreshPending &&
      !isAmbiguousRpc &&
      nowSec - intent.updated_at < 10
    ) {
      continue;
    }

    const stub = getLockCoordinatorStub(env, intent.org_id, intent.zone_id);
    try {
      const outcomeRes = await stub.getAdminIntentOutcome({
        orgId: intent.org_id,
        zoneId: intent.zone_id,
        intentId: intent.id,
        nowMs,
      });

      if (!outcomeRes.ok) {
        // DO failed tenant/scope validation or cannot establish outcome: fail closed, leave PENDING
        continue;
      }

      if (outcomeRes.found) {
        const metadataMatches =
          outcomeRes.actionType === intent.action_type &&
          outcomeRes.actorAdminId === intent.actor_admin_id &&
          (intent.door_id === null || outcomeRes.doorId === intent.door_id) &&
          doesReconciledOpFingerprintMatch(intent, outcomeRes.opFingerprint);

        if (!metadataMatches) {
          await markAdminActionIntentFailed(env.DB, {
            orgId: intent.org_id,
            intentId: intent.id,
            nowSec,
            lastError: 'reconciled_intent_metadata_mismatch',
          });
          if (intent.action_type === 'DOOR_REGISTERED' && intent.door_id) {
            await env.DB.prepare(
              `UPDATE smart_locks SET status = 'inactive', sync_status = 'FAILED'
               WHERE id = ? AND org_id = ? AND sync_status = 'PENDING_SYNC'`,
            )
              .bind(intent.door_id, intent.org_id)
              .run();
          }
          failedCount += 1;
          continue;
        }

        if (outcomeRes.status === 'COMMITTED') {
          const extraStatements = buildIntentFinalizationExtraStatements(
            env.DB,
            intent,
          );
          await finalizeAdminActionWithAudit(env.DB, {
            orgId: intent.org_id,
            intentId: intent.id,
            actorAdminId: intent.actor_admin_id,
            zoneId: intent.zone_id,
            doorId: intent.door_id,
            actionType: intent.action_type,
            reason: intent.reason,
            affectedDoorsCount: outcomeRes.affectedDoorsCount ?? 1,
            nowSec: intent.created_at,
            extraStatements,
          });
          finalizedCount += 1;
        } else {
          // REJECTED or CANCELLED in DO
          await markAdminActionIntentFailed(env.DB, {
            orgId: intent.org_id,
            intentId: intent.id,
            nowSec,
            lastError:
              outcomeRes.errorCode ??
              `reconciled_${(outcomeRes.status ?? 'failed').toLowerCase()}`,
          });
          if (intent.action_type === 'DOOR_REGISTERED' && intent.door_id) {
            await env.DB.prepare(
              `UPDATE smart_locks SET status = 'inactive', sync_status = 'FAILED'
               WHERE id = ? AND org_id = ? AND sync_status = 'PENDING_SYNC'`,
            )
              .bind(intent.door_id, intent.org_id)
              .run();
          }
          failedCount += 1;
        }
        continue;
      }

      // Intent not found in DO yet: if stale >= 30s, fence/cancel it in DO before marking FAILED
      if (nowSec - intent.updated_at >= 30) {
        const cancelRes = await stub.cancelAdminIntent({
          orgId: intent.org_id,
          zoneId: intent.zone_id,
          intentId: intent.id,
          actorAdminId: intent.actor_admin_id,
          actionType: intent.action_type,
          doorId: intent.door_id,
          nowMs,
        });
        if (!cancelRes.ok) {
          continue;
        }
        if (cancelRes.outcome === 'COMMITTED') {
          const extraStatements = buildIntentFinalizationExtraStatements(
            env.DB,
            intent,
          );
          await finalizeAdminActionWithAudit(env.DB, {
            orgId: intent.org_id,
            intentId: intent.id,
            actorAdminId: intent.actor_admin_id,
            zoneId: intent.zone_id,
            doorId: intent.door_id,
            actionType: intent.action_type,
            reason: intent.reason,
            affectedDoorsCount: cancelRes.affectedDoorsCount ?? 1,
            nowSec: intent.created_at,
            extraStatements,
          });
          finalizedCount += 1;
        } else {
          await markAdminActionIntentFailed(env.DB, {
            orgId: intent.org_id,
            intentId: intent.id,
            nowSec,
            lastError: cancelRes.errorCode ?? 'reconciled_cancelled_in_do',
          });
          if (intent.action_type === 'DOOR_REGISTERED' && intent.door_id) {
            await env.DB.prepare(
              `UPDATE smart_locks SET status = 'inactive', sync_status = 'FAILED'
               WHERE id = ? AND org_id = ? AND sync_status = 'PENDING_SYNC'`,
            )
              .bind(intent.door_id, intent.org_id)
              .run();
          }
          failedCount += 1;
        }
      }
    } catch {
      // DO unavailable during background reconciliation; leave intent intact for next pass
    }
  }

  return { finalizedCount, failedCount };
}

const STALE_RESERVED_THRESHOLD_SEC = 30;

interface LockAccessRequestDbRow {
  org_id: string;
  request_id: string;
  door_id: string;
  zone_id: string;
  employee_id: string;
  device_id: string;
  requested_action: string;
  request_fingerprint: string;
  actor_admin_id: string;
  status: 'RESERVED' | 'FINALIZED' | 'AMBIGUOUS';
  attempt_generation: number;
  decision_id: string | null;
  access_decision: 'ALLOW' | 'DENY' | null;
  lock_transition: LockTransitionOutcome | null;
  resulting_state: LockTwinState | null;
  relock_at: number | null;
  reason_code: string | null;
  internal_reason_code: string | null;
  http_status: number | null;
  audit_recorded: number;
  created_at: number;
  updated_at: number;
}

export async function computeLockRequestFingerprint(params: {
  orgId: string;
  zoneId: string;
  doorId: string;
  employeeId: string;
  deviceId: string;
  requestedAction: string;
  actorAdminId: string;
}): Promise<string> {
  const canonical = [
    params.orgId,
    params.zoneId,
    params.doorId,
    params.employeeId,
    params.deviceId,
    params.requestedAction,
    params.actorAdminId,
  ].join('\n');
  return sha256Hex(new TextEncoder().encode(canonical));
}

function buildLockHistoryInsertStatement(
  db: D1Database,
  params: {
    orgId: string;
    requestId: string;
    decisionId: string;
    actorAdminId: string | null;
    employeeId: string | null;
    deviceId: string | null;
    doorId: string;
    zoneId: string;
    accessDecision: 'ALLOW' | 'DENY';
    lockTransition: LockTransitionOutcome;
    resultingState: LockTwinState;
    reasonCode: string;
    recordedAtSec: number;
  },
): D1PreparedStatement {
  const id = `lhist-${crypto.randomUUID()}`;
  return db
    .prepare(
      `INSERT INTO lock_access_history (
         id, org_id, request_id, decision_id, actor_admin_id, employee_id, device_id,
         door_id, zone_id, access_decision, lock_transition, resulting_state, reason_code, recorded_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      id,
      params.orgId,
      params.requestId,
      params.decisionId,
      params.actorAdminId,
      params.employeeId,
      params.deviceId,
      params.doorId,
      params.zoneId,
      params.accessDecision,
      params.lockTransition,
      params.resultingState,
      params.reasonCode,
      params.recordedAtSec,
    );
}

async function recordLockHistoryRowStrict(
  db: D1Database,
  params: {
    orgId: string;
    requestId: string;
    decisionId: string;
    actorAdminId: string | null;
    employeeId: string | null;
    deviceId: string | null;
    doorId: string;
    zoneId: string;
    accessDecision: 'ALLOW' | 'DENY';
    lockTransition: LockTransitionOutcome;
    resultingState: LockTwinState;
    reasonCode: string;
    recordedAtSec: number;
  },
): Promise<void> {
  await buildLockHistoryInsertStatement(db, params).run();
}

export async function syncDoorToCoordinator(
  env: Env,
  door: SmartLockDbRow,
  zoneStatus: ZoneStatus,
  actorAdminId: string,
  nowMs: number,
  intent?: { intentId: string; actionType: LockAdminActionType },
): Promise<LockLiveStatus> {
  const stub = getLockCoordinatorStub(env, door.org_id, door.zone_id);
  const res = await stub.syncRegisteredDoor({
    orgId: door.org_id,
    zoneId: door.zone_id,
    doorId: door.id,
    name: door.name,
    registryStatus: door.status,
    relockTtlSec: door.relock_ttl_sec,
    offlineMode: door.offline_mode === 1,
    zoneInLockdown: zoneStatus === 'lockdown',
    actorAdminId,
    intentId: intent?.intentId,
    actionType: intent?.actionType,
    nowMs,
  });
  if (!res.ok || !res.door) {
    throw new CoordinatorRejectionError(
      res.error === 'intent_cancelled' || res.error === 'intent_id_conflict'
        ? 409
        : res.error === 'invalid_relock_ttl' ||
            res.error === 'invalid_clock_timestamp' ||
            res.error === 'do_identity_missing'
          ? 400
          : 500,
      res.error === 'intent_cancelled'
        ? 'intent_cancelled'
        : res.error === 'intent_id_conflict'
          ? 'intent_id_conflict'
          : res.error === 'invalid_relock_ttl' ||
              res.error === 'invalid_clock_timestamp'
            ? res.error
            : 'lock_coordinator_error',
      `Failed to synchronize door with LockCoordinatorDO (${res.error ?? 'unknown'})`,
    );
  }
  return res.door;
}

export async function fetchDoorWithLiveStatus(
  env: Env,
  orgId: string,
  doorId: string,
  nowMs = Date.now(),
): Promise<SmartLockWithStatus> {
  const row = await env.DB.prepare(
    'SELECT * FROM smart_locks WHERE id = ? AND org_id = ? LIMIT 1',
  )
    .bind(doorId, orgId)
    .first<SmartLockDbRow>();
  if (!row) {
    throw new HttpError(
      404,
      'door_not_found',
      'Smart lock door not found in active organization',
    );
  }

  const zone = await env.DB.prepare(
    'SELECT status FROM zones WHERE id = ? AND org_id = ? LIMIT 1',
  )
    .bind(row.zone_id, orgId)
    .first<{ status: ZoneStatus }>();

  const syncStatus = row.sync_status ?? 'SYNCED';
  let liveStatus: LockLiveStatus;
  if (syncStatus !== 'SYNCED') {
    // Unsynced / failed / pending registrations must never auto-initialize the DO on GET
    liveStatus = {
      ...defaultFailSafeStatus(row, zone?.status),
      lockState: zone?.status === 'lockdown' ? 'LOCKDOWN' : 'OFFLINE',
    };
  } else {
    try {
      const stub = getLockCoordinatorStub(env, orgId, row.zone_id);
      const res = await stub.getDoorStatus(orgId, row.zone_id, row.id, nowMs);
      if (res.ok && res.door) {
        liveStatus = res.door;
      } else {
        // Fail-safe OFFLINE when DO record is missing/uninitialized; GET never mutates DO state
        liveStatus = {
          ...defaultFailSafeStatus(row, zone?.status),
          lockState: zone?.status === 'lockdown' ? 'LOCKDOWN' : 'OFFLINE',
        };
      }
    } catch {
      liveStatus = {
        ...defaultFailSafeStatus(row, zone?.status),
        lockState: zone?.status === 'lockdown' ? 'LOCKDOWN' : 'OFFLINE',
      };
    }
  }

  return { door: mapSmartLockRow(row), liveStatus };
}

interface DoorAccessAuditOutcome {
  requestId: string;
  decisionId: string;
  accessDecision: 'ALLOW' | 'DENY';
  lockTransition: LockTransitionOutcome;
  resultingState: LockTwinState;
  relockAt: number | null;
  internalReason: string;
  externalReason: string;
  httpStatus: number;
  doCommitted: boolean;
}

function httpStatusForLockTransition(transition: LockTransitionOutcome): number {
  if (transition === 'LOCKED_TO_UNLOCKED' || transition === 'NONE_DUPLICATE_IDEMPOTENT') {
    return 200;
  }
  if (transition === 'NONE_ALREADY_UNLOCKED') {
    return 409;
  }
  if (transition === 'NONE_OFFLINE' || transition === 'NONE_FAILED_SAFE') {
    return 503;
  }
  return 403;
}

async function finalizeAccessRequestOutcome(
  db: D1Database,
  context: {
    orgId: string;
    actorAdminId: string;
    employeeId: string;
    deviceId: string;
    doorId: string;
    zoneId: string;
    attemptGeneration: number;
    nowSec: number;
  },
  outcome: DoorAccessAuditOutcome,
): Promise<{ status: number; body: LockAccessExecutionResponse }> {
  const historyId = `lhist-${crypto.randomUUID()}`;
  const historyStmt = db
    .prepare(
      `INSERT INTO lock_access_history (
         id, org_id, request_id, decision_id, actor_admin_id, employee_id, device_id,
         door_id, zone_id, access_decision, lock_transition, resulting_state, reason_code, recorded_at
       )
       SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
       WHERE EXISTS (
         SELECT 1 FROM lock_access_requests
         WHERE org_id = ? AND request_id = ? AND attempt_generation = ? AND status != 'FINALIZED'
       )`,
    )
    .bind(
      historyId,
      context.orgId,
      outcome.requestId,
      outcome.decisionId,
      context.actorAdminId,
      context.employeeId,
      context.deviceId,
      context.doorId,
      context.zoneId,
      outcome.accessDecision,
      outcome.lockTransition,
      outcome.resultingState,
      outcome.internalReason,
      context.nowSec,
      context.orgId,
      outcome.requestId,
      context.attemptGeneration,
    );

  const updateReqStmt = db
    .prepare(
      `UPDATE lock_access_requests
       SET status = 'FINALIZED',
           decision_id = ?,
           access_decision = ?,
           lock_transition = ?,
           resulting_state = ?,
           relock_at = ?,
           reason_code = ?,
           internal_reason_code = ?,
           http_status = ?,
           audit_recorded = 1,
           updated_at = ?
       WHERE org_id = ? AND request_id = ? AND attempt_generation = ? AND status != 'FINALIZED'`,
    )
    .bind(
      outcome.decisionId,
      outcome.accessDecision,
      outcome.lockTransition,
      outcome.resultingState,
      outcome.relockAt,
      outcome.externalReason,
      outcome.internalReason,
      outcome.httpStatus,
      context.nowSec,
      context.orgId,
      outcome.requestId,
      context.attemptGeneration,
    );

  let persisted = false;
  let superseded = false;
  for (let attempt = 0; attempt < 2; attempt += 1) {
    try {
      const results = await db.batch([historyStmt, updateReqStmt]);
      if ((results[1]?.meta?.changes ?? 0) !== 1) {
        superseded = true;
        break;
      }
      persisted = true;
      break;
    } catch {
      // Retry once on transient D1 failure
    }
  }

  if (superseded) {
    throw new HttpError(
      409,
      'stale_request_attempt',
      'Request ownership was superseded by a newer recovery attempt',
    );
  }

  if (!persisted) {
    try {
      const fallbackRes = await db
        .prepare(
          `UPDATE lock_access_requests
           SET status = 'FINALIZED',
               decision_id = ?,
               access_decision = ?,
               lock_transition = ?,
               resulting_state = ?,
               relock_at = ?,
               reason_code = ?,
               internal_reason_code = ?,
               http_status = ?,
               audit_recorded = 0,
               updated_at = ?
           WHERE org_id = ? AND request_id = ? AND attempt_generation = ? AND status != 'FINALIZED'`,
        )
        .bind(
          outcome.decisionId,
          outcome.accessDecision,
          outcome.lockTransition,
          outcome.resultingState,
          outcome.relockAt,
          outcome.externalReason,
          outcome.internalReason,
          outcome.httpStatus,
          context.nowSec,
          context.orgId,
          outcome.requestId,
          context.attemptGeneration,
        )
        .run();
      if ((fallbackRes.meta?.changes ?? 0) !== 1) {
        throw new HttpError(
          409,
          'stale_request_attempt',
          'Request ownership was superseded by a newer recovery attempt',
        );
      }
    } catch (fallbackErr) {
      if (fallbackErr instanceof HttpError) throw fallbackErr;
      // Request remains reserved/ambiguous in D1 for safe reconciliation
    }

    // Never claim the DO operation failed if DO already executed/committed it
    return {
      status: 503,
      body: {
        requestId: outcome.requestId,
        decisionId: outcome.decisionId,
        decision: outcome.accessDecision,
        orgId: context.orgId,
        doorId: context.doorId,
        zoneId: context.zoneId,
        doorState: outcome.resultingState,
        lockTransition: outcome.lockTransition,
        relockAt: outcome.relockAt,
        reasonCode: 'audit_persistence_pending',
        recordedAt: context.nowSec,
      },
    };
  }

  return {
    status: outcome.httpStatus,
    body: {
      requestId: outcome.requestId,
      decisionId: outcome.decisionId,
      decision: outcome.accessDecision,
      orgId: context.orgId,
      doorId: context.doorId,
      zoneId: context.zoneId,
      doorState: outcome.resultingState,
      lockTransition: outcome.lockTransition,
      relockAt: outcome.relockAt,
      reasonCode: outcome.externalReason,
      recordedAt: context.nowSec,
    },
  };
}

async function replayFinalizedAccessRequest(
  env: Env,
  existing: LockAccessRequestDbRow,
  nowMs: number,
): Promise<{ status: number; body: LockAccessExecutionResponse }> {
  const decisionId = existing.decision_id ?? `dec-${crypto.randomUUID()}`;
  const accessDecision = existing.access_decision ?? 'DENY';
  const storedTransition = existing.lock_transition ?? 'NONE_DENIED';
  const storedState = existing.resulting_state ?? 'LOCKED';
  const storedExternalReason = existing.reason_code ?? 'access_denied';
  const storedInternalReason = existing.internal_reason_code ?? storedExternalReason;
  const storedStatus = existing.http_status ?? 403;

  // Complete any pending audit write if an earlier request persisted FINALIZED with audit_recorded = 0
  if (existing.audit_recorded === 0) {
    try {
      const existingHist = await env.DB.prepare(
        'SELECT id FROM lock_access_history WHERE org_id = ? AND request_id = ? LIMIT 1',
      )
        .bind(existing.org_id, existing.request_id)
        .first<{ id: string }>();

      const updateAuditStmt = env.DB
        .prepare(
          'UPDATE lock_access_requests SET audit_recorded = 1, updated_at = ? WHERE org_id = ? AND request_id = ?',
        )
        .bind(Math.floor(nowMs / 1000), existing.org_id, existing.request_id);

      if (existingHist) {
        await updateAuditStmt.run();
      } else {
        const histStmt = buildLockHistoryInsertStatement(env.DB, {
          orgId: existing.org_id,
          requestId: existing.request_id,
          decisionId,
          actorAdminId: existing.actor_admin_id,
          employeeId: existing.employee_id,
          deviceId: existing.device_id,
          doorId: existing.door_id,
          zoneId: existing.zone_id,
          accessDecision,
          lockTransition: storedTransition,
          resultingState: storedState,
          reasonCode: storedInternalReason,
          recordedAtSec: existing.updated_at,
        });
        await env.DB.batch([histStmt, updateAuditStmt]);
      }
    } catch {
      return {
        status: 503,
        body: {
          requestId: existing.request_id,
          decisionId,
          decision: accessDecision,
          orgId: existing.org_id,
          doorId: existing.door_id,
          zoneId: existing.zone_id,
          doorState: storedState,
          lockTransition: storedTransition,
          relockAt: existing.relock_at,
          reasonCode: 'audit_persistence_pending',
          recordedAt: existing.updated_at,
        },
      };
    }
  }

  // Successful original unlock replays idempotently as 200 NONE_DUPLICATE_IDEMPOTENT without re-unlocking
  if (
    storedStatus === 200 &&
    accessDecision === 'ALLOW' &&
    storedTransition === 'LOCKED_TO_UNLOCKED'
  ) {
    let liveState: LockTwinState = storedState;
    let liveRelockAt: number | null = existing.relock_at;
    try {
      const stub = getLockCoordinatorStub(env, existing.org_id, existing.zone_id);
      const st = await stub.getDoorStatus(
        existing.org_id,
        existing.zone_id,
        existing.door_id,
        nowMs,
      );
      if (st.ok && st.door) {
        liveState = st.door.lockState;
        liveRelockAt = st.door.relockAt;
      }
    } catch {
      // Fallback to stored state
    }

    return {
      status: 200,
      body: {
        requestId: existing.request_id,
        decisionId,
        decision: 'ALLOW',
        orgId: existing.org_id,
        doorId: existing.door_id,
        zoneId: existing.zone_id,
        doorState: liveState,
        lockTransition: 'NONE_DUPLICATE_IDEMPOTENT',
        relockAt: liveRelockAt,
        reasonCode: 'idempotent_request_replay',
        recordedAt: existing.updated_at,
      },
    };
  }

  // Original DENY or rejected DO command always replays the exact original rejection and status
  return {
    status: storedStatus,
    body: {
      requestId: existing.request_id,
      decisionId,
      decision: accessDecision,
      orgId: existing.org_id,
      doorId: existing.door_id,
      zoneId: existing.zone_id,
      doorState: storedState,
      lockTransition: storedTransition,
      relockAt: existing.relock_at,
      reasonCode: storedExternalReason,
      recordedAt: existing.updated_at,
    },
  };
}

async function finalizeFromCoordinatorLookup(
  db: D1Database,
  params: {
    orgId: string;
    zoneId: string;
    doorId: string;
    requestId: string;
    decisionId: string;
    actorAdminId: string;
    employeeId: string;
    deviceId: string;
    attemptGeneration: number;
    nowSec: number;
    isRetry: boolean;
  },
  lookup: {
    lockTransition: LockTransitionOutcome;
    resultingState: LockTwinState;
    reasonCode?: string;
    decisionId?: string | null;
    relockAt?: number | null;
  },
): Promise<{ status: number; body: LockAccessExecutionResponse }> {
  const httpStatus = httpStatusForLockTransition(lookup.lockTransition);
  const finalized = await finalizeAccessRequestOutcome(
    db,
    {
      orgId: params.orgId,
      actorAdminId: params.actorAdminId,
      employeeId: params.employeeId,
      deviceId: params.deviceId,
      doorId: params.doorId,
      zoneId: params.zoneId,
      attemptGeneration: params.attemptGeneration,
      nowSec: params.nowSec,
    },
    {
      requestId: params.requestId,
      decisionId: lookup.decisionId ?? params.decisionId,
      accessDecision: 'ALLOW',
      lockTransition: lookup.lockTransition,
      resultingState: lookup.resultingState,
      relockAt: lookup.relockAt ?? null,
      internalReason: lookup.reasonCode ?? 'authorized_unlock',
      externalReason: lookup.reasonCode ?? 'authorized_unlock',
      httpStatus,
      doCommitted: true,
    },
  );

  if (
    params.isRetry &&
    finalized.status === 200 &&
    lookup.lockTransition === 'LOCKED_TO_UNLOCKED'
  ) {
    return {
      status: 200,
      body: {
        ...finalized.body,
        lockTransition: 'NONE_DUPLICATE_IDEMPOTENT',
        reasonCode: 'idempotent_request_replay',
      },
    };
  }
  return finalized;
}

async function reconcileCoordinatorCommand(
  env: Env,
  params: {
    orgId: string;
    zoneId: string;
    doorId: string;
    requestId: string;
    requestFingerprint: string;
    decisionId: string;
    actorAdminId: string;
    employeeId: string;
    deviceId: string;
    attemptGeneration: number;
    nowMs: number;
    nowSec: number;
    wasAmbiguous: boolean;
    isRetry: boolean;
  },
): Promise<{ status: number; body: LockAccessExecutionResponse }> {
  const stub = getLockCoordinatorStub(env, params.orgId, params.zoneId);
  let lookup;
  try {
    lookup = await stub.getCommandOutcome({
      orgId: params.orgId,
      zoneId: params.zoneId,
      doorId: params.doorId,
      requestId: params.requestId,
      requestFingerprint: params.requestFingerprint,
      nowMs: params.nowMs,
    });
  } catch {
    return {
      status: 503,
      body: {
        requestId: params.requestId,
        decisionId: params.decisionId,
        decision: 'ALLOW',
        orgId: params.orgId,
        doorId: params.doorId,
        zoneId: params.zoneId,
        doorState: 'UNKNOWN',
        lockTransition: 'AMBIGUOUS_RECONCILIATION_REQUIRED',
        relockAt: null,
        reasonCode: 'lock_outcome_ambiguous',
        recordedAt: params.nowSec,
      },
    };
  }

  if (lookup.conflict) {
    throw new HttpError(
      409,
      'request_id_conflict',
      'requestId is already bound to a different door or request context',
    );
  }

  if (lookup.found && lookup.lockTransition && lookup.resultingState) {
    return finalizeFromCoordinatorLookup(env.DB, params, {
      lockTransition: lookup.lockTransition,
      resultingState: lookup.resultingState,
      reasonCode: lookup.reasonCode,
      decisionId: lookup.decisionId,
      relockAt: lookup.relockAt,
    });
  }

  if (params.wasAmbiguous) {
    // Reconciled cleanly with DO confirming command was never committed -> safe to record NONE_FAILED_SAFE
    return finalizeAccessRequestOutcome(
      env.DB,
      {
        orgId: params.orgId,
        actorAdminId: params.actorAdminId,
        employeeId: params.employeeId,
        deviceId: params.deviceId,
        doorId: params.doorId,
        zoneId: params.zoneId,
        attemptGeneration: params.attemptGeneration,
        nowSec: params.nowSec,
      },
      {
        requestId: params.requestId,
        decisionId: params.decisionId,
        accessDecision: 'ALLOW',
        lockTransition: 'NONE_FAILED_SAFE',
        resultingState: 'LOCKED',
        relockAt: null,
        internalReason: 'lock_coordinator_unavailable',
        externalReason: 'lock_coordinator_unavailable',
        httpStatus: 503,
        doCommitted: false,
      },
    );
  }

  throw new HttpError(
    409,
    'request_in_progress',
    'An identical access request is currently in progress',
  );
}

/**
 * Executes a Zero Trust door access request through:
 *  PEP (caller authz + forged-header check + ECDSA V2 proof + replay nonce + requestId reservation)
 *  -> PDP (policies, RBAC, posture, risk, org-wide baselines, strict zone:unlock action check)
 *  -> LockCoordinatorDO (only when PDP returns matching ALLOW).
 */
export async function executeZeroTrustDoorAccess(params: {
  request: Request;
  env: Env;
  orgId: string;
  actorAdminId: string;
  doorId: string;
  nowMs?: number;
  staleReservedTtlSec?: number;
  evaluatePolicy?: typeof evaluateZeroTrustPolicy;
}): Promise<{ status: number; body: LockAccessExecutionResponse }> {
  const nowMs = params.nowMs ?? Date.now();
  const nowSec = Math.floor(nowMs / 1000);
  const staleThresholdSec =
    params.staleReservedTtlSec ?? STALE_RESERVED_THRESHOLD_SEC;
  const evaluatePolicy = params.evaluatePolicy ?? evaluateZeroTrustPolicy;

  const doorRow = await params.env.DB.prepare(
    'SELECT * FROM smart_locks WHERE id = ? AND org_id = ? LIMIT 1',
  )
    .bind(params.doorId, params.orgId)
    .first<SmartLockDbRow>();

  if (!doorRow) {
    throw new HttpError(
      404,
      'door_not_found',
      'Smart lock door not found in active organization',
    );
  }

  const zoneRow = await params.env.DB.prepare(
    'SELECT status FROM zones WHERE id = ? AND org_id = ? LIMIT 1',
  )
    .bind(doorRow.zone_id, params.orgId)
    .first<{ status: ZoneStatus }>();

  let requestId = `req-${crypto.randomUUID()}`;
  let verifiedEmployeeId: string | null = null;
  let verifiedDeviceId: string | null = null;

  try {
    assertNoForgedPostureHeaders(params.request);

    const { device, rawBodyBytes } = await verifySignedDeviceRequest(
      params.request,
      params.env,
      params.orgId,
      {
        nowMs,
        onVerifiedDeviceProof: ({ deviceId, employeeId }) => {
          verifiedDeviceId = deviceId;
          verifiedEmployeeId = employeeId;
        },
      },
    );

    let bodyObj: Record<string, unknown>;
    try {
      const parsed: unknown = JSON.parse(new TextDecoder().decode(rawBodyBytes));
      if (
        typeof parsed !== 'object' ||
        parsed === null ||
        Array.isArray(parsed)
      ) {
        throw new Error('Invalid JSON object');
      }
      bodyObj = parsed as Record<string, unknown>;
    } catch {
      throw new HttpError(
        400,
        'invalid_json',
        'Request body must be a valid JSON object',
      );
    }

    const suppliedRequestId = optionalString(bodyObj, 'requestId', 128);
    if (suppliedRequestId) {
      requestId = suppliedRequestId;
    }

    // Reject client-supplied identity, org, or zone mismatches
    const claimedEmployeeId = optionalString(bodyObj, 'employeeId', 128);
    if (claimedEmployeeId && claimedEmployeeId !== device.employeeId) {
      throw new AuthError(
        403,
        'employee_device_mismatch',
        'Client-supplied employeeId does not match registered device owner',
      );
    }
    const claimedDeviceId = optionalString(bodyObj, 'deviceId', 128);
    if (claimedDeviceId && claimedDeviceId !== device.deviceId) {
      throw new AuthError(
        403,
        'device_identity_mismatch',
        'Client-supplied deviceId does not match signed device header',
      );
    }
    const claimedOrgId = optionalString(bodyObj, 'orgId', 128);
    if (claimedOrgId && claimedOrgId !== params.orgId) {
      throw new AuthError(
        403,
        'cross_organization_denied',
        'Client-supplied orgId does not match active organization',
      );
    }
    const claimedZoneId = optionalString(bodyObj, 'zoneId', 128);
    if (claimedZoneId && claimedZoneId !== doorRow.zone_id) {
      throw new AuthError(
        403,
        'zone_mismatch',
        'Client-supplied zoneId does not match registered door zone',
      );
    }

    // P8-10: Only zone:unlock is permitted on smart-lock door access; reject zone:enter cleanly
    const requestedAction =
      optionalString(bodyObj, 'action', 64) ?? 'zone:unlock';
    if (requestedAction !== 'zone:unlock') {
      throw new HttpError(
        400,
        'validation_error',
        'Door access requests only support zone:unlock',
      );
    }

    const requestFingerprint = await computeLockRequestFingerprint({
      orgId: params.orgId,
      zoneId: doorRow.zone_id,
      doorId: doorRow.id,
      employeeId: device.employeeId,
      deviceId: device.deviceId,
      requestedAction,
      actorAdminId: params.actorAdminId,
    });

    let activeGeneration = 1;

    // Atomically reserve (org_id, request_id) in D1 BEFORE any PDP or DO side effect
    const reserveRes = await params.env.DB.prepare(
      `INSERT INTO lock_access_requests (
         org_id, request_id, door_id, zone_id, employee_id, device_id,
         requested_action, request_fingerprint, actor_admin_id,
         status, attempt_generation, audit_recorded, created_at, updated_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'RESERVED', 1, 0, ?, ?)
       ON CONFLICT(org_id, request_id) DO NOTHING`,
    )
      .bind(
        params.orgId,
        requestId,
        doorRow.id,
        doorRow.zone_id,
        device.employeeId,
        device.deviceId,
        requestedAction,
        requestFingerprint,
        params.actorAdminId,
        nowSec,
        nowSec,
      )
      .run();

    if ((reserveRes.meta?.changes ?? 0) !== 1) {
      let existingReq = await params.env.DB.prepare(
        'SELECT * FROM lock_access_requests WHERE org_id = ? AND request_id = ? LIMIT 1',
      )
        .bind(params.orgId, requestId)
        .first<LockAccessRequestDbRow>();

      if (!existingReq) {
        throw new HttpError(
          409,
          'request_id_conflict',
          'requestId conflict detected',
        );
      }

      if (
        existingReq.door_id !== doorRow.id ||
        existingReq.zone_id !== doorRow.zone_id ||
        existingReq.request_fingerprint !== requestFingerprint
      ) {
        throw new HttpError(
          409,
          'request_id_conflict',
          'requestId is already bound to a different door, zone, or request context',
        );
      }

      // If a non-stale identical concurrent request is still RESERVED, poll briefly before reconciling
      for (
        let waitIdx = 0;
        waitIdx < 4 &&
        existingReq.status === 'RESERVED' &&
        nowSec - existingReq.updated_at < staleThresholdSec;
        waitIdx += 1
      ) {
        await new Promise((resolve) => setTimeout(resolve, 25));
        const refreshed = await params.env.DB.prepare(
          'SELECT * FROM lock_access_requests WHERE org_id = ? AND request_id = ? LIMIT 1',
        )
          .bind(params.orgId, requestId)
          .first<LockAccessRequestDbRow>();
        if (refreshed) existingReq = refreshed;
      }

      if (existingReq.status === 'FINALIZED') {
        return replayFinalizedAccessRequest(params.env, existingReq, nowMs);
      }

      if (existingReq.status === 'AMBIGUOUS') {
        return reconcileCoordinatorCommand(params.env, {
          orgId: params.orgId,
          zoneId: doorRow.zone_id,
          doorId: doorRow.id,
          requestId,
          requestFingerprint,
          decisionId: existingReq.decision_id ?? `dec-${crypto.randomUUID()}`,
          actorAdminId: params.actorAdminId,
          employeeId: device.employeeId,
          deviceId: device.deviceId,
          attemptGeneration: existingReq.attempt_generation,
          nowMs,
          nowSec,
          wasAmbiguous: true,
          isRetry: true,
        });
      }

      // status === 'RESERVED': inspect DO command log first before any stale takeover
      const stub = getLockCoordinatorStub(
        params.env,
        params.orgId,
        doorRow.zone_id,
      );
      let lookup;
      try {
        lookup = await stub.getCommandOutcome({
          orgId: params.orgId,
          zoneId: doorRow.zone_id,
          doorId: doorRow.id,
          requestId,
          requestFingerprint,
          nowMs,
        });
      } catch {
        // Never guess or take over while DO is unavailable
        return {
          status: 503,
          body: {
            requestId,
            decisionId: existingReq.decision_id ?? `dec-${crypto.randomUUID()}`,
            decision: 'ALLOW',
            orgId: params.orgId,
            doorId: doorRow.id,
            zoneId: doorRow.zone_id,
            doorState: 'UNKNOWN',
            lockTransition: 'AMBIGUOUS_RECONCILIATION_REQUIRED',
            relockAt: null,
            reasonCode: 'lock_outcome_ambiguous',
            recordedAt: nowSec,
          },
        };
      }

      if (lookup.conflict) {
        throw new HttpError(
          409,
          'request_id_conflict',
          'requestId is already bound to a different door or request context',
        );
      }

      if (lookup.found && lookup.lockTransition && lookup.resultingState) {
        return finalizeFromCoordinatorLookup(
          params.env.DB,
          {
            orgId: params.orgId,
            zoneId: doorRow.zone_id,
            doorId: doorRow.id,
            requestId,
            decisionId: existingReq.decision_id ?? `dec-${crypto.randomUUID()}`,
            actorAdminId: params.actorAdminId,
            employeeId: device.employeeId,
            deviceId: device.deviceId,
            attemptGeneration: existingReq.attempt_generation,
            nowSec,
            isRetry: true,
          },
          {
            lockTransition: lookup.lockTransition,
            resultingState: lookup.resultingState,
            reasonCode: lookup.reasonCode,
            decisionId: lookup.decisionId,
            relockAt: lookup.relockAt,
          },
        );
      }

      // Command not in DO yet: if reservation is not stale, treat as active in-flight request
      if (nowSec - existingReq.updated_at < staleThresholdSec) {
        throw new HttpError(
          409,
          'request_in_progress',
          'An identical access request is currently in progress',
        );
      }

      // Linearization point for stale RESERVED takeover: establish DO generation fence BEFORE mutating D1.
      // Because LockCoordinatorDO serializes fenceRequestAttempt and unlockDoor inside blockConcurrencyWhile,
      // once fenceRequestAttempt succeeds, no attempt < grantedGeneration can ever execute unlockDoor,
      // and any old command committed prior to fencing is returned via existingOutcome.
      let fenceRes;
      try {
        fenceRes = await stub.fenceRequestAttempt({
          orgId: params.orgId,
          zoneId: doorRow.zone_id,
          doorId: doorRow.id,
          requestId,
          expectedCurrentGeneration: existingReq.attempt_generation,
          staleThresholdMs: staleThresholdSec * 1000,
          requestFingerprint,
          nowMs,
        });
      } catch {
        // DO unavailable during fencing: D1 reservation timestamp remains stale for immediate retry
        return {
          status: 503,
          body: {
            requestId,
            decisionId: existingReq.decision_id ?? `dec-${crypto.randomUUID()}`,
            decision: 'ALLOW',
            orgId: params.orgId,
            doorId: doorRow.id,
            zoneId: doorRow.zone_id,
            doorState: 'UNKNOWN',
            lockTransition: 'AMBIGUOUS_RECONCILIATION_REQUIRED',
            relockAt: null,
            reasonCode: 'lock_outcome_ambiguous',
            recordedAt: nowSec,
          },
        };
      }

      if (
        fenceRes.existingOutcome?.found &&
        fenceRes.existingOutcome.lockTransition &&
        fenceRes.existingOutcome.resultingState
      ) {
        if (fenceRes.existingOutcome.conflict) {
          throw new HttpError(
            409,
            'request_id_conflict',
            'requestId is already bound to a different door or request context',
          );
        }
        return finalizeFromCoordinatorLookup(
          params.env.DB,
          {
            orgId: params.orgId,
            zoneId: doorRow.zone_id,
            doorId: doorRow.id,
            requestId,
            decisionId:
              fenceRes.existingOutcome.decisionId ?? `dec-${crypto.randomUUID()}`,
            actorAdminId: params.actorAdminId,
            employeeId: device.employeeId,
            deviceId: device.deviceId,
            attemptGeneration: existingReq.attempt_generation,
            nowSec,
            isRetry: true,
          },
          {
            lockTransition: fenceRes.existingOutcome.lockTransition,
            resultingState: fenceRes.existingOutcome.resultingState,
            reasonCode: fenceRes.existingOutcome.reasonCode,
            decisionId: fenceRes.existingOutcome.decisionId,
            relockAt: fenceRes.existingOutcome.relockAt,
          },
        );
      }

      if (!fenceRes.ok || !fenceRes.fenced || !fenceRes.attemptGeneration) {
        if (fenceRes.error === 'request_id_conflict') {
          throw new HttpError(
            409,
            'request_id_conflict',
            'requestId is already bound to a different door or request context',
          );
        }
        if (fenceRes.error === 'request_in_progress') {
          throw new HttpError(
            409,
            'request_in_progress',
            'An identical recovery attempt is currently in progress',
          );
        }
        throw new HttpError(
          409,
          'stale_request_attempt',
          'Request ownership was superseded by a newer recovery attempt',
        );
      }

      const grantedGeneration = fenceRes.attemptGeneration;

      // Commit D1 ownership CAS to match the granted DO generation
      let casRes;
      try {
        casRes = await params.env.DB.prepare(
          `UPDATE lock_access_requests
           SET status = 'RESERVED',
               decision_id = NULL,
               attempt_generation = ?,
               updated_at = ?
           WHERE org_id = ? AND request_id = ? AND status = 'RESERVED' AND attempt_generation = ?`,
        )
          .bind(
            grantedGeneration,
            nowSec,
            params.orgId,
            requestId,
            existingReq.attempt_generation,
          )
          .run();
      } catch {
        // D1 failure after DO fence succeeded: preserve min_generation fence against older attempts
        // while marking the DO fence D1_FAILED so immediate retries recover without waiting 30s.
        try {
          await stub.markFenceD1Failed({
            orgId: params.orgId,
            zoneId: doorRow.zone_id,
            doorId: doorRow.id,
            requestId,
            attemptGeneration: grantedGeneration,
            nowMs,
          });
        } catch {
          // Ignore secondary failure
        }
        return {
          status: 503,
          body: {
            requestId,
            decisionId: existingReq.decision_id ?? `dec-${crypto.randomUUID()}`,
            decision: 'ALLOW',
            orgId: params.orgId,
            doorId: doorRow.id,
            zoneId: doorRow.zone_id,
            doorState: 'UNKNOWN',
            lockTransition: 'AMBIGUOUS_RECONCILIATION_REQUIRED',
            relockAt: null,
            reasonCode: 'd1_reservation_failed',
            recordedAt: nowSec,
          },
        };
      }

      if ((casRes.meta?.changes ?? 0) !== 1) {
        const afterCas = await params.env.DB.prepare(
          'SELECT * FROM lock_access_requests WHERE org_id = ? AND request_id = ? LIMIT 1',
        )
          .bind(params.orgId, requestId)
          .first<LockAccessRequestDbRow>();
        if (afterCas && afterCas.status === 'FINALIZED') {
          return replayFinalizedAccessRequest(params.env, afterCas, nowMs);
        }
        if (afterCas && afterCas.status === 'AMBIGUOUS') {
          return reconcileCoordinatorCommand(params.env, {
            orgId: params.orgId,
            zoneId: doorRow.zone_id,
            doorId: doorRow.id,
            requestId,
            requestFingerprint,
            decisionId: afterCas.decision_id ?? `dec-${crypto.randomUUID()}`,
            actorAdminId: params.actorAdminId,
            employeeId: device.employeeId,
            deviceId: device.deviceId,
            attemptGeneration: afterCas.attempt_generation,
            nowMs,
            nowSec,
            wasAmbiguous: true,
            isRetry: true,
          });
        }
        try {
          await stub.markFenceD1Failed({
            orgId: params.orgId,
            zoneId: doorRow.zone_id,
            doorId: doorRow.id,
            requestId,
            attemptGeneration: grantedGeneration,
            nowMs,
          });
        } catch {
          // Ignore cleanup error
        }
        throw new HttpError(
          409,
          'stale_request_attempt',
          'D1 request ownership changed concurrently during takeover',
        );
      }

      activeGeneration = grantedGeneration;
      // Owned by activeGeneration in both DO and D1; continue to PDP + DO execution
    }

    // Never trust client-supplied decision flags; always run authoritative Zero Trust PDP
    let pdpResult;
    try {
      pdpResult = await evaluatePolicy(params.env, {
        orgId: params.orgId,
        actorAdminId: params.actorAdminId,
        employeeId: device.employeeId,
        deviceId: device.deviceId,
        zoneId: doorRow.zone_id,
        requestedAction,
        nowMs,
      });
    } catch {
      const failDecisionId = `dec-${crypto.randomUUID()}`;
      return finalizeAccessRequestOutcome(
        params.env.DB,
        {
          orgId: params.orgId,
          actorAdminId: params.actorAdminId,
          employeeId: device.employeeId,
          deviceId: device.deviceId,
          doorId: doorRow.id,
          zoneId: doorRow.zone_id,
          attemptGeneration: activeGeneration,
          nowSec,
        },
        {
          requestId,
          decisionId: failDecisionId,
          accessDecision: 'DENY',
          lockTransition: 'NONE_DENIED',
          resultingState: 'LOCKED',
          relockAt: null,
          internalReason: 'pdp_dependency_error',
          externalReason: 'access_denied',
          httpStatus: 403,
          doCommitted: false,
        },
      );
    }

    // Strictly validate PDP result shape and context binding before acting (fail closed)
    const validPdpDecisionId =
      typeof pdpResult?.decisionId === 'string' &&
      pdpResult.decisionId.trim().length > 0
        ? pdpResult.decisionId.trim()
        : `dec-${crypto.randomUUID()}`;
    const pdpContextMatches =
      pdpResult !== null &&
      typeof pdpResult === 'object' &&
      typeof pdpResult.decisionId === 'string' &&
      pdpResult.decisionId.trim().length > 0 &&
      (pdpResult.decision === 'ALLOW' || pdpResult.decision === 'DENY') &&
      pdpResult.orgId === params.orgId &&
      pdpResult.zoneId === doorRow.zone_id &&
      pdpResult.requestedAction === 'zone:unlock' &&
      pdpResult.subjectEmployeeId === device.employeeId;

    if (!pdpContextMatches || pdpResult.decision !== 'ALLOW') {
      let currentState: LockTwinState =
        zoneRow?.status === 'lockdown'
          ? 'LOCKDOWN'
          : doorRow.offline_mode === 1
            ? 'OFFLINE'
            : 'LOCKED';
      try {
        const stub = getLockCoordinatorStub(
          params.env,
          params.orgId,
          doorRow.zone_id,
        );
        const st = await stub.getDoorStatus(
          params.orgId,
          doorRow.zone_id,
          doorRow.id,
          nowMs,
        );
        if (st.ok && st.door) {
          currentState = st.door.lockState;
        }
      } catch {
        // Keep fail-safe state
      }

      const isLockdown =
        currentState === 'LOCKDOWN' || zoneRow?.status === 'lockdown';
      const transition: LockTransitionOutcome = isLockdown
        ? 'NONE_LOCKDOWN'
        : 'NONE_DENIED';
      const internalReason = !pdpContextMatches
        ? 'pdp_context_mismatch'
        : (pdpResult.reasonCodes?.[0] ?? 'access_denied');
      const externalReason = isLockdown ? 'zone_lockdown_active' : 'access_denied';

      return finalizeAccessRequestOutcome(
        params.env.DB,
        {
          orgId: params.orgId,
          actorAdminId: params.actorAdminId,
          employeeId: device.employeeId,
          deviceId: device.deviceId,
          doorId: doorRow.id,
          zoneId: doorRow.zone_id,
          attemptGeneration: activeGeneration,
          nowSec,
        },
        {
          requestId,
          decisionId: validPdpDecisionId,
          accessDecision: 'DENY',
          lockTransition: transition,
          resultingState: currentState,
          relockAt: null,
          internalReason,
          externalReason,
          httpStatus: 403,
          doCommitted: false,
        },
      );
    }

    // Exact PDP ALLOW verified -> check door active & synchronized status
    if (doorRow.status !== 'active' || (doorRow.sync_status ?? 'SYNCED') !== 'SYNCED') {
      return finalizeAccessRequestOutcome(
        params.env.DB,
        {
          orgId: params.orgId,
          actorAdminId: params.actorAdminId,
          employeeId: device.employeeId,
          deviceId: device.deviceId,
          doorId: doorRow.id,
          zoneId: doorRow.zone_id,
          attemptGeneration: activeGeneration,
          nowSec,
        },
        {
          requestId,
          decisionId: validPdpDecisionId,
          accessDecision: 'ALLOW',
          lockTransition: 'NONE_DOOR_INACTIVE',
          resultingState: 'LOCKED',
          relockAt: null,
          internalReason: 'door_inactive',
          externalReason: 'door_inactive',
          httpStatus: 403,
          doCommitted: false,
        },
      );
    }

    // Bind decisionId onto active reservation generation before calling DO
    const bindDecisionRes = await params.env.DB.prepare(
      `UPDATE lock_access_requests
       SET decision_id = ?, updated_at = ?
       WHERE org_id = ? AND request_id = ? AND attempt_generation = ? AND status = 'RESERVED'`,
    )
      .bind(
        validPdpDecisionId,
        nowSec,
        params.orgId,
        requestId,
        activeGeneration,
      )
      .run();
    if ((bindDecisionRes.meta?.changes ?? 0) !== 1) {
      throw new HttpError(
        409,
        'stale_request_attempt',
        'Request ownership was superseded before coordinator invocation',
      );
    }

    const stub = getLockCoordinatorStub(
      params.env,
      params.orgId,
      doorRow.zone_id,
    );

    // Ensure door is synced into DO before commanding unlock; errors here occur before DO unlock runs
    try {
      const preStatus = await stub.getDoorStatus(
        params.orgId,
        doorRow.zone_id,
        doorRow.id,
        nowMs,
      );
      if (!preStatus.ok && preStatus.error === 'door_not_initialized_in_do') {
        await syncDoorToCoordinator(
          params.env,
          doorRow,
          zoneRow?.status ?? 'normal',
          params.actorAdminId,
          nowMs,
        );
      }
    } catch {
      return finalizeAccessRequestOutcome(
        params.env.DB,
        {
          orgId: params.orgId,
          actorAdminId: params.actorAdminId,
          employeeId: device.employeeId,
          deviceId: device.deviceId,
          doorId: doorRow.id,
          zoneId: doorRow.zone_id,
          attemptGeneration: activeGeneration,
          nowSec,
        },
        {
          requestId,
          decisionId: validPdpDecisionId,
          accessDecision: 'ALLOW',
          lockTransition: 'NONE_FAILED_SAFE',
          resultingState: 'LOCKED',
          relockAt: null,
          internalReason: 'lock_coordinator_unavailable',
          externalReason: 'lock_coordinator_unavailable',
          httpStatus: 503,
          doCommitted: false,
        },
      );
    }

    let unlockResult;
    try {
      unlockResult = await stub.unlockDoor({
        orgId: params.orgId,
        zoneId: doorRow.zone_id,
        doorId: doorRow.id,
        requestId,
        decisionId: validPdpDecisionId,
        employeeId: device.employeeId,
        deviceId: device.deviceId,
        requestFingerprint,
        attemptGeneration: activeGeneration,
        relockTtlSec: doorRow.relock_ttl_sec,
        nowMs,
      });
    } catch {
      // Ambiguous DO RPC failure/timeout: DO may have committed -> persist AMBIGUOUS and reconcile
      try {
        await params.env.DB.prepare(
          `UPDATE lock_access_requests
           SET status = 'AMBIGUOUS', decision_id = ?, updated_at = ?
           WHERE org_id = ? AND request_id = ? AND attempt_generation = ? AND status != 'FINALIZED'`,
        )
          .bind(
            validPdpDecisionId,
            nowSec,
            params.orgId,
            requestId,
            activeGeneration,
          )
          .run();
      } catch {
        // Proceed to DO reconciliation attempt
      }

      return reconcileCoordinatorCommand(params.env, {
        orgId: params.orgId,
        zoneId: doorRow.zone_id,
        doorId: doorRow.id,
        requestId,
        requestFingerprint,
        decisionId: validPdpDecisionId,
        actorAdminId: params.actorAdminId,
        employeeId: device.employeeId,
        deviceId: device.deviceId,
        attemptGeneration: activeGeneration,
        nowMs,
        nowSec,
        wasAmbiguous: true,
        isRetry: false,
      });
    }

    if (unlockResult.staleAttempt) {
      throw new HttpError(
        409,
        'stale_request_attempt',
        'Stale worker attempt rejected by coordinator fence',
      );
    }

    if (unlockResult.conflict) {
      throw new HttpError(
        409,
        'request_id_conflict',
        'requestId is already bound to a different door or request context',
      );
    }

    const httpStatus = unlockResult.ok
      ? 200
      : httpStatusForLockTransition(unlockResult.lockTransition);

    return finalizeAccessRequestOutcome(
      params.env.DB,
      {
        orgId: params.orgId,
        actorAdminId: params.actorAdminId,
        employeeId: device.employeeId,
        deviceId: device.deviceId,
        doorId: doorRow.id,
        zoneId: doorRow.zone_id,
        attemptGeneration: activeGeneration,
        nowSec,
      },
      {
        requestId,
        decisionId: validPdpDecisionId,
        accessDecision: 'ALLOW',
        lockTransition: unlockResult.lockTransition,
        resultingState: unlockResult.resultingState,
        relockAt: unlockResult.relockAt,
        internalReason: unlockResult.reasonCode,
        externalReason: unlockResult.reasonCode,
        httpStatus,
        doCommitted: true,
      },
    );
  } catch (err) {
    if (err instanceof HttpError) {
      throw err;
    }
    if (err instanceof AuthError) {
      const decisionId = `dec-${crypto.randomUUID()}`;
      const internalReason = err.internalCode ?? err.code;
      const internalDetail = err.internalDetail ?? err.message;
      const sanitizedClaimedDeviceId = sanitizeUntrustedHeader(
        params.request.headers.get('X-Device-Id'),
        64,
      );
      const isVerifiedProof = verifiedDeviceId !== null;
      const currentState: LockTwinState =
        zoneRow?.status === 'lockdown'
          ? 'LOCKDOWN'
          : doorRow.offline_mode === 1
            ? 'OFFLINE'
            : 'LOCKED';

      if (!isVerifiedProof) {
        // P8-5: Rate-limit unauthenticated / pre-proof failures per (orgId, actorAdminId)
        // in RiskWindowDO to prevent D1 security_events write flooding.
        const rlActorId = params.actorAdminId || 'anonymous';
        try {
          const rlStub = getRiskWindowStub(
            params.env,
            'ratelimit',
            params.orgId,
            rlActorId,
          );
          const rlRes = await rlStub.recordPreProofDenialRateLimit({
            orgId: params.orgId,
            actorId: rlActorId,
            nowMs,
            windowMs: 60_000,
            maxAttempts: 10,
          });
          if (!rlRes.allowed) {
            return {
              status: 429,
              body: {
                requestId,
                decisionId,
                decision: 'DENY',
                orgId: params.orgId,
                doorId: doorRow.id,
                zoneId: doorRow.zone_id,
                doorState: 'UNKNOWN',
                lockTransition: 'NONE_DENIED',
                relockAt: null,
                reasonCode: 'rate_limit_exceeded',
                recordedAt: nowSec,
              },
            };
          }
        } catch {
          // P8-5: Fail closed when RiskWindowDO is unavailable so pre-proof failures
          // cannot bypass rate limiting and flood D1 security_events.
          return {
            status: 503,
            body: {
              requestId,
              decisionId,
              decision: 'DENY',
              orgId: params.orgId,
              doorId: doorRow.id,
              zoneId: doorRow.zone_id,
              doorState: 'UNKNOWN',
              lockTransition: 'NONE_DENIED',
              relockAt: null,
              reasonCode: 'rate_limit_unavailable',
              recordedAt: nowSec,
            },
          };
        }
      }

      const eventDetail = isVerifiedProof
        ? internalDetail
        : `${internalDetail}${
            sanitizedClaimedDeviceId
              ? ` [claimed_device_id=${sanitizedClaimedDeviceId}]`
              : ''
          }`;

      try {
        await recordSecurityEvent(params.env.DB, {
          orgId: params.orgId,
          actorAdminId: params.actorAdminId,
          employeeId: isVerifiedProof ? verifiedEmployeeId : null,
          // P8-5: Never store unverified X-Device-Id in indexed device_id columns
          deviceId: isVerifiedProof ? verifiedDeviceId : null,
          zoneId: doorRow.zone_id,
          eventType: 'lock_access_pep_denial',
          severity: classifySecurityEventSeverity(internalReason),
          reasonCode: internalReason,
          detail: eventDetail,
          decisionId,
          createdAtSec: nowSec,
        });
      } catch {
        // Ignore audit write failure during denial
      }

      // P8-5: Only record lock_access_history for cryptographically verified devices
      // (e.g., valid ECDSA signature from a revoked/untrusted device or zone mismatch).
      // Pre-proof failures stay in security_events only to prevent history flooding.
      if (isVerifiedProof) {
        try {
          const conflictCheck = await params.env.DB.prepare(
            'SELECT id FROM lock_access_history WHERE org_id = ? AND request_id = ? LIMIT 1',
          )
            .bind(params.orgId, requestId)
            .first<{ id: string }>();
          const auditRequestId = conflictCheck ? `pep-${decisionId}` : requestId;
          await recordLockHistoryRowStrict(params.env.DB, {
            orgId: params.orgId,
            requestId: auditRequestId,
            decisionId,
            actorAdminId: params.actorAdminId,
            employeeId: verifiedEmployeeId,
            deviceId: verifiedDeviceId,
            doorId: doorRow.id,
            zoneId: doorRow.zone_id,
            accessDecision: 'DENY',
            lockTransition: 'NONE_DENIED',
            resultingState: currentState,
            reasonCode: internalReason,
            recordedAtSec: nowSec,
          });
        } catch {
          // Never mask AuthError if audit insert fails
        }
      }

      const externalCode = err.status === 401 ? err.code : 'access_denied';
      return {
        status: err.status,
        body: {
          requestId,
          decisionId,
          decision: 'DENY',
          orgId: params.orgId,
          doorId: doorRow.id,
          zoneId: doorRow.zone_id,
          doorState: currentState,
          lockTransition: 'NONE_DENIED',
          relockAt: null,
          reasonCode: externalCode,
          recordedAt: nowSec,
        },
      };
    }
    throw err;
  }
}

export function mapLockHistoryRow(row: LockHistoryDbRow): LockAccessHistoryRecord {
  return {
    id: row.id,
    orgId: row.org_id,
    requestId: row.request_id,
    decisionId: row.decision_id,
    actorAdminId: row.actor_admin_id,
    employeeId: row.employee_id,
    deviceId: row.device_id,
    doorId: row.door_id,
    zoneId: row.zone_id,
    accessDecision: row.access_decision,
    lockTransition: row.lock_transition,
    resultingState: row.resulting_state,
    reasonCode: row.reason_code,
    recordedAt: row.recorded_at,
  };
}

export function mapLockAdminActionRow(
  row: LockAdminActionDbRow,
): LockAdminActionRecord {
  return {
    id: row.id,
    orgId: row.org_id,
    actorAdminId: row.actor_admin_id,
    zoneId: row.zone_id,
    doorId: row.door_id,
    actionType: row.action_type,
    reason: row.reason,
    affectedDoorsCount: row.affected_doors_count,
    createdAt: row.created_at,
  };
}
