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
import type { Env } from '../env';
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

export function getLockCoordinatorKey(orgId: string, zoneId: string): string {
  return `lock:${orgId}:${zoneId}`;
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

async function recordLockHistoryRow(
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
  const id = `lhist-${crypto.randomUUID()}`;
  await db
    .prepare(
      `INSERT OR IGNORE INTO lock_access_history (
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
    )
    .run();
}

export async function syncDoorToCoordinator(
  env: Env,
  door: SmartLockDbRow,
  zoneStatus: ZoneStatus,
  actorAdminId: string,
  nowMs: number,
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
    nowMs,
  });
  if (!res.ok || !res.door) {
    throw new HttpError(
      500,
      'lock_coordinator_error',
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

  let liveStatus: LockLiveStatus;
  try {
    const stub = getLockCoordinatorStub(env, orgId, row.zone_id);
    const res = await stub.getDoorStatus(orgId, row.zone_id, row.id, nowMs);
    if (res.ok && res.door) {
      liveStatus = res.door;
    } else if (res.error === 'door_not_initialized_in_do') {
      liveStatus = await syncDoorToCoordinator(
        env,
        row,
        zone?.status ?? 'normal',
        row.updated_by,
        nowMs,
      );
    } else {
      liveStatus = defaultFailSafeStatus(row, zone?.status);
    }
  } catch {
    liveStatus = defaultFailSafeStatus(row, zone?.status);
  }

  return { door: mapSmartLockRow(row), liveStatus };
}

/**
 * Executes a Zero Trust door access request through:
 *  PEP (caller authz + forged-header check + ECDSA V2 proof + replay nonce)
 *  -> PDP (policies, RBAC, posture, risk, org-wide baselines)
 *  -> LockCoordinatorDO (only when PDP returns ALLOW).
 */
export async function executeZeroTrustDoorAccess(params: {
  request: Request;
  env: Env;
  orgId: string;
  actorAdminId: string;
  doorId: string;
  nowMs?: number;
}): Promise<{ status: number; body: LockAccessExecutionResponse }> {
  const nowMs = params.nowMs ?? Date.now();
  const nowSec = Math.floor(nowMs / 1000);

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
      { nowMs },
    );
    verifiedEmployeeId = device.employeeId;
    verifiedDeviceId = device.deviceId;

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

    const requestedAction =
      optionalString(bodyObj, 'action', 64) ?? 'zone:unlock';
    if (requestedAction !== 'zone:unlock' && requestedAction !== 'zone:enter') {
      throw new HttpError(
        400,
        'validation_error',
        'Door access requests only support zone:unlock or zone:enter actions',
      );
    }

    // Check prior D1 request history for idempotent replay AFTER cryptographic device proof succeeded
    const existingHistory = await params.env.DB.prepare(
      'SELECT * FROM lock_access_history WHERE org_id = ? AND request_id = ? LIMIT 1',
    )
      .bind(params.orgId, requestId)
      .first<LockHistoryDbRow>();

    // Never trust client-supplied decision flags; always run authoritative Zero Trust PDP
    const pdpResult = await evaluateZeroTrustPolicy(params.env, {
      orgId: params.orgId,
      actorAdminId: params.actorAdminId,
      employeeId: device.employeeId,
      deviceId: device.deviceId,
      zoneId: doorRow.zone_id,
      requestedAction,
      nowMs,
    });

    if (pdpResult.decision === 'DENY') {
      let currentState: LockTwinState =
        zoneRow?.status === 'lockdown'
          ? 'LOCKDOWN'
          : doorRow.offline_mode === 1
            ? 'OFFLINE'
            : 'LOCKED';
      try {
        const stub = getLockCoordinatorStub(params.env, params.orgId, doorRow.zone_id);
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
        currentState === 'LOCKDOWN' ||
        zoneRow?.status === 'lockdown';
      const transition: LockTransitionOutcome = isLockdown
        ? 'NONE_LOCKDOWN'
        : 'NONE_DENIED';
      const internalReason = pdpResult.reasonCodes[0] ?? 'access_denied';

      if (!existingHistory) {
        await recordLockHistoryRow(params.env.DB, {
          orgId: params.orgId,
          requestId,
          decisionId: pdpResult.decisionId,
          actorAdminId: params.actorAdminId,
          employeeId: device.employeeId,
          deviceId: device.deviceId,
          doorId: doorRow.id,
          zoneId: doorRow.zone_id,
          accessDecision: 'DENY',
          lockTransition: transition,
          resultingState: currentState,
          reasonCode: internalReason,
          recordedAtSec: nowSec,
        });
      }

      return {
        status: 403,
        body: {
          requestId,
          decisionId: pdpResult.decisionId,
          decision: 'DENY',
          orgId: params.orgId,
          doorId: doorRow.id,
          zoneId: doorRow.zone_id,
          doorState: currentState,
          lockTransition: transition,
          relockAt: null,
          reasonCode: isLockdown ? 'zone_lockdown_active' : 'access_denied',
          recordedAt: nowSec,
        },
      };
    }

    // PDP returned ALLOW -> verify door registry and execute serialized LockCoordinatorDO unlock
    if (doorRow.status !== 'active') {
      await recordLockHistoryRow(params.env.DB, {
        orgId: params.orgId,
        requestId,
        decisionId: pdpResult.decisionId,
        actorAdminId: params.actorAdminId,
        employeeId: device.employeeId,
        deviceId: device.deviceId,
        doorId: doorRow.id,
        zoneId: doorRow.zone_id,
        accessDecision: 'ALLOW',
        lockTransition: 'NONE_DOOR_INACTIVE',
        resultingState: 'LOCKED',
        reasonCode: 'door_inactive',
        recordedAtSec: nowSec,
      });
      return {
        status: 403,
        body: {
          requestId,
          decisionId: pdpResult.decisionId,
          decision: 'ALLOW',
          orgId: params.orgId,
          doorId: doorRow.id,
          zoneId: doorRow.zone_id,
          doorState: 'LOCKED',
          lockTransition: 'NONE_DOOR_INACTIVE',
          relockAt: null,
          reasonCode: 'door_inactive',
          recordedAt: nowSec,
        },
      };
    }

    const stub = getLockCoordinatorStub(params.env, params.orgId, doorRow.zone_id);
    // Ensure door is synced into DO before commanding unlock (survives cold/fresh DO state)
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

    let unlockResult;
    try {
      unlockResult = await stub.unlockDoor({
        orgId: params.orgId,
        zoneId: doorRow.zone_id,
        doorId: doorRow.id,
        requestId,
        decisionId: pdpResult.decisionId,
        employeeId: device.employeeId,
        deviceId: device.deviceId,
        relockTtlSec: doorRow.relock_ttl_sec,
        nowMs,
      });
    } catch {
      await recordLockHistoryRow(params.env.DB, {
        orgId: params.orgId,
        requestId,
        decisionId: pdpResult.decisionId,
        actorAdminId: params.actorAdminId,
        employeeId: device.employeeId,
        deviceId: device.deviceId,
        doorId: doorRow.id,
        zoneId: doorRow.zone_id,
        accessDecision: 'ALLOW',
        lockTransition: 'NONE_FAILED_SAFE',
        resultingState: 'LOCKED',
        reasonCode: 'lock_coordinator_unavailable',
        recordedAtSec: nowSec,
      });
      return {
        status: 503,
        body: {
          requestId,
          decisionId: pdpResult.decisionId,
          decision: 'ALLOW',
          orgId: params.orgId,
          doorId: doorRow.id,
          zoneId: doorRow.zone_id,
          doorState: 'LOCKED',
          lockTransition: 'NONE_FAILED_SAFE',
          relockAt: null,
          reasonCode: 'lock_coordinator_unavailable',
          recordedAt: nowSec,
        },
      };
    }

    await recordLockHistoryRow(params.env.DB, {
      orgId: params.orgId,
      requestId,
      decisionId: pdpResult.decisionId,
      actorAdminId: params.actorAdminId,
      employeeId: device.employeeId,
      deviceId: device.deviceId,
      doorId: doorRow.id,
      zoneId: doorRow.zone_id,
      accessDecision: 'ALLOW',
      lockTransition: unlockResult.lockTransition,
      resultingState: unlockResult.resultingState,
      reasonCode: unlockResult.reasonCode,
      recordedAtSec: nowSec,
    });

    const httpStatus = unlockResult.ok
      ? 200
      : unlockResult.lockTransition === 'NONE_ALREADY_UNLOCKED'
        ? 409
        : unlockResult.lockTransition === 'NONE_OFFLINE'
          ? 503
          : 403;

    return {
      status: httpStatus,
      body: {
        requestId,
        decisionId: pdpResult.decisionId,
        decision: 'ALLOW',
        orgId: params.orgId,
        doorId: doorRow.id,
        zoneId: doorRow.zone_id,
        doorState: unlockResult.resultingState,
        lockTransition: unlockResult.lockTransition,
        relockAt: unlockResult.relockAt,
        reasonCode: unlockResult.reasonCode,
        recordedAt: nowSec,
      },
    };
  } catch (err) {
    if (err instanceof HttpError) {
      throw err;
    }
    if (err instanceof AuthError) {
      const decisionId = `dec-${crypto.randomUUID()}`;
      const internalReason = err.internalCode ?? err.code;
      const internalDetail = err.internalDetail ?? err.message;
      const headerDeviceId =
        verifiedDeviceId ?? params.request.headers.get('X-Device-Id')?.trim() ?? null;

      try {
        await recordSecurityEvent(params.env.DB, {
          orgId: params.orgId,
          actorAdminId: params.actorAdminId,
          employeeId: verifiedEmployeeId,
          deviceId: headerDeviceId,
          zoneId: doorRow.zone_id,
          eventType: 'lock_access_pep_denial',
          severity: classifySecurityEventSeverity(internalReason),
          reasonCode: internalReason,
          detail: internalDetail,
          decisionId,
          createdAtSec: nowSec,
        });
      } catch {
        // Ignore audit write failure during denial
      }

      const currentState: LockTwinState =
        zoneRow?.status === 'lockdown'
          ? 'LOCKDOWN'
          : doorRow.offline_mode === 1
            ? 'OFFLINE'
            : 'LOCKED';

      try {
        await recordLockHistoryRow(params.env.DB, {
          orgId: params.orgId,
          requestId,
          decisionId,
          actorAdminId: params.actorAdminId,
          employeeId: verifiedEmployeeId,
          deviceId: headerDeviceId,
          doorId: doorRow.id,
          zoneId: doorRow.zone_id,
          accessDecision: 'DENY',
          lockTransition: 'NONE_DENIED',
          resultingState: currentState,
          reasonCode: internalReason,
          recordedAtSec: nowSec,
        });
      } catch {
        // Ignore duplicate requestId insert error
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
