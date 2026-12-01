import type { ZoneStatus } from '../../shared/types/rbac';
import { authorize } from '../auth/authorize';
import type { AuthMiddlewareOptions } from '../auth/middleware';
import type { Env } from '../env';
import {
  buildInsertAdminActionIntentStmt,
  createAdminActionIntent,
  executeZeroTrustDoorAccess,
  fetchDoorWithLiveStatus,
  finalizeAdminActionWithAudit,
  getLockCoordinatorKey,
  getLockCoordinatorStub,
  mapLockAdminActionRow,
  mapLockHistoryRow,
  mapSmartLockRow,
  markAdminActionIntentCommitted,
  markAdminActionIntentFailed,
  reconcilePendingAdminActionAudits,
  syncDoorToCoordinator,
  type SmartLockDbRow,
} from '../locks/service';
import {
  HttpError,
  optionalString,
  parseJsonBody,
  requireNonEmptyString,
} from '../utils/http';

export async function handleListLocks(
  request: Request,
  env: Env,
  authOptions?: AuthMiddlewareOptions,
): Promise<Response> {
  const { organization } = await authorize(
    request,
    env,
    'locks:read',
    authOptions,
  );
  const url = new URL(request.url);
  const zoneId = url.searchParams.get('zoneId')?.trim();
  const statusFilter = url.searchParams.get('status')?.trim();

  if (
    statusFilter &&
    statusFilter !== 'active' &&
    statusFilter !== 'inactive'
  ) {
    throw new HttpError(400, 'validation_error', 'Invalid lock status filter');
  }

  let sql = "SELECT * FROM smart_locks WHERE org_id = ? AND sync_status = 'SYNCED'";
  const binds: unknown[] = [organization.id];
  if (zoneId) {
    sql += ' AND zone_id = ?';
    binds.push(zoneId);
  }
  if (statusFilter) {
    sql += ' AND status = ?';
    binds.push(statusFilter);
  }
  sql += ' ORDER BY name ASC';

  const { results } = await env.DB.prepare(sql)
    .bind(...binds)
    .all<SmartLockDbRow>();
  const nowMs = authOptions?.nowMs ?? Date.now();

  const locks = await Promise.all(
    (results ?? []).map((row) =>
      fetchDoorWithLiveStatus(env, organization.id, row.id, nowMs),
    ),
  );

  return Response.json({
    organizationId: organization.id,
    locks,
  });
}

export async function handleRegisterLock(
  request: Request,
  env: Env,
  authOptions?: AuthMiddlewareOptions,
): Promise<Response> {
  const { adminContext, organization } = await authorize(
    request,
    env,
    'locks:manage',
    authOptions,
  );
  const body = await parseJsonBody(request);
  const zoneId = requireNonEmptyString(body, 'zoneId', 128);
  const name = requireNonEmptyString(body, 'name', 100);
  const description = optionalString(body, 'description', 240) ?? '';

  const relockTtlSec =
    body.relockTtlSec === undefined ? 10 : body.relockTtlSec;
  if (
    typeof relockTtlSec !== 'number' ||
    !Number.isInteger(relockTtlSec) ||
    relockTtlSec < 1 ||
    relockTtlSec > 300
  ) {
    throw new HttpError(
      400,
      'validation_error',
      'relockTtlSec must be an integer between 1 and 300 seconds',
    );
  }

  const offlineMode =
    body.offlineMode === undefined ? false : body.offlineMode;
  if (typeof offlineMode !== 'boolean') {
    throw new HttpError(
      400,
      'validation_error',
      'offlineMode must be a boolean',
    );
  }

  const zone = await env.DB.prepare(
    'SELECT id, status FROM zones WHERE id = ? AND org_id = ? LIMIT 1',
  )
    .bind(zoneId, organization.id)
    .first<{ id: string; status: ZoneStatus }>();

  if (!zone) {
    throw new HttpError(
      404,
      'zone_not_found',
      'Target zone not found in active organization',
    );
  }

  const duplicate = await env.DB.prepare(
    'SELECT id FROM smart_locks WHERE org_id = ? AND zone_id = ? AND name = ? LIMIT 1',
  )
    .bind(organization.id, zoneId, name)
    .first<{ id: string }>();

  if (duplicate) {
    throw new HttpError(
      409,
      'door_exists',
      'A smart lock with this name already exists in the zone',
    );
  }

  const nowMs = authOptions?.nowMs ?? Date.now();
  const nowSec = Math.floor(nowMs / 1000);
  const id = `door-${crypto.randomUUID()}`;
  const doInstanceKey = getLockCoordinatorKey(organization.id, zoneId);
  const intentId = `lint-${crypto.randomUUID()}`;
  const actionReason = `Registered virtual door '${name}'`;

  await env.DB.batch([
    env.DB.prepare(
      `INSERT INTO smart_locks (
         id, org_id, zone_id, name, description, do_instance_key,
         relock_ttl_sec, status, sync_status, offline_mode, created_by, updated_by, created_at, updated_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, 'inactive', 'PENDING_SYNC', ?, ?, ?, ?, ?)`,
    ).bind(
      id,
      organization.id,
      zoneId,
      name,
      description,
      doInstanceKey,
      relockTtlSec,
      offlineMode ? 1 : 0,
      adminContext.administrator.id,
      adminContext.administrator.id,
      nowSec,
      nowSec,
    ),
    buildInsertAdminActionIntentStmt(env.DB, {
      intentId,
      orgId: organization.id,
      actorAdminId: adminContext.administrator.id,
      zoneId,
      doorId: id,
      actionType: 'DOOR_REGISTERED',
      reason: actionReason,
      nowSec,
    }),
  ]);

  const createdRow = await env.DB.prepare(
    'SELECT * FROM smart_locks WHERE id = ? AND org_id = ? LIMIT 1',
  )
    .bind(id, organization.id)
    .first<SmartLockDbRow>();

  let liveStatus;
  try {
    liveStatus = await syncDoorToCoordinator(
      env,
      { ...createdRow!, status: 'active' },
      zone.status,
      adminContext.administrator.id,
      nowMs,
      { intentId, actionType: 'DOOR_REGISTERED' },
    );
  } catch (err) {
    try {
      await env.DB.prepare(
        `UPDATE smart_locks SET status = 'inactive', sync_status = 'FAILED', updated_at = ?
         WHERE id = ? AND org_id = ? AND sync_status = 'PENDING_SYNC'`,
      )
        .bind(nowSec, id, organization.id)
        .run();
      await markAdminActionIntentFailed(env.DB, {
        orgId: organization.id,
        intentId,
        nowSec,
        lastError: err instanceof Error ? err.message : 'do_sync_failed',
      });
    } catch {
      // Preserve primary error
    }
    throw err;
  }

  try {
    await finalizeAdminActionWithAudit(env.DB, {
      orgId: organization.id,
      intentId,
      actorAdminId: adminContext.administrator.id,
      zoneId,
      doorId: id,
      actionType: 'DOOR_REGISTERED',
      reason: actionReason,
      affectedDoorsCount: 1,
      nowSec,
      extraStatements: [
        env.DB.prepare(
          `UPDATE smart_locks SET status = 'active', sync_status = 'SYNCED'
           WHERE id = ? AND org_id = ?`,
        ).bind(id, organization.id),
      ],
    });
  } catch (err) {
    try {
      await markAdminActionIntentCommitted(env.DB, {
        orgId: organization.id,
        intentId,
        affectedDoorsCount: 1,
        nowSec,
        lastError: err instanceof Error ? err.message : 'audit_finalization_failed',
      });
    } catch {
      // Intent remains PENDING for reconciliation
    }
    throw new HttpError(
      503,
      'audit_persistence_pending',
      'Door registered in coordinator, but audit log persistence is pending reconciliation',
    );
  }

  const finalRow = await env.DB.prepare(
    'SELECT * FROM smart_locks WHERE id = ? AND org_id = ? LIMIT 1',
  )
    .bind(id, organization.id)
    .first<SmartLockDbRow>();

  return Response.json(
    { door: mapSmartLockRow(finalRow!), liveStatus },
    { status: 201 },
  );
}

export async function handleGetLock(
  request: Request,
  env: Env,
  doorId: string,
  authOptions?: AuthMiddlewareOptions,
): Promise<Response> {
  const { organization } = await authorize(
    request,
    env,
    'locks:read',
    authOptions,
  );
  const nowMs = authOptions?.nowMs ?? Date.now();
  const result = await fetchDoorWithLiveStatus(
    env,
    organization.id,
    doorId,
    nowMs,
  );
  return Response.json(result);
}

export async function handleGetLockStatus(
  request: Request,
  env: Env,
  doorId: string,
  authOptions?: AuthMiddlewareOptions,
): Promise<Response> {
  const { organization } = await authorize(
    request,
    env,
    'locks:read',
    authOptions,
  );
  const nowMs = authOptions?.nowMs ?? Date.now();
  const { liveStatus } = await fetchDoorWithLiveStatus(
    env,
    organization.id,
    doorId,
    nowMs,
  );
  return Response.json({ status: liveStatus });
}

export async function handleUpdateLock(
  request: Request,
  env: Env,
  doorId: string,
  authOptions?: AuthMiddlewareOptions,
): Promise<Response> {
  const { adminContext, organization } = await authorize(
    request,
    env,
    'locks:manage',
    authOptions,
  );
  const body = await parseJsonBody(request);

  const existing = await env.DB.prepare(
    'SELECT * FROM smart_locks WHERE id = ? AND org_id = ? LIMIT 1',
  )
    .bind(doorId, organization.id)
    .first<SmartLockDbRow>();

  if (!existing) {
    throw new HttpError(
      404,
      'door_not_found',
      'Smart lock door not found in active organization',
    );
  }

  const name = optionalString(body, 'name', 100) ?? existing.name;
  const description =
    body.description === undefined
      ? existing.description
      : typeof body.description === 'string'
        ? body.description.trim().slice(0, 240)
        : (() => {
            throw new HttpError(
              400,
              'validation_error',
              'description must be a string',
            );
          })();

  const relockTtlSec =
    body.relockTtlSec === undefined
      ? existing.relock_ttl_sec
      : body.relockTtlSec;
  if (
    typeof relockTtlSec !== 'number' ||
    !Number.isInteger(relockTtlSec) ||
    relockTtlSec < 1 ||
    relockTtlSec > 300
  ) {
    throw new HttpError(
      400,
      'validation_error',
      'relockTtlSec must be an integer between 1 and 300 seconds',
    );
  }

  const offlineMode =
    body.offlineMode === undefined
      ? existing.offline_mode === 1
      : body.offlineMode;
  if (typeof offlineMode !== 'boolean') {
    throw new HttpError(
      400,
      'validation_error',
      'offlineMode must be a boolean',
    );
  }

  if (name !== existing.name) {
    const conflict = await env.DB.prepare(
      'SELECT id FROM smart_locks WHERE org_id = ? AND zone_id = ? AND name = ? AND id != ? LIMIT 1',
    )
      .bind(organization.id, existing.zone_id, name, doorId)
      .first<{ id: string }>();
    if (conflict) {
      throw new HttpError(
        409,
        'door_exists',
        'Another smart lock with this name exists in the zone',
      );
    }
  }

  const nowMs = authOptions?.nowMs ?? Date.now();
  const nowSec = Math.floor(nowMs / 1000);
  const intentId = `lint-${crypto.randomUUID()}`;
  const actionReason = `Updated smart lock configuration (${offlineMode ? 'offlineMode=true' : `ttl=${relockTtlSec}s`})`;
  const payloadJson = JSON.stringify({
    name,
    description,
    relockTtlSec,
    offlineMode,
    updatedBy: adminContext.administrator.id,
    updatedAt: nowSec,
  });

  // Two-phase sync: persist PENDING intent with target config without mutating smart_locks before DO succeeds
  await createAdminActionIntent(env.DB, {
    orgId: organization.id,
    actorAdminId: adminContext.administrator.id,
    zoneId: existing.zone_id,
    doorId,
    actionType: 'DOOR_UPDATED',
    reason: actionReason,
    payloadJson,
    nowSec,
  }).then(async (createdId) => {
    // Keep deterministic intentId variable aligned
    await env.DB.prepare(
      `UPDATE lock_admin_action_intents SET id = ? WHERE id = ?`,
    )
      .bind(intentId, createdId)
      .run();
  });

  const proposedRow: SmartLockDbRow = {
    ...existing,
    name,
    description,
    relock_ttl_sec: relockTtlSec,
    offline_mode: offlineMode ? 1 : 0,
    updated_by: adminContext.administrator.id,
    updated_at: nowSec,
  };
  const zone = await env.DB.prepare(
    'SELECT status FROM zones WHERE id = ? AND org_id = ? LIMIT 1',
  )
    .bind(existing.zone_id, organization.id)
    .first<{ status: ZoneStatus }>();

  let liveStatus;
  try {
    liveStatus = await syncDoorToCoordinator(
      env,
      proposedRow,
      zone?.status ?? 'normal',
      adminContext.administrator.id,
      nowMs,
      { intentId, actionType: 'DOOR_UPDATED' },
    );
  } catch (err) {
    try {
      await markAdminActionIntentFailed(env.DB, {
        orgId: organization.id,
        intentId,
        nowSec,
        lastError: err instanceof Error ? err.message : 'do_sync_failed',
      });
    } catch {
      // Preserve primary error
    }
    throw err;
  }

  try {
    await finalizeAdminActionWithAudit(env.DB, {
      orgId: organization.id,
      intentId,
      actorAdminId: adminContext.administrator.id,
      zoneId: existing.zone_id,
      doorId,
      actionType: 'DOOR_UPDATED',
      reason: actionReason,
      affectedDoorsCount: 1,
      nowSec,
      extraStatements: [
        env.DB.prepare(
          `UPDATE smart_locks
           SET name = ?, description = ?, relock_ttl_sec = ?, offline_mode = ?,
               sync_status = 'SYNCED', updated_by = ?, updated_at = ?
           WHERE id = ? AND org_id = ?`,
        ).bind(
          name,
          description,
          relockTtlSec,
          offlineMode ? 1 : 0,
          adminContext.administrator.id,
          nowSec,
          doorId,
          organization.id,
        ),
      ],
    });
  } catch (err) {
    try {
      await markAdminActionIntentCommitted(env.DB, {
        orgId: organization.id,
        intentId,
        affectedDoorsCount: 1,
        nowSec,
        lastError: err instanceof Error ? err.message : 'audit_finalization_failed',
      });
    } catch {
      // Intent remains PENDING for reconciliation
    }
    throw new HttpError(
      503,
      'audit_persistence_pending',
      'Door updated in coordinator, but audit log persistence is pending reconciliation',
    );
  }

  const updatedRow = await env.DB.prepare(
    'SELECT * FROM smart_locks WHERE id = ? AND org_id = ? LIMIT 1',
  )
    .bind(doorId, organization.id)
    .first<SmartLockDbRow>();

  return Response.json({ door: mapSmartLockRow(updatedRow!), liveStatus });
}

export async function handleDeactivateLock(
  request: Request,
  env: Env,
  doorId: string,
  authOptions?: AuthMiddlewareOptions,
): Promise<Response> {
  const { adminContext, organization } = await authorize(
    request,
    env,
    'locks:manage',
    authOptions,
  );

  const existing = await env.DB.prepare(
    'SELECT * FROM smart_locks WHERE id = ? AND org_id = ? LIMIT 1',
  )
    .bind(doorId, organization.id)
    .first<SmartLockDbRow>();

  if (!existing) {
    throw new HttpError(
      404,
      'door_not_found',
      'Smart lock door not found in active organization',
    );
  }

  const nowMs = authOptions?.nowMs ?? Date.now();
  const nowSec = Math.floor(nowMs / 1000);

  const intentId = `lint-${crypto.randomUUID()}`;
  const actionReason = 'Deactivated smart lock door';
  const payloadJson = JSON.stringify({
    updatedBy: adminContext.administrator.id,
    updatedAt: nowSec,
  });

  await buildInsertAdminActionIntentStmt(env.DB, {
    intentId,
    orgId: organization.id,
    actorAdminId: adminContext.administrator.id,
    zoneId: existing.zone_id,
    doorId,
    actionType: 'DOOR_DEACTIVATED',
    reason: actionReason,
    payloadJson,
    nowSec,
  }).run();

  const proposedRow: SmartLockDbRow = {
    ...existing,
    status: 'inactive',
    updated_by: adminContext.administrator.id,
    updated_at: nowSec,
  };
  const zone = await env.DB.prepare(
    'SELECT status FROM zones WHERE id = ? AND org_id = ? LIMIT 1',
  )
    .bind(existing.zone_id, organization.id)
    .first<{ status: ZoneStatus }>();

  let liveStatus;
  try {
    liveStatus = await syncDoorToCoordinator(
      env,
      proposedRow,
      zone?.status ?? 'normal',
      adminContext.administrator.id,
      nowMs,
      { intentId, actionType: 'DOOR_DEACTIVATED' },
    );
  } catch (err) {
    try {
      await markAdminActionIntentFailed(env.DB, {
        orgId: organization.id,
        intentId,
        nowSec,
        lastError: err instanceof Error ? err.message : 'do_sync_failed',
      });
    } catch {
      // Preserve primary error
    }
    throw err;
  }

  try {
    await finalizeAdminActionWithAudit(env.DB, {
      orgId: organization.id,
      intentId,
      actorAdminId: adminContext.administrator.id,
      zoneId: existing.zone_id,
      doorId,
      actionType: 'DOOR_DEACTIVATED',
      reason: actionReason,
      affectedDoorsCount: 1,
      nowSec,
      extraStatements: [
        env.DB.prepare(
          `UPDATE smart_locks
           SET status = 'inactive', sync_status = 'SYNCED', updated_by = ?, updated_at = ?
           WHERE id = ? AND org_id = ?`,
        ).bind(adminContext.administrator.id, nowSec, doorId, organization.id),
      ],
    });
  } catch (err) {
    try {
      await markAdminActionIntentCommitted(env.DB, {
        orgId: organization.id,
        intentId,
        affectedDoorsCount: 1,
        nowSec,
        lastError: err instanceof Error ? err.message : 'audit_finalization_failed',
      });
    } catch {
      // Intent remains PENDING for reconciliation
    }
    throw new HttpError(
      503,
      'audit_persistence_pending',
      'Door deactivated in coordinator, but audit log persistence is pending reconciliation',
    );
  }

  const updatedRow = await env.DB.prepare(
    'SELECT * FROM smart_locks WHERE id = ? AND org_id = ? LIMIT 1',
  )
    .bind(doorId, organization.id)
    .first<SmartLockDbRow>();

  return Response.json({ door: mapSmartLockRow(updatedRow!), liveStatus });
}

export async function handleManualRelock(
  request: Request,
  env: Env,
  doorId: string,
  authOptions?: AuthMiddlewareOptions,
): Promise<Response> {
  const { adminContext, organization } = await authorize(
    request,
    env,
    'locks:manage',
    authOptions,
  );
  const existing = await env.DB.prepare(
    'SELECT * FROM smart_locks WHERE id = ? AND org_id = ? LIMIT 1',
  )
    .bind(doorId, organization.id)
    .first<SmartLockDbRow>();

  if (!existing) {
    throw new HttpError(
      404,
      'door_not_found',
      'Smart lock door not found in active organization',
    );
  }

  const nowMs = authOptions?.nowMs ?? Date.now();
  const nowSec = Math.floor(nowMs / 1000);
  const actionReason = 'Manual administrator relock';
  const intentId = await createAdminActionIntent(env.DB, {
    orgId: organization.id,
    actorAdminId: adminContext.administrator.id,
    zoneId: existing.zone_id,
    doorId,
    actionType: 'DOOR_MANUAL_LOCK',
    reason: actionReason,
    nowSec,
  });

  const stub = getLockCoordinatorStub(env, organization.id, existing.zone_id);
  let res;
  try {
    res = await stub.manualRelockDoor({
      orgId: organization.id,
      zoneId: existing.zone_id,
      doorId,
      actorAdminId: adminContext.administrator.id,
      reason: 'manual_admin_relock',
      intentId,
      nowMs,
    });
  } catch (err) {
    try {
      await markAdminActionIntentFailed(env.DB, {
        orgId: organization.id,
        intentId,
        nowSec,
        lastError: err instanceof Error ? err.message : 'do_manual_relock_failed',
      });
    } catch {
      // Preserve primary error
    }
    throw err;
  }

  if (!res.ok) {
    try {
      await markAdminActionIntentFailed(env.DB, {
        orgId: organization.id,
        intentId,
        nowSec,
        lastError: res.error ?? 'relock_failed',
      });
    } catch {
      // Preserve primary error
    }
    throw new HttpError(
      res.error === 'zone_lockdown_active' ? 403 : 409,
      res.error ?? 'relock_failed',
      'Cannot manually relock door in current state',
    );
  }

  try {
    await finalizeAdminActionWithAudit(env.DB, {
      orgId: organization.id,
      intentId,
      actorAdminId: adminContext.administrator.id,
      zoneId: existing.zone_id,
      doorId,
      actionType: 'DOOR_MANUAL_LOCK',
      reason: actionReason,
      affectedDoorsCount: 1,
      nowSec,
    });
  } catch (err) {
    try {
      await markAdminActionIntentCommitted(env.DB, {
        orgId: organization.id,
        intentId,
        affectedDoorsCount: 1,
        nowSec,
        lastError: err instanceof Error ? err.message : 'audit_finalization_failed',
      });
    } catch {
      // Intent remains PENDING for reconciliation
    }
    throw new HttpError(
      503,
      'audit_persistence_pending',
      'Door relocked in coordinator, but audit log persistence is pending reconciliation',
    );
  }

  return Response.json({ status: res.door });
}

export async function handleDoorAccessRequest(
  request: Request,
  env: Env,
  doorId: string,
  authOptions?: AuthMiddlewareOptions,
): Promise<Response> {
  const { adminContext, organization } = await authorize(
    request,
    env,
    'access:evaluate',
    authOptions,
  );

  const { status, body } = await executeZeroTrustDoorAccess({
    request,
    env,
    orgId: organization.id,
    actorAdminId: adminContext.administrator.id,
    doorId,
    nowMs: authOptions?.nowMs,
  });

  return Response.json(body, { status });
}

export async function handleActivateZoneLockdown(
  request: Request,
  env: Env,
  zoneId: string,
  authOptions?: AuthMiddlewareOptions,
): Promise<Response> {
  const { adminContext, organization } = await authorize(
    request,
    env,
    'locks:lockdown',
    authOptions,
  );
  const body = await parseJsonBody(request);
  const reason = requireNonEmptyString(body, 'reason', 240);

  const zone = await env.DB.prepare(
    'SELECT id, status FROM zones WHERE id = ? AND org_id = ? LIMIT 1',
  )
    .bind(zoneId, organization.id)
    .first<{ id: string; status: ZoneStatus }>();

  if (!zone) {
    throw new HttpError(
      404,
      'zone_not_found',
      'Zone not found in active organization',
    );
  }

  const nowMs = authOptions?.nowMs ?? Date.now();
  const nowSec = Math.floor(nowMs / 1000);
  const intentId = `lint-${crypto.randomUUID()}`;

  // Batch zone status flip, active telemetry ticket revocation, and durable audit intent
  await env.DB.batch([
    env.DB.prepare(
      `UPDATE zones SET status = 'lockdown' WHERE id = ? AND org_id = ?`,
    ).bind(zoneId, organization.id),
    env.DB.prepare(
      `UPDATE ws_telemetry_tickets
       SET revoked_at = ?
       WHERE org_id = ? AND zone_id = ? AND revoked_at IS NULL`,
    ).bind(nowSec, organization.id, zoneId),
    buildInsertAdminActionIntentStmt(env.DB, {
      intentId,
      orgId: organization.id,
      actorAdminId: adminContext.administrator.id,
      zoneId,
      doorId: null,
      actionType: 'ZONE_LOCKDOWN_ACTIVATED',
      reason,
      nowSec,
    }),
  ]);

  const stub = getLockCoordinatorStub(env, organization.id, zoneId);
  let lockdownRes;
  try {
    // Ensure all registered D1 doors exist inside LockCoordinatorDO before locking down
    const zoneDoorsRes = await env.DB.prepare(
      'SELECT * FROM smart_locks WHERE org_id = ? AND zone_id = ?',
    )
      .bind(organization.id, zoneId)
      .all<SmartLockDbRow>();
    for (const d of zoneDoorsRes.results ?? []) {
      await syncDoorToCoordinator(
        env,
        d,
        'lockdown',
        adminContext.administrator.id,
        nowMs,
      );
    }

    lockdownRes = await stub.activateZoneLockdown({
      orgId: organization.id,
      zoneId,
      actorAdminId: adminContext.administrator.id,
      reason,
      intentId,
      nowMs,
    });
    if (!lockdownRes.ok) {
      throw new HttpError(
        500,
        'lockdown_failed',
        `Failed to activate zone lockdown (${lockdownRes.error ?? 'unknown'})`,
      );
    }
  } catch (err) {
    // P8-3: Never skip closing live telemetry sockets if DO sync/lockdown fails partway
    try {
      await stub.closeTelemetryConnections(
        organization.id,
        zoneId,
        `lockdown: ${reason}`,
        nowMs,
      );
    } catch {
      // Best-effort socket closure
    }
    try {
      await markAdminActionIntentFailed(env.DB, {
        orgId: organization.id,
        intentId,
        nowSec,
        lastError: err instanceof Error ? err.message : 'lockdown_failed',
      });
    } catch {
      // Preserve primary error
    }
    throw err;
  }

  try {
    await finalizeAdminActionWithAudit(env.DB, {
      orgId: organization.id,
      intentId,
      actorAdminId: adminContext.administrator.id,
      zoneId,
      doorId: null,
      actionType: 'ZONE_LOCKDOWN_ACTIVATED',
      reason,
      affectedDoorsCount: lockdownRes.doors.length,
      nowSec,
    });
  } catch (err) {
    try {
      await markAdminActionIntentCommitted(env.DB, {
        orgId: organization.id,
        intentId,
        affectedDoorsCount: lockdownRes.doors.length,
        nowSec,
        lastError: err instanceof Error ? err.message : 'audit_finalization_failed',
      });
    } catch {
      // Intent remains PENDING for reconciliation
    }
    throw new HttpError(
      503,
      'audit_persistence_pending',
      'Zone lockdown activated in coordinator, but audit log persistence is pending reconciliation',
    );
  }

  return Response.json({
    orgId: organization.id,
    zoneId,
    zoneStatus: 'lockdown',
    reason,
    doors: lockdownRes.doors,
  });
}

export async function handleReleaseZoneLockdown(
  request: Request,
  env: Env,
  zoneId: string,
  authOptions?: AuthMiddlewareOptions,
): Promise<Response> {
  const { adminContext, organization } = await authorize(
    request,
    env,
    'locks:lockdown',
    authOptions,
  );
  const body = await parseJsonBody(request);
  const reason = requireNonEmptyString(body, 'reason', 240);

  const zone = await env.DB.prepare(
    'SELECT id, status FROM zones WHERE id = ? AND org_id = ? LIMIT 1',
  )
    .bind(zoneId, organization.id)
    .first<{ id: string; status: ZoneStatus }>();

  if (!zone) {
    throw new HttpError(
      404,
      'zone_not_found',
      'Zone not found in active organization',
    );
  }

  const nowMs = authOptions?.nowMs ?? Date.now();
  const nowSec = Math.floor(nowMs / 1000);
  const stub = getLockCoordinatorStub(env, organization.id, zoneId);

  // P8-3: Allow recovery even when D1/DO are split-state (e.g. DO has LOCKDOWN doors while D1 is 'normal')
  if (zone.status !== 'lockdown') {
    const doStatus = await stub.listZoneDoorStatuses(
      organization.id,
      zoneId,
      nowMs,
    );
    const anyDoLockedDown =
      doStatus.ok && doStatus.doors.some((d) => d.lockState === 'LOCKDOWN');
    if (!anyDoLockedDown) {
      throw new HttpError(
        409,
        'zone_not_in_lockdown',
        'Target zone is not currently in lockdown state',
      );
    }
  }

  const intentId = await createAdminActionIntent(env.DB, {
    orgId: organization.id,
    actorAdminId: adminContext.administrator.id,
    zoneId,
    doorId: null,
    actionType: 'ZONE_LOCKDOWN_RELEASED',
    reason,
    nowSec,
  });

  // P8-3: Release LockCoordinatorDO BEFORE marking D1 zones.status = 'normal'
  let releaseRes;
  try {
    releaseRes = await stub.releaseZoneLockdown({
      orgId: organization.id,
      zoneId,
      actorAdminId: adminContext.administrator.id,
      reason,
      intentId,
      nowMs,
    });
  } catch (err) {
    try {
      await markAdminActionIntentFailed(env.DB, {
        orgId: organization.id,
        intentId,
        nowSec,
        lastError: err instanceof Error ? err.message : 'do_release_failed',
      });
    } catch {
      // Preserve primary error
    }
    throw new HttpError(
      500,
      'lockdown_release_failed',
      'Failed to release zone lockdown in coordinator',
    );
  }

  if (!releaseRes.ok) {
    try {
      await markAdminActionIntentFailed(env.DB, {
        orgId: organization.id,
        intentId,
        nowSec,
        lastError: releaseRes.error ?? 'lockdown_release_failed',
      });
    } catch {
      // Preserve primary error
    }
    throw new HttpError(
      500,
      'lockdown_release_failed',
      `Failed to release zone lockdown (${releaseRes.error ?? 'unknown'})`,
    );
  }

  try {
    await finalizeAdminActionWithAudit(env.DB, {
      orgId: organization.id,
      intentId,
      actorAdminId: adminContext.administrator.id,
      zoneId,
      doorId: null,
      actionType: 'ZONE_LOCKDOWN_RELEASED',
      reason,
      affectedDoorsCount: releaseRes.doors.length,
      nowSec,
      extraStatements: [
        env.DB.prepare(
          `UPDATE zones SET status = 'normal' WHERE id = ? AND org_id = ?`,
        ).bind(zoneId, organization.id),
      ],
    });
  } catch (err) {
    try {
      await markAdminActionIntentCommitted(env.DB, {
        orgId: organization.id,
        intentId,
        affectedDoorsCount: releaseRes.doors.length,
        nowSec,
        lastError: err instanceof Error ? err.message : 'audit_finalization_failed',
      });
    } catch {
      // Intent remains PENDING for reconciliation
    }
    throw new HttpError(
      503,
      'audit_persistence_pending',
      'Zone lockdown released in coordinator, but D1 zone/audit update is pending reconciliation',
    );
  }

  return Response.json({
    orgId: organization.id,
    zoneId,
    zoneStatus: 'normal',
    reason,
    doors: releaseRes.doors,
  });
}

export async function handleListLockHistory(
  request: Request,
  env: Env,
  doorId?: string,
  authOptions?: AuthMiddlewareOptions,
): Promise<Response> {
  const { organization } = await authorize(
    request,
    env,
    'locks:read',
    authOptions,
  );
  const url = new URL(request.url);
  const zoneId = url.searchParams.get('zoneId')?.trim();
  const decisionFilter = url.searchParams.get('decision')?.trim();

  if (doorId) {
    const doorExists = await env.DB.prepare(
      'SELECT id FROM smart_locks WHERE id = ? AND org_id = ? LIMIT 1',
    )
      .bind(doorId, organization.id)
      .first<{ id: string }>();
    if (!doorExists) {
      throw new HttpError(
        404,
        'door_not_found',
        'Smart lock door not found in active organization',
      );
    }
  }

  let sql = 'SELECT * FROM lock_access_history WHERE org_id = ?';
  const binds: unknown[] = [organization.id];
  if (doorId) {
    sql += ' AND door_id = ?';
    binds.push(doorId);
  }
  if (zoneId) {
    sql += ' AND zone_id = ?';
    binds.push(zoneId);
  }
  if (decisionFilter === 'ALLOW' || decisionFilter === 'DENY') {
    sql += ' AND access_decision = ?';
    binds.push(decisionFilter);
  }
  sql += ' ORDER BY recorded_at DESC, rowid DESC LIMIT 100';

  const { results } = await env.DB.prepare(sql)
    .bind(...binds)
    .all<Parameters<typeof mapLockHistoryRow>[0]>();

  return Response.json({
    organizationId: organization.id,
    history: (results ?? []).map(mapLockHistoryRow),
  });
}

export async function handleListLockAdminActions(
  request: Request,
  env: Env,
  authOptions?: AuthMiddlewareOptions,
): Promise<Response> {
  const { organization } = await authorize(
    request,
    env,
    'locks:read',
    authOptions,
  );
  const url = new URL(request.url);
  const zoneId = url.searchParams.get('zoneId')?.trim();
  const nowSec = Math.floor((authOptions?.nowMs ?? Date.now()) / 1000);

  // Reconcile any DO_COMMITTED or stale PENDING admin action intents before listing
  await reconcilePendingAdminActionAudits(env, organization.id, nowSec);

  let sql = 'SELECT * FROM lock_admin_actions WHERE org_id = ?';
  const binds: unknown[] = [organization.id];
  if (zoneId) {
    sql += ' AND zone_id = ?';
    binds.push(zoneId);
  }
  sql += ' ORDER BY created_at DESC, rowid DESC LIMIT 100';

  const { results } = await env.DB.prepare(sql)
    .bind(...binds)
    .all<Parameters<typeof mapLockAdminActionRow>[0]>();

  return Response.json({
    organizationId: organization.id,
    actions: (results ?? []).map(mapLockAdminActionRow),
  });
}
