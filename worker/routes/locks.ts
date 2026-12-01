import type { ZoneStatus } from '../../shared/types/rbac';
import { authorize } from '../auth/authorize';
import type { AuthMiddlewareOptions } from '../auth/middleware';
import type { Env } from '../env';
import {
  executeZeroTrustDoorAccess,
  fetchDoorWithLiveStatus,
  getLockCoordinatorKey,
  getLockCoordinatorStub,
  mapLockAdminActionRow,
  mapLockHistoryRow,
  mapSmartLockRow,
  recordLockAdminAction,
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

  let sql = 'SELECT * FROM smart_locks WHERE org_id = ?';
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

  await env.DB.prepare(
    `INSERT INTO smart_locks (
       id, org_id, zone_id, name, description, do_instance_key,
       relock_ttl_sec, status, offline_mode, created_by, updated_by, created_at, updated_at
     ) VALUES (?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, ?, ?)`,
  )
    .bind(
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
    )
    .run();

  const createdRow = await env.DB.prepare(
    'SELECT * FROM smart_locks WHERE id = ? AND org_id = ? LIMIT 1',
  )
    .bind(id, organization.id)
    .first<SmartLockDbRow>();

  const liveStatus = await syncDoorToCoordinator(
    env,
    createdRow!,
    zone.status,
    adminContext.administrator.id,
    nowMs,
  );

  await recordLockAdminAction(env.DB, {
    orgId: organization.id,
    actorAdminId: adminContext.administrator.id,
    zoneId,
    doorId: id,
    actionType: 'DOOR_REGISTERED',
    reason: `Registered virtual door '${name}'`,
    affectedDoorsCount: 1,
    createdAtSec: nowSec,
  });

  return Response.json(
    { door: mapSmartLockRow(createdRow!), liveStatus },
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

  await env.DB.prepare(
    `UPDATE smart_locks
     SET name = ?, description = ?, relock_ttl_sec = ?, offline_mode = ?, updated_by = ?, updated_at = ?
     WHERE id = ? AND org_id = ?`,
  )
    .bind(
      name,
      description,
      relockTtlSec,
      offlineMode ? 1 : 0,
      adminContext.administrator.id,
      nowSec,
      doorId,
      organization.id,
    )
    .run();

  const updatedRow = await env.DB.prepare(
    'SELECT * FROM smart_locks WHERE id = ? AND org_id = ? LIMIT 1',
  )
    .bind(doorId, organization.id)
    .first<SmartLockDbRow>();
  const zone = await env.DB.prepare(
    'SELECT status FROM zones WHERE id = ? AND org_id = ? LIMIT 1',
  )
    .bind(existing.zone_id, organization.id)
    .first<{ status: ZoneStatus }>();

  const liveStatus = await syncDoorToCoordinator(
    env,
    updatedRow!,
    zone?.status ?? 'normal',
    adminContext.administrator.id,
    nowMs,
  );

  await recordLockAdminAction(env.DB, {
    orgId: organization.id,
    actorAdminId: adminContext.administrator.id,
    zoneId: existing.zone_id,
    doorId,
    actionType: 'DOOR_UPDATED',
    reason: `Updated smart lock configuration (${offlineMode ? 'offlineMode=true' : `ttl=${relockTtlSec}s`})`,
    affectedDoorsCount: 1,
    createdAtSec: nowSec,
  });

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

  await env.DB.prepare(
    `UPDATE smart_locks SET status = 'inactive', updated_by = ?, updated_at = ? WHERE id = ? AND org_id = ?`,
  )
    .bind(adminContext.administrator.id, nowSec, doorId, organization.id)
    .run();

  const updatedRow = await env.DB.prepare(
    'SELECT * FROM smart_locks WHERE id = ? AND org_id = ? LIMIT 1',
  )
    .bind(doorId, organization.id)
    .first<SmartLockDbRow>();
  const zone = await env.DB.prepare(
    'SELECT status FROM zones WHERE id = ? AND org_id = ? LIMIT 1',
  )
    .bind(existing.zone_id, organization.id)
    .first<{ status: ZoneStatus }>();

  const liveStatus = await syncDoorToCoordinator(
    env,
    updatedRow!,
    zone?.status ?? 'normal',
    adminContext.administrator.id,
    nowMs,
  );

  await recordLockAdminAction(env.DB, {
    orgId: organization.id,
    actorAdminId: adminContext.administrator.id,
    zoneId: existing.zone_id,
    doorId,
    actionType: 'DOOR_DEACTIVATED',
    reason: 'Deactivated smart lock door',
    affectedDoorsCount: 1,
    createdAtSec: nowSec,
  });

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
  const stub = getLockCoordinatorStub(env, organization.id, existing.zone_id);
  const res = await stub.manualRelockDoor({
    orgId: organization.id,
    zoneId: existing.zone_id,
    doorId,
    actorAdminId: adminContext.administrator.id,
    reason: 'manual_admin_relock',
    nowMs,
  });

  if (!res.ok) {
    throw new HttpError(
      res.error === 'zone_lockdown_active' ? 403 : 409,
      res.error ?? 'relock_failed',
      'Cannot manually relock door in current state',
    );
  }

  await recordLockAdminAction(env.DB, {
    orgId: organization.id,
    actorAdminId: adminContext.administrator.id,
    zoneId: existing.zone_id,
    doorId,
    actionType: 'DOOR_MANUAL_LOCK',
    reason: 'Manual administrator relock',
    affectedDoorsCount: 1,
    createdAtSec: nowSec,
  });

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

  await env.DB.prepare(
    `UPDATE zones SET status = 'lockdown' WHERE id = ? AND org_id = ?`,
  )
    .bind(zoneId, organization.id)
    .run();

  // Revoke active telemetry WS tickets for this locked-down zone
  await env.DB.prepare(
    `UPDATE ws_telemetry_tickets
     SET revoked_at = ?
     WHERE org_id = ? AND zone_id = ? AND revoked_at IS NULL`,
  )
    .bind(nowSec, organization.id, zoneId)
    .run();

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

  const stub = getLockCoordinatorStub(env, organization.id, zoneId);
  const lockdownRes = await stub.activateZoneLockdown({
    orgId: organization.id,
    zoneId,
    actorAdminId: adminContext.administrator.id,
    reason,
    nowMs,
  });
  if (!lockdownRes.ok) {
    throw new HttpError(
      500,
      'lockdown_failed',
      `Failed to activate zone lockdown (${lockdownRes.error ?? 'unknown'})`,
    );
  }

  await recordLockAdminAction(env.DB, {
    orgId: organization.id,
    actorAdminId: adminContext.administrator.id,
    zoneId,
    doorId: null,
    actionType: 'ZONE_LOCKDOWN_ACTIVATED',
    reason,
    affectedDoorsCount: lockdownRes.doors.length,
    createdAtSec: nowSec,
  });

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
  if (zone.status !== 'lockdown') {
    throw new HttpError(
      409,
      'zone_not_in_lockdown',
      'Target zone is not currently in lockdown state',
    );
  }

  const nowMs = authOptions?.nowMs ?? Date.now();
  const nowSec = Math.floor(nowMs / 1000);

  await env.DB.prepare(
    `UPDATE zones SET status = 'normal' WHERE id = ? AND org_id = ?`,
  )
    .bind(zoneId, organization.id)
    .run();

  const stub = getLockCoordinatorStub(env, organization.id, zoneId);
  const releaseRes = await stub.releaseZoneLockdown({
    orgId: organization.id,
    zoneId,
    actorAdminId: adminContext.administrator.id,
    reason,
    nowMs,
  });
  if (!releaseRes.ok) {
    throw new HttpError(
      500,
      'lockdown_release_failed',
      `Failed to release zone lockdown (${releaseRes.error ?? 'unknown'})`,
    );
  }

  await recordLockAdminAction(env.DB, {
    orgId: organization.id,
    actorAdminId: adminContext.administrator.id,
    zoneId,
    doorId: null,
    actionType: 'ZONE_LOCKDOWN_RELEASED',
    reason,
    affectedDoorsCount: releaseRes.doors.length,
    createdAtSec: nowSec,
  });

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
