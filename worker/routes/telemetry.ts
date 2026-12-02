import type { WsTelemetryTicketResponse } from '../../shared/types/locks';
import type { ZoneStatus } from '../../shared/types/rbac';
import { authorize } from '../auth/authorize';
import { AuthError, encodeBytesToBase64Url } from '../auth/jwt';
import type { AuthMiddlewareOptions } from '../auth/middleware';
import { sha256Hex } from '../devices/crypto';
import { LockCoordinatorDO } from '../do/LockCoordinatorDO';
import type { Env } from '../env';
import { getLockCoordinatorStub } from '../locks/service';
import { buildSecurityEventStatement } from '../security/events';
import {
  HttpError,
  parseJsonBody,
  requireNonEmptyString,
} from '../utils/http';

const WS_TICKET_TTL_SEC = 30;
const WS_TICKET_RETENTION_SEC = 24 * 60 * 60; // 24 hours

interface WsTicketDbRow {
  id: string;
  org_id: string;
  admin_id: string;
  zone_id: string;
  expires_at: number;
  used_at: number | null;
  revoked_at: number | null;
  issued_revocation_gen: number;
}

function extractCookieValue(
  cookieHeader: string | null,
  name: string,
): string | null {
  if (!cookieHeader) return null;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    if (part.slice(0, idx).trim() === name) {
      const val = part.slice(idx + 1).trim();
      return val || null;
    }
  }
  return null;
}

function buildAuthenticatedWsRequest(request: Request, url: URL): Request {
  const headers = new Headers(request.headers);
  const queryOrgId = url.searchParams.get('orgId')?.trim();
  if (!headers.has('X-Org-Id') && queryOrgId) {
    headers.set('X-Org-Id', queryOrgId);
  }
  if (!headers.has('Cf-Access-Jwt-Assertion')) {
    const cookieAssertion = extractCookieValue(
      request.headers.get('Cookie'),
      'CF_Authorization',
    );
    if (cookieAssertion) {
      headers.set('Cf-Access-Jwt-Assertion', cookieAssertion);
    }
  }
  return new Request(request.url, {
    method: request.method,
    headers,
  });
}

export async function handleIssueWsTicket(
  request: Request,
  env: Env,
  authOptions?: AuthMiddlewareOptions,
): Promise<Response> {
  const { adminContext, organization } = await authorize(
    request,
    env,
    'locks:telemetry',
    authOptions,
  );
  const body = await parseJsonBody(request);
  const zoneId = requireNonEmptyString(body, 'zoneId', 128);

  const zone = await env.DB.prepare(
    'SELECT id, status, telemetry_revocation_gen, telemetry_revocation_pending FROM zones WHERE id = ? AND org_id = ? LIMIT 1',
  )
    .bind(zoneId, organization.id)
    .first<{
      id: string;
      status: ZoneStatus;
      telemetry_revocation_gen: number;
      telemetry_revocation_pending: number;
    }>();

  if (!zone) {
    throw new HttpError(
      404,
      'zone_not_found',
      'Target zone not found in active organization',
    );
  }
  if (zone.status !== 'normal') {
    throw new AuthError(
      403,
      'zone_unavailable',
      `Cannot open telemetry stream while zone status is '${zone.status}'`,
    );
  }

  const nowMs = authOptions?.nowMs ?? Date.now();
  const nowSec = Math.floor(nowMs / 1000);

  // Reconcile any pending DO telemetry revocation before issuing a new ticket; fail closed if pending
  const stub = getLockCoordinatorStub(env, organization.id, zoneId);
  let effectiveRevocationGen = zone.telemetry_revocation_gen;
  let pendingBlocked = zone.telemetry_revocation_pending === 1;
  try {
    const rec = await stub.reconcileTelemetryRevocation(
      organization.id,
      zoneId,
      nowMs,
    );
    if (rec.ok) {
      pendingBlocked = false;
      if (typeof rec.d1RevocationGen === 'number') {
        effectiveRevocationGen = Math.max(
          effectiveRevocationGen,
          rec.d1RevocationGen,
        );
      }
    } else if (rec.error === 'telemetry_revocation_pending') {
      pendingBlocked = true;
    }
  } catch {
    // DO may be temporarily unreachable; issued_revocation_gen binds non-pending tickets
  }
  if (pendingBlocked) {
    throw new HttpError(
      503,
      'telemetry_revocation_incomplete',
      'Zone telemetry revocation is pending reconciliation',
    );
  }

  const expiresAt = nowSec + WS_TICKET_TTL_SEC;
  const rawTicket = encodeBytesToBase64Url(
    crypto.getRandomValues(new Uint8Array(24)),
  );
  const tokenHash = await sha256Hex(new TextEncoder().encode(rawTicket));
  const ticketId = `wst-${crypto.randomUUID()}`;

  await env.DB.prepare(
    `INSERT INTO ws_telemetry_tickets (
       id, org_id, admin_id, zone_id, token_hash, expires_at, used_at, revoked_at, issued_revocation_gen, created_at
     ) VALUES (?, ?, ?, ?, ?, ?, NULL, NULL, ?, ?)`,
  )
    .bind(
      ticketId,
      organization.id,
      adminContext.administrator.id,
      zoneId,
      tokenHash,
      expiresAt,
      effectiveRevocationGen,
      nowSec,
    )
    .run();

  const payload: WsTelemetryTicketResponse = {
    ticket: rawTicket,
    orgId: organization.id,
    zoneId,
    expiresAt,
    wsPath: '/ws/locks',
    readOnly: true,
  };

  return Response.json(payload, { status: 201 });
}

export async function purgeExpiredWsTelemetryTickets(
  db: D1Database,
  orgId: string,
  nowSec = Math.floor(Date.now() / 1000),
): Promise<number> {
  const cutoffSec = nowSec - WS_TICKET_RETENTION_SEC;
  const res = await db
    .prepare(
      `DELETE FROM ws_telemetry_tickets
       WHERE org_id = ?
         AND (used_at IS NOT NULL OR revoked_at IS NOT NULL OR expires_at < ?)
         AND COALESCE(revoked_at, used_at, expires_at) <= ?`,
    )
    .bind(orgId, nowSec, cutoffSec)
    .run();
  return Number(res.meta?.changes ?? 0);
}

export async function handleRevokeZoneTelemetry(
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
  const zone = await env.DB.prepare(
    'SELECT id, telemetry_revocation_gen, telemetry_revocation_pending, telemetry_lease_until_ms FROM zones WHERE id = ? AND org_id = ? LIMIT 1',
  )
    .bind(zoneId, organization.id)
    .first<{
      id: string;
      telemetry_revocation_gen: number;
      telemetry_revocation_pending: number;
      telemetry_lease_until_ms: number;
    }>();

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

  // Phase 1: Establish serialized revocation barrier inside DO BEFORE committing D1 revocation
  let barrier: {
    ok: boolean;
    error?: string;
    closedCount: number;
    barrierGeneration: number;
    d1RevocationGen: number;
  } | null = null;
  try {
    barrier = await stub.beginTelemetryRevocationBarrier(
      organization.id,
      zoneId,
      'telemetry_access_revoked',
      nowMs,
      adminContext.administrator.id,
    );
  } catch {
    barrier = null;
  }

  // Fallback when DO is unavailable before barrier: persist durable pending revocation in D1,
  // stop lease renewal (telemetry_revocation_pending = 1), and fail closed (503) without claiming completion.
  if (!barrier || !barrier.ok) {
    const pendingGen =
      zone.telemetry_revocation_pending === 1
        ? zone.telemetry_revocation_gen
        : zone.telemetry_revocation_gen + 1;
    const auditStmt = buildSecurityEventStatement(env.DB, {
      eventId: `sevt-trev-pending-${organization.id}-${zoneId}-g${pendingGen}`,
      orgId: organization.id,
      actorAdminId: adminContext.administrator.id,
      zoneId,
      eventType: 'zone_telemetry_revoked',
      severity: 'HIGH',
      reasonCode: 'telemetry_access_revoked',
      detail: `Administrator '${adminContext.administrator.id}' revoked telemetry access for zone '${zoneId}' (DO closure pending)`,
      createdAtSec: nowSec,
    });

    await env.DB.batch([
      env.DB.prepare(
        `UPDATE zones
         SET telemetry_revocation_gen = CASE
               WHEN telemetry_revocation_pending = 0 THEN telemetry_revocation_gen + 1
               ELSE telemetry_revocation_gen
             END,
             telemetry_revocation_pending = 1
         WHERE id = ? AND org_id = ?`,
      ).bind(zoneId, organization.id),
      env.DB.prepare(
        `UPDATE ws_telemetry_tickets
         SET revoked_at = ?
         WHERE org_id = ? AND zone_id = ? AND revoked_at IS NULL`,
      ).bind(nowSec, organization.id, zoneId),
      auditStmt.statement,
    ]);

    try {
      await purgeExpiredWsTelemetryTickets(env.DB, organization.id, nowSec);
    } catch {
      // Non-fatal cleanup
    }

    return Response.json(
      {
        revoked: false,
        pendingReconciliation: true,
        revocationState: 'pending_do_reconciliation',
        leaseTtlMs: LockCoordinatorDO.TELEMETRY_LEASE_TTL_MS,
        maxBroadcastAuthAgeMs: LockCoordinatorDO.MAX_BROADCAST_D1_AUTH_AGE_MS,
        leaseExpiresAtMs: Number(zone.telemetry_lease_until_ms ?? 0),
        code: 'telemetry_revocation_incomplete',
        error:
          'Zone telemetry tickets revoked in D1, but LockCoordinatorDO socket closure is pending reconciliation',
        orgId: organization.id,
        zoneId,
      },
      { status: 503 },
    );
  }

  // Phase 2: Barrier is active inside DO; atomically commit D1 revocation & clear lease, idempotently by barrierGeneration
  const wasD1Pending = zone.telemetry_revocation_pending === 1;
  const auditEventId = wasD1Pending
    ? `sevt-trev-pending-${organization.id}-${zoneId}-g${zone.telemetry_revocation_gen}`
    : `sevt-trev-${organization.id}-${zoneId}-b${barrier.barrierGeneration}`;

  const auditStmt = buildSecurityEventStatement(env.DB, {
    eventId: auditEventId,
    orgId: organization.id,
    actorAdminId: adminContext.administrator.id,
    zoneId,
    eventType: 'zone_telemetry_revoked',
    severity: 'HIGH',
    reasonCode: 'telemetry_access_revoked',
    detail: `Administrator '${adminContext.administrator.id}' revoked telemetry access for zone '${zoneId}'`,
    createdAtSec: nowSec,
  });

  try {
    await env.DB.batch([
      env.DB.prepare(
        `UPDATE zones
         SET telemetry_revocation_gen = CASE
               WHEN telemetry_revocation_pending = 0 AND last_telemetry_barrier_gen < ?
                 THEN telemetry_revocation_gen + 1
               ELSE telemetry_revocation_gen
             END,
             last_telemetry_barrier_gen = CASE
               WHEN last_telemetry_barrier_gen < ? THEN ?
               ELSE last_telemetry_barrier_gen
             END,
             telemetry_revocation_pending = 0,
             telemetry_lease_until_ms = 0
         WHERE id = ? AND org_id = ?`,
      ).bind(
        barrier.barrierGeneration,
        barrier.barrierGeneration,
        barrier.barrierGeneration,
        zoneId,
        organization.id,
      ),
      env.DB.prepare(
        `UPDATE ws_telemetry_tickets
         SET revoked_at = ?
         WHERE org_id = ? AND zone_id = ? AND revoked_at IS NULL`,
      ).bind(nowSec, organization.id, zoneId),
      auditStmt.statement,
    ]);
  } catch {
    return Response.json(
      {
        revoked: false,
        pendingReconciliation: true,
        revocationState: 'pending_d1_reconciliation',
        doBarrierActive: true,
        closedConnections: barrier.closedCount,
        code: 'telemetry_revocation_pending',
        error:
          'Telemetry revocation barrier active in DO (live sockets closed), but D1 commit failed; retry revocation',
        orgId: organization.id,
        zoneId,
      },
      { status: 503 },
    );
  }

  const updatedZone = await env.DB.prepare(
    'SELECT telemetry_revocation_gen FROM zones WHERE id = ? AND org_id = ? LIMIT 1',
  )
    .bind(zoneId, organization.id)
    .first<{ telemetry_revocation_gen: number }>();

  // Safe, idempotent retention purge of >24h old used/revoked/expired ticket rows
  try {
    await purgeExpiredWsTelemetryTickets(env.DB, organization.id, nowSec);
  } catch {
    // Non-fatal cleanup
  }

  // Phase 3: Finalize DO D1 watermark and clear pending_revocation
  try {
    await stub.completeTelemetryRevocation(
      organization.id,
      zoneId,
      updatedZone?.telemetry_revocation_gen ?? zone.telemetry_revocation_gen,
      barrier.barrierGeneration,
      nowMs,
    );
  } catch {
    // DO remains fail-closed until next reconcileTelemetryRevocation/broadcast/fetch syncs updated D1 gen
  }

  return Response.json({
    revoked: true,
    pendingReconciliation: false,
    revocationState: 'completed',
    orgId: organization.id,
    zoneId,
    closedConnections: barrier.closedCount,
  });
}

export async function handleWsLockTelemetryUpgrade(
  request: Request,
  url: URL,
  env: Env,
  authOptions?: AuthMiddlewareOptions,
): Promise<Response> {
  if (request.headers.get('Upgrade')?.toLowerCase() !== 'websocket') {
    return Response.json(
      { error: 'Expected WebSocket upgrade request', code: 'upgrade_required' },
      { status: 426 },
    );
  }

  // P8-6: Distinguish absent Origin (CLI) from empty, null, or foreign Origin values
  if (request.headers.has('Origin')) {
    const originHeader = (request.headers.get('Origin') ?? '').trim();
    const allowedOrigin = env.ALLOWED_ORIGIN?.trim();
    const sameOrigin = originHeader.length > 0 && originHeader === url.origin;
    const configuredOrigin =
      originHeader.length > 0 &&
      Boolean(allowedOrigin) &&
      originHeader === allowedOrigin;
    if (!sameOrigin && !configuredOrigin) {
      return Response.json(
        { error: 'Forbidden WebSocket origin', code: 'forbidden_origin' },
        { status: 403 },
      );
    }
  }

  const authRequest = buildAuthenticatedWsRequest(request, url);
  const { adminContext, organization } = await authorize(
    authRequest,
    env,
    'locks:telemetry',
    authOptions,
  );

  const rawTicket = url.searchParams.get('ticket')?.trim();
  if (!rawTicket) {
    throw new AuthError(
      401,
      'missing_ws_ticket',
      'Missing short-lived WebSocket telemetry ticket',
    );
  }

  const tokenHash = await sha256Hex(new TextEncoder().encode(rawTicket));
  const ticketRow = await env.DB.prepare(
    `SELECT id, org_id, admin_id, zone_id, expires_at, used_at, revoked_at, issued_revocation_gen
     FROM ws_telemetry_tickets
     WHERE token_hash = ? AND org_id = ?
     LIMIT 1`,
  )
    .bind(tokenHash, organization.id)
    .first<WsTicketDbRow>();

  if (!ticketRow) {
    throw new AuthError(
      401,
      'invalid_ws_ticket',
      'Invalid WebSocket telemetry ticket for active organization',
    );
  }
  if (ticketRow.admin_id !== adminContext.administrator.id) {
    throw new AuthError(
      403,
      'ws_ticket_identity_mismatch',
      'WebSocket ticket does not belong to authenticated administrator',
    );
  }
  if (ticketRow.revoked_at !== null) {
    throw new AuthError(
      403,
      'ws_ticket_revoked',
      'WebSocket telemetry ticket has been revoked',
    );
  }
  if (ticketRow.used_at !== null) {
    throw new AuthError(
      401,
      'ws_ticket_already_used',
      'WebSocket telemetry ticket has already been consumed',
    );
  }

  const nowMs = authOptions?.nowMs ?? Date.now();
  const nowSec = Math.floor(nowMs / 1000);
  if (nowSec > ticketRow.expires_at) {
    throw new AuthError(
      401,
      'ws_ticket_expired',
      'WebSocket telemetry ticket has expired',
    );
  }

  const zone = await env.DB.prepare(
    'SELECT status, telemetry_revocation_gen, telemetry_revocation_pending FROM zones WHERE id = ? AND org_id = ? LIMIT 1',
  )
    .bind(ticketRow.zone_id, organization.id)
    .first<{
      status: ZoneStatus;
      telemetry_revocation_gen: number;
      telemetry_revocation_pending: number;
    }>();

  if (!zone || zone.status !== 'normal') {
    throw new AuthError(
      403,
      'zone_unavailable',
      `Telemetry unavailable while zone status is '${zone?.status ?? 'missing'}'`,
    );
  }
  if (ticketRow.issued_revocation_gen < zone.telemetry_revocation_gen) {
    throw new AuthError(
      403,
      'ws_ticket_revoked',
      'WebSocket telemetry ticket has been superseded by zone revocation',
    );
  }

  const stub = getLockCoordinatorStub(env, organization.id, ticketRow.zone_id);
  let genRes: {
    ok: boolean;
    error?: string;
    telemetryGeneration?: number;
    d1RevocationGen?: number;
    zoneInLockdown?: boolean;
  };
  try {
    genRes = await stub.getTelemetryGeneration(
      organization.id,
      ticketRow.zone_id,
      nowMs,
    );
  } catch {
    throw new HttpError(
      503,
      zone.telemetry_revocation_pending === 1
        ? 'telemetry_revocation_incomplete'
        : 'authorization_unavailable',
      'Telemetry authorization unavailable',
    );
  }
  if (!genRes.ok) {
    if (
      genRes.error === 'authorization_unavailable' ||
      genRes.error === 'telemetry_revocation_pending' ||
      zone.telemetry_revocation_pending === 1
    ) {
      throw new HttpError(
        503,
        genRes.error === 'telemetry_revocation_pending' ||
          zone.telemetry_revocation_pending === 1
          ? 'telemetry_revocation_incomplete'
          : 'authorization_unavailable',
        'Telemetry authorization unavailable',
      );
    }
    throw new AuthError(
      403,
      'zone_unavailable',
      'Telemetry unavailable during zone lockdown',
    );
  }
  if (genRes.zoneInLockdown) {
    throw new AuthError(
      403,
      'zone_unavailable',
      'Telemetry unavailable during zone lockdown',
    );
  }
  if (
    typeof genRes.d1RevocationGen === 'number' &&
    ticketRow.issued_revocation_gen < genRes.d1RevocationGen
  ) {
    throw new AuthError(
      403,
      'ws_ticket_revoked',
      'WebSocket telemetry ticket has been superseded by zone revocation',
    );
  }

  // Single-use atomic ticket consumption
  const consumeRes = await env.DB.prepare(
    `UPDATE ws_telemetry_tickets
     SET used_at = ?
     WHERE id = ? AND org_id = ? AND used_at IS NULL AND revoked_at IS NULL AND expires_at >= ?`,
  )
    .bind(nowSec, ticketRow.id, organization.id, nowSec)
    .run();

  if ((consumeRes.meta?.changes ?? 0) !== 1) {
    throw new AuthError(
      401,
      'ws_ticket_already_used',
      'WebSocket telemetry ticket could not be consumed',
    );
  }

  // No DO door mutation or syncDoorToCoordinator side effects during WebSocket upgrade
  const internalUpgradeReq = new Request('https://do.internal/ws/locks', {
    method: 'GET',
    headers: {
      Upgrade: 'websocket',
      'X-Aegis-Org-Id': organization.id,
      'X-Aegis-Zone-Id': ticketRow.zone_id,
      'X-Aegis-Admin-Id': adminContext.administrator.id,
      'X-Aegis-Ticket-Id': ticketRow.id,
      'X-Aegis-Expires-At': String(ticketRow.expires_at),
      'X-Aegis-Expected-Generation': String(genRes.telemetryGeneration ?? 1),
      'X-Aegis-Ticket-Revocation-Gen': String(ticketRow.issued_revocation_gen),
    },
  });

  return stub.fetch(internalUpgradeReq);
}
