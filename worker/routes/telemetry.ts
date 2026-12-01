import type { WsTelemetryTicketResponse } from '../../shared/types/locks';
import type { ZoneStatus } from '../../shared/types/rbac';
import { authorize } from '../auth/authorize';
import { AuthError, encodeBytesToBase64Url } from '../auth/jwt';
import type { AuthMiddlewareOptions } from '../auth/middleware';
import { sha256Hex } from '../devices/crypto';
import type { Env } from '../env';
import {
  getLockCoordinatorStub,
  syncDoorToCoordinator,
  type SmartLockDbRow,
} from '../locks/service';
import {
  HttpError,
  parseJsonBody,
  requireNonEmptyString,
} from '../utils/http';

const WS_TICKET_TTL_SEC = 30;

interface WsTicketDbRow {
  id: string;
  org_id: string;
  admin_id: string;
  zone_id: string;
  expires_at: number;
  used_at: number | null;
  revoked_at: number | null;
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
  if (zone.status !== 'normal') {
    throw new AuthError(
      403,
      'zone_unavailable',
      `Cannot open telemetry stream while zone status is '${zone.status}'`,
    );
  }

  const nowSec = Math.floor((authOptions?.nowMs ?? Date.now()) / 1000);
  const expiresAt = nowSec + WS_TICKET_TTL_SEC;
  const rawTicket = encodeBytesToBase64Url(
    crypto.getRandomValues(new Uint8Array(24)),
  );
  const tokenHash = await sha256Hex(new TextEncoder().encode(rawTicket));
  const ticketId = `wst-${crypto.randomUUID()}`;

  await env.DB.prepare(
    `INSERT INTO ws_telemetry_tickets (
       id, org_id, admin_id, zone_id, token_hash, expires_at, used_at, revoked_at, created_at
     ) VALUES (?, ?, ?, ?, ?, ?, NULL, NULL, ?)`,
  )
    .bind(
      ticketId,
      organization.id,
      adminContext.administrator.id,
      zoneId,
      tokenHash,
      expiresAt,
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

export async function handleRevokeZoneTelemetry(
  request: Request,
  env: Env,
  zoneId: string,
  authOptions?: AuthMiddlewareOptions,
): Promise<Response> {
  const { organization } = await authorize(
    request,
    env,
    'locks:lockdown',
    authOptions,
  );
  const zone = await env.DB.prepare(
    'SELECT id FROM zones WHERE id = ? AND org_id = ? LIMIT 1',
  )
    .bind(zoneId, organization.id)
    .first<{ id: string }>();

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
    `UPDATE ws_telemetry_tickets
     SET revoked_at = ?
     WHERE org_id = ? AND zone_id = ? AND revoked_at IS NULL`,
  )
    .bind(nowSec, organization.id, zoneId)
    .run();

  const stub = getLockCoordinatorStub(env, organization.id, zoneId);
  const closed = await stub.closeTelemetryConnections(
    organization.id,
    zoneId,
    'telemetry_access_revoked',
    nowMs,
  );

  return Response.json({
    revoked: true,
    orgId: organization.id,
    zoneId,
    closedConnections: closed.closedCount,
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
    `SELECT id, org_id, admin_id, zone_id, expires_at, used_at, revoked_at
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
    'SELECT status FROM zones WHERE id = ? AND org_id = ? LIMIT 1',
  )
    .bind(ticketRow.zone_id, organization.id)
    .first<{ status: ZoneStatus }>();

  if (!zone || zone.status !== 'normal') {
    throw new AuthError(
      403,
      'zone_unavailable',
      `Telemetry unavailable while zone status is '${zone?.status ?? 'missing'}'`,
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

  // Synchronize zone doors to LockCoordinatorDO prior to socket upgrade
  const doorsRes = await env.DB.prepare(
    'SELECT * FROM smart_locks WHERE org_id = ? AND zone_id = ?',
  )
    .bind(organization.id, ticketRow.zone_id)
    .all<SmartLockDbRow>();

  for (const d of doorsRes.results ?? []) {
    await syncDoorToCoordinator(
      env,
      d,
      zone.status,
      adminContext.administrator.id,
      nowMs,
    );
  }

  const stub = getLockCoordinatorStub(env, organization.id, ticketRow.zone_id);
  const internalUpgradeReq = new Request('https://do.internal/ws/locks', {
    method: 'GET',
    headers: {
      Upgrade: 'websocket',
      'X-Aegis-Org-Id': organization.id,
      'X-Aegis-Zone-Id': ticketRow.zone_id,
      'X-Aegis-Admin-Id': adminContext.administrator.id,
      'X-Aegis-Ticket-Id': ticketRow.id,
      'X-Aegis-Expires-At': String(ticketRow.expires_at),
    },
  });

  return stub.fetch(internalUpgradeReq);
}
