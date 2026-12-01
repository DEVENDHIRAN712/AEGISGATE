import type {
  PostureProviderKind,
  SimulatedPostureInput,
} from '../../shared/types/posture';
import { authorize } from '../auth/authorize';
import { AuthError } from '../auth/jwt';
import type { AuthMiddlewareOptions } from '../auth/middleware';
import type { Env } from '../env';
import {
  assertNoForgedPostureHeaders,
  evaluateAndPersistDevicePosture,
  getDevicePostureHistory,
  inspectDevicePosture,
} from '../posture/engine';
import {
  HttpError,
  optionalString,
  parseJsonBody,
  requireNonEmptyString,
} from '../utils/http';

function parseSimulatedInput(
  body: Record<string, unknown>,
): SimulatedPostureInput {
  const boolOrNull = (val: unknown, field: string): boolean | null | undefined => {
    if (val === undefined || val === null) return val;
    if (typeof val !== 'boolean') {
      throw new HttpError(
        400,
        'validation_error',
        `Field '${field}' must be boolean or null`,
      );
    }
    return val;
  };

  let observedAt: number | undefined;
  if (body.observedAt !== undefined) {
    if (typeof body.observedAt !== 'number' || !Number.isFinite(body.observedAt)) {
      throw new HttpError(400, 'validation_error', 'observedAt must be a number');
    }
    observedAt = body.observedAt;
  }

  let ttlSeconds: number | undefined;
  if (body.ttlSeconds !== undefined) {
    if (typeof body.ttlSeconds !== 'number' || !Number.isFinite(body.ttlSeconds)) {
      throw new HttpError(400, 'validation_error', 'ttlSeconds must be a number');
    }
    ttlSeconds = body.ttlSeconds;
  }

  return {
    warpConnected: boolOrNull(body.warpConnected, 'warpConnected'),
    diskEncrypted: boolOrNull(body.diskEncrypted, 'diskEncrypted'),
    firewallEnabled: boolOrNull(body.firewallEnabled, 'firewallEnabled'),
    osCompliant: boolOrNull(body.osCompliant, 'osCompliant'),
    observedAt,
    ttlSeconds,
  };
}

export async function handleEvaluatePosture(
  request: Request,
  env: Env,
  authOptions?: AuthMiddlewareOptions,
): Promise<Response> {
  assertNoForgedPostureHeaders(request);

  const { adminContext, organization } = await authorize(
    request,
    env,
    'posture:manage',
    authOptions,
  );
  const body = await parseJsonBody(request);
  const deviceId = requireNonEmptyString(body, 'deviceId', 128);
  const providerRaw = optionalString(body, 'provider', 32);

  if (
    providerRaw &&
    providerRaw !== 'cloudflare_access' &&
    providerRaw !== 'simulated_dev'
  ) {
    throw new HttpError(400, 'validation_error', 'Unsupported posture provider');
  }

  const simulatedInput =
    body.simulated && typeof body.simulated === 'object' && !Array.isArray(body.simulated)
      ? parseSimulatedInput(body.simulated as Record<string, unknown>)
      : undefined;
  const deviceAccessJwt = optionalString(body, 'deviceAccessJwt', 8192);

  const evaluation = await evaluateAndPersistDevicePosture({
    request,
    env,
    adminContext,
    orgId: organization.id,
    deviceId,
    requestedProvider: providerRaw as PostureProviderKind | undefined,
    deviceAccessJwt,
    simulatedInput,
    fetcher: authOptions?.fetcher,
    nowMs: authOptions?.nowMs,
  });

  return Response.json({ evaluation }, { status: 200 });
}

export async function handleSimulatePosture(
  request: Request,
  env: Env,
  authOptions?: AuthMiddlewareOptions,
): Promise<Response> {
  assertNoForgedPostureHeaders(request);

  if (
    env.ENVIRONMENT !== 'development' ||
    env.SIMULATED_POSTURE_ENABLED !== 'true'
  ) {
    throw new AuthError(
      403,
      'simulated_posture_forbidden',
      'Posture simulation endpoint is disabled outside development mode',
    );
  }

  const { adminContext, organization } = await authorize(
    request,
    env,
    'posture:manage',
    authOptions,
  );
  const body = await parseJsonBody(request);
  const deviceId = requireNonEmptyString(body, 'deviceId', 128);
  const simulatedInput = parseSimulatedInput(body);

  const evaluation = await evaluateAndPersistDevicePosture({
    request,
    env,
    adminContext,
    orgId: organization.id,
    deviceId,
    requestedProvider: 'simulated_dev',
    simulatedInput,
    fetcher: authOptions?.fetcher,
    nowMs: authOptions?.nowMs,
  });

  return Response.json({ evaluation }, { status: 201 });
}

export async function handleInspectDevicePosture(
  request: Request,
  env: Env,
  deviceId: string,
  authOptions?: AuthMiddlewareOptions,
): Promise<Response> {
  const { organization } = await authorize(
    request,
    env,
    'posture:read',
    authOptions,
  );

  const result = await inspectDevicePosture(
    env.DB,
    organization.id,
    deviceId,
    authOptions?.nowMs,
  );
  return Response.json(result, { status: 200 });
}

export async function handleDevicePostureHistory(
  request: Request,
  env: Env,
  deviceId: string,
  authOptions?: AuthMiddlewareOptions,
): Promise<Response> {
  const { organization } = await authorize(
    request,
    env,
    'posture:read',
    authOptions,
  );

  const history = await getDevicePostureHistory(
    env.DB,
    organization.id,
    deviceId,
  );
  return Response.json({ orgId: organization.id, deviceId, history });
}
