import { authorize } from '../auth/authorize';
import type { AuthMiddlewareOptions } from '../auth/middleware';
import type { Env } from '../env';
import { listSecurityEvents } from '../security/events';
import { HttpError } from '../utils/http';

export async function handleListSecurityEvents(
  request: Request,
  env: Env,
  authOptions?: AuthMiddlewareOptions,
): Promise<Response> {
  const { organization } = await authorize(
    request,
    env,
    'risk:read',
    authOptions,
  );
  const url = new URL(request.url);
  const eventType = url.searchParams.get('eventType')?.trim() || undefined;
  const reasonCode = url.searchParams.get('reasonCode')?.trim() || undefined;
  const limitRaw = url.searchParams.get('limit')?.trim();

  let limit = 50;
  if (limitRaw !== undefined) {
    const parsed = Number(limitRaw);
    if (!Number.isInteger(parsed) || parsed < 1 || parsed > 200) {
      throw new HttpError(
        400,
        'validation_error',
        'limit must be an integer between 1 and 200',
      );
    }
    limit = parsed;
  }

  const events = await listSecurityEvents(env.DB, organization.id, {
    eventType,
    reasonCode,
    limit,
  });

  return Response.json({
    organizationId: organization.id,
    events,
  });
}
