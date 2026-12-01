import type { Env } from '../env';
import { verifyCloudflareAccessJwt } from './cfAccess';
import { verifyDevToken } from './devAuth';
import {
  resolveAdministratorContext,
  type ResolvedAdminContext,
} from './identity';
import { AuthError } from './jwt';

export interface AuthMiddlewareOptions {
  fetcher?: typeof fetch;
  nowMs?: number;
}

function extractBearerToken(headerValue: string | null): string | null {
  if (!headerValue) return null;
  const match = /^Bearer\s+(.+)$/i.exec(headerValue.trim());
  return match ? match[1].trim() : null;
}

export async function authenticateRequest(
  request: Request,
  env: Env,
  options: AuthMiddlewareOptions = {},
): Promise<ResolvedAdminContext> {
  const cfAssertion = request.headers.get('Cf-Access-Jwt-Assertion')?.trim();
  const bearerToken = extractBearerToken(request.headers.get('Authorization'));
  const url = new URL(request.url);
  const requestedOrgId =
    request.headers.get('X-Org-Id')?.trim() ||
    url.searchParams.get('orgId')?.trim() ||
    undefined;

  if (cfAssertion) {
    const claims = await verifyCloudflareAccessJwt(cfAssertion, {
      teamDomain: env.CF_ACCESS_TEAM_DOMAIN,
      audience: env.CF_ACCESS_AUD,
      fetcher: options.fetcher,
      nowMs: options.nowMs,
    });
    return resolveAdministratorContext(env.DB, {
      issuer: claims.iss,
      subject: claims.sub,
      email: claims.email,
      authMethod: 'cloudflare_access',
      requestedOrgId,
    });
  }

  if (bearerToken) {
    const claims = await verifyDevToken(bearerToken, {
      environment: env.ENVIRONMENT,
      secret: env.DEV_AUTH_SECRET,
      nowMs: options.nowMs,
    });
    return resolveAdministratorContext(env.DB, {
      issuer: claims.iss,
      subject: claims.sub,
      email: claims.email,
      authMethod: 'development_token',
      requestedOrgId,
    });
  }

  throw new AuthError(
    401,
    'missing_token',
    'Missing authentication credentials',
  );
}
