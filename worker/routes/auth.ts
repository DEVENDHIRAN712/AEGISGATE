import type { AuthErrorResponse, AuthMeResponse } from '../../shared/types/auth';
import {
  authenticateRequest,
  type AuthMiddlewareOptions,
} from '../auth/middleware';
import { AuthError } from '../auth/jwt';
import type { Env } from '../env';

export async function handleAuthMe(
  request: Request,
  env: Env,
  options?: AuthMiddlewareOptions,
): Promise<Response> {
  try {
    const context = await authenticateRequest(request, env, options);
    const payload: AuthMeResponse = {
      authenticated: true,
      authMethod: context.authMethod,
      administrator: context.administrator,
      organizationSelectionRequired: context.organizationSelectionRequired,
      activeOrganization: context.activeOrganization,
      organizations: context.organizations,
    };
    return Response.json(payload, { status: 200 });
  } catch (err) {
    if (err instanceof AuthError) {
      const body: AuthErrorResponse = {
        error: err.message,
        code: err.code,
      };
      return Response.json(body, { status: err.status });
    }
    // Fail closed on unexpected identity/D1 failures
    const body: AuthErrorResponse = {
      error: 'Authentication failed',
      code: 'auth_internal_error',
    };
    return Response.json(body, { status: 401 });
  }
}
