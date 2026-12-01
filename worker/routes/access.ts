import type { AuthMiddlewareOptions } from '../auth/middleware';
import type { Env } from '../env';
import { enforceAccessEvaluation } from '../policy/pep';

export function handleAccessEvaluate(
  request: Request,
  env: Env,
  authOptions?: AuthMiddlewareOptions,
): Promise<Response> {
  return enforceAccessEvaluation(request, env, authOptions);
}
