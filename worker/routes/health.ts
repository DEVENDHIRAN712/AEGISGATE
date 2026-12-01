import type {
  ComponentCheck,
  HealthResponse,
  ReadyResponse,
} from '../../shared/types/health';
import type { Env } from '../env';

async function checkD1(db: D1Database): Promise<ComponentCheck> {
  try {
    const row = await db.prepare('SELECT 1 AS ok').first<{ ok: number }>();
    if (row?.ok === 1) {
      return { status: 'ok' };
    }
    return { status: 'error', detail: 'Unexpected D1 probe result' };
  } catch (err) {
    return {
      status: 'error',
      detail: err instanceof Error ? err.message : 'D1 query failed',
    };
  }
}

async function checkDo(
  pingFn: () => Promise<{ ok: boolean; kind: string }>,
): Promise<ComponentCheck> {
  try {
    const res = await pingFn();
    return res.ok
      ? { status: 'ok', detail: res.kind }
      : { status: 'error', detail: 'DO ping returned false' };
  } catch (err) {
    return {
      status: 'error',
      detail: err instanceof Error ? err.message : 'DO ping failed',
    };
  }
}

export function handleHealth(env: Env): Response {
  const payload: HealthResponse = {
    service: env.APP_NAME || 'AEGISGATE',
    status: 'ok',
    environment: env.ENVIRONMENT || 'development',
    timestamp: new Date().toISOString(),
  };
  return Response.json(payload, { status: 200 });
}

export async function handleReady(env: Env): Promise<Response> {
  const lockStub = env.LOCK_COORDINATOR.get(
    env.LOCK_COORDINATOR.idFromName('system-ready-check'),
  );
  const riskStub = env.RISK_WINDOW.get(
    env.RISK_WINDOW.idFromName('system-ready-check'),
  );
  const auditStub = env.AUDIT_CHECKPOINT.get(
    env.AUDIT_CHECKPOINT.idFromName('system-ready-check'),
  );

  const [d1, lockCoordinator, riskWindow, auditCheckpoint] = await Promise.all([
    checkD1(env.DB),
    checkDo(() => lockStub.ping()),
    checkDo(() => riskStub.ping()),
    checkDo(() => auditStub.ping()),
  ]);

  const allOk =
    d1.status === 'ok' &&
    lockCoordinator.status === 'ok' &&
    riskWindow.status === 'ok' &&
    auditCheckpoint.status === 'ok';

  const payload: ReadyResponse = {
    service: env.APP_NAME || 'AEGISGATE',
    status: allOk ? 'ready' : 'degraded',
    environment: env.ENVIRONMENT || 'development',
    timestamp: new Date().toISOString(),
    checks: {
      d1,
      durableObjects: {
        lockCoordinator,
        riskWindow,
        auditCheckpoint,
      },
    },
  };

  return Response.json(payload, { status: allOk ? 200 : 503 });
}
