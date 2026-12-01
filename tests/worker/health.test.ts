import { describe, expect, it } from 'vitest';
import { SELF } from 'cloudflare:test';
import type { HealthResponse, ReadyResponse } from '../../shared/types/health';

describe('AEGISGATE Worker Health & Readiness', () => {
  it('GET /api/health returns structured OK response with security headers', async () => {
    const res = await SELF.fetch('http://localhost:5173/api/health');
    expect(res.status).toBe(200);
    expect(res.headers.get('X-Content-Type-Options')).toBe('nosniff');
    expect(res.headers.get('X-Frame-Options')).toBe('DENY');

    const body = (await res.json()) as HealthResponse;
    expect(body.service).toBe('AEGISGATE');
    expect(body.status).toBe('ok');
    expect(body.environment).toBe('development');
    expect(Date.parse(body.timestamp)).not.toBeNaN();
  });

  it('GET /api/ready verifies D1 and all three Durable Object skeletons', async () => {
    const res = await SELF.fetch('http://localhost:5173/api/ready');
    expect(res.status).toBe(200);

    const body = (await res.json()) as ReadyResponse;
    expect(body.status).toBe('ready');
    expect(body.checks.d1.status).toBe('ok');
    expect(body.checks.durableObjects.lockCoordinator).toEqual({
      status: 'ok',
      detail: 'LockCoordinatorDO',
    });
    expect(body.checks.durableObjects.riskWindow).toEqual({
      status: 'ok',
      detail: 'RiskWindowDO',
    });
    expect(body.checks.durableObjects.auditCheckpoint).toEqual({
      status: 'ok',
      detail: 'AuditCheckpointDO',
    });
  });

  it('returns 404 JSON for unknown /api/* routes', async () => {
    const res = await SELF.fetch('http://localhost:5173/api/nonexistent');
    expect(res.status).toBe(404);
    const body = (await res.json()) as { error: string };
    expect(body.error).toBe('Not Found');
  });

  it('enforces strict CORS without wildcard origin', async () => {
    const allowed = await SELF.fetch('http://localhost:5173/api/health', {
      headers: { Origin: 'http://localhost:5173' },
    });
    expect(allowed.headers.get('Access-Control-Allow-Origin')).toBe(
      'http://localhost:5173',
    );

    const disallowed = await SELF.fetch('http://localhost:5173/api/health', {
      headers: { Origin: 'https://evil.example.com' },
    });
    expect(disallowed.headers.get('Access-Control-Allow-Origin')).toBeNull();
  });
});
