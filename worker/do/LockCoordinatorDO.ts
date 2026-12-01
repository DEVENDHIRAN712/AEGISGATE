import { DurableObject } from 'cloudflare:workers';
import type { Env } from '../env';

/**
 * Single-writer digital twin for physical smart locks per zone/facility.
 * Phase 1 skeleton: exposes readiness ping; state machine, alarms, and
 * read-only WebSocket telemetry are implemented in later phases.
 */
export class LockCoordinatorDO extends DurableObject<Env> {
  async ping(): Promise<{ ok: boolean; kind: string }> {
    return { ok: true, kind: 'LockCoordinatorDO' };
  }

  override async fetch(): Promise<Response> {
    return Response.json(await this.ping());
  }
}
