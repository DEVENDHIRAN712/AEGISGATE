import { DurableObject } from 'cloudflare:workers';
import type { Env } from '../env';

/**
 * Organization-scoped independent audit checkpoint store (mitigates D1-only tampering).
 * Phase 1 skeleton: exposes readiness ping; signed checkpointing is added later.
 */
export class AuditCheckpointDO extends DurableObject<Env> {
  async ping(): Promise<{ ok: boolean; kind: string }> {
    return { ok: true, kind: 'AuditCheckpointDO' };
  }

  override async fetch(): Promise<Response> {
    return Response.json(await this.ping());
  }
}
