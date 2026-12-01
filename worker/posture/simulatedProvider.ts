import type {
  PostureCheckType,
  PostureStatus,
} from '../../shared/types/posture';
import { AuthError } from '../auth/jwt';
import { HttpError } from '../utils/http';
import {
  DEFAULT_POSTURE_TTL_SEC,
  type PostureCheckObservation,
  type PostureCollectionContext,
  type PostureProvider,
  type PostureProviderResult,
} from './types';

function mapBoolToStatus(value: boolean | null | undefined): PostureStatus {
  if (value === true) return 'PASS';
  if (value === false) return 'FAIL';
  return 'UNKNOWN';
}

/**
 * Development-only posture provider.
 * Strictly refuses execution outside ENVIRONMENT=development or when
 * SIMULATED_POSTURE_ENABLED !== 'true'.
 */
export class SimulatedPostureProvider implements PostureProvider {
  readonly kind = 'simulated_dev' as const;

  async collectPosture(
    ctx: PostureCollectionContext,
  ): Promise<PostureProviderResult> {
    if (
      ctx.env.ENVIRONMENT !== 'development' ||
      ctx.env.SIMULATED_POSTURE_ENABLED !== 'true'
    ) {
      throw new AuthError(
        403,
        'simulated_posture_forbidden',
        'Simulated device posture is disabled outside local development mode',
      );
    }

    const input = ctx.simulatedInput;
    if (!input) {
      throw new HttpError(
        400,
        'missing_simulated_input',
        'Simulated posture payload is required in simulated_dev mode',
      );
    }

    const nowSec = Math.floor((ctx.nowMs ?? Date.now()) / 1000);
    const observedAt =
      input.observedAt !== undefined ? input.observedAt : nowSec;
    if (!Number.isFinite(observedAt) || observedAt < 0) {
      throw new HttpError(400, 'validation_error', 'Invalid observedAt');
    }

    const ttlSeconds =
      input.ttlSeconds !== undefined
        ? input.ttlSeconds
        : DEFAULT_POSTURE_TTL_SEC;
    if (!Number.isFinite(ttlSeconds) || ttlSeconds < 0) {
      throw new HttpError(400, 'validation_error', 'Invalid ttlSeconds');
    }
    const expiresAt = observedAt + ttlSeconds;

    const specs: { checkType: PostureCheckType; val: boolean | null | undefined }[] =
      [
        { checkType: 'warp_connected', val: input.warpConnected },
        { checkType: 'disk_encryption', val: input.diskEncrypted },
        { checkType: 'firewall', val: input.firewallEnabled },
        { checkType: 'os_compliance', val: input.osCompliant },
      ];

    const checks: PostureCheckObservation[] = specs.map((spec) => ({
      checkType: spec.checkType,
      result: mapBoolToStatus(spec.val),
      observedAt,
      expiresAt,
      sourceDetail: 'simulated_dev_agent',
    }));

    return {
      provider: this.kind,
      observedAt,
      expiresAt,
      checks,
    };
  }
}
