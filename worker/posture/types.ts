import type {
  PostureCheckType,
  PostureProviderKind,
  PostureStatus,
  SimulatedPostureInput,
} from '../../shared/types/posture';
import type { Env } from '../env';

export const DEFAULT_POSTURE_TTL_SEC = 300;

export const FORGED_POSTURE_HEADER_NAMES = [
  'x-device-posture',
  'x-posture-status',
  'x-warp-connected',
  'x-disk-encrypted',
  'x-firewall-enabled',
  'x-os-compliant',
] as const;

export interface PostureCheckObservation {
  checkType: PostureCheckType;
  result: PostureStatus;
  observedAt: number;
  expiresAt: number;
  sourceDetail: string | null;
}

export interface PostureProviderResult {
  provider: PostureProviderKind;
  observedAt: number;
  expiresAt: number;
  checks: PostureCheckObservation[];
}

export interface PostureCollectionContext {
  request: Request;
  env: Env;
  orgId: string;
  deviceId: string;
  authenticatedEmail: string;
  authMethod: 'cloudflare_access' | 'development_token';
  simulatedInput?: SimulatedPostureInput;
  fetcher?: typeof fetch;
  nowMs?: number;
}

export interface PostureProvider {
  readonly kind: PostureProviderKind;
  collectPosture(
    ctx: PostureCollectionContext,
  ): Promise<PostureProviderResult>;
}
