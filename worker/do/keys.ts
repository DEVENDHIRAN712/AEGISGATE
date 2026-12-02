import type { Env } from '../env';
import { HttpError } from '../utils/http';

export type DoKeyNamespace = 'lock' | 'nonce' | 'risk' | 'ratelimit';

const DO_SEGMENT_MAX_LEN = 128;
const LEGACY_SAFE_DO_SEGMENT_RE = /^[A-Za-z0-9_-]{1,128}$/;

export function validateDoIdentifier(value: string, fieldName: string): string {
  if (
    typeof value !== 'string' ||
    value.length === 0 ||
    value.length > DO_SEGMENT_MAX_LEN ||
    value.trim() !== value ||
    /[\x00-\x1f\x7f]/.test(value)
  ) {
    throw new HttpError(
      400,
      'invalid_do_identifier',
      `Invalid ${fieldName} for Durable Object addressing`,
    );
  }
  return value;
}

/**
 * Encodes Durable Object names unambiguously across namespaces (`lock`, `nonce`, `risk`, `ratelimit`)
 * and tenant/actor identifiers.
 *
 * Legacy alphanumeric/hyphen/underscore IDs preserve `<kind>:<orgId>:<actorId>` (2 colons) for
 * continuity with existing DO instances; IDs containing `:` or other non-legacy characters use
 * `<kind>:v2:<encodeURIComponent(orgId)>:<encodeURIComponent(actorId)>` (3 colons), preventing
 * delimiter-shift collisions such as `("a:b", "c")` vs `("a", "b:c")`.
 */
export function encodeDoKey(
  kind: DoKeyNamespace,
  orgId: string,
  actorId: string,
): string {
  const validOrg = validateDoIdentifier(orgId, 'orgId');
  const validActor = validateDoIdentifier(actorId, 'actorId');
  if (
    LEGACY_SAFE_DO_SEGMENT_RE.test(validOrg) &&
    LEGACY_SAFE_DO_SEGMENT_RE.test(validActor)
  ) {
    return `${kind}:${validOrg}:${validActor}`;
  }
  return `${kind}:v2:${encodeURIComponent(validOrg)}:${encodeURIComponent(validActor)}`;
}

export function getRiskWindowStub(
  env: Env,
  kind: Exclude<DoKeyNamespace, 'lock'>,
  orgId: string,
  actorId: string,
) {
  const id = env.RISK_WINDOW.idFromName(encodeDoKey(kind, orgId, actorId));
  return env.RISK_WINDOW.get(id);
}
