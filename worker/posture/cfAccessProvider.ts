import type {
  PostureCheckType,
  PostureStatus,
} from '../../shared/types/posture';
import { normalizeTeamDomain } from '../auth/cfAccess';
import { AuthError } from '../auth/jwt';
import { HttpError } from '../utils/http';
import {
  DEFAULT_POSTURE_TTL_SEC,
  type PostureCheckObservation,
  type PostureCollectionContext,
  type PostureProvider,
  type PostureProviderResult,
} from './types';

interface CfPostureRule {
  type?: unknown;
  success?: unknown;
  rule_name?: unknown;
  timestamp?: unknown;
}

interface CfGetIdentityPayload {
  email?: unknown;
  is_warp?: unknown;
  device_id?: unknown;
  devicePosture?: Record<string, CfPostureRule>;
}

function extractAccessTokenFromRequest(request: Request): string | null {
  const headerAssertion = request.headers
    .get('Cf-Access-Jwt-Assertion')
    ?.trim();
  if (headerAssertion) {
    return headerAssertion;
  }

  const cookieHeader = request.headers.get('Cookie');
  if (!cookieHeader) return null;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    if (key === 'CF_Authorization') {
      const val = part.slice(idx + 1).trim();
      return val || null;
    }
  }
  return null;
}

function parseRuleTimestamp(rawTs: unknown, fallbackSec: number): number {
  if (typeof rawTs !== 'string' || !rawTs.trim()) {
    return fallbackSec;
  }
  const ms = Date.parse(rawTs);
  if (!Number.isFinite(ms)) {
    return fallbackSec;
  }
  return Math.floor(ms / 1000);
}

function evaluateCfRuleGroup(
  rules: CfPostureRule[],
  checkType: PostureCheckType,
  nowSec: number,
  extraBoolean?: boolean,
): PostureCheckObservation {
  if (extraBoolean === false) {
    return {
      checkType,
      result: 'FAIL',
      observedAt: nowSec,
      expiresAt: nowSec + DEFAULT_POSTURE_TTL_SEC,
      sourceDetail: 'cf_access:is_warp=false',
    };
  }

  if (rules.length === 0) {
    if (extraBoolean === true) {
      return {
        checkType,
        result: 'PASS',
        observedAt: nowSec,
        expiresAt: nowSec + DEFAULT_POSTURE_TTL_SEC,
        sourceDetail: 'cf_access:is_warp=true',
      };
    }
    return {
      checkType,
      result: 'UNKNOWN',
      observedAt: nowSec,
      expiresAt: nowSec + DEFAULT_POSTURE_TTL_SEC,
      sourceDetail: 'cf_access:rule_not_configured',
    };
  }

  let anyFail = false;
  let allPass = true;
  let oldestObservedAt = nowSec;
  const names: string[] = [];

  for (const rule of rules) {
    const ruleTs = parseRuleTimestamp(rule.timestamp, nowSec);
    if (ruleTs < oldestObservedAt) {
      oldestObservedAt = ruleTs;
    }
    if (typeof rule.rule_name === 'string' && rule.rule_name.trim()) {
      names.push(rule.rule_name.trim());
    }
    if (rule.success === false) {
      anyFail = true;
      allPass = false;
    } else if (rule.success !== true) {
      allPass = false;
    }
  }

  const result: PostureStatus = anyFail
    ? 'FAIL'
    : allPass
      ? 'PASS'
      : 'UNKNOWN';

  return {
    checkType,
    result,
    observedAt: oldestObservedAt,
    expiresAt: oldestObservedAt + DEFAULT_POSTURE_TTL_SEC,
    sourceDetail:
      names.length > 0 ? `cf_access:${names.join(',')}` : 'cf_access:rule',
  };
}

/**
 * Queries Cloudflare Access `/cdn-cgi/access/get-identity` on the trusted,
 * configured team domain using the verified Access session token.
 * Fails closed on any integration, identity, or schema error.
 */
export class CloudflareAccessPostureProvider implements PostureProvider {
  readonly kind = 'cloudflare_access' as const;

  async collectPosture(
    ctx: PostureCollectionContext,
  ): Promise<PostureProviderResult> {
    if (ctx.authMethod !== 'cloudflare_access') {
      throw new AuthError(
        403,
        'posture_auth_context_invalid',
        'Cloudflare Access posture requires a verified Cloudflare Access session',
      );
    }

    const teamOrigin = normalizeTeamDomain(ctx.env.CF_ACCESS_TEAM_DOMAIN);
    const accessToken = extractAccessTokenFromRequest(ctx.request);
    if (!accessToken) {
      throw new AuthError(
        401,
        'missing_access_session_token',
        'Missing Cloudflare Access assertion for identity posture lookup',
      );
    }

    const identityUrl = `${teamOrigin}/cdn-cgi/access/get-identity`;
    const fetcher = ctx.fetcher ?? fetch;
    let res: Response;
    try {
      res = await fetcher(identityUrl, {
        headers: {
          Cookie: `CF_Authorization=${accessToken}`,
          Accept: 'application/json',
        },
      });
    } catch {
      throw new HttpError(
        502,
        'posture_provider_unavailable',
        'Failed to reach Cloudflare Access identity posture endpoint',
      );
    }

    if (!res.ok) {
      throw new AuthError(
        403,
        'posture_provider_unavailable',
        `Cloudflare Access identity posture check failed (${res.status})`,
      );
    }

    let payload: CfGetIdentityPayload;
    try {
      const parsed: unknown = await res.json();
      if (
        typeof parsed !== 'object' ||
        parsed === null ||
        Array.isArray(parsed)
      ) {
        throw new Error('Invalid JSON object');
      }
      payload = parsed as CfGetIdentityPayload;
    } catch {
      throw new AuthError(
        403,
        'posture_provider_invalid_response',
        'Invalid Cloudflare Access get-identity payload',
      );
    }

    if (typeof payload.email === 'string' && payload.email.trim()) {
      const identityEmail = payload.email.trim().toLowerCase();
      if (identityEmail !== ctx.authenticatedEmail.toLowerCase()) {
        throw new AuthError(
          403,
          'posture_identity_mismatch',
          'Cloudflare Access identity posture email does not match authenticated session',
        );
      }
    }

    const nowSec = Math.floor((ctx.nowMs ?? Date.now()) / 1000);
    const rulesList =
      payload.devicePosture && typeof payload.devicePosture === 'object'
        ? Object.values(payload.devicePosture)
        : [];

    const byType = (types: string[]) =>
      rulesList.filter(
        (r) => r && typeof r.type === 'string' && types.includes(r.type),
      );

    const isWarpFlag =
      typeof payload.is_warp === 'boolean' ? payload.is_warp : undefined;

    const checks: PostureCheckObservation[] = [
      evaluateCfRuleGroup(
        byType(['warp']),
        'warp_connected',
        nowSec,
        isWarpFlag,
      ),
      evaluateCfRuleGroup(byType(['disk_encryption']), 'disk_encryption', nowSec),
      evaluateCfRuleGroup(byType(['firewall']), 'firewall', nowSec),
      evaluateCfRuleGroup(
        byType(['os_version', 'os_compliance']),
        'os_compliance',
        nowSec,
      ),
    ];

    const minObservedAt = Math.min(...checks.map((c) => c.observedAt));
    const minExpiresAt = Math.min(...checks.map((c) => c.expiresAt));

    return {
      provider: this.kind,
      observedAt: minObservedAt,
      expiresAt: minExpiresAt,
      checks,
    };
  }
}
