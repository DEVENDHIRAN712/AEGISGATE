import type { PostureCheckType } from '../../shared/types/posture';
import {
  normalizeTeamDomain,
  verifyCloudflareAccessJwt,
} from '../auth/cfAccess';
import { AuthError } from '../auth/jwt';
import { HttpError } from '../utils/http';
import {
  DEFAULT_POSTURE_TTL_SEC,
  type PostureCheckObservation,
  type PostureCollectionContext,
  type PostureProvider,
  type PostureProviderResult,
} from './types';

const UNKNOWN_CHECK_TYPES: PostureCheckType[] = [
  'warp_connected',
  'disk_encryption',
  'firewall',
  'os_compliance',
];

function buildUnknownPostureResult(
  nowSec: number,
  overrideReasonCode: string,
  sourceDetail: string,
): PostureProviderResult {
  const expiresAt = nowSec + DEFAULT_POSTURE_TTL_SEC;
  return {
    provider: 'cloudflare_access',
    observedAt: nowSec,
    expiresAt,
    overrideReasonCode,
    checks: UNKNOWN_CHECK_TYPES.map((checkType) => ({
      checkType,
      result: 'UNKNOWN',
      observedAt: nowSec,
      expiresAt,
      sourceDetail,
    })),
  };
}

interface CfPostureRule {
  type?: unknown;
  success?: unknown;
  rule_name?: unknown;
  timestamp?: unknown;
}

interface CfGetIdentityPayload {
  email?: unknown;
  is_warp?: unknown;
  is_gateway?: unknown;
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

const MAX_POSTURE_CLOCK_SKEW_SEC = 60;

const CF_RULE_TYPE_TO_CHECK: Record<string, PostureCheckType> = {
  warp: 'warp_connected',
  disk_encryption: 'disk_encryption',
  firewall: 'firewall',
  os_version: 'os_compliance',
  os_compliance: 'os_compliance',
};

/**
 * Validates rule timestamps when present.
 * Cloudflare Access may omit the optional `timestamp` field on some rule types
 * (returns `null`), whereas empty strings, non-strings, malformed dates,
 * negative epochs, or >60s future skew are strictly rejected.
 */
function parseOptionalRuleTimestampStrict(
  rawTs: unknown,
  nowSec: number,
): number | null {
  if (rawTs === undefined || rawTs === null) {
    return null;
  }
  if (typeof rawTs !== 'string' || !rawTs.trim()) {
    throw new AuthError(
      403,
      'posture_invalid_timestamp',
      'Cloudflare Access posture rule contains an empty or non-string timestamp',
    );
  }
  const ms = Date.parse(rawTs.trim());
  if (!Number.isFinite(ms)) {
    throw new AuthError(
      403,
      'posture_invalid_timestamp',
      'Cloudflare Access posture rule contains a malformed timestamp',
    );
  }
  const tsSec = Math.floor(ms / 1000);
  if (tsSec < 0) {
    throw new AuthError(
      403,
      'posture_invalid_timestamp',
      'Cloudflare Access posture rule timestamp is invalid',
    );
  }
  if (tsSec > nowSec + MAX_POSTURE_CLOCK_SKEW_SEC) {
    throw new AuthError(
      403,
      'posture_future_timestamp',
      'Cloudflare Access posture rule timestamp exceeds allowed 60s future skew',
    );
  }
  return tsSec;
}

function formatRuleNames(rules: CfPostureRule[]): string[] {
  const names: string[] = [];
  for (const rule of rules) {
    if (typeof rule.rule_name === 'string' && rule.rule_name.trim()) {
      names.push(rule.rule_name.trim());
    }
  }
  return names;
}

function evaluateWarpCheck(
  rules: CfPostureRule[],
  nowSec: number,
  isWarpFlag?: boolean,
): PostureCheckObservation {
  let oldestExplicitTs = Number.POSITIVE_INFINITY;
  let anyExplicitFail = false;
  let allRulesExplicitPass = true;

  for (const rule of rules) {
    const tsSec = parseOptionalRuleTimestampStrict(rule.timestamp, nowSec);
    if (tsSec !== null && tsSec < oldestExplicitTs) {
      oldestExplicitTs = tsSec;
    }
    if (rule.success === false) {
      anyExplicitFail = true;
      allRulesExplicitPass = false;
    } else if (rule.success !== true) {
      allRulesExplicitPass = false;
    }
  }

  const names = formatRuleNames(rules);
  const ruleDetail =
    names.length > 0 ? `cf_access:${names.join(',')}` : 'cf_access:warp_rule';

  if (isWarpFlag === false) {
    return {
      checkType: 'warp_connected',
      result: 'FAIL',
      observedAt: nowSec,
      expiresAt: nowSec + DEFAULT_POSTURE_TTL_SEC,
      sourceDetail:
        rules.some((r) => r.success === true)
          ? 'cf_access:is_warp=false_contradiction'
          : 'cf_access:is_warp=false',
    };
  }

  if (isWarpFlag !== true) {
    const observedAt = Number.isFinite(oldestExplicitTs)
      ? oldestExplicitTs
      : nowSec;
    return {
      checkType: 'warp_connected',
      result: anyExplicitFail ? 'FAIL' : 'UNKNOWN',
      observedAt,
      expiresAt: observedAt + DEFAULT_POSTURE_TTL_SEC,
      sourceDetail: anyExplicitFail ? ruleDetail : 'cf_access:is_warp_unverified',
    };
  }

  // Verified is_warp === true from Cloudflare Access get-identity
  if (rules.length === 0) {
    return {
      checkType: 'warp_connected',
      result: 'PASS',
      observedAt: nowSec,
      expiresAt: nowSec + DEFAULT_POSTURE_TTL_SEC,
      sourceDetail: 'cf_access:is_warp=true',
    };
  }

  const observedAt = Number.isFinite(oldestExplicitTs)
    ? oldestExplicitTs
    : nowSec;

  if (anyExplicitFail) {
    return {
      checkType: 'warp_connected',
      result: 'FAIL',
      observedAt,
      expiresAt: observedAt + DEFAULT_POSTURE_TTL_SEC,
      sourceDetail: `${ruleDetail}:warp_contradiction`,
    };
  }

  if (!allRulesExplicitPass) {
    return {
      checkType: 'warp_connected',
      result: 'UNKNOWN',
      observedAt,
      expiresAt: observedAt + DEFAULT_POSTURE_TTL_SEC,
      sourceDetail: `${ruleDetail}:warp_unconfirmed`,
    };
  }

  return {
    checkType: 'warp_connected',
    result: 'PASS',
    observedAt,
    expiresAt: observedAt + DEFAULT_POSTURE_TTL_SEC,
    sourceDetail: ruleDetail,
  };
}

function evaluateCfRuleGroup(
  rules: CfPostureRule[],
  checkType: PostureCheckType,
  nowSec: number,
): PostureCheckObservation {
  if (rules.length === 0) {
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
  let missingTimestamp = false;
  let oldestObservedAt = Number.POSITIVE_INFINITY;
  const names = formatRuleNames(rules);

  for (const rule of rules) {
    const ruleTs = parseOptionalRuleTimestampStrict(rule.timestamp, nowSec);
    if (ruleTs === null) {
      missingTimestamp = true;
    } else if (ruleTs < oldestObservedAt) {
      oldestObservedAt = ruleTs;
    }
    if (rule.success === false) {
      anyFail = true;
      allPass = false;
    } else if (rule.success !== true) {
      allPass = false;
    }
  }

  const observedAt = Number.isFinite(oldestObservedAt)
    ? oldestObservedAt
    : nowSec;
  const baseDetail =
    names.length > 0 ? `cf_access:${names.join(',')}` : 'cf_access:rule';

  if (anyFail) {
    return {
      checkType,
      result: 'FAIL',
      observedAt,
      expiresAt: observedAt + DEFAULT_POSTURE_TTL_SEC,
      sourceDetail: baseDetail,
    };
  }

  if (missingTimestamp) {
    // Non-WARP device checks require trustworthy freshness; never manufacture PASS
    return {
      checkType,
      result: 'UNKNOWN',
      observedAt,
      expiresAt: observedAt + DEFAULT_POSTURE_TTL_SEC,
      sourceDetail: `${baseDetail}:timestamp_missing`,
    };
  }

  return {
    checkType,
    result: allPass ? 'PASS' : 'UNKNOWN',
    observedAt,
    expiresAt: observedAt + DEFAULT_POSTURE_TTL_SEC,
    sourceDetail: baseDetail,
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
    const teamOrigin = normalizeTeamDomain(ctx.env.CF_ACCESS_TEAM_DOMAIN);
    const nowSec = Math.floor((ctx.nowMs ?? Date.now()) / 1000);

    const explicitDeviceJwt =
      ctx.deviceAccessJwt?.trim() ||
      ctx.request.headers.get('X-Device-Access-Jwt')?.trim() ||
      undefined;

    let accessToken: string;
    let sessionIssuer: string;
    let sessionSubject: string;
    let sessionEmail: string;

    if (explicitDeviceJwt) {
      const deviceClaims = await verifyCloudflareAccessJwt(explicitDeviceJwt, {
        teamDomain: ctx.env.CF_ACCESS_TEAM_DOMAIN,
        audience: ctx.env.CF_ACCESS_AUD,
        fetcher: ctx.fetcher,
        nowMs: ctx.nowMs,
      });
      accessToken = explicitDeviceJwt;
      sessionIssuer = deviceClaims.iss;
      sessionSubject = deviceClaims.sub;
      sessionEmail = deviceClaims.email;
    } else if (ctx.authMethod === 'cloudflare_access') {
      const callerToken = extractAccessTokenFromRequest(ctx.request);
      if (!callerToken) {
        throw new AuthError(
          401,
          'missing_access_session_token',
          'Missing Cloudflare Access assertion for identity posture lookup',
        );
      }
      accessToken = callerToken;
      sessionIssuer = ctx.callerIdentity.issuer;
      sessionSubject = ctx.callerIdentity.subject;
      sessionEmail = ctx.authenticatedEmail;
    } else {
      throw new AuthError(
        403,
        'posture_auth_context_invalid',
        'Cloudflare Access posture requires a verified Cloudflare Access session',
      );
    }

    // Bind posture session strictly to target employee (issuer + subject) rather than admin email.
    if (ctx.deviceBinding.employeeExternalIdentities.length === 0) {
      return buildUnknownPostureResult(
        nowSec,
        'posture_employee_identity_unbound',
        'Target employee has no verified external (issuer, subject) binding',
      );
    }

    const matchesEmployee = ctx.deviceBinding.employeeExternalIdentities.some(
      (ext) =>
        ext.issuer === sessionIssuer && ext.subject === sessionSubject,
    );
    const matchesDevicePinnedIdentity =
      (!ctx.deviceBinding.cfIdentityIssuer ||
        ctx.deviceBinding.cfIdentityIssuer === sessionIssuer) &&
      (!ctx.deviceBinding.cfIdentitySubject ||
        ctx.deviceBinding.cfIdentitySubject === sessionSubject);

    if (!matchesEmployee || !matchesDevicePinnedIdentity) {
      return buildUnknownPostureResult(
        nowSec,
        'posture_admin_session_mismatch',
        'Verified Cloudflare Access session identity does not match device owner employee',
      );
    }

    if (!ctx.deviceBinding.cfDeviceId) {
      return buildUnknownPostureResult(
        nowSec,
        'posture_device_identity_unbound',
        'Registered device has no verified Cloudflare device ID binding',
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

    const reportedDeviceId =
      typeof payload.device_id === 'string' ? payload.device_id.trim() : '';
    if (!reportedDeviceId || reportedDeviceId !== ctx.deviceBinding.cfDeviceId) {
      return buildUnknownPostureResult(
        nowSec,
        'posture_device_identity_mismatch',
        'Cloudflare Access device_id missing or mismatched against bound device identity',
      );
    }

    const identityEmail =
      typeof payload.email === 'string' ? payload.email.trim().toLowerCase() : '';
    if (!identityEmail) {
      return buildUnknownPostureResult(
        nowSec,
        'posture_session_email_missing',
        'Cloudflare Access get-identity email is missing or empty',
      );
    }

    const expectedSessionEmail = sessionEmail.trim().toLowerCase();
    if (!expectedSessionEmail || identityEmail !== expectedSessionEmail) {
      return buildUnknownPostureResult(
        nowSec,
        'posture_session_email_mismatch',
        'Cloudflare Access get-identity email does not match authenticated Cloudflare session email',
      );
    }

    if (
      payload.devicePosture !== undefined &&
      (typeof payload.devicePosture !== 'object' ||
        payload.devicePosture === null ||
        Array.isArray(payload.devicePosture))
    ) {
      throw new AuthError(
        403,
        'posture_provider_invalid_response',
        'Invalid Cloudflare Access devicePosture structure',
      );
    }

    const rulesList = payload.devicePosture
      ? Object.values(payload.devicePosture)
      : [];

    const seenRuleCheckTypes = new Set<PostureCheckType>();
    for (const r of rulesList) {
      if (!r || typeof r.type !== 'string') continue;
      const mappedType = CF_RULE_TYPE_TO_CHECK[r.type];
      if (!mappedType) continue;
      if (seenRuleCheckTypes.has(mappedType)) {
        throw new AuthError(
          403,
          'posture_duplicate_check_type',
          `Duplicate Cloudflare Access posture check type '${mappedType}'`,
        );
      }
      seenRuleCheckTypes.add(mappedType);
      parseOptionalRuleTimestampStrict(r.timestamp, nowSec);
    }

    const byType = (types: string[]) =>
      rulesList.filter(
        (r) => r && typeof r.type === 'string' && types.includes(r.type),
      );

    const isWarpFlag =
      typeof payload.is_warp === 'boolean' ? payload.is_warp : undefined;

    const checks: PostureCheckObservation[] = [
      evaluateWarpCheck(byType(['warp']), nowSec, isWarpFlag),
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
