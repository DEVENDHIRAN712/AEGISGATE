import {
  AuthError,
  audienceMatches,
  decodeBase64UrlToBytes,
  parseJwt,
  validateTimeClaims,
} from './jwt';

export interface VerifiedAccessClaims {
  email: string;
  sub: string;
  iss: string;
  aud: string;
  exp: number;
}

interface JwksEntry {
  kid: string;
  kty: string;
  alg?: string;
  use?: string;
  n: string;
  e: string;
}

interface JwksCacheBucket {
  keysByKid: Map<string, CryptoKey>;
  fetchedAtMs: number;
  lastForcedRefreshMs: number;
}

const JWKS_TTL_MS = 5 * 60 * 1000;
const MIN_FORCED_REFRESH_INTERVAL_MS = 5 * 1000;
const jwksCache = new Map<string, JwksCacheBucket>();

export function clearJwksCache(): void {
  jwksCache.clear();
}

const TEAM_HOST_PATTERN =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.cloudflareaccess\.com$/i;

export function normalizeTeamDomain(rawDomain: string | undefined): string {
  const trimmed = rawDomain?.trim().replace(/\/+$/, '');
  if (!trimmed) {
    throw new AuthError(
      401,
      'auth_not_configured',
      'Cloudflare Access team domain is not configured',
    );
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new AuthError(
      401,
      'auth_not_configured',
      'Invalid Cloudflare Access team domain URL',
    );
  }

  if (
    parsed.protocol !== 'https:' ||
    !TEAM_HOST_PATTERN.test(parsed.hostname) ||
    parsed.port !== '' ||
    parsed.username !== '' ||
    parsed.password !== '' ||
    (parsed.pathname !== '' && parsed.pathname !== '/') ||
    parsed.search !== '' ||
    parsed.hash !== ''
  ) {
    throw new AuthError(
      401,
      'auth_not_configured',
      'Untrusted Cloudflare Access team domain',
    );
  }

  return parsed.origin.toLowerCase();
}

async function importRsaKey(jwk: JwksEntry): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    'jwk',
    {
      kty: 'RSA',
      n: jwk.n,
      e: jwk.e,
      alg: 'RS256',
      ext: true,
    },
    {
      name: 'RSASSA-PKCS1-v1_5',
      hash: 'SHA-256',
    },
    false,
    ['verify'],
  );
}

async function fetchJwksKeys(
  teamOrigin: string,
  fetcher: typeof fetch,
): Promise<Map<string, CryptoKey>> {
  const certsUrl = `${teamOrigin}/cdn-cgi/access/certs`;
  const res = await fetcher(certsUrl, {
    headers: { Accept: 'application/json' },
  });
  if (!res.ok) {
    throw new AuthError(
      401,
      'jwks_unavailable',
      `Failed to fetch Cloudflare Access JWKS (${res.status})`,
    );
  }

  const body: unknown = await res.json();
  const keysRaw =
    typeof body === 'object' &&
    body !== null &&
    'keys' in body &&
    Array.isArray((body as { keys: unknown }).keys)
      ? ((body as { keys: unknown[] }).keys as JwksEntry[])
      : null;

  if (!keysRaw) {
    throw new AuthError(401, 'jwks_invalid', 'Invalid JWKS payload');
  }

  const map = new Map<string, CryptoKey>();
  for (const jwk of keysRaw) {
    if (
      jwk &&
      typeof jwk.kid === 'string' &&
      jwk.kty === 'RSA' &&
      typeof jwk.n === 'string' &&
      typeof jwk.e === 'string' &&
      (jwk.alg === undefined || jwk.alg === 'RS256') &&
      (jwk.use === undefined || jwk.use === 'sig')
    ) {
      map.set(jwk.kid, await importRsaKey(jwk));
    }
  }
  if (map.size === 0) {
    throw new AuthError(
      401,
      'jwks_no_trusted_keys',
      'No trusted RSA verification keys found in JWKS',
    );
  }
  return map;
}

async function getSigningKey(
  teamOrigin: string,
  kid: string,
  fetcher: typeof fetch,
  nowMs: number,
): Promise<CryptoKey> {
  let bucket = jwksCache.get(teamOrigin);
  const isFresh = bucket && nowMs - bucket.fetchedAtMs < JWKS_TTL_MS;

  if (!isFresh) {
    const keysByKid = await fetchJwksKeys(teamOrigin, fetcher);
    bucket = {
      keysByKid,
      fetchedAtMs: nowMs,
      lastForcedRefreshMs: bucket?.lastForcedRefreshMs ?? 0,
    };
    jwksCache.set(teamOrigin, bucket);
  }

  const existing = bucket!.keysByKid.get(kid);
  if (existing) {
    return existing;
  }

  // Key rotation support: refresh JWKS once when encountering an unknown kid
  if (nowMs - bucket!.lastForcedRefreshMs >= MIN_FORCED_REFRESH_INTERVAL_MS) {
    const refreshed = await fetchJwksKeys(teamOrigin, fetcher);
    bucket!.keysByKid = refreshed;
    bucket!.fetchedAtMs = nowMs;
    bucket!.lastForcedRefreshMs = nowMs;
    const rotated = refreshed.get(kid);
    if (rotated) {
      return rotated;
    }
  }

  throw new AuthError(
    401,
    'unknown_key_id',
    'Signing key ID not found in trusted JWKS',
  );
}

export interface CfAccessVerifyOptions {
  teamDomain: string | undefined;
  audience: string | undefined;
  fetcher?: typeof fetch;
  nowMs?: number;
}

export async function verifyCloudflareAccessJwt(
  token: string,
  options: CfAccessVerifyOptions,
): Promise<VerifiedAccessClaims> {
  const teamOrigin = normalizeTeamDomain(options.teamDomain);
  const expectedAud = options.audience?.trim();
  if (!expectedAud) {
    throw new AuthError(
      401,
      'auth_not_configured',
      'Cloudflare Access audience tag is not configured',
    );
  }

  const parsed = parseJwt(token);
  if (parsed.header.alg !== 'RS256') {
    throw new AuthError(
      401,
      'invalid_algorithm',
      'Unsupported JWT signing algorithm',
    );
  }
  if (typeof parsed.header.kid !== 'string' || !parsed.header.kid.trim()) {
    throw new AuthError(401, 'invalid_token', 'Missing JWT key ID (kid)');
  }

  const nowMs = options.nowMs ?? Date.now();
  const nowSec = Math.floor(nowMs / 1000);
  const { exp } = validateTimeClaims(parsed.payload, nowSec);

  if (parsed.payload.iss !== teamOrigin) {
    throw new AuthError(401, 'invalid_issuer', 'Untrusted JWT issuer');
  }
  if (!audienceMatches(parsed.payload.aud, expectedAud)) {
    throw new AuthError(401, 'invalid_audience', 'JWT audience mismatch');
  }

  const sub =
    typeof parsed.payload.sub === 'string' ? parsed.payload.sub.trim() : '';
  if (!sub) {
    throw new AuthError(
      401,
      'invalid_token',
      'Missing or empty subject (sub) claim',
    );
  }

  const email =
    typeof parsed.payload.email === 'string'
      ? parsed.payload.email.trim().toLowerCase()
      : '';
  if (!email) {
    throw new AuthError(
      401,
      'invalid_token',
      'Missing verified email claim in Access JWT',
    );
  }

  const fetcher = options.fetcher ?? fetch;
  const cryptoKey = await getSigningKey(
    teamOrigin,
    parsed.header.kid,
    fetcher,
    nowMs,
  );

  // Use ArrayBuffer-backed Uint8Array views for Web Crypto compatibility
  const sigBytes = new Uint8Array(
    decodeBase64UrlToBytes(token.split('.')[2]),
  );
  const signingBytes = new Uint8Array(parsed.signingInput);

  const valid = await crypto.subtle.verify(
    'RSASSA-PKCS1-v1_5',
    cryptoKey,
    sigBytes,
    signingBytes,
  );

  if (!valid) {
    throw new AuthError(401, 'invalid_signature', 'Invalid JWT signature');
  }

  return {
    email,
    sub,
    iss: teamOrigin,
    aud: expectedAud,
    exp,
  };
}
