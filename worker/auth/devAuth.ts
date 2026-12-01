import {
  AuthError,
  audienceMatches,
  encodeBytesToBase64Url,
  parseJwt,
  validateTimeClaims,
} from './jwt';

export const DEV_ISSUER = 'aegisgate-dev';
const DEV_AUDIENCE = 'aegisgate-local-dev';
const MAX_DEV_TOKEN_TTL_SEC = 3600;
const MIN_SECRET_LENGTH = 32;

export interface VerifiedDevClaims {
  email: string;
  sub: string;
  iss: string;
  exp: number;
}

async function importHmacKey(
  secret: string,
  usage: ('sign' | 'verify')[],
): Promise<CryptoKey> {
  if (secret.length < MIN_SECRET_LENGTH) {
    throw new AuthError(
      401,
      'dev_auth_misconfigured',
      'Development signing secret does not meet minimum length',
    );
  }
  return crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    usage,
  );
}

export async function issueDevToken(
  payload: { email: string; sub: string; ttlSeconds?: number },
  secret: string,
  nowMs = Date.now(),
): Promise<string> {
  const ttl = Math.min(
    Math.max(1, payload.ttlSeconds ?? 900),
    MAX_DEV_TOKEN_TTL_SEC,
  );
  const iat = Math.floor(nowMs / 1000);
  const exp = iat + ttl;

  const headerJson = JSON.stringify({ alg: 'HS256', typ: 'JWT' });
  const bodyJson = JSON.stringify({
    iss: DEV_ISSUER,
    aud: DEV_AUDIENCE,
    email: payload.email.trim().toLowerCase(),
    sub: payload.sub,
    iat,
    nbf: iat,
    exp,
  });

  const headerB64 = encodeBytesToBase64Url(new TextEncoder().encode(headerJson));
  const bodyB64 = encodeBytesToBase64Url(new TextEncoder().encode(bodyJson));
  const signingInput = `${headerB64}.${bodyB64}`;

  const key = await importHmacKey(secret, ['sign']);
  const sig = new Uint8Array(
    await crypto.subtle.sign(
      'HMAC',
      key,
      new TextEncoder().encode(signingInput),
    ),
  );
  return `${signingInput}.${encodeBytesToBase64Url(sig)}`;
}

export async function verifyDevToken(
  token: string,
  options: {
    environment: string;
    secret: string | undefined;
    nowMs?: number;
  },
): Promise<VerifiedDevClaims> {
  // Hard gate: never accept development tokens outside explicit development mode
  if (options.environment !== 'development') {
    throw new AuthError(
      401,
      'dev_auth_forbidden',
      'Development authentication is disabled outside development mode',
    );
  }

  const secret = options.secret?.trim();
  if (!secret) {
    throw new AuthError(
      401,
      'dev_auth_misconfigured',
      'Development authentication secret is not configured',
    );
  }

  const parsed = parseJwt(token);
  if (parsed.header.alg !== 'HS256') {
    throw new AuthError(
      401,
      'invalid_algorithm',
      'Unsupported development token algorithm',
    );
  }

  const nowSec = Math.floor((options.nowMs ?? Date.now()) / 1000);
  const { exp } = validateTimeClaims(parsed.payload, nowSec);

  if (
    typeof parsed.payload.iat !== 'number' ||
    !Number.isFinite(parsed.payload.iat) ||
    exp - parsed.payload.iat > MAX_DEV_TOKEN_TTL_SEC
  ) {
    throw new AuthError(
      401,
      'invalid_token',
      'Development token must be short-lived',
    );
  }

  if (parsed.payload.iss !== DEV_ISSUER) {
    throw new AuthError(401, 'invalid_issuer', 'Invalid development issuer');
  }

  if (!audienceMatches(parsed.payload.aud, DEV_AUDIENCE)) {
    throw new AuthError(
      401,
      'invalid_audience',
      'Invalid development audience',
    );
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
    throw new AuthError(401, 'invalid_token', 'Missing email claim');
  }

  const key = await importHmacKey(secret, ['verify']);
  const valid = await crypto.subtle.verify(
    'HMAC',
    key,
    new Uint8Array(parsed.signature),
    new Uint8Array(parsed.signingInput),
  );

  if (!valid) {
    throw new AuthError(
      401,
      'invalid_signature',
      'Invalid development token signature',
    );
  }

  return { email, sub, iss: DEV_ISSUER, exp };
}
