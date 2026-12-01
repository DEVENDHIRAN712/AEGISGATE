export class AuthError extends Error {
  readonly status: 401 | 403;
  readonly code: string;
  readonly internalCode?: string;
  readonly internalDetail?: string;

  constructor(
    status: 401 | 403,
    code: string,
    message: string,
    internal?: { internalCode?: string; internalDetail?: string },
  ) {
    super(message);
    this.name = 'AuthError';
    this.status = status;
    this.code = code;
    this.internalCode = internal?.internalCode;
    this.internalDetail = internal?.internalDetail;
  }
}

export interface JwtHeader {
  alg?: unknown;
  kid?: unknown;
  typ?: unknown;
}

export interface JwtPayload {
  iss?: unknown;
  aud?: unknown;
  sub?: unknown;
  email?: unknown;
  exp?: unknown;
  nbf?: unknown;
  iat?: unknown;
}

export interface ParsedJwt {
  header: JwtHeader;
  payload: JwtPayload;
  signingInput: Uint8Array;
  signature: Uint8Array;
}

export function decodeBase64UrlToBytes(input: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]+$/.test(input)) {
    throw new AuthError(401, 'invalid_token', 'Malformed base64url segment');
  }
  const padded = input + '='.repeat((4 - (input.length % 4)) % 4);
  const base64 = padded.replace(/-/g, '+').replace(/_/g, '/');
  let binary: string;
  try {
    binary = atob(base64);
  } catch {
    throw new AuthError(401, 'invalid_token', 'Invalid base64url encoding');
  }
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export function encodeBytesToBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary)
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
}

export function parseJwt(token: string): ParsedJwt {
  const parts = token.split('.');
  if (parts.length !== 3 || parts.some((p) => p.length === 0)) {
    throw new AuthError(401, 'invalid_token', 'Malformed JWT structure');
  }

  const [headerB64, payloadB64, sigB64] = parts;
  let header: JwtHeader;
  let payload: JwtPayload;

  try {
    const headerJson = new TextDecoder().decode(
      decodeBase64UrlToBytes(headerB64),
    );
    const payloadJson = new TextDecoder().decode(
      decodeBase64UrlToBytes(payloadB64),
    );
    const parsedHeader: unknown = JSON.parse(headerJson);
    const parsedPayload: unknown = JSON.parse(payloadJson);
    if (
      typeof parsedHeader !== 'object' ||
      parsedHeader === null ||
      Array.isArray(parsedHeader) ||
      typeof parsedPayload !== 'object' ||
      parsedPayload === null ||
      Array.isArray(parsedPayload)
    ) {
      throw new Error('Invalid JSON object');
    }
    header = parsedHeader as JwtHeader;
    payload = parsedPayload as JwtPayload;
  } catch (err) {
    if (err instanceof AuthError) throw err;
    throw new AuthError(401, 'invalid_token', 'Malformed JWT JSON payload');
  }

  return {
    header,
    payload,
    signingInput: new TextEncoder().encode(`${headerB64}.${payloadB64}`),
    signature: decodeBase64UrlToBytes(sigB64),
  };
}

export function validateTimeClaims(
  payload: JwtPayload,
  nowSec = Math.floor(Date.now() / 1000),
  clockSkewSec = 5,
): { exp: number; nbf?: number } {
  if (typeof payload.exp !== 'number' || !Number.isFinite(payload.exp)) {
    throw new AuthError(401, 'invalid_token', 'Missing numeric exp claim');
  }
  if (nowSec >= payload.exp + clockSkewSec) {
    throw new AuthError(401, 'token_expired', 'Authentication token expired');
  }

  let nbf: number | undefined;
  if (payload.nbf !== undefined) {
    if (typeof payload.nbf !== 'number' || !Number.isFinite(payload.nbf)) {
      throw new AuthError(401, 'invalid_token', 'Invalid nbf claim');
    }
    if (nowSec + clockSkewSec < payload.nbf) {
      throw new AuthError(
        401,
        'token_not_active',
        'Authentication token not yet valid',
      );
    }
    nbf = payload.nbf;
  }

  return { exp: payload.exp, nbf };
}

export function audienceMatches(audClaim: unknown, expectedAud: string): boolean {
  if (typeof audClaim === 'string') {
    return audClaim === expectedAud;
  }
  if (Array.isArray(audClaim)) {
    return audClaim.some((item) => typeof item === 'string' && item === expectedAud);
  }
  return false;
}
