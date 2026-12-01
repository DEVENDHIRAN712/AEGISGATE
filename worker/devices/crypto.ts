import type { EcP256PublicJwk } from '../../shared/types/devices';
import { decodeBase64UrlToBytes } from '../auth/jwt';
import { HttpError } from '../utils/http';

export function buildEnrollmentChallengePayload(params: {
  challengeId: string;
  orgId: string;
  employeeId: string;
  challengeNonce: string;
  keyFingerprint: string;
}): string {
  return [
    'AEGISGATE-ENROLL-V1',
    params.challengeId,
    params.orgId,
    params.employeeId,
    params.challengeNonce,
    params.keyFingerprint,
  ].join('\n');
}

export function buildCanonicalRequestString(params: {
  method: string;
  requestPath: string;
  bodyHashHex: string;
  deviceId: string;
  timestampMs: string;
  nonce: string;
}): string {
  return [
    'AEGISGATE-REQ-V1',
    params.method.toUpperCase(),
    params.requestPath,
    params.bodyHashHex,
    params.deviceId,
    params.timestampMs,
    params.nonce,
  ].join('\n');
}

export function validatePublicEcP256Jwk(raw: unknown): EcP256PublicJwk {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    throw new HttpError(
      400,
      'invalid_public_key',
      'publicKeyJwk must be a valid JWK object',
    );
  }
  const jwk = raw as Record<string, unknown>;

  // Strictly reject private key material
  if ('d' in jwk && jwk.d !== undefined) {
    throw new HttpError(
      400,
      'private_key_forbidden',
      'Private key material (JWK "d") must never be transmitted to the server',
    );
  }

  if (jwk.kty !== 'EC' || jwk.crv !== 'P-256') {
    throw new HttpError(
      400,
      'invalid_public_key',
      'Only ECDSA P-256 (kty=EC, crv=P-256) public keys are supported',
    );
  }

  if (
    typeof jwk.x !== 'string' ||
    typeof jwk.y !== 'string' ||
    !/^[A-Za-z0-9_-]{40,50}$/.test(jwk.x) ||
    !/^[A-Za-z0-9_-]{40,50}$/.test(jwk.y)
  ) {
    throw new HttpError(
      400,
      'invalid_public_key',
      'Invalid EC P-256 public coordinates (x, y)',
    );
  }

  return {
    kty: 'EC',
    crv: 'P-256',
    x: jwk.x,
    y: jwk.y,
    ext: true,
    key_ops: ['verify'],
  };
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

export async function sha256Hex(data: Uint8Array): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new Uint8Array(data));
  return bytesToHex(new Uint8Array(digest));
}

export async function computePublicKeyFingerprint(
  jwk: EcP256PublicJwk,
): Promise<string> {
  const canonical = JSON.stringify({
    crv: jwk.crv,
    kty: jwk.kty,
    x: jwk.x,
    y: jwk.y,
  });
  return sha256Hex(new TextEncoder().encode(canonical));
}

export async function importEcP256PublicKey(
  jwk: EcP256PublicJwk,
): Promise<CryptoKey> {
  try {
    return await crypto.subtle.importKey(
      'jwk',
      {
        kty: 'EC',
        crv: 'P-256',
        x: jwk.x,
        y: jwk.y,
        ext: true,
      },
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['verify'],
    );
  } catch {
    throw new HttpError(
      400,
      'invalid_public_key',
      'Unable to import ECDSA P-256 public key',
    );
  }
}

export async function verifyEcP256Signature(
  publicKey: CryptoKey,
  signatureB64Url: string,
  payloadString: string,
): Promise<boolean> {
  let sigBytes: Uint8Array;
  try {
    sigBytes = decodeBase64UrlToBytes(signatureB64Url);
  } catch {
    return false;
  }
  // Web Crypto ECDSA P-256 uses fixed 64-byte IEEE P1363 (r || s)
  if (sigBytes.length !== 64) {
    return false;
  }
  return crypto.subtle.verify(
    { name: 'ECDSA', hash: 'SHA-256' },
    publicKey,
    new Uint8Array(sigBytes),
    new TextEncoder().encode(payloadString),
  );
}
