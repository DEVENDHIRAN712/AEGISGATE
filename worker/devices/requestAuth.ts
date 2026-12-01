import type {
  DeviceAttestationKind,
  DeviceTrustStatus,
  EcP256PublicJwk,
} from '../../shared/types/devices';
import type { EmployeeStatus } from '../../shared/types/rbac';
import { AuthError } from '../auth/jwt';
import type { Env } from '../env';
import { readBoundedBodyBytes } from '../utils/http';
import {
  buildCanonicalRequestString,
  importEcP256PublicKey,
  sha256Hex,
  verifyEcP256Signature,
} from './crypto';

const MAX_CLOCK_SKEW_MS = 60 * 1000;
const NONCE_TTL_MS = 120 * 1000;
const NONCE_EXPIRY_SAFETY_MARGIN_MS = 5 * 1000;
const NONCE_PATTERN = /^[A-Za-z0-9_-]{16,128}$/;

export interface VerifiedDeviceContext {
  deviceId: string;
  orgId: string;
  employeeId: string;
  keyFingerprint: string;
  attestationKind: DeviceAttestationKind;
  trustStatus: DeviceTrustStatus;
}

interface DeviceWithEmployeeRow {
  id: string;
  org_id: string;
  employee_id: string;
  public_key_jwk: string;
  key_fingerprint: string;
  trust_status: DeviceTrustStatus;
  attestation_kind: DeviceAttestationKind;
  employee_status: EmployeeStatus;
}

export async function verifySignedDeviceRequest(
  request: Request,
  env: Env,
  orgId: string,
  options: { nowMs?: number } = {},
): Promise<{
  device: VerifiedDeviceContext;
  rawBodyBytes: Uint8Array;
}> {
  const deviceId = request.headers.get('X-Device-Id')?.trim();
  const timestampRaw = request.headers.get('X-Device-Timestamp')?.trim();
  const nonce = request.headers.get('X-Device-Nonce')?.trim();
  const signature = request.headers.get('X-Device-Signature')?.trim();

  if (!deviceId || !timestampRaw || !nonce || !signature) {
    throw new AuthError(
      401,
      'missing_device_signature',
      'Missing required device cryptographic headers (X-Device-Id, X-Device-Timestamp, X-Device-Nonce, X-Device-Signature)',
    );
  }

  if (!NONCE_PATTERN.test(nonce)) {
    throw new AuthError(
      401,
      'invalid_device_nonce',
      'Device nonce must be 16-128 base64url characters',
    );
  }

  if (!/^\d+$/.test(timestampRaw)) {
    throw new AuthError(
      401,
      'invalid_device_timestamp',
      'Invalid X-Device-Timestamp format',
    );
  }
  const timestampMs = Number(timestampRaw);
  const nowMs = options.nowMs ?? Date.now();
  if (
    !Number.isFinite(timestampMs) ||
    Math.abs(nowMs - timestampMs) > MAX_CLOCK_SKEW_MS
  ) {
    throw new AuthError(
      401,
      'device_timestamp_expired',
      'Device request timestamp outside allowed ±60s window',
    );
  }

  // Enforce bounded body read BEFORE hashing or JSON parsing (F12).
  const rawBodyBytes = await readBoundedBodyBytes(request);

  const row = await env.DB.prepare(
    `SELECT
       d.id, d.org_id, d.employee_id, d.public_key_jwk, d.key_fingerprint,
       d.trust_status, d.attestation_kind, e.status AS employee_status
     FROM devices d
     INNER JOIN employees e ON e.org_id = d.org_id AND e.id = d.employee_id
     WHERE d.id = ? AND d.org_id = ?
     LIMIT 1`,
  )
    .bind(deviceId, orgId)
    .first<DeviceWithEmployeeRow>();

  // Prevent device-existence enumeration (F9): never disclose unknown_device externally;
  // log unknown_device internally while returning consistent 401 invalid_device_signature.
  if (!row) {
    throw new AuthError(
      401,
      'invalid_device_signature',
      'Invalid ECDSA P-256 device signature',
      {
        internalCode: 'unknown_device',
        internalDetail: 'Device is not enrolled in the active organization',
      },
    );
  }

  // Verify ECDSA P-256 cryptographic proof BEFORE inspecting sensitive trust or employee state (F9).
  const bodyHashHex = await sha256Hex(rawBodyBytes);
  const url = new URL(request.url);
  const requestPath = `${url.pathname}${url.search}`;

  const canonical = buildCanonicalRequestString({
    method: request.method,
    requestPath,
    bodyHashHex,
    deviceId,
    timestampMs: timestampRaw,
    nonce,
  });

  const publicJwk = JSON.parse(row.public_key_jwk) as EcP256PublicJwk;
  const publicKey = await importEcP256PublicKey(publicJwk);
  const signatureValid = await verifyEcP256Signature(
    publicKey,
    signature,
    canonical,
  );

  if (!signatureValid) {
    throw new AuthError(
      401,
      'invalid_device_signature',
      'Invalid ECDSA P-256 device signature',
    );
  }

  // Enforce single-use nonce replay protection via RiskWindowDO after signature check.
  // Keep the nonce retained strictly past (timestampMs + MAX_CLOCK_SKEW_MS) so a request
  // signed at the +60s clock-skew boundary cannot be replayed right at +120s.
  const effectiveNonceTtlMs =
    Math.max(NONCE_TTL_MS, timestampMs - nowMs + MAX_CLOCK_SKEW_MS) +
    NONCE_EXPIRY_SAFETY_MARGIN_MS;
  const riskDoId = env.RISK_WINDOW.idFromName(`${orgId}:${deviceId}`);
  const riskStub = env.RISK_WINDOW.get(riskDoId);
  const { accepted } = await riskStub.consumeNonce(
    `${orgId}:${deviceId}:${nonce}`,
    effectiveNonceTtlMs,
    nowMs,
  );

  if (!accepted) {
    throw new AuthError(
      401,
      'nonce_reused',
      'Request nonce has already been used (replay rejected)',
    );
  }

  // Only expose device revocation / trust / employee status after valid cryptographic proof & nonce.
  if (row.trust_status === 'revoked') {
    throw new AuthError(
      403,
      'device_revoked',
      'Device cryptographic identity has been revoked',
    );
  }
  if (row.trust_status !== 'trusted') {
    throw new AuthError(
      403,
      'device_not_trusted',
      `Device trust status '${row.trust_status}' cannot authenticate`,
    );
  }
  if (row.employee_status !== 'active') {
    throw new AuthError(
      403,
      'employee_inactive',
      'Associated employee identity is suspended or offboarded',
    );
  }

  const nowSec = Math.floor(nowMs / 1000);
  await env.DB.prepare(
    'UPDATE devices SET last_seen_at = ? WHERE id = ? AND org_id = ?',
  )
    .bind(nowSec, deviceId, orgId)
    .run();

  return {
    device: {
      deviceId: row.id,
      orgId: row.org_id,
      employeeId: row.employee_id,
      keyFingerprint: row.key_fingerprint,
      attestationKind: row.attestation_kind,
      trustStatus: row.trust_status,
    },
    rawBodyBytes,
  };
}
