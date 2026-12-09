import type {
  DeviceAttestationKind,
  DevicePlatform,
  DeviceRecord,
  DeviceStatusResponse,
  DeviceTrustStatus,
  DeviceVerifyResponse,
  EcP256PublicJwk,
  EnrollmentChallengeResponse,
} from '../../shared/types/devices';
import type { EmployeeStatus } from '../../shared/types/rbac';
import { authorize } from '../auth/authorize';
import { verifyCloudflareAccessJwt } from '../auth/cfAccess';
import { AuthError, encodeBytesToBase64Url } from '../auth/jwt';
import type { AuthMiddlewareOptions } from '../auth/middleware';
import {
  buildEnrollmentChallengePayload,
  computePublicKeyFingerprint,
  importEcP256PublicKey,
  validatePublicEcP256Jwk,
  verifyEcP256Signature,
} from '../devices/crypto';
import { verifySignedDeviceRequest } from '../devices/requestAuth';
import type { Env } from '../env';
import {
  classifySecurityEventSeverity,
  recordSecurityEvent,
} from '../security/events';
import {
  HttpError,
  optionalString,
  parseJsonBody,
  readBoundedBodyText,
  requireNonEmptyString,
} from '../utils/http';

const VALID_PLATFORMS: DevicePlatform[] = [
  'web_browser',
  'macos',
  'windows',
  'linux',
  'ios',
  'android',
];

const VALID_TRUST_STATUSES: DeviceTrustStatus[] = [
  'pending',
  'trusted',
  'quarantined',
  'revoked',
];

const CHALLENGE_TTL_SEC = 300;

interface DeviceRow {
  id: string;
  org_id: string;
  employee_id: string;
  device_name: string;
  platform: DevicePlatform;
  public_key_jwk: string;
  key_fingerprint: string;
  cf_device_id: string | null;
  cf_identity_issuer: string | null;
  cf_identity_subject: string | null;
  trust_status: DeviceTrustStatus;
  attestation_kind: DeviceAttestationKind;
  enrolled_by: string;
  enrolled_at: number;
  revoked_at: number | null;
  revoked_reason: string | null;
  last_seen_at: number | null;
}

function mapDevice(row: DeviceRow): DeviceRecord {
  return {
    id: row.id,
    orgId: row.org_id,
    employeeId: row.employee_id,
    deviceName: row.device_name,
    platform: row.platform,
    publicKeyJwk: JSON.parse(row.public_key_jwk) as EcP256PublicJwk,
    keyFingerprint: row.key_fingerprint,
    cfDeviceId: row.cf_device_id ?? null,
    cfIdentityIssuer: row.cf_identity_issuer ?? null,
    cfIdentitySubject: row.cf_identity_subject ?? null,
    trustStatus: row.trust_status,
    attestationKind: row.attestation_kind,
    enrolledBy: row.enrolled_by,
    enrolledAt: row.enrolled_at,
    revokedAt: row.revoked_at,
    revokedReason: row.revoked_reason,
    lastSeenAt: row.last_seen_at,
  };
}

export async function handleInitiateEnrollment(
  request: Request,
  env: Env,
  authOptions?: AuthMiddlewareOptions,
): Promise<Response> {
  const { adminContext, organization } = await authorize(
    request,
    env,
    'devices:manage',
    authOptions,
  );
  const body = await parseJsonBody(request);
  const employeeId = requireNonEmptyString(body, 'employeeId', 128);
  const deviceName = requireNonEmptyString(body, 'deviceName', 100);
  const platform = (optionalString(body, 'platform', 32) ??
    'web_browser') as DevicePlatform;

  if (!VALID_PLATFORMS.includes(platform)) {
    throw new HttpError(400, 'validation_error', 'Unsupported device platform');
  }

  const employee = await env.DB.prepare(
    'SELECT id, status FROM employees WHERE id = ? AND org_id = ? LIMIT 1',
  )
    .bind(employeeId, organization.id)
    .first<{ id: string; status: EmployeeStatus }>();

  if (!employee) {
    throw new HttpError(
      404,
      'employee_not_found',
      'Employee not found in active organization',
    );
  }
  if (employee.status !== 'active') {
    throw new AuthError(
      403,
      'employee_inactive',
      'Cannot initiate device enrollment for an inactive employee',
    );
  }

  const challengeId = `chl-${crypto.randomUUID()}`;
  const randomBytes = crypto.getRandomValues(new Uint8Array(32));
  const challengeNonce = encodeBytesToBase64Url(randomBytes);
  const nowSec = Math.floor((authOptions?.nowMs ?? Date.now()) / 1000);
  const expiresAt = nowSec + CHALLENGE_TTL_SEC;

  await env.DB.prepare(
    `INSERT INTO device_enrollment_challenges (
       id, org_id, employee_id, device_name, platform, challenge_nonce,
       status, created_by, expires_at, used_at, created_at
     ) VALUES (?, ?, ?, ?, ?, ?, 'pending', ?, ?, NULL, ?)`,
  )
    .bind(
      challengeId,
      organization.id,
      employeeId,
      deviceName,
      platform,
      challengeNonce,
      adminContext.administrator.id,
      expiresAt,
      nowSec,
    )
    .run();

  const response: EnrollmentChallengeResponse = {
    challengeId,
    orgId: organization.id,
    employeeId,
    deviceName,
    platform,
    challengeNonce,
    expiresAt,
  };

  return Response.json(response, { status: 201 });
}

export async function handleCompleteEnrollment(
  request: Request,
  env: Env,
  authOptions?: AuthMiddlewareOptions,
): Promise<Response> {
  const { adminContext, organization } = await authorize(
    request,
    env,
    'devices:manage',
    authOptions,
  );
  const body = await parseJsonBody(request);
  const challengeId = requireNonEmptyString(body, 'challengeId', 128);
  const signature = requireNonEmptyString(body, 'signature', 256);
  const publicKeyJwk = validatePublicEcP256Jwk(body.publicKeyJwk);
  const cfDeviceId = optionalString(body, 'cfDeviceId', 128) ?? null;
  const deviceAccessJwt = optionalString(body, 'deviceAccessJwt', 8192);

  const challenge = await env.DB.prepare(
    `SELECT id, org_id, employee_id, device_name, platform, challenge_nonce, status, expires_at
     FROM device_enrollment_challenges
     WHERE id = ? AND org_id = ?
     LIMIT 1`,
  )
    .bind(challengeId, organization.id)
    .first<{
      id: string;
      org_id: string;
      employee_id: string;
      device_name: string;
      platform: DevicePlatform;
      challenge_nonce: string;
      status: string;
      expires_at: number;
    }>();

  if (!challenge) {
    throw new HttpError(
      404,
      'challenge_not_found',
      'Enrollment challenge not found in active organization',
    );
  }

  if (challenge.status !== 'pending') {
    throw new HttpError(
      409,
      'challenge_already_used',
      'Enrollment challenge has already been used or cancelled',
    );
  }

  const nowSec = Math.floor((authOptions?.nowMs ?? Date.now()) / 1000);
  if (nowSec > challenge.expires_at) {
    await env.DB.prepare(
      `UPDATE device_enrollment_challenges SET status = 'expired'
       WHERE id = ? AND org_id = ? AND status = 'pending'`,
    )
      .bind(challengeId, organization.id)
      .run();
    throw new HttpError(
      401,
      'challenge_expired',
      'Enrollment challenge has expired',
    );
  }

  const employee = await env.DB.prepare(
    'SELECT id, status FROM employees WHERE id = ? AND org_id = ? LIMIT 1',
  )
    .bind(challenge.employee_id, organization.id)
    .first<{ id: string; status: EmployeeStatus }>();

  if (!employee || employee.status !== 'active') {
    throw new AuthError(
      403,
      'employee_inactive',
      'Employee is no longer active in the organization',
    );
  }

  const keyFingerprint = await computePublicKeyFingerprint(publicKeyJwk);
  const duplicateKey = await env.DB.prepare(
    'SELECT id FROM devices WHERE org_id = ? AND key_fingerprint = ? LIMIT 1',
  )
    .bind(organization.id, keyFingerprint)
    .first<{ id: string }>();

  if (duplicateKey) {
    throw new HttpError(
      409,
      'device_key_already_registered',
      'This public key fingerprint is already registered in the organization',
    );
  }

  const publicKey = await importEcP256PublicKey(publicKeyJwk);
  const expectedPayload = buildEnrollmentChallengePayload({
    challengeId: challenge.id,
    orgId: organization.id,
    employeeId: challenge.employee_id,
    challengeNonce: challenge.challenge_nonce,
    keyFingerprint,
  });

  const validSig = await verifyEcP256Signature(
    publicKey,
    signature,
    expectedPayload,
  );
  if (!validSig) {
    throw new AuthError(
      401,
      'invalid_enrollment_signature',
      'ECDSA P-256 signature verification failed for enrollment challenge',
    );
  }

  // Enforce atomic single-use challenge consumption before inserting device
  const consumeRes = await env.DB.prepare(
    `UPDATE device_enrollment_challenges
     SET status = 'completed', used_at = ?
     WHERE id = ? AND org_id = ? AND status = 'pending' AND expires_at >= ?`,
  )
    .bind(nowSec, challengeId, organization.id, nowSec)
    .run();

  if ((consumeRes.meta?.changes ?? 0) !== 1) {
    throw new HttpError(
      409,
      'challenge_already_used',
      'Enrollment challenge was already consumed or expired',
    );
  }

  const deviceId = `dev-${crypto.randomUUID()}`;
  const publicJwkJson = JSON.stringify(publicKeyJwk);

  if (cfDeviceId) {
    const duplicateCf = await env.DB.prepare(
      'SELECT id FROM devices WHERE org_id = ? AND cf_device_id = ? LIMIT 1',
    )
      .bind(organization.id, cfDeviceId)
      .first<{ id: string }>();
    if (duplicateCf) {
      throw new HttpError(
        409,
        'cf_device_already_bound',
        'Cloudflare device ID is already bound to another device in the organization',
      );
    }
  }

  let cfIdentityIssuer: string | null = null;
  let cfIdentitySubject: string | null = null;
  if (deviceAccessJwt) {
    const claims = await verifyCloudflareAccessJwt(deviceAccessJwt, {
      teamDomain: env.CF_ACCESS_TEAM_DOMAIN,
      audience: env.CF_ACCESS_AUD,
      fetcher: authOptions?.fetcher,
      nowMs: authOptions?.nowMs,
    });
    const boundEmp = await env.DB.prepare(
      `SELECT id FROM employee_external_identities
       WHERE org_id = ? AND employee_id = ? AND external_issuer = ? AND external_subject = ?
       LIMIT 1`,
    )
      .bind(organization.id, challenge.employee_id, claims.iss, claims.sub)
      .first<{ id: string }>();
    if (!boundEmp) {
      throw new AuthError(
        403,
        'device_employee_identity_mismatch',
        'Verified Cloudflare Access identity does not match the device employee binding',
      );
    }
    cfIdentityIssuer = claims.iss;
    cfIdentitySubject = claims.sub;
  }

  await env.DB.prepare(
    `INSERT INTO devices (
       id, org_id, employee_id, device_name, platform, public_key_jwk,
       key_fingerprint, cf_device_id, cf_identity_issuer, cf_identity_subject,
       trust_status, attestation_kind, enrolled_by,
       enrolled_at, revoked_at, revoked_reason, last_seen_at
     ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'trusted', 'software_webcrypto', ?, ?, NULL, NULL, NULL)`,
  )
    .bind(
      deviceId,
      organization.id,
      challenge.employee_id,
      challenge.device_name,
      challenge.platform,
      publicJwkJson,
      keyFingerprint,
      cfDeviceId,
      cfIdentityIssuer,
      cfIdentitySubject,
      adminContext.administrator.id,
      nowSec,
    )
    .run();

  const device: DeviceRecord = {
    id: deviceId,
    orgId: organization.id,
    employeeId: challenge.employee_id,
    deviceName: challenge.device_name,
    platform: challenge.platform,
    publicKeyJwk,
    keyFingerprint,
    cfDeviceId,
    cfIdentityIssuer,
    cfIdentitySubject,
    trustStatus: 'trusted',
    attestationKind: 'software_webcrypto',
    enrolledBy: adminContext.administrator.id,
    enrolledAt: nowSec,
    revokedAt: null,
    revokedReason: null,
    lastSeenAt: null,
  };

  return Response.json({ device }, { status: 201 });
}

export async function handleListDevices(
  request: Request,
  env: Env,
  authOptions?: AuthMiddlewareOptions,
): Promise<Response> {
  const { organization } = await authorize(
    request,
    env,
    'devices:read',
    authOptions,
  );
  const url = new URL(request.url);
  const employeeId = url.searchParams.get('employeeId')?.trim();
  const status = url.searchParams.get('status')?.trim();

  if (status && !VALID_TRUST_STATUSES.includes(status as DeviceTrustStatus)) {
    throw new HttpError(400, 'validation_error', 'Invalid device status filter');
  }

  let sql = `SELECT id, org_id, employee_id, device_name, platform, public_key_jwk,
                    key_fingerprint, cf_device_id, cf_identity_issuer, cf_identity_subject,
                    trust_status, attestation_kind, enrolled_by,
                    enrolled_at, revoked_at, revoked_reason, last_seen_at
             FROM devices
             WHERE org_id = ?`;
  const binds: unknown[] = [organization.id];

  if (employeeId) {
    sql += ' AND employee_id = ?';
    binds.push(employeeId);
  }
  if (status) {
    sql += ' AND trust_status = ?';
    binds.push(status);
  }
  sql += ' ORDER BY enrolled_at DESC';

  const { results } = await env.DB.prepare(sql)
    .bind(...binds)
    .all<DeviceRow>();

  return Response.json({
    organizationId: organization.id,
    devices: (results ?? []).map(mapDevice),
  });
}

export async function handleGetDevice(
  request: Request,
  env: Env,
  deviceId: string,
  authOptions?: AuthMiddlewareOptions,
): Promise<Response> {
  const { organization } = await authorize(
    request,
    env,
    'devices:read',
    authOptions,
  );

  const row = await env.DB.prepare(
    `SELECT id, org_id, employee_id, device_name, platform, public_key_jwk,
            key_fingerprint, cf_device_id, cf_identity_issuer, cf_identity_subject,
            trust_status, attestation_kind, enrolled_by,
            enrolled_at, revoked_at, revoked_reason, last_seen_at
     FROM devices
     WHERE id = ? AND org_id = ?
     LIMIT 1`,
  )
    .bind(deviceId, organization.id)
    .first<DeviceRow>();

  if (!row) {
    throw new HttpError(
      404,
      'device_not_found',
      'Device not found in active organization',
    );
  }

  return Response.json({ device: mapDevice(row) });
}

export async function handleGetDeviceStatus(
  request: Request,
  env: Env,
  deviceId: string,
  authOptions?: AuthMiddlewareOptions,
): Promise<Response> {
  const { organization } = await authorize(
    request,
    env,
    'devices:read',
    authOptions,
  );

  const row = await env.DB.prepare(
    `SELECT d.id, d.org_id, d.employee_id, d.trust_status, d.attestation_kind,
            d.key_fingerprint, d.enrolled_at, d.revoked_at, d.revoked_reason,
            d.last_seen_at, e.status AS employee_status
     FROM devices d
     INNER JOIN employees e ON e.org_id = d.org_id AND e.id = d.employee_id
     WHERE d.id = ? AND d.org_id = ?
     LIMIT 1`,
  )
    .bind(deviceId, organization.id)
    .first<{
      id: string;
      org_id: string;
      employee_id: string;
      trust_status: DeviceTrustStatus;
      attestation_kind: DeviceAttestationKind;
      key_fingerprint: string;
      enrolled_at: number;
      revoked_at: number | null;
      revoked_reason: string | null;
      last_seen_at: number | null;
      employee_status: string;
    }>();

  if (!row) {
    throw new HttpError(
      404,
      'device_not_found',
      'Device not found in active organization',
    );
  }

  const statusPayload: DeviceStatusResponse = {
    deviceId: row.id,
    orgId: row.org_id,
    employeeId: row.employee_id,
    employeeStatus: row.employee_status,
    trustStatus: row.trust_status,
    attestationKind: row.attestation_kind,
    keyFingerprint: row.key_fingerprint,
    enrolledAt: row.enrolled_at,
    revokedAt: row.revoked_at,
    revokedReason: row.revoked_reason,
    lastSeenAt: row.last_seen_at,
  };

  return Response.json(statusPayload);
}

export async function handleRevokeDevice(
  request: Request,
  env: Env,
  deviceId: string,
  authOptions?: AuthMiddlewareOptions,
): Promise<Response> {
  const { organization } = await authorize(
    request,
    env,
    'devices:manage',
    authOptions,
  );

  let reason = 'Revoked by administrator';
  try {
    const rawText = await readBoundedBodyText(request);
    if (rawText.trim()) {
      const parsed = JSON.parse(rawText) as Record<string, unknown>;
      reason = optionalString(parsed, 'reason', 200) ?? reason;
    }
  } catch (err) {
    if (err instanceof HttpError) throw err;
    throw new HttpError(400, 'invalid_json', 'Request body must be valid JSON');
  }

  const nowSec = Math.floor((authOptions?.nowMs ?? Date.now()) / 1000);
  const res = await env.DB.prepare(
    `UPDATE devices
     SET trust_status = 'revoked', revoked_at = ?, revoked_reason = ?
     WHERE id = ? AND org_id = ? AND trust_status != 'revoked'`,
  )
    .bind(nowSec, reason, deviceId, organization.id)
    .run();

  if ((res.meta?.changes ?? 0) === 0) {
    const existing = await env.DB.prepare(
      'SELECT id, trust_status FROM devices WHERE id = ? AND org_id = ? LIMIT 1',
    )
      .bind(deviceId, organization.id)
      .first<{ id: string; trust_status: DeviceTrustStatus }>();
    if (!existing) {
      throw new HttpError(
        404,
        'device_not_found',
        'Device not found in active organization',
      );
    }
  }

  return handleGetDevice(request, env, deviceId, authOptions);
}

export async function handleVerifySignedDeviceRequest(
  request: Request,
  env: Env,
  authOptions?: AuthMiddlewareOptions,
): Promise<Response> {
  const { adminContext, organization } = await authorize(
    request,
    env,
    'access:evaluate',
    authOptions,
  );
  const nowMs = authOptions?.nowMs ?? Date.now();
  const nowSec = Math.floor(nowMs / 1000);

  let device;
  try {
    const verified = await verifySignedDeviceRequest(
      request,
      env,
      organization.id,
      { nowMs },
    );
    device = verified.device;
  } catch (err) {
    if (err instanceof AuthError) {
      const internalReason = err.internalCode ?? err.code;
      const internalDetail = err.internalDetail ?? err.message;
      try {
        await recordSecurityEvent(env.DB, {
          orgId: organization.id,
          actorAdminId: adminContext.administrator.id,
          deviceId: request.headers.get('X-Device-Id')?.trim() ?? null,
          eventType: 'device_verify_denial',
          severity: classifySecurityEventSeverity(internalReason),
          reasonCode: internalReason,
          detail: internalDetail,
          createdAtSec: nowSec,
        });
      } catch {
        // Never mask authentication denial if audit persistence fails
      }
    }
    throw err;
  }

  const payload: DeviceVerifyResponse = {
    verified: true,
    deviceId: device.deviceId,
    orgId: device.orgId,
    employeeId: device.employeeId,
    keyFingerprint: device.keyFingerprint,
    attestationKind: device.attestationKind,
    nonceConsumed: true,
  };

  return Response.json(payload, { status: 200 });
}

const CF_DEVICE_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{2,127}$/;

export async function handleBindCloudflareDevice(
  request: Request,
  env: Env,
  deviceId: string,
  authOptions?: AuthMiddlewareOptions,
): Promise<Response> {
  const { organization } = await authorize(
    request,
    env,
    'devices:manage',
    authOptions,
  );
  if (organization.role !== 'organization_owner') {
    throw new AuthError(
      403,
      'privilege_escalation_denied',
      'Only organization_owner may bind Cloudflare WARP device IDs',
    );
  }

  const cfAssertion = request.headers.get('Cf-Access-Jwt-Assertion')?.trim();
  if (!cfAssertion) {
    throw new AuthError(
      401,
      'missing_token',
      'Server-injected Cf-Access-Jwt-Assertion header is required',
    );
  }

  const claims = await verifyCloudflareAccessJwt(cfAssertion, {
    teamDomain: env.CF_ACCESS_TEAM_DOMAIN,
    audience: env.CF_ACCESS_AUD,
    fetcher: authOptions?.fetcher,
    nowMs: authOptions?.nowMs,
  });

  const body = await parseJsonBody(request);
  if (
    body.deviceAccessJwt !== undefined ||
    body.cfIdentityIssuer !== undefined ||
    body.cfIdentitySubject !== undefined
  ) {
    throw new HttpError(
      400,
      'validation_error',
      'Client-supplied identity tokens or claims are not permitted; binding relies strictly on verified server Cloudflare Access identity',
    );
  }

  const cfDeviceId = requireNonEmptyString(body, 'cfDeviceId', 128);
  if (!CF_DEVICE_ID_PATTERN.test(cfDeviceId)) {
    throw new HttpError(
      400,
      'validation_error',
      'Invalid Cloudflare WARP device ID format',
    );
  }

  const existing = await env.DB.prepare(
    `SELECT id, employee_id, cf_device_id, cf_identity_issuer, cf_identity_subject, trust_status
     FROM devices
     WHERE id = ? AND org_id = ?
     LIMIT 1`,
  )
    .bind(deviceId, organization.id)
    .first<{
      id: string;
      employee_id: string;
      cf_device_id: string | null;
      cf_identity_issuer: string | null;
      cf_identity_subject: string | null;
      trust_status: DeviceTrustStatus;
    }>();

  if (!existing) {
    throw new HttpError(
      404,
      'device_not_found',
      'Device not found in active organization',
    );
  }
  if (existing.trust_status === 'revoked') {
    throw new AuthError(
      403,
      'device_revoked',
      'Cannot bind Cloudflare device identity to a revoked device',
    );
  }

  const boundEmp = await env.DB.prepare(
    `SELECT id FROM employee_external_identities
     WHERE org_id = ? AND employee_id = ? AND external_issuer = ? AND external_subject = ?
     LIMIT 1`,
  )
    .bind(organization.id, existing.employee_id, claims.iss, claims.sub)
    .first<{ id: string }>();

  if (!boundEmp) {
    throw new AuthError(
      403,
      'device_employee_identity_mismatch',
      'Verified Cloudflare Access identity is not bound to the employee associated with this device',
    );
  }

  const conflict = await env.DB.prepare(
    'SELECT id FROM devices WHERE org_id = ? AND cf_device_id = ? AND id != ? LIMIT 1',
  )
    .bind(organization.id, cfDeviceId, deviceId)
    .first<{ id: string }>();
  if (conflict) {
    throw new HttpError(
      409,
      'cf_device_already_bound',
      'Cloudflare device ID is already bound to another device in the organization',
    );
  }

  if (existing.cf_device_id !== null && existing.cf_device_id !== cfDeviceId) {
    throw new HttpError(
      409,
      'cf_device_already_bound',
      'This device is already bound to a different Cloudflare WARP device ID',
    );
  }

  if (
    existing.cf_device_id === cfDeviceId &&
    existing.cf_identity_issuer === claims.iss &&
    existing.cf_identity_subject === claims.sub
  ) {
    return handleGetDevice(request, env, deviceId, authOptions);
  }

  await env.DB.prepare(
    `UPDATE devices
     SET cf_device_id = ?,
         cf_identity_issuer = ?,
         cf_identity_subject = ?
     WHERE id = ? AND org_id = ?`,
  )
    .bind(cfDeviceId, claims.iss, claims.sub, deviceId, organization.id)
    .run();

  return handleGetDevice(request, env, deviceId, authOptions);
}
