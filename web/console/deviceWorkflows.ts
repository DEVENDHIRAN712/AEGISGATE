import {
  signCanonicalDeviceRequest,
} from '../../shared/crypto/requestSigning';
import type { MembershipRole } from '../../shared/types/auth';
import type {
  DeviceRecord,
  EcP256PublicJwk,
} from '../../shared/types/devices';
import type { AccessEnforcementResponse } from '../../shared/types/policy';
import type { PostureEvaluationResponse } from '../../shared/types/posture';
import type {
  AegisApiClient,
  BindEmployeeIdentityResult,
} from '../api/client';
import {
  isStagingDemoEligible,
  STAGING_DEMO_HOSTNAME,
} from './demoGenerator';

export const SOFTWARE_ATTESTATION_NOTICE =
  'Software WebCrypto identity \u2014 not TPM or Secure Enclave hardware attestation.';

export const STAGING_SIGNING_ENVIRONMENT = 'production';

export type SupportedAccessAction = 'zone:enter' | 'zone:unlock';

export interface StoredDeviceKeyLike {
  keyId: string;
  deviceId: string | null;
  privateKey: CryptoKey;
  publicKeyJwk: EcP256PublicJwk;
  keyFingerprint: string;
  createdAt: number;
}

export interface DeviceKeyStoreAdapter {
  generateAndStoreDeviceKeyPair(keyId?: string): Promise<StoredDeviceKeyLike>;
  getStoredDeviceKey(keyId?: string): Promise<StoredDeviceKeyLike | null>;
  bindStoredDeviceId(keyId: string, deviceId: string): Promise<void>;
  signEnrollmentChallenge(
    privateKey: CryptoKey,
    params: {
      challengeId: string;
      orgId: string;
      employeeId: string;
      challengeNonce: string;
      keyFingerprint: string;
    },
  ): Promise<string>;
}

export function buildDeviceKeyStorageId(
  orgId: string,
  employeeId: string,
): string {
  return `aegisgate:${orgId}:${employeeId}`;
}

export function isStagingDeviceWorkflowEligible(
  hostname: string | null | undefined,
  role: MembershipRole,
): boolean {
  return isStagingDemoEligible(hostname, role);
}

/**
 * Checks whether enrolling another web_browser device for (orgId, employeeId)
 * would duplicate an active registration or overwrite a live local private key.
 */
export async function checkDuplicateLocalEnrollment(
  keyStore: Pick<DeviceKeyStoreAdapter, 'getStoredDeviceKey'>,
  params: {
    orgId: string;
    employeeId: string;
    deviceName: string;
    existingDevices: readonly DeviceRecord[];
  },
): Promise<{ duplicate: false } | { duplicate: true; reason: string }> {
  const cleanName = params.deviceName.trim();
  const sameNameDevice = params.existingDevices.find(
    (d) =>
      d.employeeId === params.employeeId &&
      d.trustStatus !== 'revoked' &&
      d.deviceName.trim().toLowerCase() === cleanName.toLowerCase(),
  );
  if (sameNameDevice) {
    return {
      duplicate: true,
      reason: `Active device '${sameNameDevice.deviceName}' (${sameNameDevice.id}) is already registered for this employee.`,
    };
  }

  const candidateKeyIds = [
    buildDeviceKeyStorageId(params.orgId, params.employeeId),
    'local-device-key',
  ];
  for (const keyId of candidateKeyIds) {
    const stored = await keyStore.getStoredDeviceKey(keyId);
    if (!stored) continue;

    const matchedRegistered = params.existingDevices.find(
      (d) =>
        d.trustStatus !== 'revoked' &&
        ((stored.deviceId !== null && d.id === stored.deviceId) ||
          d.keyFingerprint === stored.keyFingerprint),
    );
    if (matchedRegistered) {
      return {
        duplicate: true,
        reason: `Matching local WebCrypto key and active device '${matchedRegistered.deviceName}' (${matchedRegistered.id}) already exist for this employee.`,
      };
    }
  }

  return { duplicate: false };
}

/**
 * Resolves the local non-extractable ECDSA key handle matching a specific enrolled device.
 * Fails closed (returns null) if IndexedDB does not hold the exact keyFingerprint for deviceId.
 */
export async function resolveStoredKeyForDevice(
  keyStore: Pick<DeviceKeyStoreAdapter, 'getStoredDeviceKey'>,
  orgId: string,
  device: Pick<DeviceRecord, 'id' | 'employeeId' | 'keyFingerprint' | 'trustStatus'>,
): Promise<StoredDeviceKeyLike | null> {
  const candidateKeyIds = [
    buildDeviceKeyStorageId(orgId, device.employeeId),
    'local-device-key',
  ];
  for (const keyId of candidateKeyIds) {
    const stored = await keyStore.getStoredDeviceKey(keyId);
    if (!stored) continue;
    if (
      stored.keyFingerprint === device.keyFingerprint &&
      (stored.deviceId === null || stored.deviceId === device.id)
    ) {
      return stored;
    }
  }
  return null;
}

export async function enrollStagingBrowserDevice(
  client: AegisApiClient,
  keyStore: DeviceKeyStoreAdapter,
  options: {
    hostname: string | null | undefined;
    role: MembershipRole;
    orgId: string;
    employeeId: string;
    deviceName: string;
    existingDevices: readonly DeviceRecord[];
  },
): Promise<{ device: DeviceRecord; keyId: string }> {
  if (!isStagingDeviceWorkflowEligible(options.hostname, options.role)) {
    throw new Error(
      `Browser device enrollment is restricted to ${STAGING_DEMO_HOSTNAME} and organization_owner role.`,
    );
  }

  const trimmedName = options.deviceName.trim();
  if (!options.employeeId.trim()) {
    throw new Error('Select an active employee before enrolling a device.');
  }
  if (!trimmedName || trimmedName.length > 100) {
    throw new Error('Device name must be between 1 and 100 characters.');
  }

  const dupCheck = await checkDuplicateLocalEnrollment(keyStore, {
    orgId: options.orgId,
    employeeId: options.employeeId,
    deviceName: trimmedName,
    existingDevices: options.existingDevices,
  });
  if (dupCheck.duplicate) {
    throw new Error(dupCheck.reason);
  }

  const keyId = buildDeviceKeyStorageId(options.orgId, options.employeeId);
  const existingKey = await keyStore.getStoredDeviceKey(keyId);

  let storedKey: StoredDeviceKeyLike;
  if (existingKey) {
    if (existingKey.deviceId !== null) {
      const reconciledDevice = options.existingDevices.find(
        (d) =>
          d.id === existingKey.deviceId &&
          d.employeeId === options.employeeId &&
          d.keyFingerprint === existingKey.keyFingerprint,
      );
      if (reconciledDevice && reconciledDevice.trustStatus !== 'revoked') {
        throw new Error(
          `Matching local WebCrypto key and active device '${reconciledDevice.deviceName}' (${reconciledDevice.id}) already exist for this employee.`,
        );
      }
      throw new Error(
        `Cannot overwrite existing bound browser key '${keyId}' (bound to device '${existingKey.deviceId}'): device record could not be reconciled as an active device for this employee in the current registry. Refresh the full device list or clear stale site IndexedDB device keys if intentionally re-enrolling.`,
      );
    }

    const revokedMatch = options.existingDevices.find(
      (d) => d.keyFingerprint === existingKey.keyFingerprint,
    );
    if (revokedMatch) {
      throw new Error(
        `Cannot reuse unbound local key: fingerprint already belongs to device '${revokedMatch.deviceName}' (${revokedMatch.id}, status '${revokedMatch.trustStatus}'). Clear stale site IndexedDB device keys before enrolling a replacement.`,
      );
    }

    // Reuse existing unbound key for a retryable enrollment without regenerating
    storedKey = existingKey;
  } else {
    // 1-2. Generate non-extractable ECDSA P-256 keypair and store private key in IndexedDB
    storedKey = await keyStore.generateAndStoreDeviceKeyPair(keyId);
  }

  // 3. Initiate enrollment challenge on backend (web_browser platform)
  const challenge = await client.initiateDeviceEnrollment({
    employeeId: options.employeeId,
    deviceName: trimmedName,
    platform: 'web_browser',
  });

  // 4. Sign enrollment challenge with non-extractable private key
  const signature = await keyStore.signEnrollmentChallenge(
    storedKey.privateKey,
    {
      challengeId: challenge.challengeId,
      orgId: challenge.orgId,
      employeeId: challenge.employeeId,
      challengeNonce: challenge.challengeNonce,
      keyFingerprint: storedKey.keyFingerprint,
    },
  );

  // 5. Complete enrollment (software WebCrypto identity only; no forged cfDeviceId / external identity)
  const completed = await client.completeDeviceEnrollment({
    challengeId: challenge.challengeId,
    publicKeyJwk: storedKey.publicKeyJwk,
    signature,
  });

  // 6. Bind returned device ID to the IndexedDB key handle
  await keyStore.bindStoredDeviceId(keyId, completed.device.id);

  return { device: completed.device, keyId };
}

export async function executeSignedAccessEvaluation(
  client: AegisApiClient,
  keyStore: Pick<DeviceKeyStoreAdapter, 'getStoredDeviceKey'>,
  options: {
    hostname: string | null | undefined;
    protocol?: string;
    role: MembershipRole;
    orgId: string;
    device: DeviceRecord;
    employeeId: string;
    zoneId: string;
    action: SupportedAccessAction;
    timestampMs?: number;
    nonce?: string;
  },
): Promise<{
  result: AccessEnforcementResponse;
  signedHeaders: Record<string, string>;
  rawBodyText: string;
}> {
  if (!isStagingDeviceWorkflowEligible(options.hostname, options.role)) {
    throw new Error(
      `Signed access evaluation is restricted to ${STAGING_DEMO_HOSTNAME} and organization_owner role.`,
    );
  }
  if (!options.device?.id) {
    throw new Error('Select an enrolled device.');
  }
  if (!options.employeeId.trim()) {
    throw new Error('Select the associated employee.');
  }
  if (options.employeeId !== options.device.employeeId) {
    throw new Error(
      `Selected employee '${options.employeeId}' does not match enrolled device owner '${options.device.employeeId}'.`,
    );
  }
  if (options.device.trustStatus !== 'trusted') {
    throw new Error(
      `Selected device '${options.device.deviceName}' (${options.device.id}) has trustStatus '${options.device.trustStatus}'; only 'trusted' devices can sign access evaluations.`,
    );
  }
  if (!options.zoneId.trim()) {
    throw new Error('Select a target security zone.');
  }

  // Fail closed when matching non-extractable private key is missing in IndexedDB
  const storedKey = await resolveStoredKeyForDevice(
    keyStore,
    options.orgId,
    options.device,
  );
  if (!storedKey) {
    throw new Error(
      `Missing local non-extractable ECDSA P-256 key in IndexedDB for device '${options.device.deviceName}' (${options.device.id}). Enroll this device from this browser before signing requests.`,
    );
  }

  // Construct exact JSON request body bytes once and preserve them across signing and fetch
  const payload = {
    orgId: options.orgId,
    employeeId: options.employeeId,
    deviceId: options.device.id,
    zoneId: options.zoneId,
    action: options.action,
  };
  const rawBodyText = JSON.stringify(payload);
  const bodyBytes = new TextEncoder().encode(rawBodyText);

  const signingHost = options.hostname!.trim();
  const signedHeaders = await signCanonicalDeviceRequest(storedKey.privateKey, {
    method: 'POST',
    requestPath: '/api/access/evaluate',
    bodyBytes,
    deviceId: options.device.id,
    orgId: options.orgId,
    host: signingHost,
    protocol: options.protocol ?? 'https:',
    environment: STAGING_SIGNING_ENVIRONMENT,
    timestampMs: options.timestampMs,
    nonce: options.nonce,
  });

  const result = await client.evaluateAccess({
    rawBodyText,
    signedHeaders,
  });

  return {
    result,
    signedHeaders,
    rawBodyText,
  };
}

export const CF_WARP_DEVICE_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{2,127}$/;

export function validateCfWarpDeviceId(rawId: string): string {
  const trimmed = rawId.trim();
  if (!trimmed) {
    throw new Error('Enter the real Cloudflare WARP Device ID to bind.');
  }
  if (!CF_WARP_DEVICE_ID_PATTERN.test(trimmed)) {
    throw new Error(
      'Invalid Cloudflare WARP Device ID format (expected 3–128 alphanumeric/UUID characters without whitespace).',
    );
  }
  return trimmed;
}

export async function bindEmployeeCurrentCloudflareIdentity(
  client: AegisApiClient,
  options: {
    hostname: string | null | undefined;
    role: MembershipRole;
    employeeId: string;
    confirmEmailMismatch?: boolean;
  },
): Promise<BindEmployeeIdentityResult> {
  if (!isStagingDeviceWorkflowEligible(options.hostname, options.role)) {
    throw new Error(
      `Cloudflare Access identity binding is restricted to ${STAGING_DEMO_HOSTNAME} and organization_owner role.`,
    );
  }
  if (!options.employeeId.trim()) {
    throw new Error('Select an active employee to bind.');
  }
  return client.bindEmployeeIdentity(options.employeeId, {
    confirmEmailMismatch: Boolean(options.confirmEmailMismatch),
  });
}

export async function bindDeviceCloudflareWarpId(
  client: AegisApiClient,
  options: {
    hostname: string | null | undefined;
    role: MembershipRole;
    device: DeviceRecord;
    cfDeviceId: string;
  },
): Promise<{ device: DeviceRecord }> {
  if (!isStagingDeviceWorkflowEligible(options.hostname, options.role)) {
    throw new Error(
      `Cloudflare WARP device binding is restricted to ${STAGING_DEMO_HOSTNAME} and organization_owner role.`,
    );
  }
  if (!options.device?.id) {
    throw new Error('Select an enrolled AEGISGATE device to bind.');
  }
  if (options.device.trustStatus === 'revoked') {
    throw new Error(
      `Device '${options.device.deviceName}' (${options.device.id}) is revoked and cannot be bound to a Cloudflare WARP Device ID.`,
    );
  }
  const validatedCfDeviceId = validateCfWarpDeviceId(options.cfDeviceId);
  return client.bindCloudflareDevice(options.device.id, {
    cfDeviceId: validatedCfDeviceId,
  });
}

export async function evaluateLiveCloudflarePosture(
  client: AegisApiClient,
  options: {
    hostname: string | null | undefined;
    role: MembershipRole;
    device: DeviceRecord;
  },
): Promise<{ evaluation: PostureEvaluationResponse }> {
  if (!isStagingDeviceWorkflowEligible(options.hostname, options.role)) {
    throw new Error(
      `Live Cloudflare posture evaluation is restricted to ${STAGING_DEMO_HOSTNAME} and organization_owner role.`,
    );
  }
  if (!options.device?.id) {
    throw new Error('Select an enrolled device to evaluate posture.');
  }
  if (
    options.device.trustStatus === 'revoked' ||
    options.device.trustStatus !== 'trusted'
  ) {
    throw new Error(
      `Device '${options.device.deviceName}' (${options.device.id}) has trustStatus '${options.device.trustStatus}'; only trusted, non-revoked devices can run live Cloudflare posture evaluation.`,
    );
  }
  return client.evaluateDevicePosture(options.device.id);
}
