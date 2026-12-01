import type { EcP256PublicJwk } from '../../shared/types/devices';

const DB_NAME = 'aegisgate-device-keystore';
const STORE_NAME = 'device_keys';
const DB_VERSION = 1;

export interface StoredDeviceKeyRecord {
  keyId: string;
  deviceId: string | null;
  privateKey: CryptoKey;
  publicKeyJwk: EcP256PublicJwk;
  keyFingerprint: string;
  createdAt: number;
}

function encodeBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary)
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
}

function toHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

async function computeFingerprint(jwk: EcP256PublicJwk): Promise<string> {
  const canonical = JSON.stringify({
    crv: jwk.crv,
    kty: jwk.kty,
    x: jwk.x,
    y: jwk.y,
  });
  const digest = await crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(canonical),
  );
  return toHex(new Uint8Array(digest));
}

function openKeyStore(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(STORE_NAME)) {
        db.createObjectStore(STORE_NAME, { keyPath: 'keyId' });
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

/**
 * Generates a non-extractable ECDSA P-256 keypair in the browser via Web Crypto
 * and persists the private CryptoKey handle solely inside IndexedDB.
 *
 * NOTE: This provides software cryptographic device identity in the browser;
 * it is NOT hardware-backed TPM or Secure Enclave attestation.
 */
export async function generateAndStoreDeviceKeyPair(
  keyId = 'local-device-key',
): Promise<StoredDeviceKeyRecord> {
  const keyPair = await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    false, // Private key is strictly non-extractable
    ['sign', 'verify'],
  );

  const exportedPub = (await crypto.subtle.exportKey(
    'jwk',
    keyPair.publicKey,
  )) as JsonWebKey;

  const publicKeyJwk: EcP256PublicJwk = {
    kty: 'EC',
    crv: 'P-256',
    x: exportedPub.x!,
    y: exportedPub.y!,
    ext: true,
    key_ops: ['verify'],
  };
  const keyFingerprint = await computeFingerprint(publicKeyJwk);

  const record: StoredDeviceKeyRecord = {
    keyId,
    deviceId: null,
    privateKey: keyPair.privateKey,
    publicKeyJwk,
    keyFingerprint,
    createdAt: Date.now(),
  };

  const db = await openKeyStore();
  await new Promise<void>((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, 'readwrite');
    tx.objectStore(STORE_NAME).put(record);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
  db.close();

  return record;
}

export async function getStoredDeviceKey(
  keyId = 'local-device-key',
): Promise<StoredDeviceKeyRecord | null> {
  const db = await openKeyStore();
  const record = await new Promise<StoredDeviceKeyRecord | null>(
    (resolve, reject) => {
      const tx = db.transaction(STORE_NAME, 'readonly');
      const req = tx.objectStore(STORE_NAME).get(keyId);
      req.onsuccess = () =>
        resolve((req.result as StoredDeviceKeyRecord | undefined) ?? null);
      req.onerror = () => reject(req.error);
    },
  );
  db.close();
  return record;
}

export async function bindStoredDeviceId(
  keyId: string,
  deviceId: string,
): Promise<void> {
  const existing = await getStoredDeviceKey(keyId);
  if (!existing) {
    throw new Error('Stored device key not found in IndexedDB');
  }
  const db = await openKeyStore();
  await new Promise<void>((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, 'readwrite');
    tx.objectStore(STORE_NAME).put({ ...existing, deviceId });
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
  db.close();
}

export async function signEnrollmentChallenge(
  privateKey: CryptoKey,
  params: {
    challengeId: string;
    orgId: string;
    employeeId: string;
    challengeNonce: string;
    keyFingerprint: string;
  },
): Promise<string> {
  const payload = [
    'AEGISGATE-ENROLL-V1',
    params.challengeId,
    params.orgId,
    params.employeeId,
    params.challengeNonce,
    params.keyFingerprint,
  ].join('\n');

  const sig = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    privateKey,
    new TextEncoder().encode(payload),
  );
  return encodeBase64Url(new Uint8Array(sig));
}

export async function signCanonicalDeviceRequest(
  privateKey: CryptoKey,
  params: {
    method: string;
    requestPath: string;
    bodyBytes: Uint8Array;
    deviceId: string;
    timestampMs?: number;
    nonce?: string;
  },
): Promise<Record<string, string>> {
  const timestampMs = String(params.timestampMs ?? Date.now());
  const nonceBytes = crypto.getRandomValues(new Uint8Array(18));
  const nonce = params.nonce ?? encodeBase64Url(nonceBytes);
  const bodyDigest = await crypto.subtle.digest(
    'SHA-256',
    new Uint8Array(params.bodyBytes),
  );
  const bodyHashHex = toHex(new Uint8Array(bodyDigest));

  const canonical = [
    'AEGISGATE-REQ-V1',
    params.method.toUpperCase(),
    params.requestPath,
    bodyHashHex,
    params.deviceId,
    timestampMs,
    nonce,
  ].join('\n');

  const sig = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    privateKey,
    new TextEncoder().encode(canonical),
  );

  return {
    'X-Device-Id': params.deviceId,
    'X-Device-Timestamp': timestampMs,
    'X-Device-Nonce': nonce,
    'X-Device-Signature': encodeBase64Url(new Uint8Array(sig)),
  };
}
