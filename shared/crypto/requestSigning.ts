export const REQUEST_SIGNATURE_VERSION = 'AEGISGATE-REQ-V2' as const;

export interface CanonicalRequestV2Params {
  method: string;
  requestPath: string;
  bodyHashHex: string;
  deviceId: string;
  orgId: string;
  host: string;
  environment: string;
  timestampMs: string;
  nonce: string;
  protocol?: string;
}

/**
 * Safely normalizes an HTTP Host / URL host value for signature binding:
 * - Rejects whitespace, control chars, userinfo (`@`), paths, queries, and fragments.
 * - Lowercases hostname and strips trailing DNS dot.
 * - Strips standard default ports (`:443` for https/unspecified, `:80` for http)
 *   while preserving explicit non-default ports (e.g., `localhost:5173`).
 */
export function normalizeRequestHost(
  rawHost: string,
  protocol = 'https:',
): string {
  const trimmed = rawHost.trim();
  if (
    !trimmed ||
    /[\s\r\n/@?#\\]/.test(trimmed)
  ) {
    throw new Error('Invalid request host');
  }

  const effectiveProto = protocol === 'http:' ? 'http:' : 'https:';
  let parsed: URL;
  try {
    parsed = new URL(`${effectiveProto}//${trimmed}`);
  } catch {
    throw new Error('Invalid request host');
  }

  if (
    parsed.username !== '' ||
    parsed.password !== '' ||
    parsed.pathname !== '/' ||
    parsed.search !== '' ||
    parsed.hash !== '' ||
    !parsed.hostname
  ) {
    throw new Error('Invalid request host');
  }

  const hostname = parsed.hostname.toLowerCase().replace(/\.+$/, '');
  if (!hostname) {
    throw new Error('Invalid request host');
  }

  const port = parsed.port;
  if (
    !port ||
    (effectiveProto === 'https:' && port === '443') ||
    (effectiveProto === 'http:' && port === '80')
  ) {
    return hostname;
  }
  return `${hostname}:${port}`;
}

export function normalizeSigningEnvironment(rawEnvironment: string): string {
  const normalized = rawEnvironment.trim().toLowerCase();
  if (!normalized || /[\s\r\n]/.test(normalized)) {
    throw new Error('Invalid signing environment');
  }
  return normalized;
}

export function buildCanonicalRequestStringV2(
  params: CanonicalRequestV2Params,
): string {
  const normalizedHost = normalizeRequestHost(params.host, params.protocol);
  const normalizedEnv = normalizeSigningEnvironment(params.environment);
  const cleanOrgId = params.orgId.trim();
  if (!cleanOrgId) {
    throw new Error('orgId is required for canonical request signing');
  }

  return [
    REQUEST_SIGNATURE_VERSION,
    params.method.toUpperCase(),
    params.requestPath,
    params.bodyHashHex,
    params.deviceId,
    cleanOrgId,
    normalizedHost,
    normalizedEnv,
    params.timestampMs,
    params.nonce,
  ].join('\n');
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

export async function signCanonicalDeviceRequest(
  privateKey: CryptoKey,
  params: {
    method: string;
    requestPath: string;
    bodyBytes: Uint8Array;
    deviceId: string;
    orgId: string;
    host: string;
    environment: string;
    protocol?: string;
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

  const canonical = buildCanonicalRequestStringV2({
    method: params.method,
    requestPath: params.requestPath,
    bodyHashHex,
    deviceId: params.deviceId,
    orgId: params.orgId,
    host: params.host,
    environment: params.environment,
    protocol: params.protocol,
    timestampMs,
    nonce,
  });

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
    'X-Device-Signature-Version': 'v2',
  };
}
