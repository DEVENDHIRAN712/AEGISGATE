import { beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { env } from 'cloudflare:test';
import seedSql from '../../seeds/local_seed.sql?raw';
import {
  buildCanonicalRequestStringV2,
  REQUEST_SIGNATURE_VERSION,
} from '../../shared/crypto/requestSigning';
import type { EcP256PublicJwk } from '../../shared/types/devices';
import { clearJwksCache } from '../../worker/auth/cfAccess';
import { encodeBytesToBase64Url } from '../../worker/auth/jwt';
import type { Env } from '../../worker/env';
import { handleWorkerFetch } from '../../worker/index';
import {
  AegisApiClient,
  ApiError,
  createApiClient,
} from '../../web/api/client';
import { STAGING_DEMO_HOSTNAME } from '../../web/console/demoGenerator';
import {
  buildDeviceKeyStorageId,
  checkDuplicateLocalEnrollment,
  enrollStagingBrowserDevice,
  executeSignedAccessEvaluation,
  isStagingDeviceWorkflowEligible,
  SOFTWARE_ATTESTATION_NOTICE,
  STAGING_SIGNING_ENVIRONMENT,
  type DeviceKeyStoreAdapter,
  type StoredDeviceKeyLike,
} from '../../web/console/deviceWorkflows';

const migrationModules = (
  import.meta as unknown as {
    glob: (
      pattern: string,
      opts: { query: string; import: string; eager: boolean },
    ) => Record<string, string>;
  }
).glob('../../migrations/*.sql', {
  query: '?raw',
  import: 'default',
  eager: true,
});

const ORDERED_MIGRATIONS = Object.entries(migrationModules)
  .map(([path, sql]) => ({
    name: path.split('/').pop() ?? path,
    sql,
  }))
  .sort((a, b) => a.name.localeCompare(b.name));

const TEST_TEAM_DOMAIN = 'https://aegisgate-test.cloudflareaccess.com';
const TEST_AUD = 'aegisgate-test-aud-tag-001';

function stripSqlComments(sql: string): string {
  return sql
    .split('\n')
    .filter((line) => !line.trimStart().startsWith('--'))
    .join('\n');
}

async function applySqlScript(db: D1Database, rawSql: string): Promise<void> {
  const cleaned = stripSqlComments(rawSql);
  const statements = cleaned
    .split(';')
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
  for (const stmt of statements) {
    await db.prepare(stmt).run();
  }
}

async function applyMigrationSql(
  db: D1Database,
  migrationName: string,
  rawSql: string,
): Promise<void> {
  if (migrationName.startsWith('0017_')) {
    const cleaned = stripSqlComments(rawSql)
      .replace(/\r?\n/g, ' ')
      .trim();
    if (cleaned.length > 0) {
      await db.exec(cleaned);
    }
    return;
  }
  await applySqlScript(db, rawSql);
}

async function generateRsaSigningPair(kid: string) {
  const keyPair = (await crypto.subtle.generateKey(
    {
      name: 'RSASSA-PKCS1-v1_5',
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-256',
    },
    true,
    ['sign', 'verify'],
  )) as CryptoKeyPair;
  const publicJwk = (await crypto.subtle.exportKey(
    'jwk',
    keyPair.publicKey,
  )) as JsonWebKey;
  return {
    kid,
    privateKey: keyPair.privateKey,
    publicJwk: { ...publicJwk, kid, alg: 'RS256', use: 'sig' },
  };
}

async function signRs256Jwt(
  payload: Record<string, unknown>,
  privateKey: CryptoKey,
  kid: string,
): Promise<string> {
  const headerB64 = encodeBytesToBase64Url(
    new TextEncoder().encode(JSON.stringify({ alg: 'RS256', kid, typ: 'JWT' })),
  );
  const payloadB64 = encodeBytesToBase64Url(
    new TextEncoder().encode(JSON.stringify(payload)),
  );
  const signingInput = `${headerB64}.${payloadB64}`;
  const sig = new Uint8Array(
    await crypto.subtle.sign(
      'RSASSA-PKCS1-v1_5',
      privateKey,
      new TextEncoder().encode(signingInput),
    ),
  );
  return `${signingInput}.${encodeBytesToBase64Url(sig)}`;
}

function createInMemoryWebCryptoKeyStore(): DeviceKeyStoreAdapter & {
  records: Map<string, StoredDeviceKeyLike>;
} {
  const records = new Map<string, StoredDeviceKeyLike>();

  return {
    records,
    async generateAndStoreDeviceKeyPair(keyId = 'local-device-key') {
      const pair = (await crypto.subtle.generateKey(
        { name: 'ECDSA', namedCurve: 'P-256' },
        false, // Non-extractable private key matching web/crypto/deviceKeys.ts
        ['sign', 'verify'],
      )) as CryptoKeyPair;
      const exportedPub = (await crypto.subtle.exportKey(
        'jwk',
        pair.publicKey,
      )) as JsonWebKey;
      const publicKeyJwk: EcP256PublicJwk = {
        kty: 'EC',
        crv: 'P-256',
        x: exportedPub.x!,
        y: exportedPub.y!,
        ext: true,
        key_ops: ['verify'],
      };
      const canonical = JSON.stringify({
        crv: publicKeyJwk.crv,
        kty: publicKeyJwk.kty,
        x: publicKeyJwk.x,
        y: publicKeyJwk.y,
      });
      const digest = await crypto.subtle.digest(
        'SHA-256',
        new TextEncoder().encode(canonical),
      );
      const keyFingerprint = Array.from(new Uint8Array(digest))
        .map((b) => b.toString(16).padStart(2, '0'))
        .join('');

      const record: StoredDeviceKeyLike = {
        keyId,
        deviceId: null,
        privateKey: pair.privateKey,
        publicKeyJwk,
        keyFingerprint,
        createdAt: Date.now(),
      };
      records.set(keyId, record);
      return record;
    },
    async getStoredDeviceKey(keyId = 'local-device-key') {
      return records.get(keyId) ?? null;
    },
    async bindStoredDeviceId(keyId, deviceId) {
      const existing = records.get(keyId);
      if (!existing) throw new Error('Stored device key not found');
      records.set(keyId, { ...existing, deviceId });
    },
    async signEnrollmentChallenge(privateKey, params) {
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
      return encodeBytesToBase64Url(new Uint8Array(sig));
    },
  };
}

describe('Staging-Only Browser Device Enrollment & Signed Access Evaluation', () => {
  let signingKey: Awaited<ReturnType<typeof generateRsaSigningPair>>;
  const typedEnv = env as unknown as Env;

  function makeTestEnv(): Env {
    return {
      ...typedEnv,
      ENVIRONMENT: 'production',
      SIMULATED_POSTURE_ENABLED: 'false',
      CF_ACCESS_TEAM_DOMAIN: TEST_TEAM_DOMAIN,
      CF_ACCESS_AUD: TEST_AUD,
      ALLOWED_ORIGIN: `https://${STAGING_DEMO_HOSTNAME}`,
    };
  }

  const mockJwksFetcher: typeof fetch = async (input) => {
    const url =
      typeof input === 'string'
        ? input
        : input instanceof URL
          ? input.toString()
          : input.url;
    if (url === `${TEST_TEAM_DOMAIN}/cdn-cgi/access/certs`) {
      return Response.json({ keys: [signingKey.publicJwk] });
    }
    return new Response('Not Found', { status: 404 });
  };

  async function issueCfJwt(email: string, sub: string): Promise<string> {
    const nowSec = Math.floor(Date.now() / 1000);
    return signRs256Jwt(
      {
        aud: [TEST_AUD],
        email,
        sub,
        iss: TEST_TEAM_DOMAIN,
        iat: nowSec - 60,
        exp: nowSec + 3600,
      },
      signingKey.privateKey,
      signingKey.kid,
    );
  }

  function createWorkerClient(options: {
    token: string;
    orgId: string;
    onRequest?: (url: string, init?: RequestInit) => void;
  }): AegisApiClient {
    const fetcher: typeof fetch = async (input, init) => {
      const headers = new Headers(init?.headers);
      headers.set('Cf-Access-Jwt-Assertion', options.token);
      const reqUrl =
        typeof input === 'string' && input.startsWith('/')
          ? `https://${STAGING_DEMO_HOSTNAME}${input}`
          : String(input);
      options.onRequest?.(reqUrl, init);
      const req = new Request(reqUrl, {
        method: init?.method ?? 'GET',
        headers,
        body: init?.body,
      });
      return handleWorkerFetch(req, makeTestEnv(), {
        fetcher: mockJwksFetcher,
        nowMs: Date.now(),
      });
    };
    return createApiClient({
      orgId: options.orgId,
      fetcher,
    });
  }

  beforeAll(async () => {
    for (const mig of ORDERED_MIGRATIONS) {
      await applyMigrationSql(typedEnv.DB, mig.name, mig.sql);
    }
    await applySqlScript(typedEnv.DB, seedSql);
    signingKey = await generateRsaSigningPair('staging-device-eval-key-1');
  });

  beforeEach(() => {
    clearJwksCache();
  });

  it('enforces exact staging hostname + organization_owner UI eligibility and software attestation disclosure', async () => {
    expect(
      isStagingDeviceWorkflowEligible(
        'aegisgate-staging.deva-cse.workers.dev',
        'organization_owner',
      ),
    ).toBe(true);
    expect(
      isStagingDeviceWorkflowEligible('localhost', 'organization_owner'),
    ).toBe(false);
    expect(
      isStagingDeviceWorkflowEligible('aegisgate.example', 'organization_owner'),
    ).toBe(false);
    expect(
      isStagingDeviceWorkflowEligible(
        'aegisgate-staging.deva-cse.workers.dev',
        'security_admin',
      ),
    ).toBe(false);
    expect(
      isStagingDeviceWorkflowEligible(
        'aegisgate-staging.deva-cse.workers.dev',
        'read_only',
      ),
    ).toBe(false);

    expect(SOFTWARE_ATTESTATION_NOTICE).toBe(
      'Software WebCrypto identity \u2014 not TPM or Secure Enclave hardware attestation.',
    );
    expect(SOFTWARE_ATTESTATION_NOTICE).toContain('\u2014');
    expect(SOFTWARE_ATTESTATION_NOTICE).not.toContain('â€”');

    const keyStore = createInMemoryWebCryptoKeyStore();
    const ownerJwt = await issueCfJwt(
      'frank.hale@northstar.example',
      'cf-sub-frank-005',
    );
    const client = createWorkerClient({
      token: ownerJwt,
      orgId: 'org-northstar',
    });

    await expect(
      enrollStagingBrowserDevice(client, keyStore, {
        hostname: 'localhost',
        role: 'organization_owner',
        orgId: 'org-northstar',
        employeeId: 'emp-101',
        deviceName: 'Disallowed Host Device',
        existingDevices: [],
      }),
    ).rejects.toThrow(/restricted/i);

    await expect(
      enrollStagingBrowserDevice(client, keyStore, {
        hostname: STAGING_DEMO_HOSTNAME,
        role: 'security_admin',
        orgId: 'org-northstar',
        employeeId: 'emp-101',
        deviceName: 'Disallowed Role Device',
        existingDevices: [],
      }),
    ).rejects.toThrow(/restricted/i);
  });

  it('enrolls a non-extractable ECDSA P-256 browser device, persists device ID, prevents duplicates, and verifies signed V2 access evaluation -> DENY + diagnostics refresh', async () => {
    const ownerJwt = await issueCfJwt(
      'frank.hale@northstar.example',
      'cf-sub-frank-005',
    );
    const observedRequests: {
      url: string;
      method: string;
      headers: Record<string, string>;
      body: string | null;
    }[] = [];

    const client = createWorkerClient({
      token: ownerJwt,
      orgId: 'org-northstar',
      onRequest: (url, init) => {
        const hdrs: Record<string, string> = {};
        new Headers(init?.headers).forEach((v, k) => {
          hdrs[k.toLowerCase()] = v;
        });
        observedRequests.push({
          url,
          method: init?.method ?? 'GET',
          headers: hdrs,
          body: typeof init?.body === 'string' ? init.body : null,
        });
      },
    });

    const keyStore = createInMemoryWebCryptoKeyStore();

    // 1. Complete browser enrollment workflow
    const { device, keyId } = await enrollStagingBrowserDevice(
      client,
      keyStore,
      {
        hostname: STAGING_DEMO_HOSTNAME,
        role: 'organization_owner',
        orgId: 'org-northstar',
        employeeId: 'emp-101',
        deviceName: 'Staging Browser Ops Console',
        existingDevices: [],
      },
    );

    expect(keyId).toBe(buildDeviceKeyStorageId('org-northstar', 'emp-101'));
    expect(device.platform).toBe('web_browser');
    expect(device.attestationKind).toBe('software_webcrypto');
    expect(device.trustStatus).toBe('trusted');
    expect(device.cfDeviceId).toBeNull();
    expect(device.cfIdentityIssuer).toBeNull();

    // 2. Private key is persisted with bound deviceId and strictly non-extractable
    const storedRecord = await keyStore.getStoredDeviceKey(keyId);
    expect(storedRecord).not.toBeNull();
    expect(storedRecord!.deviceId).toBe(device.id);
    expect(storedRecord!.privateKey.extractable).toBe(false);
    await expect(
      crypto.subtle.exportKey('jwk', storedRecord!.privateKey),
    ).rejects.toThrow();

    // 3. Enrolled device appears in backend device list
    const listedDevices = (await client.listDevices()).devices;
    expect(listedDevices.some((d) => d.id === device.id)).toBe(true);

    // 4. Duplicate enrollment is blocked cleanly before generating/overwriting keypair
    const dupCheck = await checkDuplicateLocalEnrollment(keyStore, {
      orgId: 'org-northstar',
      employeeId: 'emp-101',
      deviceName: 'Another Browser Label',
      existingDevices: listedDevices,
    });
    expect(dupCheck.duplicate).toBe(true);

    await expect(
      enrollStagingBrowserDevice(client, keyStore, {
        hostname: STAGING_DEMO_HOSTNAME,
        role: 'organization_owner',
        orgId: 'org-northstar',
        employeeId: 'emp-101',
        deviceName: 'Duplicate Attempt',
        existingDevices: listedDevices,
      }),
    ).rejects.toThrow(/already registered|already exist/i);
    // Stored key remains intact and unbound keys didn't overwrite it
    expect((await keyStore.getStoredDeviceKey(keyId))!.deviceId).toBe(
      device.id,
    );

    // Ensure zone policy requiring WARP posture exists on zone-ns-cryo (where emp-101 has grant)
    await client.createPolicy({
      name: 'Cryo Staging WARP Policy',
      zoneId: 'zone-ns-cryo',
      requiredPermission: 'zone:enter',
      requireZoneAccessGrant: true,
      requiredPostureChecks: ['warp_connected'],
      maxRiskScore: 59,
      priority: 80,
    });

    const beforeLockHistory = await client.listLockHistory();
    observedRequests.length = 0;

    // 5. Execute signed V2 Zero Trust evaluation against POST /api/access/evaluate
    const evaluation = await executeSignedAccessEvaluation(client, keyStore, {
      hostname: STAGING_DEMO_HOSTNAME,
      protocol: 'https:',
      role: 'organization_owner',
      orgId: 'org-northstar',
      device,
      employeeId: 'emp-101',
      zoneId: 'zone-ns-cryo',
      action: 'zone:enter',
    });

    // Assert V2 request headers & canonical signature parameters + exact body preservation
    expect(evaluation.signedHeaders['X-Device-Id']).toBe(device.id);
    expect(evaluation.signedHeaders['X-Device-Signature-Version']).toBe('v2');
    expect(evaluation.signedHeaders['X-Device-Timestamp']).toMatch(/^\d+$/);
    expect(evaluation.signedHeaders['X-Device-Nonce']).toMatch(
      /^[A-Za-z0-9_-]{16,128}$/,
    );
    expect(evaluation.signedHeaders['X-Device-Signature']).toBeTruthy();

    const evalReq = observedRequests.find((r) =>
      r.url.endsWith('/api/access/evaluate'),
    )!;
    expect(evalReq).toBeDefined();
    expect(evalReq.method).toBe('POST');
    expect(evalReq.body).toBe(evaluation.rawBodyText);
    expect(evalReq.headers['x-org-id']).toBe('org-northstar');
    expect(evalReq.headers['x-device-signature-version']).toBe('v2');

    // Verify canonical string matches server expectations (host + 'production')
    const canonicalPreview = buildCanonicalRequestStringV2({
      method: 'POST',
      requestPath: '/api/access/evaluate',
      bodyHashHex: '0'.repeat(64),
      deviceId: device.id,
      orgId: 'org-northstar',
      host: STAGING_DEMO_HOSTNAME,
      environment: STAGING_SIGNING_ENVIRONMENT,
      timestampMs: evaluation.signedHeaders['X-Device-Timestamp'],
      nonce: evaluation.signedHeaders['X-Device-Nonce'],
    });
    expect(canonicalPreview).toContain(`${REQUEST_SIGNATURE_VERSION}\nPOST\n/api/access/evaluate`);
    expect(canonicalPreview).toContain(
      `\n${STAGING_DEMO_HOSTNAME}\nproduction\n`,
    );

    // Authentic signed request succeeds PEP/PDP and accurately evaluates to DENY without WARP posture
    expect(evaluation.result.decision).toBe('DENY');
    expect(evaluation.result.decisionId).toMatch(/^dec-/);
    expect(evaluation.result.zoneId).toBe('zone-ns-cryo');
    expect(evaluation.result.requestedAction).toBe('zone:enter');
    expect(evaluation.result.reasonCode).toBe('access_denied');
    expect(evaluation.result.enforcementAction).toBe('NONE_PHASE_6');

    // Decision Diagnostics refresh includes the new decision row with posture failure details
    const diagnostics = await client.listDecisions({ limit: 10 });
    const latestDec = diagnostics.decisions.find(
      (d) => d.decisionId === evaluation.result.decisionId,
    );
    expect(latestDec).toBeDefined();
    expect(latestDec!.decision).toBe('DENY');
    expect(latestDec!.requestedAction).toBe('zone:enter');
    expect(latestDec!.zoneId).toBe('zone-ns-cryo');

    // Must never trigger virtual smart-lock actuation or lock access history
    const afterLockHistory = await client.listLockHistory();
    expect(afterLockHistory.history.length).toBe(
      beforeLockHistory.history.length,
    );
    expect(
      observedRequests.some((r) => r.url.includes('/api/locks/access')),
    ).toBe(false);
  }, 15_000);

  it('fails closed when local device keys are missing and separates signature/auth errors from policy denials', async () => {
    const ownerJwt = await issueCfJwt(
      'frank.hale@northstar.example',
      'cf-sub-frank-005',
    );
    let requestSent = false;
    const client = createWorkerClient({
      token: ownerJwt,
      orgId: 'org-northstar',
      onRequest: (url) => {
        if (url.endsWith('/api/access/evaluate')) {
          requestSent = true;
        }
      },
    });

    const keyStore = createInMemoryWebCryptoKeyStore();
    const { device } = await enrollStagingBrowserDevice(client, keyStore, {
      hostname: STAGING_DEMO_HOSTNAME,
      role: 'organization_owner',
      orgId: 'org-northstar',
      employeeId: 'emp-101',
      deviceName: 'Browser Missing Key Test',
      existingDevices: await client.listDevices().then((r) => r.devices),
    });

    // Fail-closed when IndexedDB does not hold private key for this device
    const emptyKeyStore = createInMemoryWebCryptoKeyStore();
    await expect(
      executeSignedAccessEvaluation(client, emptyKeyStore, {
        hostname: STAGING_DEMO_HOSTNAME,
        role: 'organization_owner',
        orgId: 'org-northstar',
        device,
        employeeId: 'emp-101',
        zoneId: 'zone-ns-cryo',
        action: 'zone:enter',
      }),
    ).rejects.toThrow(/Missing local non-extractable ECDSA P-256 key/i);
    expect(requestSent).toBe(false);

    // Backend auth/signature failure (e.g. invalid signature header) throws ApiError (NOT AccessEnforcementResponse)
    const rawBodyText = JSON.stringify({
      orgId: 'org-northstar',
      employeeId: 'emp-101',
      deviceId: device.id,
      zoneId: 'zone-ns-cryo',
      action: 'zone:enter',
    });
    await expect(
      client.evaluateAccess({
        rawBodyText,
        signedHeaders: {
          'X-Device-Id': device.id,
          'X-Device-Timestamp': String(Date.now()),
          'X-Device-Nonce': 'valid_length_nonce_0001',
          'X-Device-Signature': 'forged-invalid-sig',
          'X-Device-Signature-Version': 'v2',
        },
      }),
    ).rejects.toMatchObject({
      name: 'ApiError',
      status: 401,
      code: 'invalid_device_signature',
    });

    // Also verify missing signature throws ApiError distinct from policy DENY
    await expect(
      client.evaluateAccess({
        rawBodyText,
        signedHeaders: {},
      }),
    ).rejects.toBeInstanceOf(ApiError);
  });

  it('guards access evaluation against mismatched or non-trusted devices before touching keys and preserves/reuses local keys on enrollment', async () => {
    const ownerJwt = await issueCfJwt(
      'frank.hale@northstar.example',
      'cf-sub-frank-005',
    );
    let evalRequestCount = 0;
    const client = createWorkerClient({
      token: ownerJwt,
      orgId: 'org-northstar',
      onRequest: (url) => {
        if (url.endsWith('/api/access/evaluate')) {
          evalRequestCount += 1;
        }
      },
    });

    // Create a clean active employee with no prior devices
    const empRes = await client.createEmployee({
      email: 'device.retry.tester@northstar.example',
      fullName: 'Retry Tester',
      department: 'QA Engineering',
    });
    const employeeId = empRes.employee.id;
    const keyId = buildDeviceKeyStorageId('org-northstar', employeeId);

    // Pre-seed an UNBOUND keypair (simulating an interrupted enrollment retry)
    const baseStore = createInMemoryWebCryptoKeyStore();
    const initialUnboundKey = await baseStore.generateAndStoreDeviceKeyPair(keyId);
    expect(initialUnboundKey.deviceId).toBeNull();

    let generateCalls = 0;
    let keyReadCalls = 0;
    const trackedStore: DeviceKeyStoreAdapter = {
      async generateAndStoreDeviceKeyPair(id) {
        generateCalls += 1;
        return baseStore.generateAndStoreDeviceKeyPair(id);
      },
      async getStoredDeviceKey(id) {
        keyReadCalls += 1;
        return baseStore.getStoredDeviceKey(id);
      },
      bindStoredDeviceId: baseStore.bindStoredDeviceId,
      signEnrollmentChallenge: baseStore.signEnrollmentChallenge,
    };

    // 1. Retryable enrollment reuses existing unbound key without regenerating or overwriting
    const enrolled = await enrollStagingBrowserDevice(client, trackedStore, {
      hostname: STAGING_DEMO_HOSTNAME,
      role: 'organization_owner',
      orgId: 'org-northstar',
      employeeId,
      deviceName: 'Retryable Staging Browser',
      existingDevices: [],
    });
    expect(generateCalls).toBe(0);
    expect(enrolled.device.keyFingerprint).toBe(initialUnboundKey.keyFingerprint);
    const boundRecord = await baseStore.getStoredDeviceKey(keyId);
    expect(boundRecord!.deviceId).toBe(enrolled.device.id);
    expect(boundRecord!.privateKey).toBe(initialUnboundKey.privateKey);

    // 2. Existing duplicate device prevention still blocks re-enrollment with active matching device
    await expect(
      enrollStagingBrowserDevice(client, trackedStore, {
        hostname: STAGING_DEMO_HOSTNAME,
        role: 'organization_owner',
        orgId: 'org-northstar',
        employeeId,
        deviceName: 'Retryable Staging Browser',
        existingDevices: [enrolled.device],
      }),
    ).rejects.toThrow(/already registered|already exist/i);
    expect(generateCalls).toBe(0);

    // 3. Existing bound key is NEVER overwritten even if it cannot be reconciled with existingDevices
    await expect(
      enrollStagingBrowserDevice(client, trackedStore, {
        hostname: STAGING_DEMO_HOSTNAME,
        role: 'organization_owner',
        orgId: 'org-northstar',
        employeeId,
        deviceName: 'Brand New Label',
        existingDevices: [], // bound device missing from filtered/stale list
      }),
    ).rejects.toThrow(/Cannot overwrite existing bound browser key/i);
    expect(generateCalls).toBe(0);
    const preservedRecord = await baseStore.getStoredDeviceKey(keyId);
    expect(preservedRecord!.deviceId).toBe(enrolled.device.id);
    expect(preservedRecord!.privateKey).toBe(initialUnboundKey.privateKey);

    // 4. Employee/device mismatch fails BEFORE keyStore access and sends zero HTTP requests
    keyReadCalls = 0;
    evalRequestCount = 0;
    await expect(
      executeSignedAccessEvaluation(client, trackedStore, {
        hostname: STAGING_DEMO_HOSTNAME,
        role: 'organization_owner',
        orgId: 'org-northstar',
        device: enrolled.device,
        employeeId: 'emp-101', // does not match enrolled.device.employeeId
        zoneId: 'zone-ns-cryo',
        action: 'zone:enter',
      }),
    ).rejects.toThrow(/does not match enrolled device owner/i);
    expect(keyReadCalls).toBe(0);
    expect(evalRequestCount).toBe(0);

    // 5. Non-trusted devices fail BEFORE keyStore access and send zero HTTP requests
    for (const status of ['pending', 'quarantined', 'revoked'] as const) {
      await expect(
        executeSignedAccessEvaluation(client, trackedStore, {
          hostname: STAGING_DEMO_HOSTNAME,
          role: 'organization_owner',
          orgId: 'org-northstar',
          device: { ...enrolled.device, trustStatus: status },
          employeeId,
          zoneId: 'zone-ns-cryo',
          action: 'zone:enter',
        }),
      ).rejects.toThrow(/only 'trusted' devices can sign/i);
    }
    expect(keyReadCalls).toBe(0);
    expect(evalRequestCount).toBe(0);
  });

  it('hardens allowPolicyDeny403 against spoofed ALLOW, missing decisionId, and error-bearing 403 payloads', async () => {
    const mockClientFor403 = (status: number, body: unknown) =>
      createApiClient({
        orgId: 'org-northstar',
        fetcher: async () =>
          new Response(typeof body === 'string' ? body : JSON.stringify(body), {
            status,
            headers: { 'Content-Type': 'application/json' },
          }),
      });

    // 1. Valid PDP DENY response returns AccessEnforcementResponse cleanly
    const validDeny = {
      decisionId: 'dec-valid-001',
      decision: 'DENY',
      decidedAt: 1765000000,
      orgId: 'org-northstar',
      zoneId: 'zone-ns-cryo',
      requestedAction: 'zone:enter',
      reasonCode: 'access_denied',
      enforcementAction: 'NONE_PHASE_6',
    };
    await expect(
      mockClientFor403(403, validDeny).evaluateAccess({
        rawBodyText: '{}',
        signedHeaders: {},
      }),
    ).resolves.toEqual(validDeny);

    // 2. A 403 response containing decision: 'ALLOW' MUST be rejected via ApiError
    await expect(
      mockClientFor403(403, {
        decisionId: 'dec-forged-allow',
        decision: 'ALLOW',
        decidedAt: 1765000000,
        orgId: 'org-northstar',
        zoneId: 'zone-ns-cryo',
        requestedAction: 'zone:enter',
        reasonCode: 'access_allowed',
        enforcementAction: 'NONE_PHASE_6',
      }).evaluateAccess({ rawBodyText: '{}', signedHeaders: {} }),
    ).rejects.toMatchObject({ name: 'ApiError', status: 403, code: 'http_403' });

    // 3. A 403 response missing decisionId (or empty/non-string decisionId) MUST be rejected via ApiError
    await expect(
      mockClientFor403(403, {
        decision: 'DENY',
        decidedAt: 1765000000,
        reasonCode: 'access_denied',
      }).evaluateAccess({ rawBodyText: '{}', signedHeaders: {} }),
    ).rejects.toMatchObject({ name: 'ApiError', status: 403, code: 'http_403' });

    await expect(
      mockClientFor403(403, {
        decisionId: '   ',
        decision: 'DENY',
      }).evaluateAccess({ rawBodyText: '{}', signedHeaders: {} }),
    ).rejects.toMatchObject({ name: 'ApiError', status: 403, code: 'http_403' });

    // 4. A 403 response containing both decision and error MUST be rejected via ApiError
    await expect(
      mockClientFor403(403, {
        decisionId: 'dec-auth-denial-001',
        decision: 'DENY',
        error: 'Access denied',
        code: 'access_denied',
      }).evaluateAccess({ rawBodyText: '{}', signedHeaders: {} }),
    ).rejects.toMatchObject({
      name: 'ApiError',
      status: 403,
      code: 'access_denied',
      decisionId: 'dec-auth-denial-001',
    });

    // 5. Non-object JSON (e.g. array) or invalid JSON on 403 MUST be rejected via ApiError
    await expect(
      mockClientFor403(403, ['DENY']).evaluateAccess({
        rawBodyText: '{}',
        signedHeaders: {},
      }),
    ).rejects.toBeInstanceOf(ApiError);

    await expect(
      mockClientFor403(403, 'not-json').evaluateAccess({
        rawBodyText: '{}',
        signedHeaders: {},
      }),
    ).rejects.toBeInstanceOf(ApiError);
  });
});
