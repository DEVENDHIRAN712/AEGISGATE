import { beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { env } from 'cloudflare:test';
import migration0001 from '../../migrations/0001_identity_auth.sql?raw';
import migration0002 from '../../migrations/0002_external_identity_mappings.sql?raw';
import migration0003 from '../../migrations/0003_rbac_zones.sql?raw';
import migration0004 from '../../migrations/0004_devices_enrollment.sql?raw';
import migration0005 from '../../migrations/0005_device_posture.sql?raw';
import migration0006 from '../../migrations/0006_zero_trust_policies.sql?raw';
import migration0007 from '../../migrations/0007_decision_actor_audit.sql?raw';
import migration0008 from '../../migrations/0008_adaptive_risk.sql?raw';
import migration0009 from '../../migrations/0009_security_batch_a.sql?raw';
import seedSql from '../../seeds/local_seed.sql?raw';
import type { AuthErrorResponse } from '../../shared/types/auth';
import type {
  DeviceRecord,
  DeviceStatusResponse,
  DeviceVerifyResponse,
  EcP256PublicJwk,
  EnrollmentChallengeResponse,
} from '../../shared/types/devices';
import { clearJwksCache } from '../../worker/auth/cfAccess';
import { encodeBytesToBase64Url } from '../../worker/auth/jwt';
import {
  buildCanonicalRequestString,
  buildEnrollmentChallengePayload,
  computePublicKeyFingerprint,
  sha256Hex,
} from '../../worker/devices/crypto';
import type { Env } from '../../worker/env';
import { handleWorkerFetch } from '../../worker/index';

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

async function generateClientEcP256KeyPair() {
  // Mirror browser non-extractable private key configuration
  const keyPair = (await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign', 'verify'],
  )) as CryptoKeyPair;
  const pubJwk = (await crypto.subtle.exportKey(
    'jwk',
    keyPair.publicKey,
  )) as EcP256PublicJwk;
  const fingerprint = await computePublicKeyFingerprint(pubJwk);
  return {
    privateKey: keyPair.privateKey,
    publicKeyJwk: pubJwk,
    fingerprint,
  };
}

async function signEcPayload(
  privateKey: CryptoKey,
  payload: string,
): Promise<string> {
  const sig = new Uint8Array(
    await crypto.subtle.sign(
      { name: 'ECDSA', hash: 'SHA-256' },
      privateKey,
      new TextEncoder().encode(payload),
    ),
  );
  return encodeBytesToBase64Url(sig);
}

describe('Phase 4: Device Enrollment & Cryptographic Identity', () => {
  let signingKey: Awaited<ReturnType<typeof generateRsaSigningPair>>;
  const typedEnv = env as unknown as Env;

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

  function makeTestEnv(): Env {
    return {
      ...typedEnv,
      ENVIRONMENT: 'production',
      CF_ACCESS_TEAM_DOMAIN: TEST_TEAM_DOMAIN,
      CF_ACCESS_AUD: TEST_AUD,
    };
  }

  async function adminToken(
    email: string,
    sub: string,
    nowMs = Date.now(),
  ): Promise<string> {
    const now = Math.floor(nowMs / 1000);
    return signRs256Jwt(
      {
        iss: TEST_TEAM_DOMAIN,
        aud: TEST_AUD,
        email,
        sub,
        nbf: now - 5,
        exp: now + 600,
      },
      signingKey.privateKey,
      signingKey.kid,
    );
  }

  async function callApi(
    method: string,
    path: string,
    token: string,
    options: {
      orgId?: string;
      body?: unknown;
      rawBody?: string;
      extraHeaders?: Record<string, string>;
      nowMs?: number;
    } = {},
  ): Promise<Response> {
    const headers: Record<string, string> = {
      'Cf-Access-Jwt-Assertion': token,
      ...(options.extraHeaders ?? {}),
    };
    if (options.orgId) headers['X-Org-Id'] = options.orgId;
    const bodyStr =
      options.rawBody !== undefined
        ? options.rawBody
        : options.body !== undefined
          ? JSON.stringify(options.body)
          : undefined;
    if (bodyStr !== undefined) headers['Content-Type'] = 'application/json';

    return handleWorkerFetch(
      new Request(`https://aegisgate.example${path}`, {
        method,
        headers,
        body: bodyStr,
      }),
      makeTestEnv(),
      { fetcher: mockJwksFetcher, nowMs: options.nowMs },
    );
  }

  async function enrollDeviceForAlice(
    deviceName: string,
    nowMs = Date.now(),
  ) {
    const alice = await adminToken(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      nowMs,
    );
    const clientKeys = await generateClientEcP256KeyPair();
    expect(clientKeys.privateKey.extractable).toBe(false);

    const initRes = await callApi(
      'POST',
      '/api/devices/enroll/initiate',
      alice,
      {
        orgId: 'org-northstar',
        nowMs,
        body: {
          employeeId: 'emp-101',
          deviceName,
          platform: 'web_browser',
        },
      },
    );
    expect(initRes.status).toBe(201);
    const challenge = (await initRes.json()) as EnrollmentChallengeResponse;

    const challengePayload = buildEnrollmentChallengePayload({
      challengeId: challenge.challengeId,
      orgId: challenge.orgId,
      employeeId: challenge.employeeId,
      challengeNonce: challenge.challengeNonce,
      keyFingerprint: clientKeys.fingerprint,
    });
    const signature = await signEcPayload(
      clientKeys.privateKey,
      challengePayload,
    );

    const completeRes = await callApi(
      'POST',
      '/api/devices/enroll/complete',
      alice,
      {
        orgId: 'org-northstar',
        nowMs,
        body: {
          challengeId: challenge.challengeId,
          publicKeyJwk: clientKeys.publicKeyJwk,
          signature,
        },
      },
    );
    expect(completeRes.status).toBe(201);
    const { device } = (await completeRes.json()) as { device: DeviceRecord };
    return { alice, clientKeys, challenge, device, signature };
  }

  beforeAll(async () => {
    await applySqlScript(typedEnv.DB, migration0001);
    await applySqlScript(typedEnv.DB, migration0002);
    await applySqlScript(typedEnv.DB, migration0003);
    await applySqlScript(typedEnv.DB, migration0004);
    await applySqlScript(typedEnv.DB, migration0005);
    await applySqlScript(typedEnv.DB, migration0006);
    await applySqlScript(typedEnv.DB, migration0007);
    await applySqlScript(typedEnv.DB, migration0008);
    await applySqlScript(typedEnv.DB, migration0009);
    await applySqlScript(typedEnv.DB, seedSql);
    signingKey = await generateRsaSigningPair('dev-test-key-1');
  });

  beforeEach(() => {
    clearJwksCache();
  });

  it('completes ECDSA P-256 enrollment, keeps private key non-extractable, and supports list/detail/status', async () => {
    const { alice, clientKeys, device } = await enrollDeviceForAlice(
      'MacBook Browser Twin',
    );

    expect(device.orgId).toBe('org-northstar');
    expect(device.employeeId).toBe('emp-101');
    expect(device.trustStatus).toBe('trusted');
    expect(device.attestationKind).toBe('software_webcrypto');
    expect(device.keyFingerprint).toBe(clientKeys.fingerprint);

    const listRes = await callApi('GET', '/api/devices', alice, {
      orgId: 'org-northstar',
    });
    expect(listRes.status).toBe(200);
    const listBody = (await listRes.json()) as { devices: DeviceRecord[] };
    expect(listBody.devices.some((d) => d.id === device.id)).toBe(true);

    const getRes = await callApi('GET', `/api/devices/${device.id}`, alice, {
      orgId: 'org-northstar',
    });
    expect(getRes.status).toBe(200);

    const statusRes = await callApi(
      'GET',
      `/api/devices/${device.id}/status`,
      alice,
      { orgId: 'org-northstar' },
    );
    expect(statusRes.status).toBe(200);
    const statusBody = (await statusRes.json()) as DeviceStatusResponse;
    expect(statusBody.trustStatus).toBe('trusted');
    expect(statusBody.attestationKind).toBe('software_webcrypto');
    expect(statusBody.employeeStatus).toBe('active');
  });

  it('rejects private key transmission, invalid, expired, and reused enrollment challenges', async () => {
    const nowMs = Date.now();
    const alice = await adminToken(
      'alice.vance@northstar.example',
      'cf-sub-alice-001',
      nowMs,
    );
    const keys = await generateClientEcP256KeyPair();

    // 1. Invalid challenge ID
    const invalidRes = await callApi(
      'POST',
      '/api/devices/enroll/complete',
      alice,
      {
        orgId: 'org-northstar',
        nowMs,
        body: {
          challengeId: 'chl-nonexistent',
          publicKeyJwk: keys.publicKeyJwk,
          signature: 'fake',
        },
      },
    );
    expect(invalidRes.status).toBe(404);

    // 2. Rejects JWK containing private key "d"
    const initRes = await callApi(
      'POST',
      '/api/devices/enroll/initiate',
      alice,
      {
        orgId: 'org-northstar',
        nowMs,
        body: {
          employeeId: 'emp-101',
          deviceName: 'Test Private Reject',
        },
      },
    );
    const challenge = (await initRes.json()) as EnrollmentChallengeResponse;

    const privKeyAttempt = await callApi(
      'POST',
      '/api/devices/enroll/complete',
      alice,
      {
        orgId: 'org-northstar',
        nowMs,
        body: {
          challengeId: challenge.challengeId,
          publicKeyJwk: { ...keys.publicKeyJwk, d: 'leaked-private-scalar' },
          signature: 'sig',
        },
      },
    );
    expect(privKeyAttempt.status).toBe(400);
    expect(((await privKeyAttempt.json()) as AuthErrorResponse).code).toBe(
      'private_key_forbidden',
    );

    // 3. Expired challenge (> 300s later)
    const expiredSig = await signEcPayload(
      keys.privateKey,
      buildEnrollmentChallengePayload({
        challengeId: challenge.challengeId,
        orgId: challenge.orgId,
        employeeId: challenge.employeeId,
        challengeNonce: challenge.challengeNonce,
        keyFingerprint: keys.fingerprint,
      }),
    );
    const expiredRes = await callApi(
      'POST',
      '/api/devices/enroll/complete',
      alice,
      {
        orgId: 'org-northstar',
        nowMs: nowMs + 305_000,
        body: {
          challengeId: challenge.challengeId,
          publicKeyJwk: keys.publicKeyJwk,
          signature: expiredSig,
        },
      },
    );
    expect(expiredRes.status).toBe(401);
    expect(((await expiredRes.json()) as AuthErrorResponse).code).toBe(
      'challenge_expired',
    );

    // 4. Reused challenge after successful completion
    const enrolled = await enrollDeviceForAlice('Single Use Device', nowMs);
    const otherKeys = await generateClientEcP256KeyPair();
    const reuseRes = await callApi(
      'POST',
      '/api/devices/enroll/complete',
      alice,
      {
        orgId: 'org-northstar',
        nowMs,
        body: {
          challengeId: enrolled.challenge.challengeId,
          publicKeyJwk: otherKeys.publicKeyJwk,
          signature: enrolled.signature,
        },
      },
    );
    expect(reuseRes.status).toBe(409);
    expect(((await reuseRes.json()) as AuthErrorResponse).code).toBe(
      'challenge_already_used',
    );
  });

  it('verifies canonical signed requests and rejects tampered payload, invalid sig, expired timestamp, and replayed nonce', async () => {
    const nowMs = Date.now();
    const { alice, clientKeys, device } = await enrollDeviceForAlice(
      'Signed Request Device',
      nowMs,
    );

    const requestBody = JSON.stringify({ action: 'status_ping', seq: 1 });
    const bodyHashHex = await sha256Hex(new TextEncoder().encode(requestBody));
    const nonce = 'nonce-unique-abcdef123456';
    const ts = String(nowMs);

    const canonical = buildCanonicalRequestString({
      method: 'POST',
      requestPath: '/api/devices/verify',
      bodyHashHex,
      deviceId: device.id,
      orgId: 'org-northstar',
      host: 'aegisgate.example',
      environment: 'production',
      timestampMs: ts,
      nonce,
    });
    const validSig = await signEcPayload(clientKeys.privateKey, canonical);

    // 1. Valid signed request succeeds and consumes nonce in RiskWindowDO
    const okRes = await callApi('POST', '/api/devices/verify', alice, {
      orgId: 'org-northstar',
      nowMs,
      rawBody: requestBody,
      extraHeaders: {
        'X-Device-Id': device.id,
        'X-Device-Timestamp': ts,
        'X-Device-Nonce': nonce,
        'X-Device-Signature': validSig,
      },
    });
    expect(okRes.status).toBe(200);
    const verifyBody = (await okRes.json()) as DeviceVerifyResponse;
    expect(verifyBody.verified).toBe(true);
    expect(verifyBody.nonceConsumed).toBe(true);

    // 2. Replay same nonce with valid signature -> rejected by RiskWindowDO
    const replayRes = await callApi('POST', '/api/devices/verify', alice, {
      orgId: 'org-northstar',
      nowMs: nowMs + 1000,
      rawBody: requestBody,
      extraHeaders: {
        'X-Device-Id': device.id,
        'X-Device-Timestamp': ts,
        'X-Device-Nonce': nonce,
        'X-Device-Signature': validSig,
      },
    });
    expect(replayRes.status).toBe(401);
    expect(((await replayRes.json()) as AuthErrorResponse).code).toBe(
      'nonce_reused',
    );

    // 3. Modified request payload (same signature, different body) -> rejected
    const modifiedRes = await callApi('POST', '/api/devices/verify', alice, {
      orgId: 'org-northstar',
      nowMs,
      rawBody: JSON.stringify({ action: 'status_ping', seq: 999 }),
      extraHeaders: {
        'X-Device-Id': device.id,
        'X-Device-Timestamp': ts,
        'X-Device-Nonce': 'nonce-unique-modified0001',
        'X-Device-Signature': validSig,
      },
    });
    expect(modifiedRes.status).toBe(401);
    expect(((await modifiedRes.json()) as AuthErrorResponse).code).toBe(
      'invalid_device_signature',
    );

    // 4. Invalid signature with wrong key
    const wrongKeys = await generateClientEcP256KeyPair();
    const freshNonce = 'nonce-unique-wrongkey0002';
    const wrongSig = await signEcPayload(
      wrongKeys.privateKey,
      buildCanonicalRequestString({
        method: 'POST',
        requestPath: '/api/devices/verify',
        bodyHashHex,
        deviceId: device.id,
        orgId: 'org-northstar',
        host: 'aegisgate.example',
        environment: 'production',
        timestampMs: ts,
        nonce: freshNonce,
      }),
    );
    const wrongSigRes = await callApi('POST', '/api/devices/verify', alice, {
      orgId: 'org-northstar',
      nowMs,
      rawBody: requestBody,
      extraHeaders: {
        'X-Device-Id': device.id,
        'X-Device-Timestamp': ts,
        'X-Device-Nonce': freshNonce,
        'X-Device-Signature': wrongSig,
      },
    });
    expect(wrongSigRes.status).toBe(401);
    expect(((await wrongSigRes.json()) as AuthErrorResponse).code).toBe(
      'invalid_device_signature',
    );

    // 5. Expired timestamp (> 60s skew)
    const oldTs = String(nowMs - 90_000);
    const oldNonce = 'nonce-unique-expired0003';
    const oldSig = await signEcPayload(
      clientKeys.privateKey,
      buildCanonicalRequestString({
        method: 'POST',
        requestPath: '/api/devices/verify',
        bodyHashHex,
        deviceId: device.id,
        orgId: 'org-northstar',
        host: 'aegisgate.example',
        environment: 'production',
        timestampMs: oldTs,
        nonce: oldNonce,
      }),
    );
    const expiredTsRes = await callApi('POST', '/api/devices/verify', alice, {
      orgId: 'org-northstar',
      nowMs,
      rawBody: requestBody,
      extraHeaders: {
        'X-Device-Id': device.id,
        'X-Device-Timestamp': oldTs,
        'X-Device-Nonce': oldNonce,
        'X-Device-Signature': oldSig,
      },
    });
    expect(expiredTsRes.status).toBe(401);
    expect(((await expiredTsRes.json()) as AuthErrorResponse).code).toBe(
      'device_timestamp_expired',
    );
  });

  it('rejects revoked devices, cross-tenant device access, and unauthorized enrollment', async () => {
    const nowMs = Date.now();
    const { alice, clientKeys, device } = await enrollDeviceForAlice(
      'Revocable Device',
      nowMs,
    );
    const elenaOperator = await adminToken(
      'elena.rostova@meridian.example',
      'cf-sub-elena-004',
      nowMs,
    );
    const graceReadOnly = await adminToken(
      'grace.lin@northstar.example',
      'cf-sub-grace-006',
      nowMs,
    );

    // 1. Unauthorized enrollment (read_only & security_operator lack devices:manage)
    const readOnlyInit = await callApi(
      'POST',
      '/api/devices/enroll/initiate',
      graceReadOnly,
      {
        nowMs,
        body: { employeeId: 'emp-101', deviceName: 'Unauthorized' },
      },
    );
    expect(readOnlyInit.status).toBe(403);
    expect(((await readOnlyInit.json()) as AuthErrorResponse).code).toBe(
      'insufficient_permissions',
    );

    const opInit = await callApi(
      'POST',
      '/api/devices/enroll/initiate',
      elenaOperator,
      {
        nowMs,
        body: { employeeId: 'emp-201', deviceName: 'Operator Forbidden' },
      },
    );
    expect(opInit.status).toBe(403);

    // 2. Inactive employee enrollment blocked
    const inactiveEmpInit = await callApi(
      'POST',
      '/api/devices/enroll/initiate',
      alice,
      {
        orgId: 'org-northstar',
        nowMs,
        body: { employeeId: 'emp-102', deviceName: 'Suspended Emp Device' },
      },
    );
    expect(inactiveEmpInit.status).toBe(403);
    expect(((await inactiveEmpInit.json()) as AuthErrorResponse).code).toBe(
      'employee_inactive',
    );

    // 3. Cross-tenant access: alice scoped to org-meridian cannot see or verify org-northstar device
    const crossGet = await callApi('GET', `/api/devices/${device.id}`, alice, {
      orgId: 'org-meridian',
      nowMs,
    });
    expect(crossGet.status).toBe(404);

    const crossEnroll = await callApi(
      'POST',
      '/api/devices/enroll/initiate',
      alice,
      {
        orgId: 'org-northstar',
        nowMs,
        body: { employeeId: 'emp-201', deviceName: 'Cross Tenant Emp' },
      },
    );
    expect(crossEnroll.status).toBe(404);

    // 4. Revoke device -> subsequent signed request fails closed 403 device_revoked
    const revokeRes = await callApi(
      'POST',
      `/api/devices/${device.id}/revoke`,
      alice,
      {
        orgId: 'org-northstar',
        nowMs,
        body: { reason: 'Lost hardware unit' },
      },
    );
    expect(revokeRes.status).toBe(200);
    const revokedDev = ((await revokeRes.json()) as { device: DeviceRecord })
      .device;
    expect(revokedDev.trustStatus).toBe('revoked');

    const bodyStr = JSON.stringify({ ping: true });
    const bodyHashHex = await sha256Hex(new TextEncoder().encode(bodyStr));
    const nonce = 'nonce-after-revoke-0001';
    const ts = String(nowMs);
    const sig = await signEcPayload(
      clientKeys.privateKey,
      buildCanonicalRequestString({
        method: 'POST',
        requestPath: '/api/devices/verify',
        bodyHashHex,
        deviceId: device.id,
        orgId: 'org-northstar',
        host: 'aegisgate.example',
        environment: 'production',
        timestampMs: ts,
        nonce,
      }),
    );

    const postRevokeVerify = await callApi(
      'POST',
      '/api/devices/verify',
      alice,
      {
        orgId: 'org-northstar',
        nowMs,
        rawBody: bodyStr,
        extraHeaders: {
          'X-Device-Id': device.id,
          'X-Device-Timestamp': ts,
          'X-Device-Nonce': nonce,
          'X-Device-Signature': sig,
        },
      },
    );
    expect(postRevokeVerify.status).toBe(403);
    expect(((await postRevokeVerify.json()) as AuthErrorResponse).code).toBe(
      'device_revoked',
    );
  });
});
