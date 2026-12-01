import { beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { env, SELF } from 'cloudflare:test';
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
import type { AuthErrorResponse, AuthMeResponse } from '../../shared/types/auth';
import { clearJwksCache } from '../../worker/auth/cfAccess';
import { issueDevToken } from '../../worker/auth/devAuth';
import {
  requireActiveOrganization,
  resolveAdministratorContext,
} from '../../worker/auth/identity';
import { encodeBytesToBase64Url } from '../../worker/auth/jwt';
import type { Env } from '../../worker/env';
import { handleWorkerFetch } from '../../worker/index';

const TEST_TEAM_DOMAIN = 'https://aegisgate-test.cloudflareaccess.com';
const TEST_AUD = 'aegisgate-test-aud-tag-001';
const TEST_DEV_SECRET = 'test-only-dev-secret-minimum-32-chars-ok';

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
    publicJwk: {
      ...publicJwk,
      kid,
      alg: 'RS256',
      use: 'sig',
    },
  };
}

async function signRs256Jwt(
  payload: Record<string, unknown>,
  privateKey: CryptoKey,
  kid: string,
  headerOverrides: Record<string, unknown> = {},
): Promise<string> {
  const headerB64 = encodeBytesToBase64Url(
    new TextEncoder().encode(
      JSON.stringify({ alg: 'RS256', kid, typ: 'JWT', ...headerOverrides }),
    ),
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

describe('Phase 2 & 2.1: Identity & Authentication Security', () => {
  let activeKey: Awaited<ReturnType<typeof generateRsaSigningPair>>;
  let rotatedKey: Awaited<ReturnType<typeof generateRsaSigningPair>>;
  let untrustedKey: Awaited<ReturnType<typeof generateRsaSigningPair>>;
  let servedKeys: Record<string, unknown>[];
  let fetchedUrls: string[];
  let jwksStatus: number;

  const typedEnv = env as unknown as Env;

  const mockJwksFetcher: typeof fetch = async (input) => {
    const url =
      typeof input === 'string'
        ? input
        : input instanceof URL
          ? input.toString()
          : input.url;
    fetchedUrls.push(url);
    if (url === `${TEST_TEAM_DOMAIN}/cdn-cgi/access/certs`) {
      if (jwksStatus !== 200) {
        return new Response('Upstream error', { status: jwksStatus });
      }
      return Response.json({ keys: servedKeys }, { status: 200 });
    }
    return new Response('Not Found', { status: 404 });
  };

  function makeTestEnv(overrides: Partial<Env> = {}): Env {
    return {
      ...typedEnv,
      ENVIRONMENT: 'production',
      CF_ACCESS_TEAM_DOMAIN: TEST_TEAM_DOMAIN,
      CF_ACCESS_AUD: TEST_AUD,
      DEV_AUTH_SECRET: TEST_DEV_SECRET,
      ...overrides,
    };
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
    activeKey = await generateRsaSigningPair('key-v1');
    rotatedKey = await generateRsaSigningPair('key-v2');
    untrustedKey = await generateRsaSigningPair('key-evil');
  });

  beforeEach(() => {
    clearJwksCache();
    servedKeys = [activeKey.publicJwk];
    fetchedUrls = [];
    jwksStatus = 200;
  });

  it('rejects missing JWT on GET /api/auth/me with 401', async () => {
    const res = await SELF.fetch('http://localhost:5173/api/auth/me');
    expect(res.status).toBe(401);
    const body = (await res.json()) as AuthErrorResponse;
    expect(body.code).toBe('missing_token');
  });

  it('rejects malformed JWT and unsupported alg=none tokens', async () => {
    const malformedRes = await handleWorkerFetch(
      new Request('https://aegisgate.example/api/auth/me', {
        headers: { 'Cf-Access-Jwt-Assertion': 'not.a.valid.jwt.here' },
      }),
      makeTestEnv(),
      { fetcher: mockJwksFetcher },
    );
    expect(malformedRes.status).toBe(401);

    const noneHeader = encodeBytesToBase64Url(
      new TextEncoder().encode(JSON.stringify({ alg: 'none', kid: 'key-v1' })),
    );
    const payload = encodeBytesToBase64Url(
      new TextEncoder().encode(
        JSON.stringify({
          iss: TEST_TEAM_DOMAIN,
          aud: TEST_AUD,
          sub: 'cf-sub-alice-001',
          email: 'alice.vance@northstar.example',
          exp: Math.floor(Date.now() / 1000) + 300,
        }),
      ),
    );
    const algNoneRes = await handleWorkerFetch(
      new Request('https://aegisgate.example/api/auth/me', {
        headers: { 'Cf-Access-Jwt-Assertion': `${noneHeader}.${payload}.sig` },
      }),
      makeTestEnv(),
      { fetcher: mockJwksFetcher },
    );
    expect(algNoneRes.status).toBe(401);
    expect(((await algNoneRes.json()) as AuthErrorResponse).code).toBe(
      'invalid_algorithm',
    );
  });

  it('rejects RS256 token signed by untrusted key', async () => {
    const now = Math.floor(Date.now() / 1000);
    const token = await signRs256Jwt(
      {
        iss: TEST_TEAM_DOMAIN,
        aud: TEST_AUD,
        email: 'alice.vance@northstar.example',
        sub: 'cf-sub-alice-001',
        iat: now,
        nbf: now,
        exp: now + 300,
      },
      untrustedKey.privateKey,
      'key-v1',
    );

    const res = await handleWorkerFetch(
      new Request('https://aegisgate.example/api/auth/me', {
        headers: { 'Cf-Access-Jwt-Assertion': token },
      }),
      makeTestEnv(),
      { fetcher: mockJwksFetcher },
    );
    expect(res.status).toBe(401);
    expect(((await res.json()) as AuthErrorResponse).code).toBe(
      'invalid_signature',
    );
  });

  it('rejects wrong issuer, wildcard team domain config, and ignores JWT-supplied jku URLs', async () => {
    const now = Math.floor(Date.now() / 1000);

    // Wrong issuer in JWT
    const wrongIssToken = await signRs256Jwt(
      {
        iss: 'https://rogue-team.cloudflareaccess.com',
        aud: TEST_AUD,
        sub: 'cf-sub-alice-001',
        email: 'alice.vance@northstar.example',
        exp: now + 300,
      },
      activeKey.privateKey,
      'key-v1',
    );
    const wrongIssRes = await handleWorkerFetch(
      new Request('https://aegisgate.example/api/auth/me', {
        headers: { 'Cf-Access-Jwt-Assertion': wrongIssToken },
      }),
      makeTestEnv(),
      { fetcher: mockJwksFetcher },
    );
    expect(wrongIssRes.status).toBe(401);
    expect(((await wrongIssRes.json()) as AuthErrorResponse).code).toBe(
      'invalid_issuer',
    );

    // Wildcard or multi-label team domain config rejected
    const wildcardEnv = makeTestEnv({
      CF_ACCESS_TEAM_DOMAIN: 'https://*.cloudflareaccess.com',
    });
    const wildcardRes = await handleWorkerFetch(
      new Request('https://aegisgate.example/api/auth/me', {
        headers: { 'Cf-Access-Jwt-Assertion': wrongIssToken },
      }),
      wildcardEnv,
      { fetcher: mockJwksFetcher },
    );
    expect(wildcardRes.status).toBe(401);
    expect(((await wildcardRes.json()) as AuthErrorResponse).code).toBe(
      'auth_not_configured',
    );

    // JWT-supplied jku header is ignored; JWKS is fetched solely from trusted team domain
    const jkuToken = await signRs256Jwt(
      {
        iss: TEST_TEAM_DOMAIN,
        aud: TEST_AUD,
        sub: 'cf-sub-elena-004',
        email: 'elena.rostova@meridian.example',
        exp: now + 300,
      },
      activeKey.privateKey,
      'key-v1',
      { jku: 'https://attacker.example/evil-jwks.json' },
    );
    const jkuRes = await handleWorkerFetch(
      new Request('https://aegisgate.example/api/auth/me', {
        headers: { 'Cf-Access-Jwt-Assertion': jkuToken },
      }),
      makeTestEnv(),
      { fetcher: mockJwksFetcher },
    );
    expect(jkuRes.status).toBe(200);
    expect(fetchedUrls).toEqual([`${TEST_TEAM_DOMAIN}/cdn-cgi/access/certs`]);
  });

  it('rejects wrong audience and missing or empty sub claim', async () => {
    const now = Math.floor(Date.now() / 1000);

    const wrongAudToken = await signRs256Jwt(
      {
        iss: TEST_TEAM_DOMAIN,
        aud: 'wrong-audience-tag',
        sub: 'cf-sub-alice-001',
        email: 'alice.vance@northstar.example',
        exp: now + 300,
      },
      activeKey.privateKey,
      'key-v1',
    );
    const audRes = await handleWorkerFetch(
      new Request('https://aegisgate.example/api/auth/me', {
        headers: { 'Cf-Access-Jwt-Assertion': wrongAudToken },
      }),
      makeTestEnv(),
      { fetcher: mockJwksFetcher },
    );
    expect(audRes.status).toBe(401);
    expect(((await audRes.json()) as AuthErrorResponse).code).toBe(
      'invalid_audience',
    );

    const missingSubToken = await signRs256Jwt(
      {
        iss: TEST_TEAM_DOMAIN,
        aud: TEST_AUD,
        sub: '   ',
        email: 'alice.vance@northstar.example',
        exp: now + 300,
      },
      activeKey.privateKey,
      'key-v1',
    );
    const subRes = await handleWorkerFetch(
      new Request('https://aegisgate.example/api/auth/me', {
        headers: { 'Cf-Access-Jwt-Assertion': missingSubToken },
      }),
      makeTestEnv(),
      { fetcher: mockJwksFetcher },
    );
    expect(subRes.status).toBe(401);
    expect(((await subRes.json()) as AuthErrorResponse).code).toBe(
      'invalid_token',
    );
  });

  it('rejects expired token and future nbf token', async () => {
    const now = Math.floor(Date.now() / 1000);

    const expiredToken = await signRs256Jwt(
      {
        iss: TEST_TEAM_DOMAIN,
        aud: TEST_AUD,
        sub: 'cf-sub-alice-001',
        email: 'alice.vance@northstar.example',
        exp: now - 120,
      },
      activeKey.privateKey,
      'key-v1',
    );
    const expiredRes = await handleWorkerFetch(
      new Request('https://aegisgate.example/api/auth/me', {
        headers: { 'Cf-Access-Jwt-Assertion': expiredToken },
      }),
      makeTestEnv(),
      { fetcher: mockJwksFetcher },
    );
    expect(expiredRes.status).toBe(401);
    expect(((await expiredRes.json()) as AuthErrorResponse).code).toBe(
      'token_expired',
    );

    const futureNbfToken = await signRs256Jwt(
      {
        iss: TEST_TEAM_DOMAIN,
        aud: TEST_AUD,
        sub: 'cf-sub-alice-001',
        email: 'alice.vance@northstar.example',
        nbf: now + 300,
        exp: now + 600,
      },
      activeKey.privateKey,
      'key-v1',
    );
    const nbfRes = await handleWorkerFetch(
      new Request('https://aegisgate.example/api/auth/me', {
        headers: { 'Cf-Access-Jwt-Assertion': futureNbfToken },
      }),
      makeTestEnv(),
      { fetcher: mockJwksFetcher },
    );
    expect(nbfRes.status).toBe(401);
    expect(((await nbfRes.json()) as AuthErrorResponse).code).toBe(
      'token_not_active',
    );
  });

  it('fails closed when JWKS is unavailable or has no trusted keys, and supports key rotation', async () => {
    const nowMs = Date.now();
    const now = Math.floor(nowMs / 1000);
    const tokenV1 = await signRs256Jwt(
      {
        iss: TEST_TEAM_DOMAIN,
        aud: [TEST_AUD],
        email: 'elena.rostova@meridian.example',
        sub: 'cf-sub-elena-004',
        nbf: now - 10,
        exp: now + 300,
      },
      activeKey.privateKey,
      'key-v1',
    );

    // JWKS 500 fails closed
    jwksStatus = 500;
    const errRes = await handleWorkerFetch(
      new Request('https://aegisgate.example/api/auth/me', {
        headers: { 'Cf-Access-Jwt-Assertion': tokenV1 },
      }),
      makeTestEnv(),
      { fetcher: mockJwksFetcher, nowMs },
    );
    expect(errRes.status).toBe(401);
    expect(((await errRes.json()) as AuthErrorResponse).code).toBe(
      'jwks_unavailable',
    );

    // Empty trusted keys fails closed
    jwksStatus = 200;
    servedKeys = [];
    const emptyRes = await handleWorkerFetch(
      new Request('https://aegisgate.example/api/auth/me', {
        headers: { 'Cf-Access-Jwt-Assertion': tokenV1 },
      }),
      makeTestEnv(),
      { fetcher: mockJwksFetcher, nowMs },
    );
    expect(emptyRes.status).toBe(401);
    expect(((await emptyRes.json()) as AuthErrorResponse).code).toBe(
      'jwks_no_trusted_keys',
    );

    // Valid JWKS caches key-v1 then rotates cleanly to key-v2
    servedKeys = [activeKey.publicJwk];
    const okRes1 = await handleWorkerFetch(
      new Request('https://aegisgate.example/api/auth/me', {
        headers: { 'Cf-Access-Jwt-Assertion': tokenV1 },
      }),
      makeTestEnv(),
      { fetcher: mockJwksFetcher, nowMs },
    );
    expect(okRes1.status).toBe(200);
    const body1 = (await okRes1.json()) as AuthMeResponse;
    expect(body1.organizationSelectionRequired).toBe(false);
    expect(body1.activeOrganization?.id).toBe('org-meridian');

    servedKeys = [activeKey.publicJwk, rotatedKey.publicJwk];
    const tokenV2 = await signRs256Jwt(
      {
        iss: TEST_TEAM_DOMAIN,
        aud: TEST_AUD,
        email: 'elena.rostova@meridian.example',
        sub: 'cf-sub-elena-004',
        exp: now + 300,
      },
      rotatedKey.privateKey,
      'key-v2',
    );
    const okRes2 = await handleWorkerFetch(
      new Request('https://aegisgate.example/api/auth/me', {
        headers: { 'Cf-Access-Jwt-Assertion': tokenV2 },
      }),
      makeTestEnv(),
      { fetcher: mockJwksFetcher, nowMs: nowMs + 10_000 },
    );
    expect(okRes2.status).toBe(200);
  });

  it('requires explicit organization selection when multiple active organizations exist', async () => {
    const now = Math.floor(Date.now() / 1000);
    const aliceToken = await signRs256Jwt(
      {
        iss: TEST_TEAM_DOMAIN,
        aud: TEST_AUD,
        email: 'alice.vance@northstar.example',
        sub: 'cf-sub-alice-001',
        exp: now + 300,
      },
      activeKey.privateKey,
      'key-v1',
    );

    // Without X-Org-Id: returns authorized list and requires selection instead of silently choosing
    const noOrgRes = await handleWorkerFetch(
      new Request('https://aegisgate.example/api/auth/me', {
        headers: { 'Cf-Access-Jwt-Assertion': aliceToken },
      }),
      makeTestEnv(),
      { fetcher: mockJwksFetcher },
    );
    expect(noOrgRes.status).toBe(200);
    const noOrgBody = (await noOrgRes.json()) as AuthMeResponse;
    expect(noOrgBody.organizationSelectionRequired).toBe(true);
    expect(noOrgBody.activeOrganization).toBeNull();
    expect(noOrgBody.organizations).toHaveLength(2);

    // Guard helper rejects un-selected multi-org context
    const ctx = await resolveAdministratorContext(typedEnv.DB, {
      issuer: TEST_TEAM_DOMAIN,
      subject: 'cf-sub-alice-001',
      email: 'alice.vance@northstar.example',
      authMethod: 'cloudflare_access',
    });
    expect(() => requireActiveOrganization(ctx)).toThrow(
      'Explicit organization selection is required',
    );

    // Explicit X-Org-Id selects verified active membership
    const selectedRes = await handleWorkerFetch(
      new Request('https://aegisgate.example/api/auth/me', {
        headers: {
          'Cf-Access-Jwt-Assertion': aliceToken,
          'X-Org-Id': 'org-meridian',
        },
      }),
      makeTestEnv(),
      { fetcher: mockJwksFetcher },
    );
    expect(selectedRes.status).toBe(200);
    const selectedBody = (await selectedRes.json()) as AuthMeResponse;
    expect(selectedBody.organizationSelectionRequired).toBe(false);
    expect(selectedBody.activeOrganization?.id).toBe('org-meridian');
    expect(selectedBody.activeOrganization?.role).toBe('auditor');
  });

  it('rejects email-only auto-linking, unknown admin, disabled admin, and operational-only employees', async () => {
    const now = Math.floor(Date.now() / 1000);

    // Matching admin email (alice) but unmapped sub must NOT auto-link
    const unmappedSubToken = await signRs256Jwt(
      {
        iss: TEST_TEAM_DOMAIN,
        aud: TEST_AUD,
        email: 'alice.vance@northstar.example',
        sub: 'cf-sub-imposter-999',
        exp: now + 300,
      },
      activeKey.privateKey,
      'key-v1',
    );
    const unmappedRes = await handleWorkerFetch(
      new Request('https://aegisgate.example/api/auth/me', {
        headers: { 'Cf-Access-Jwt-Assertion': unmappedSubToken },
      }),
      makeTestEnv(),
      { fetcher: mockJwksFetcher },
    );
    expect(unmappedRes.status).toBe(403);
    expect(((await unmappedRes.json()) as AuthErrorResponse).code).toBe(
      'unknown_administrator',
    );

    // Operational employee (emp-101) cannot authenticate as administrator
    const employeeToken = await signRs256Jwt(
      {
        iss: TEST_TEAM_DOMAIN,
        aud: TEST_AUD,
        email: 'dana.reeves@northstar.example',
        sub: 'cf-sub-dana-emp',
        exp: now + 300,
      },
      activeKey.privateKey,
      'key-v1',
    );
    const employeeRes = await handleWorkerFetch(
      new Request('https://aegisgate.example/api/auth/me', {
        headers: { 'Cf-Access-Jwt-Assertion': employeeToken },
      }),
      makeTestEnv(),
      { fetcher: mockJwksFetcher },
    );
    expect(employeeRes.status).toBe(403);
    expect(((await employeeRes.json()) as AuthErrorResponse).code).toBe(
      'unknown_administrator',
    );

    // Disabled administrator
    const disabledToken = await signRs256Jwt(
      {
        iss: TEST_TEAM_DOMAIN,
        aud: TEST_AUD,
        email: 'bob.mercer@northstar.example',
        sub: 'cf-sub-bob-002',
        exp: now + 300,
      },
      activeKey.privateKey,
      'key-v1',
    );
    const disabledRes = await handleWorkerFetch(
      new Request('https://aegisgate.example/api/auth/me', {
        headers: { 'Cf-Access-Jwt-Assertion': disabledToken },
      }),
      makeTestEnv(),
      { fetcher: mockJwksFetcher },
    );
    expect(disabledRes.status).toBe(403);
    expect(((await disabledRes.json()) as AuthErrorResponse).code).toBe(
      'disabled_administrator',
    );
  });

  it('rejects inactive organization and unauthorized organization selection', async () => {
    const now = Math.floor(Date.now() / 1000);

    const carolToken = await signRs256Jwt(
      {
        iss: TEST_TEAM_DOMAIN,
        aud: TEST_AUD,
        email: 'carol.chen@halcyon.example',
        sub: 'cf-sub-carol-003',
        exp: now + 300,
      },
      activeKey.privateKey,
      'key-v1',
    );
    const inactiveOrgRes = await handleWorkerFetch(
      new Request('https://aegisgate.example/api/auth/me', {
        headers: { 'Cf-Access-Jwt-Assertion': carolToken },
      }),
      makeTestEnv(),
      { fetcher: mockJwksFetcher },
    );
    expect(inactiveOrgRes.status).toBe(403);
    expect(((await inactiveOrgRes.json()) as AuthErrorResponse).code).toBe(
      'inactive_organization',
    );

    const aliceToken = await signRs256Jwt(
      {
        iss: TEST_TEAM_DOMAIN,
        aud: TEST_AUD,
        email: 'alice.vance@northstar.example',
        sub: 'cf-sub-alice-001',
        exp: now + 300,
      },
      activeKey.privateKey,
      'key-v1',
    );
    const unauthOrgRes = await handleWorkerFetch(
      new Request('https://aegisgate.example/api/auth/me', {
        headers: {
          'Cf-Access-Jwt-Assertion': aliceToken,
          'X-Org-Id': 'org-halcyon-suspended',
        },
      }),
      makeTestEnv(),
      { fetcher: mockJwksFetcher },
    );
    expect(unauthOrgRes.status).toBe(403);
    expect(((await unauthOrgRes.json()) as AuthErrorResponse).code).toBe(
      'unauthorized_organization',
    );
  });

  it('allows valid short-lived dev token in development mode and rejects it in production mode', async () => {
    const devToken = await issueDevToken(
      {
        email: 'alice.vance@northstar.example',
        sub: 'dev-sub-alice-001',
        ttlSeconds: 300,
      },
      TEST_DEV_SECRET,
    );

    const devRes = await handleWorkerFetch(
      new Request('http://localhost:5173/api/auth/me', {
        headers: {
          Authorization: `Bearer ${devToken}`,
          'X-Org-Id': 'org-northstar',
        },
      }),
      makeTestEnv({ ENVIRONMENT: 'development' }),
    );
    expect(devRes.status).toBe(200);
    const devBody = (await devRes.json()) as AuthMeResponse;
    expect(devBody.authMethod).toBe('development_token');
    expect(devBody.administrator.email).toBe('alice.vance@northstar.example');
    expect(devBody.activeOrganization?.id).toBe('org-northstar');

    const prodRes = await handleWorkerFetch(
      new Request('https://aegisgate.example/api/auth/me', {
        headers: { Authorization: `Bearer ${devToken}` },
      }),
      makeTestEnv({ ENVIRONMENT: 'production' }),
    );
    expect(prodRes.status).toBe(401);
    expect(((await prodRes.json()) as AuthErrorResponse).code).toBe(
      'dev_auth_forbidden',
    );
  });
});
