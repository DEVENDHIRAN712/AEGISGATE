# AEGISGATE Cloudflare Staging Deployment Checklist

> **Verification Status:** All automated checks currently run locally via Vite, Vitest, Miniflare D1/Durable Objects, and mocked Cloudflare Access endpoints (`fetch` test doubles). Live Cloudflare Access, WARP, remote D1, and Worker deployments have **not** yet been executed against a live Cloudflare account. Do not claim production readiness until all staging checks below pass end to end.

---

## 1. Prerequisites & Account Bindings
- Provision a dedicated **Cloudflare Workers** staging environment (do **not** reuse local development values or `.dev.vars` secrets).
- Create a staging **Cloudflare D1** database (`npx wrangler d1 create aegisgate-staging`) and set its real `database_id` under your staging / production Wrangler configuration without committing internal secret tokens to source control.
- Verify `wrangler.jsonc` includes:
  - `main: "worker/index.ts"`
  - `assets.run_worker_first: ["/api/*", "/ws/*"]` so all API routes and WebSocket upgrades hit the Worker before Static Assets routing.
  - `durable_objects.bindings` for:
    - `LOCK_COORDINATOR` (`LockCoordinatorDO`)
    - `RISK_WINDOW` (`RiskWindowDO`)
    - `AUDIT_CHECKPOINT` (`AuditCheckpointDO`)
  - `migrations` with `tag: "v1"` and `new_sqlite_classes: ["LockCoordinatorDO", "RiskWindowDO", "AuditCheckpointDO"]`.

---

## 2. Environment Variables & Origin Configuration (`wrangler.jsonc` / Secrets)
Configure non-secret staging variables cleanly under `[env.production]` (or a dedicated staging env) and keep secrets out of git:
- `ENVIRONMENT="production"` (enforces strict RS256 Access JWT auth, ignores dev HS256 bearer tokens, forbids `RiskWindowDO`/`LockCoordinatorDO` `testClockOverrideMs` and `nowMs` clock overrides, and blocks simulated posture payloads).
- `SIMULATED_POSTURE_ENABLED="false"` (enforces genuine Cloudflare WARP posture only).
- `ALLOWED_ORIGIN="https://<your-staging-hostname>"` (exact `https://` origin; **never** `*`; used for strict CORS preflight allow-listing and WebSocket `Origin` validation).
- `CF_ACCESS_TEAM_DOMAIN="https://<your-team-name>.cloudflareaccess.com"` (must strictly match `https://*.cloudflareaccess.com`).
- `CF_ACCESS_AUD="<your-access-application-aud-tag>"` (copy from the Self-Hosted Cloudflare Access Application overview).
- **Secrets via Wrangler (`wrangler secret put ...`) only if external controls are enabled:**
  - Never set `DEV_AUTH_SECRET` in staging/production.

---

## 3. Cloudflare Zero Trust / Access Configuration
1. **Hostname-Based (Self-Hosted) Access Application:**
   - Create a Self-Hosted Access application protecting `https://<your-staging-hostname>`.
   - **Important:** Do **not** rely on one-click direct Worker-destination Access policies, which fail WebSocket `/ws/*` upgrades with HTTP `403` before reaching the Worker.
   - Ensure `/ws/locks` and `/api/*` resolve through the hostname-based Access application so `Cf-Access-Jwt-Assertion` or the `CF_Authorization` cookie is present on authenticated sessions.
2. **Audience (`aud`) & JWKS Verification:**
   - Verify `${CF_ACCESS_TEAM_DOMAIN}/cdn-cgi/access/certs` returns valid RS256 JWKs from your Worker outbound `fetch`.
   - Confirm JWT `iss` equals `CF_ACCESS_TEAM_DOMAIN` and `aud` includes `CF_ACCESS_AUD`.
3. **Identity Mapping (`/cdn-cgi/access/get-identity`):**
   - Test that authenticated browser/WARP requests receive a valid `CF_Authorization` session and that `https://<your-team>.cloudflareaccess.com/cdn-cgi/access/get-identity` returns matching `email`, `user_uuid`/`sub`, `device_id`, `is_warp`, and `devicePosture`.
   - Enroll staging admin identities in `admin_identities` + `admin_external_identities` (`external_issuer`, `external_subject`) and operational employees in `employees` + `employee_external_identities` (`seeds/local_seed.sql` is strictly for local dev/tests — never apply it to staging).
4. **Cloudflare WARP & Device Posture Rules:**
   - Enable Cloudflare WARP client enrollment and configure Zero Trust Device Posture checks matching AEGISGATE canonical checks (`warp`, `disk_encryption`, `firewall`, `os_version`/`os_compliance`).
   - Bind enrolled devices to their Cloudflare `cf_device_id` via `POST /api/devices/enroll/complete` or `POST /api/devices/:id/cloudflare-binding`.

---

## 4. D1 Migrations & Durable Object Compatibility Notes
1. **D1 Schema Migrations (`0001` through `0018`):**
   - Inspect pending remote migrations first:
     ```bash
     npx wrangler d1 migrations list <your-staging-db-name> --remote
     ```
   - Apply `0001` through `0018` in order and confirm no migrations remain pending.
   - Verify migration `0017` append-only triggers (`prevent_lock_access_history_*`, `prevent_lock_admin_actions_*`) and migration `0018` (`zones.telemetry_lease_until_ms`) exist.
2. **RiskWindowDO `risk -> ratelimit` Upgrade Note:**
   - Existing `nonce:<orgId>:<deviceId>` and `risk:<orgId>:<employeeId>` DO instances preserve their `do_identity_binding` row, active replay nonces (`used_nonces`), and rolling risk history (`risk_events`) across `RiskWindowDO.ensureSchema()`'s inline `transactionSync` table rebuild.
   - Prior to Final Hardening B, pre-proof rate-limit calls used `ratelimit:<orgId>:<actorId>` DO keys while binding `namespace_kind = 'risk'`. After Hardening B, `recordPreProofDenialRateLimit` enforces `namespace_kind = 'ratelimit'`.
   - On a fresh staging environment, all new `ratelimit` instances bind cleanly as `'ratelimit'`. If upgrading an older pre-Hardening-B staging deployment where a `ratelimit:...` DO already bound `'risk'`, cross-namespace reuse intentionally fails closed (`do_namespace_mismatch` / HTTP `429`) rather than resetting rate-limit state; rotate/clear that legacy DO or wait/redeploy DO class state during maintenance if an operator actor in an older staging DB hits a mismatch.

---

## 5. Post-Deployment Staging Smoke Tests
1. **Health & Readiness:**
   - `GET /api/health` -> `200` with `environment: "production"`.
   - `GET /api/ready` -> `200` confirming D1 and DO bindings respond.
2. **Access Auth & CORS:**
   - Unauthenticated `GET /api/auth/me` -> `401`.
   - Authenticated `GET /api/auth/me` through Cloudflare Access -> `200` resolving real `(issuer, subject)` membership.
   - `OPTIONS /api/locks/access` with `Origin: https://<your-staging-hostname>` -> `204` including `X-Device-Signature-Version` and `X-Device-Access-Jwt` in `Access-Control-Allow-Headers`; foreign `Origin` omits CORS headers.
3. **WARP Posture & V2 Device Proof:**
   - Enroll a test device (`AEGISGATE-REQ-V2`), run `POST /api/posture/evaluate` using live WARP session -> confirm `source: "cf_warp"` `PASS` signals persisted.
   - Call `POST /api/locks/:doorId/access` with V2 signature -> confirm `200 ALLOW` (`LOCKED_TO_UNLOCKED`) and verify automatic DO Alarm relock transition in `GET /api/locks/:doorId/status`.
   - Re-verify V1 (`AEGISGATE-REQ-V1`) signatures and client `nowMs` tampering are rejected cleanly.
4. **WebSocket Telemetry & Containment:**
   - Request ticket via `POST /api/ws/ticket` -> connect WebSocket client to `wss://<your-staging-hostname>/ws/locks?ticket=...` -> confirm `101 Switching Protocols` and receipt of telemetry event frames across > 4 seconds (verifying idle D1 lease renewal).
   - Verify foreign `Origin` or missing `Upgrade` on `/ws/locks` returns `403`/`426` with `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Referrer-Policy: strict-origin-when-cross-origin`.
   - Trigger `POST /api/zones/:zoneId/telemetry/revoke` and `POST /api/zones/:zoneId/lockdown` -> confirm active sockets close with `4003` and stale tickets fail closed.
