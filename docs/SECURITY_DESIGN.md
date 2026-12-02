# Security Architecture & Threat Model

> **Current Security Baseline:** Phases 0–8 + Security Remediation Batches A, B, C, D, E1, E2 (E2.1–E2.3), E3, and Final Hardening A, B, C (D1 migrations `0001`–`0018`). Locally verified in Miniflare/Vitest; **live Cloudflare Access / WARP staging integration remains pending**.

---

## 1. Zero Trust Security Principles

AEGISGATE enforces four core Zero Trust tenets across every cyber-physical request:
1. **Verify Explicitly:** Never trust a badge ID, IP address, or prior login alone. Every unlock/admin call requires verified user identity, active RBAC permission, V2 ECDSA device proof + replay protection, current endpoint posture compliance, and acceptable dynamic risk.
2. **Least Privilege & Zone Isolation:** Administrative (`organization_owner`, `security_admin`, `security_operator`, `auditor`, `read_only`) and operational employee identities/roles (`employees`, `roles`, `role_permissions`, `zones`) are strictly separated and organization-scoped via composite `(org_id, ...)` foreign keys.
3. **Assume Breach & Fail Closed:** Missing claims, invalid/replayed nonces, expired/stale posture for sensitive zones, policy misconfigurations, unreachable dependencies (`RiskWindowDO`, `LockCoordinatorDO`, D1), or revoked telemetry leases fail closed (`DENY` / `401` / `403` / `503`).
4. **Continuous Assessment & Bounded Containment:** Posture degradation or anomalous velocity automatically denies access and feeds persistent `security_events`; administrators can trigger emergency zone lockdown and telemetry revocation with serialized Durable Object barriers.

---

## 2. Authentication, Identity & Authorization Architecture

### Perimeter vs. Application-Level Identity Separation
AEGISGATE separates edge SSO from application-level RBAC and multi-tenant authorization:
- **Perimeter Auth (`Cf-Access-Jwt-Assertion` — Production):** All public endpoints sit behind a **hostname-based (self-hosted) Cloudflare Access application**. Because Workers Static Assets strips `ctx.access` (`undefined`), `wrangler.jsonc` configures `run_worker_first: ["/api/*", "/ws/*"]`. The Worker validates `Cf-Access-Jwt-Assertion` directly using Web Crypto RS256 verification against `${CF_ACCESS_TEAM_DOMAIN}/cdn-cgi/access/certs` (supporting JWKS caching and key rotation on `kid` miss), enforcing strict `https://*.cloudflareaccess.com` domain validation, `iss`, `aud`, `exp`, `nbf`, and non-empty `sub`.
- **Admin vs. Employee External Identity Binding:**
  - Administrators resolve through `admin_external_identities` (`(external_issuer, external_subject)`) to `admin_identities` and `organization_memberships`, requiring explicit organization selection (`X-Org-Id` / `orgId`) for multi-org administrators.
  - Operational employees resolve posture and policy eligibility separately through `employee_external_identities` (`(org_id, external_issuer, external_subject)`) and `cf_device_id` device bindings (Batch A `F1`), preventing an administrator's workstation WARP posture from ever leaking onto another employee's physical access request.
- **Authorization Middleware (`authorize`):** Maps membership roles to canonical administrative permissions (`employees:*`, `roles:*`, `zones:*`, `devices:*`, `posture:*`, `policies:*`, `access:evaluate`, `decisions:diagnostics`, `locks:read|manage|lockdown|telemetry`, `risk:read`).
- **Development Auth (Strictly Isolated):** Short-lived HMAC-SHA256 bearer tokens (`DEV_AUTH_SECRET >= 32 chars`) are accepted **only** when `ENVIRONMENT=development`. Any `ENVIRONMENT=production` instance rejects development tokens unconditionally.

### HTTP Security Headers & CORS Hardening (`LOW-2`)
- **Strict CORS (`resolveCorsHeaders`):** Rejects wildcard `*`; emits `Access-Control-Allow-Origin: <ALLOWED_ORIGIN>` and `Vary: Origin` **only** when `Origin` exactly equals non-empty `env.ALLOWED_ORIGIN`. Preflight (`OPTIONS`) allows `Content-Type, Authorization, Cf-Access-Jwt-Assertion, X-Org-Id, X-Device-Id, X-Device-Timestamp, X-Device-Nonce, X-Device-Signature, X-Device-Signature-Version, X-Device-Access-Jwt`.
- **Mandatory Security Headers:** All `/api/*` and non-`101` `/ws/locks` responses (including `401`, `403`, `426`, and sanitized `500` route errors) receive `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Referrer-Policy: strict-origin-when-cross-origin`. Successful `101 Switching Protocols` WebSocket upgrades pass through cleanly without stripping `.webSocket`.

---

## 3. Cryptographic Device Identity (`AEGISGATE-REQ-V2`), DO Keys & Clock Trust

### Request Signing V2 (`F11`) & Anti-Replay
- **Key Custody:** During enrollment, clients generate non-extractable **ECDSA P-256** keypairs in browser Web Crypto / IndexedDB (`web/crypto/deviceKeys.ts`), storing only public JWKs + SHA-256 `key_fingerprint` in D1 (`devices`). Any private `d` parameter is rejected.
- **Canonical Protocol `AEGISGATE-REQ-V2` (Batch C):** Clients sign newline-separated canonical payloads requiring `X-Device-Signature-Version: v2`:
  ```text
  AEGISGATE-REQ-V2
  <METHOD>
  <requestPath>
  <bodyHashHex>
  <deviceId>
  <orgId>
  <normalizedHost>
  <normalizedEnvironment>
  <timestampMs>
  <nonce>
  ```
  - Enforces bounded request body reads (`<= 65,536` bytes, HTTP `413` on overflow), host normalization (lowercased, trailing dot and default `:80`/`:443` stripped, conflicting `Host` headers rejected), environment binding, `±60 s` timestamp skew window, cryptographic verification **before** trust/status lookups (`F9`, returning consistent `401 invalid_device_signature`), and single-use nonce retention in `RiskWindowDO` strictly past `Math.max(nowMs, timestampMs) + MAX_CLOCK_SKEW_MS` (`F8`). Legacy `AEGISGATE-REQ-V1` signatures are rejected.

### Collision-Safe Durable Object Addressing & Namespace Isolation (`P8-12`, `LOW-1`)
- Shared `encodeDoKey(kind, orgId, actorId)` ([keys.ts](file:///d:/Projects/AEGISGATE/worker/do/keys.ts)) validates segments (`validateDoIdentifier`: length `1..128`, non-empty, no surrounding whitespace or control characters) and separates `'lock'`, `'nonce'`, `'risk'`, and `'ratelimit'` namespaces:
  - Legacy safe IDs (`^[A-Za-z0-9_-]{1,128}$`) preserve 2-colon keys (`<kind>:<orgId>:<actorId>`) for continuity.
  - IDs containing `:` or other non-legacy characters use `<kind>:v2:<encodeURIComponent(orgId)>:<encodeURIComponent(actorId)>` (3 colons), preventing delimiter collisions such as `("org:sub", "actor")` vs `("org", "sub:actor")`.
- Both `LockCoordinatorDO` and `RiskWindowDO` persist an immutable SQLite `do_identity_binding` record (`(namespace_kind, org_id, actor_id)`) verified on every operation (`do_namespace_mismatch`, `do_tenant_mismatch`, `do_identity_mismatch`).
- **`RiskWindowDO` `risk -> ratelimit` Transition Compatibility:** Pre-Hardening-B `nonce` and `risk` DO instances automatically migrate `do_identity_binding` via `transactionSync` in `ensureSchema()`, preserving existing bindings, active nonces, and risk history. Cross-namespace reuse (including pre-Hardening-B `ratelimit:...` instances previously bound with `'risk'`) fails closed with `do_namespace_mismatch` rather than clearing rate-limit state.

### Trusted Server & Durable Object Clocks (`F15`, `P8-9`, `LOW-1`)
- Both `LockCoordinatorDO` and `RiskWindowDO` implement `resolveTrustedNowMs(suppliedNowMs?)` and `setTestClockMs(nowMs | null)`:
  - Rejects `NaN`, `±Infinity`, `0`, and negative timestamps (`invalid_clock_timestamp`) across all environments.
  - When `ENVIRONMENT=production`, enforces authoritative `Date.now()`, ignores caller-supplied `nowMs` overrides, and rejects `setTestClockMs` with `test_clock_forbidden_in_production`.
  - Unauthenticated HTTP query/body/header timestamp overrides cannot manipulate production JWT, nonce, posture, policy, risk, TTL, or lock-alarm evaluations (`F15`).

---

## 4. Posture, Zero Trust PDP & Deterministic Risk Engine

### Device Security Posture (`F1`, `F6`)
- **Genuine Edge Posture (`source = 'cf_warp'`):** Calls `${CF_ACCESS_TEAM_DOMAIN}/cdn-cgi/access/get-identity` using `X-Device-Access-Jwt` (or matching session assertion) bound to the target employee's `(issuer, subject)` and verifies `device_id === devices.cf_device_id`.
- **Simulated Dev Posture (`source = 'simulated_agent'`):** Strictly restricted to `ENVIRONMENT=development` with `SIMULATED_POSTURE_ENABLED=true`; rejected unconditionally in production (`403`).
- Validates canonical check types (`warp_connected`, `disk_encryption`, `firewall`, `os_compliance`), rejects duplicate or future (`> +60s`) rule timestamps, and treats `UNKNOWN` or `STALE` signals fail-closed.

### PEP / PDP Enforcement & Risk Scoring (`F2`, `F3`, `F7`, `F10`, `F13`, `F14`, `P8-10`)
- **Policy Precedence & Validation:** Strict input validation on `POST`/`PATCH` and fail-closed PDP row revalidation; evaluates zone-specific and organization-wide (`zone_id IS NULL`) active policies together without allowing expired strict policies to fall through, enforcing `DENY` overrides and accurate overnight UTC time windows (`startHourUtc > endHourUtc`).
- **Deterministic Risk (`0–100`, `LOW`/`MEDIUM`/`HIGH`/`CRITICAL`):**
  - `RiskWindowDO` atomically reserves attempts (`reserveRiskAttempt` / `finalizeRiskEvent`) to eliminate concurrent velocity TOCTOU races (`F4`).
  - Tracks repeated failures (`5m`, cap `35`), request frequency (`5m`, cap `25`), posture deficits & persistent `PASS -> FAIL/STALE/UNKNOWN` downgrades (`F14`, cap `35`), off-hours timing (cap `20`), and multi-zone/device/untrusted device activity (`15m`, cap `25`), capped at `100`. `risk_dependency_error` always forces `DENY` (`F2`).
- **Response Sanitization (`F10`):** Enforcement endpoints (`POST /api/access/evaluate`, `POST /api/locks/:doorId/access`) return minimal enforcement status/reason codes (`zone:unlock` only for Phase 8 actuation), restricting full diagnostic policy/risk records to `GET /api/decisions` / `:id` under `decisions:diagnostics`.

---

## 5. Smart Lock State Safety, Fencing, Admin Reconciliation & Audit Immutability

### Request Fencing & Idempotency (`P8-1`, `P8-4`, Batch D)
- `POST /api/locks/:doorId/access` records an idempotent fencing row in D1 `lock_access_requests` keyed by `(org_id, request_id)` with `requestFingerprint` (binding door, zone, actor, employee, device, action, and timestamp bucket) before issuing `unlockDoor` to `LockCoordinatorDO`.
- Pre-proof failures (unverified ECDSA signature) never pollute `lock_access_history` and are rate-limited (`10 / 60s` per `(orgId, actorAdminId)`) inside `RiskWindowDO` (`ratelimit` namespace) before D1 `security_events` persistence (`P8-5`).
- Verified PDP `ALLOW` transitions require bounded integer `relockTtlSec` (`1..300`, `P8-9`) and schedule `LockCoordinatorDO.alarm()` for deterministic auto-relock.

### Crash-Safe Admin Intent Reconciliation (`P8-2`, `P8-3`, Batch E1)
- Administrative lock/registry mutations (`DOOR_REGISTERED`, `DOOR_UPDATED`, `DOOR_DEACTIVATED`, `DOOR_MANUAL_LOCK`, `ZONE_LOCKDOWN_ACTIVATED`, `ZONE_LOCKDOWN_RELEASED`) write a mutable durable intent row in `lock_admin_action_intents` (`PENDING` -> `DO_COMMITTED` | `FAILED` -> `FINALIZED`) before invoking `LockCoordinatorDO`.
- If D1 post-commit audit batching fails (`503 audit_persistence_pending`), reading admin actions (`GET /api/locks/admin-actions`) or re-attempting automatically reconciles `DO_COMMITTED` intents into append-only `lock_admin_actions` (`FINALIZED`), while `FAILED` DO operations never create spurious audit rows.

### Append-Only Audit Immutability (`P8-12`, Migration `0017`)
- Migration `0017_batch_e3_audit_immutability.sql` installs SQLite `BEFORE UPDATE` and `BEFORE DELETE` triggers (`prevent_lock_access_history_update`, `prevent_lock_access_history_delete`, `prevent_lock_admin_actions_update`, `prevent_lock_admin_actions_delete`) that raise `ABORT` on both `lock_access_history` and `lock_admin_actions`.
- This blocks direct updates, direct deletes, and `ON DELETE CASCADE` deletions from parent `organizations` rows once audit history exists.

---

## 6. WebSocket Telemetry Revocation Barriers & Bounded Leases (`P8-6`, `P8-7`, `E2.1–E2.3`, `MEDIUM-1`)

- **Ticket & Origin Verification:** `POST /api/ws/ticket` issues a 30s single-use ticket bound to `admin_id` and `issued_revocation_gen`. `GET /ws/locks` accepts exact same-origin, explicit `env.ALLOWED_ORIGIN`, or Origin-less CLI requests; rejects foreign/malformed/`null` origins (`403`) without consuming tickets; and forwards verified upgrades to `LockCoordinatorDO`, which re-validates ticket expiration, lockdown status, and generation inside its DO gate. All client-initiated WS frames are rejected (`1008`, read-only telemetry).
- **Two-Phase Revocation Barrier (`beginTelemetryRevocationBarrier`):** Emergency lockdown (`POST /api/zones/:zoneId/lockdown`) and telemetry revocation (`POST /api/zones/:zoneId/telemetry/revoke`) first acquire the serialized `LockCoordinatorDO` barrier, increment the DO generation, close open sockets (`4003`), persist pending revocation state, and only then commit D1 `telemetry_revocation_gen` / `telemetry_revocation_pending` atomically with ticket invalidation and `security_events` logging.
- **Three-Phase Broadcast Protocol & Bounded Leases:**
  1. **Phase 1 (DO Gate):** Snapshots DO `telemetry_generation` and validates non-pending state.
  2. **Phase 2 (D1 Check & Conditional Lease Renewal):** Queries authoritative D1 zone `status`, `telemetry_revocation_gen`, `telemetry_revocation_pending`, and renews the short-lived **`TELEMETRY_LEASE_TTL_MS = 4,000 ms`** lease conditionally only when `status = 'normal' AND telemetry_revocation_pending = 0 AND telemetry_revocation_gen = ?`. Idle sockets past `4,000 ms` re-authorize cleanly in Phase 2 against D1 instead of dropping preemptively (`MEDIUM-1`), failing closed if D1 is unavailable or revocation/lockdown occurred.
  3. **Phase 3 (DO Re-entry):** Re-acquires the DO gate before `ws.send()` (zero `await`s between final authorization and `ws.send()`), verifying generation unchanged, no pending revocation, valid lease expiry, and elapsed Phase 2 D1 authorization age **`<= MAX_BROADCAST_D1_AUTH_AGE_MS (2,000 ms)`**.
- **Known Asymmetric-Outage Limitation:** If a `broadcastTelemetry` call reads valid D1 state in Phase 2 immediately before an admin revocation commits in D1 while the DO is temporarily unreachable to the revocation barrier (`503 telemetry_revocation_incomplete`, `revocationState: 'pending_do_reconciliation'`), any already-started broadcast reaching that DO on recovery cannot obtain lease renewal once `telemetry_revocation_pending = 1` and aborts once its authorization exceeds the **`2,000 ms`** maximum auth age (`<= 2,000 ms` residual bound inside the `4,000 ms` lease).

---

## 7. Security Boundaries & Current Limitations
- **Pending Live Staging Integration:** Cloudflare Access JWKS (`/cdn-cgi/access/certs`), WARP posture (`/cdn-cgi/access/get-identity`), and hostname Access WebSocket proxying have been verified locally with Miniflare and mocked HTTP fetchers, **not** yet against a live Cloudflare tenant (see [STAGING_CHECKLIST.md](file:///d:/Projects/AEGISGATE/docs/STAGING_CHECKLIST.md)).
- **Software Key Custody vs. Hardware Attestation:** Browser Web Crypto ECDSA P-256 non-extractable keys in IndexedDB simulate hardware device proof cleanly without TPM/Secure Enclave/WebAuthn hardware attestation (`Phase 9` / future scope).
- **Phase 9 Audit Chaining:** `AuditCheckpointDO` skeleton exists in code, while full cross-table hash-chained `audit_logs` + signed `audit_checkpoints` enforcement remains queued for Phase 9.
- **No Physical Hardware / Compliance Claims:** Virtual doors operate solely inside `LockCoordinatorDO`; no physical relays, fire-marshal fail-safes, or SOC 2 / ISO 27001 / UL certifications are claimed.
