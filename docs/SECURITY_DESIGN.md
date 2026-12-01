# Security Architecture & Threat Model

## 1. Zero Trust Security Principles

AEGISGATE enforces four core Zero Trust tenets across every cyber-physical request:
1. **Verify Explicitly:** Never trust a badge ID, IP address, or prior login alone. Every unlock/admin call requires verified user identity, active RBAC permission, trusted device proof, current posture compliance, and acceptable dynamic risk.
2. **Least Privilege & Zone Isolation:** Permissions are scoped to explicit `(zone_id, action)` pairs with optional role expiration (`expires_at`) and time-of-day policy windows.
3. **Assume Breach:** Requests fail closed (`DENY`) on missing claims, expired signatures, unreachable posture data for high-sensitivity zones, or internal policy/storage errors.
4. **Continuous Assessment & Automated Containment:** Posture degradation or anomalous velocity automatically triggers device quarantine, zone lockdown, or session revocation.

---

## 2. Identity, Cryptography & Trust Verification

### Perimeter vs. Application-Level Employee Authentication
AEGISGATE separates edge SSO from application-level authorization:
- **Perimeter Auth (Cloudflare Access — Production):** All public endpoints sit behind a **hostname-based (self-hosted) Cloudflare Access application**. Cloudflare Access authenticates users via the corporate IdP (or service clients via `CF-Access-Client-Id` / `CF-Access-Client-Secret`) and injects `Cf-Access-Jwt-Assertion`. AEGISGATE does **not** store passwords or run an independent production login portal.
- **Static Assets Compatibility:** Because Workers Static Assets uses an internal router that strips `ctx.access` (`undefined`), `wrangler.jsonc` sets `run_worker_first: ["/api/*", "/ws/*"]` and the Worker validates `Cf-Access-Jwt-Assertion` directly against the team JWKS (`https://<team>.cloudflareaccess.com/cdn-cgi/access/certs`, cached) and `aud` tag.
- **Application-Level Identity & Auth:** The Worker maps the verified JWT `email`/`sub` to `employees`, enforces `employees.status === 'active'`, evaluates zone-scoped RBAC (`employee_roles` → `role_permissions`), and blocks suspended employees even if their edge Access cookie is still valid.
- **Local Development Mode:** Strictly enabled only when `ENVIRONMENT=development` and `CF_ACCESS_DEV_BYPASS=true` in local Wrangler vars; production rejects dev tokens unconditionally.

### WebSocket Access Limitation & Protection Strategy
- **Cloudflare Limitation:** Direct Worker-destination Access policies (including one-click "Enable Cloudflare Access" on a Worker) do **not** support WebSocket upgrades and fail with HTTP `403` before identity checks.
- **Protection Strategy:**
  1. Deploy behind a **hostname-based (self-hosted) Cloudflare Access application** so `/ws/*` upgrades reach the Worker.
  2. Require `run_worker_first: ["/api/*", "/ws/*"]` so the Worker intercepts every upgrade before asset routing.
  3. Issue short-lived, single-use WebSocket tickets (`POST /api/ws/ticket`, 30 s TTL, bound to `employee_id`) over authenticated HTTPS; `/ws/locks` validates both `Cf-Access-Jwt-Assertion` (or `CF_Authorization`) and the ticket before upgrading to `LockCoordinatorDO`.
  4. Enforce **read-only server-to-client telemetry** over WebSockets (all mutations use authenticated `POST /api/...` endpoints), and close active sockets on employee suspension or ticket expiry.

### Cryptographic Device Identity vs. Device Posture Verification
- **Cryptographic Device Identity (Real Proof of Key Possession):** During enrollment, the client generates a non-exportable **ECDSA P-256** keypair via the browser **Web Crypto API** (`SubtleCrypto`) and registers the public JWK in `devices`. Each access request signs `attempt_nonce || timestamp_ms || device_id || lock_id`; the Worker verifies the signature, `±60s` timestamp window, and `RiskWindowDO` nonce uniqueness. This proves key possession and prevents replay—it does **not** verify endpoint OS health.
- **Device Security Posture (Genuine vs. Simulated):**
  - *Genuine Edge Posture (`source = 'cf_warp'`):* Evaluated by Cloudflare WARP + Access Device Posture at the edge and retrieved via `/cdn-cgi/access/get-identity`.
  - *Simulated Posture (`source = 'simulated_agent'`):* Self-asserted telemetry from the React/CLI simulator for testing; explicitly flagged untrusted for restricted production zones.

### Transactional Audit Integrity & Independent Checkpoints
- **Org-Scoped Atomic Linear Chaining:** `audit_logs` enforces `UNIQUE(org_id, prev_hash)` (per-org genesis `'0'.repeat(64)`) and executes `access_attempts`, `risk_assessments`, and `audit_logs` writes inside an atomic `env.DB.batch([...])` transaction (retrying on `UNIQUE` tip collision). Each entry computes:
  `record_hash = SHA-256(org_id || prev_hash || id || actor_id || event_type || payload_json || created_at)`
- **Independent Checkpoints (D1-Only Tamper Detection):** Every `N` records (or on critical containment events), the Worker records an HMAC-SHA256-signed tip snapshot (`org_id`, `last_seq`, `tip_hash`, `signature_hmac`) in `audit_checkpoints` and the tenant's `AuditCheckpointDO`. This detects D1-only row edits, forks, or table truncation/rollback, but does **not** protect against a complete Cloudflare account compromise (where an attacker controls both D1 and DO storage/secrets).

### Controlled External Session Revocation
- **Scoped Automated Playbooks:** Autonomous anomaly responses act strictly within AEGISGATE (`quarantine_device`, `suspend_employee` in D1, `lockdown_zone` in `LockCoordinatorDO`) so noisy/simulated alerts cannot trigger enterprise-wide SaaS lockouts.
- **Admin-Only Global Revocation:** Calling Cloudflare's `POST /accounts/{account_id}/access/organizations/revoke_user` is a **controlled administrative operation** requiring `security_admin` permission, explicit confirmation + reason, `ENABLE_CF_GLOBAL_REVOKE=true`, a scoped API token secret, and mandatory audit logging.

---

## 3. Dynamic Risk & Policy Evaluation Model

### Risk Score (`0–100`, Deterministic & Explainable)

| Risk Factor | Condition | Weight |
|---|---|---|
| **Posture Deficit** | Missing disk encryption, disabled firewall, outdated OS, or no screen lock | `0–35` |
| **Zone Criticality** | `sensitivity_level` (`1` low → `5` restricted vault/server room) | `5–25` |
| **Temporal Anomaly** | Access outside policy `allowed_hours_json` | `0–15` |
| **Failure Velocity** | `>= 3` denied attempts in last 5 min (`RiskWindowDO`) | `0–20` |
| **Impossible Travel** | Access across different facilities within `< 15 min` (`RiskWindowDO`) | `0–30` |

*Clamped to `100`.*

### Policy Decision Gates
1. **Hard-Deny Gates (evaluated first):** Employee not `active`, device not `trusted`, invalid device signature, lock in `lockdown`/`offline`/`tampered`, or critical posture violation (e.g., `jailbreak_detected == true`).
2. **RBAC & Policy Match:** Employee must hold a valid permission for the target zone and satisfy the matched policy's `min_posture_score`.
3. **Risk Threshold Action:**
   - `risk_score <= policy.max_risk_score` → **`ALLOW`** (issues unlock command to `LockCoordinatorDO`).
   - `policy.max_risk_score < risk_score <= 75` → **`STEP_UP`** (denies immediate unlock; logs challenge requirement).
   - `risk_score > 75` or anomaly threshold breached → **`DENY`** + emits `security_alert` + executes automated playbook.

---

## 4. Threat Model & Mitigations (STRIDE)

| Threat / Attack Vector | STRIDE | Impact | Mitigation |
|---|---|---|---|
| **Forged/Spoofed Identity Headers** | Spoofing | Unauthorized facility unlock | Validate `Cf-Access-Jwt-Assertion` signature + `aud` + `exp` against team JWKS on `run_worker_first` routes; never rely on `ctx.access` or raw identity headers. |
| **WebSocket Hijacking / Stale WS Auth** | Spoofing / Elevation | Unauthorized telemetry or stale session | Hostname-based Access app + short-lived single-use WS tickets (`/api/ws/ticket`) + read-only WS frames + forced close on suspension. |
| **Access Request Replay** | Spoofing / Repudiation | Attacker replays captured unlock HTTP call | Require ECDSA P-256 signature over `nonce + timestamp_ms + lock_id`; enforce `±60s` clock window and nonce deduplication in `RiskWindowDO`. |
| **Fake Device Posture Payload** | Tampering | Compromised endpoint claims healthy posture | Require `source = 'cf_warp'` (`/cdn-cgi/access/get-identity`) for sensitive zones in production; treat `simulated_agent` as untrusted demo telemetry. |
| **TOCTOU / Lock Race Condition** | Tampering | Unlock slips through simultaneously with admin lockdown | Route all lock state reads/writes through single-writer `LockCoordinatorDO`; `lockdown` overrides pending unlocks immediately. |
| **Privilege Escalation / Self-DoS** | Elevation / DoS | Non-admin alters policy or triggers global CF revoke | Enforce server-side zone RBAC; keep automated playbooks local and restrict CF `revoke_user` to explicit `security_admin` action. |
| **D1 Quota Exhaustion DoS** | Denial of Service | Flood of invalid requests exhausts 100k/day D1 writes | Reject unauthenticated requests at CF Access edge; absorb rate-limit/burst/nonce tracking inside `RiskWindowDO` before D1 persistence. |
| **Audit Chain Fork / D1 Tampering** | Repudiation | Concurrent writers fork chain or D1 table altered | Org-scoped transactional `env.DB.batch()` + `UNIQUE(org_id, prev_hash)` + `AuditCheckpointDO` checkpoints (mitigates D1-only tampering, not full account compromise). |
| **Secret Exposure in Repo/Logs** | Info Disclosure | CF API tokens or checkpoint keys leaked | Store secrets strictly via `wrangler secret put` and GitHub Secrets; never log headers, tokens, or private keys. |

---

## 5. Security Boundaries & Non-Claims

- **Simulated Telemetry Limitation:** In local dev or demo mode without Cloudflare WARP, posture payloads come from the React/CLI simulator and are self-asserted by the simulator client; production deployments must restrict sensitive zones to `source = 'cf_warp'`.
- **No Compliance Certification:** AEGISGATE does not claim SOC 2, ISO 27001, PCI-DSS, or UL physical-security certification.
- **No Physical Fail-Safe Hardware:** Real deployments require physical fire-marshal fail-safe/fail-secure lock hardware, which is outside this software-only MVP.
