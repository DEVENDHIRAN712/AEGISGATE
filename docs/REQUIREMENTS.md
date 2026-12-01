# System Requirements

## 1. Functional Requirements

| ID | Capability | Requirement Description | Acceptance Criteria |
|---|---|---|---|
| **FR-01** | Employee Identity & Auth | Delegate perimeter auth to hostname-based Cloudflare Access (`Cf-Access-Jwt-Assertion` verified via team JWKS), then enforce application-level employee status (`active`) and isolated dev-mode auth offline. | Unauthenticated `/api/*` and `/ws/*` requests fail closed (`401`); suspended employees are denied even with a valid edge JWT. |
| **FR-02** | Role & Permission Management | Support CRUD for roles, zone-scoped permissions (`unlock`, `lockdown`, `admin`, `security_admin`, `audit_read`), and employee-role assignments with optional expiration. | Least-privilege check denies access if employee lacks active permission for the target zone/action. |
| **FR-03** | Device Registration & Trust | Register devices with an asymmetric public key (ECDSA P-256 via Web Crypto) for cryptographic request identity, independent of endpoint posture, and manage trust states (`pending`, `trusted`, `quarantined`, `revoked`). | Only `trusted` devices with valid ECDSA signatures (`nonce + timestamp_ms`) pass device identity verification. |
| **FR-04** | Device Security Posture | Evaluate posture attributes (`os_version`, `disk_encrypted`, `firewall_enabled`, `screen_lock`, `warp_connected`, `jailbreak_detected`) tagged by verification source (`cf_warp` vs. `simulated_agent`). | Posture evaluator scores `0–100`; high-sensitivity zones require `source = 'cf_warp'` in production. |
| **FR-05** | Context-Aware Policy Engine | Evaluate access requests against ordered Zero Trust policies combining role, zone sensitivity, posture threshold, max risk score, and allowed time/day windows. | Every decision returns deterministic `ALLOW`, `STEP_UP`, or `DENY` with matched `policy_id` and human-readable reasons. |
| **FR-06** | Dynamic Risk Assessment | Compute per-request risk (`0–100`) from posture deficits, zone criticality, off-hours access, recent denials, and velocity anomalies. | Risk breakdown (factor weights + total score) is persisted per attempt and visible in the UI. |
| **FR-07** | Suspicious Activity Detection | Detect burst failures (brute force), impossible travel (rapid unlocks across distant zones), posture downgrade mid-session, and quarantined-device attempts. | Sliding-window detector emits `security_alerts` with severity (`low`, `medium`, `high`, `critical`). |
| **FR-08** | Automated Security Responses | Trigger scoped local playbooks automatically (`quarantine_device`, `suspend_employee`, `lockdown_zone`); keep external CF Access `revoke_user` as a gated, admin-only action. | Automated actions contain threats locally without unintended enterprise-wide SaaS lockouts; admin revocation logs explicit reason. |
| **FR-09** | Smart Lock Simulation | Provide digital-twin smart locks (`locked`, `unlocked`, `lockdown`, `offline`, `tampered`) with auto-relock timers, manual override, fault injection, and ticket-authenticated read-only WebSocket broadcasts. | Concurrent commands serialize cleanly; unlocked doors auto-relock via Durable Object Alarms; UI receives live state updates. |
| **FR-10** | Centralized Audit & Monitoring | Log all auth, policy, posture, lock, alert, and admin events in a transactional SHA-256 hash-chained D1 audit table with independent signed checkpoints. | Audit log filterable by actor, zone, decision, and time; verifier detects row edits, chain forks, or table truncation. |

---

## 2. Non-Functional Requirements

| Category | Requirement | Target / Free-Tier Constraint |
|---|---|---|
| **Security (Fail-Closed)** | Missing/expired JWT, missing posture on high-security zones, or DO/D1 errors must default to `DENY`. | 100% fail-closed policy path |
| **Compute Latency** | Worker request handling must fit Cloudflare Workers Free Plan CPU limits. | `< 10 ms` CPU time/invocation; `100k` dynamic req/day; `< 50` subrequests (static assets unlimited) |
| **D1 Free-Tier Budget** | Read/write/storage patterns must remain within D1 Free Plan quotas. | `<= 5M` rows read/day; `<= 100k` rows written/day; `<= 500 MB`/DB (`5 GB`/acct); `<= 50` queries/invocation; 7-day Time Travel |
| **DO Free-Tier Budget** | Use WebSocket Hibernation and scoped DO instances within Free Plan quotas. | `<= 100k` DO req/day; `<= 13,000` GB-s/day; `<= 5 GB`/acct (`1 GB`/SQLite DO Free; `10 GB` Paid); `8 MB` max string/BLOB/row; `32 MiB` WS message |
| **Consistency** | Lock state transitions, velocity counters, and audit chains must prevent concurrent race conditions. | Single-writer DO per zone/lock; atomic D1 `batch()` + unique `prev_hash` |
| **Reliability & Testing** | Core policy, risk, crypto, and simulator logic must be unit- and integration-tested. | Automated Vitest suite running via Wrangler/Miniflare |
| **Maintainability** | Strict TypeScript across frontend and Worker; shared Zod/type contracts. | Zero `any` in security-critical modules |

---

## 3. Real Integrations vs. Simulated Features

| Domain | Actual Integration (Real) | Simulated / Emulated in MVP | Upgrade Path Beyond MVP |
|---|---|---|---|
| **Perimeter Auth (SSO)** | Hostname-based Cloudflare Access JWT (`Cf-Access-Jwt-Assertion`) validated via team JWKS + Access Service Tokens | Local dev JWT issuer strictly gated behind `ENVIRONMENT=development` | Connect corporate Okta/Entra ID/Google Workspace in CF Zero Trust |
| **App Identity & RBAC** | Real D1 `employees`, RBAC permissions, and application-level suspension checks | Seeded demo workforce directory (no HRIS sync) | SCIM/HRIS automated provisioning & deprovisioning |
| **Device Identity** | Real browser/client Web Crypto ECDSA P-256 keypair enrollment & signed anti-replay proofs | None (cryptographic proof is real in both local dev and production) | Hardware-backed TPM / WebAuthn platform authenticators |
| **Endpoint Posture** | Real Cloudflare WARP posture claims via `/cdn-cgi/access/get-identity` (`source = 'cf_warp'`) | Interactive Device Posture Simulator (`source = 'simulated_agent'`) in React UI/CLI | Mandatory `cf_warp` + CrowdStrike/Intune fleet posture integrations |
| **Session Revocation** | Real Cloudflare API `POST /accounts/{id}/access/organizations/revoke_user` (admin-triggered only) | Local D1/DO quarantine & suspension state for automated playbooks | Scoped enterprise IdP session revocation workflows |
| **Smart Locks & Doors** | None (explicitly prohibited in MVP) | `LockCoordinatorDO` digital-twin state machine, tamper/battery faults, WebSocket UI | Replace DO actuator adapter with mTLS/MQTT edge gateway |
| **Physical Badges / BLE** | None | Simulated badge tap / unlock trigger in React UI | NFC/BLE hardware reader bridge |
| **Alerting / SIEM** | D1 `security_alerts` + real-time DO WebSocket push to console | Email/PagerDuty/Slack delivery stubbed as logged notification events | Add Cloudflare Queues / webhook connectors (paid or external) |

---

## 4. Explicit Out-of-Scope & Limitations

- **No Physical Hardware Integration:** No GPIO, serial, Wiegand, OSDP, BLE, or physical relay control.
- **50-User Zero Trust Free Cap:** Cloudflare Zero Trust Free Plan supports up to 50 seats and 24-hour Cloudflare dashboard log retention (mitigated by storing AEGISGATE audit logs in D1).
- **No Unbounded Background Workers:** No Cloudflare Queues (paid feature) or Cron-heavy polling; auto-relock and window expiration use Durable Object Alarms.
- **No Compliance Certification:** System demonstrates Zero Trust controls; it is not audited for SOC 2, ISO 27001, FedRAMP, or PCI-DSS.
