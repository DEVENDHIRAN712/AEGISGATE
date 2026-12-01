# 20-Day MVP Development Roadmap

## Delivery Strategy
The 20-day plan prioritizes a **working vertical slice by Day 14** (Auth, RBAC, Device ECDSA, Risk/Policy, `LockCoordinatorDO`, and core React Console), followed by anomaly/playbook hardening, WebSocket protection, transactional audit checkpoints, and CI verification in Days 15–20.

---

## Phase 1 (Days 1–5): Foundation, Schema & Auth Core

| Day | Deliverables | Verification Criteria |
|---|---|---|
| **Day 1** | Initialize TypeScript workspace (`web/`, `worker/`, `shared/`), `wrangler.jsonc` (`ASSETS` + `run_worker_first: ["/api/*", "/ws/*"]` + D1/DO bindings), Vitest setup. | `wrangler dev` serves SPA + `/api/health`; TypeScript strict build passes. |
| **Day 2** | Author D1 SQL migrations (`0001_init.sql`) for all 16 tables (incl. `UNIQUE(org_id, prev_hash)` on `audit_logs` and `UNIQUE(org_id, last_seq)` on `audit_checkpoints`) + `seed.sql`. | Local D1 migrations apply cleanly; seed queries pass via `wrangler d1 execute --local`. |
| **Day 3** | Implement Auth Adapter: hostname-based CF Access `Cf-Access-Jwt-Assertion` JWKS verification (no `ctx.access`), `/cdn-cgi/access/get-identity` helper, isolated dev JWT mode, D1 `employees.status` check. | Unit tests verify valid JWT, expired/`aud` rejection, suspended employee denial, and fail-closed `401`. |
| **Day 4** | Implement Employee, Role, Permission & Zone CRUD APIs with Zod validation and server-side RBAC middleware. | Integration tests verify least-privilege enforcement (`403` for non-admins). |
| **Day 5** | Implement org-scoped transactional `AuditService` (`env.DB.batch()` + `UNIQUE(org_id, prev_hash)` tip retry) + `/api/audit` query & chain verifier. | Concurrent write test confirms zero chain forks; row-edit test triggers verifier failure. |

---

## Phase 2 (Days 6–10): Core Access Pipeline & Smart Lock Twin (Vertical Slice)

| Day | Deliverables | Verification Criteria |
|---|---|---|
| **Day 6** | Implement Device Registration & ECDSA P-256 signature + `±60s` timestamp verification (cryptographic device identity, distinct from posture). | Tests confirm valid Web Crypto signatures pass; tampered/expired signatures fail (`401`). |
| **Day 7** | Implement Device Posture Evaluator (`posture_reports` scoring `0–100`, critical flag detection, `cf_warp` vs. `simulated_agent` source enforcement). | Unit tests validate scoring and confirm production high-sensitivity gates reject `simulated_agent`. |
| **Day 8** | Implement Dynamic Risk Engine (`0–100` weighted scoring) and Zero Trust Policy Engine (`ALLOW` / `STEP_UP` / `DENY`). | Exhaustive unit test matrix covers hard-deny gates, time windows, and score thresholds. |
| **Day 9** | Implement `LockCoordinatorDO` state machine (`locked`, `unlocked`, `lockdown`, `offline`, `tampered`), DO Alarms for auto-relock, and fault injection API. | DO tests confirm concurrent unlock/lockdown serialization and automatic alarm relock. |
| **Day 10** | Wire end-to-end `/api/access/evaluate` pipeline (Auth → Device ECDSA → Posture → Risk/Policy → `LockCoordinatorDO` → Atomic D1 Audit). | Integration test verifies end-to-end unlock/deny flow and `< 15` D1 queries/request. |

---

## Phase 3 (Days 11–14): Core React Console (Functional MVP Milestone)

| Day | Deliverables | Verification Criteria |
|---|---|---|
| **Day 11** | Build React + TypeScript shell, auth session context, and Security Ops Overview (zones, locks, recent access attempts). | SPA loads via Workers Static Assets (`ASSETS`) and displays live API state. |
| **Day 12** | Build Employee/RBAC Management & Device Registration UI (browser Web Crypto ECDSA keypair enrollment + Device Posture Simulator). | User enrolls a browser device, toggles simulated posture flags, and submits signed requests. |
| **Day 13** | Build Zero Trust Policy Editor & Interactive Smart Lock Twin UI (trigger unlock, inject tamper/battery fault, manual lockdown). | End-to-end UI flow exercises `ALLOW`, `STEP_UP`, `DENY`, and auto-relock cleanly. |
| **Day 14** | **MVP Milestone Gate:** Build Audit Log Explorer (risk factor inspector + chain verifier) and verify full vertical slice in `wrangler dev`. | All 10 core capabilities minimally demonstrable end-to-end with zero console/API errors. |

---

## Phase 4 (Days 15–20): Velocity Detection, WS Hardening, Checkpoints & CI

| Day | Deliverables | Verification Criteria |
|---|---|---|
| **Day 15** | Implement `RiskWindowDO` (sliding-window failure burst counter, replay nonce deduplication, impossible-travel last-zone state) and integrate into `/api/access/evaluate`. | DO tests confirm burst/velocity detection and replay rejection without extra D1 writes. |
| **Day 16** | Implement Anomaly Detector (`brute_force`, `impossible_travel`, `posture_downgrade`, `tamper`) and scoped local playbooks (`quarantine_device`, `suspend_employee`, `lockdown_zone`). | Simulated attack tests emit `security_alerts` and contain targets locally in D1/DO. |
| **Day 17** | Implement admin-only Cloudflare Access `revoke_user` endpoint (`security_admin` RBAC, confirmation + reason, `ENABLE_CF_GLOBAL_REVOKE` guard) + UI modal. | Tests confirm non-admins get `403`, automated playbooks never call external revoke, and admin actions audit-log. |
| **Day 18** | Add short-lived WS ticket endpoint (`/api/ws/ticket`) + read-only WebSocket Hibernation push in `LockCoordinatorDO` & React live alert/lock feed. | WS tests verify ticket validation, live state push, and forced close on employee suspension. |
| **Day 19** | Implement org-scoped `AuditCheckpointDO` + HMAC-signed `audit_checkpoints` snapshots and verify D1-only truncation/tamper detection in Audit Explorer UI. | Test confirms deleting/modifying `audit_logs` rows triggers checkpoint mismatch alert. |
| **Day 20** | GitHub Actions CI/CD workflow, final `wrangler.jsonc` hardening, Cloudflare Free-Tier quota audit (`< 10 ms` CPU, D1/DO limits), final MVP walkthrough. | CI green build; verified Free-Tier budgets and clear real-vs-simulated UI indicators. |

---

## Critical Path & MVP Definition of Done

- **Critical Path:** `D1 Schema (Day 2)` → `JWT Auth & RBAC (Days 3–4)` → `Device ECDSA & Posture (Days 6–7)` → `Risk/Policy + LockCoordinatorDO (Days 8–10)` → `Core React Console (Days 11–14)` → `Security Hardening & CI (Days 15–20)`.
- **MVP Definition of Done:**
  1. Working, testable vertical slice by Day 14 and hardened full MVP by Day 20 in `wrangler dev` (deployable to Cloudflare Free Tier).
  2. Fail-closed auth, ECDSA device proof, `cf_warp` vs. `simulated_agent` posture separation, `RiskWindowDO` anomaly detection, scoped local containment, admin-gated CF revocation, and transactional + checkpointed audit logs verified by automated tests.
  3. Zero paid services, zero physical hardware connections, and all simulated features explicitly labeled in UI and docs.
