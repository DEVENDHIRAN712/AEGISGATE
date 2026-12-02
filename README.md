# AEGISGATE

**A Context-Aware Zero Trust Security Platform for Connected Access-Control Infrastructure**

> **Status:** Phases 0–8, Security Remediation Batches A–E3, and Final Hardening A–C implemented and verified locally (`Vitest` / Miniflare D1 & Durable Objects). **Live Cloudflare Access / WARP staging integration is still pending** — see [STAGING_CHECKLIST.md](file:///d:/Projects/AEGISGATE/docs/STAGING_CHECKLIST.md). Not yet verified in a live production tenant.

---

## 1. Architecture Overview

AEGISGATE bridges enterprise Zero Trust identity and posture controls with simulated physical lock infrastructure on Cloudflare's serverless edge:

1. **Frontend Console (`web/`):** React 19 + TypeScript + Vite SPA served via Workers Static Assets, including browser Web Crypto ECDSA P-256 non-extractable device key generation/signing (`AEGISGATE-REQ-V2`) backed by IndexedDB.
2. **Edge API & Security PEP (`worker/index.ts`, `worker/auth/`, `worker/policy/pep.ts`):** `wrangler.jsonc` configures `run_worker_first: ["/api/*", "/ws/*"]` so every API call and WebSocket telemetry upgrade hits the Worker first to validate Cloudflare Access JWTs (`Cf-Access-Jwt-Assertion`), CORS/Origin rules, RBAC permissions, bounded bodies (`<= 65,536` bytes), and ECDSA P-256 V2 device signatures.
3. **Cloudflare D1 (`migrations/0001`–`0018`):** Stores organization-scoped identity/RBAC mappings, devices, posture evaluations, policies, risk assessments, security events, virtual doors (`smart_locks`), request fencing (`lock_access_requests`), crash-safe admin intents (`lock_admin_action_intents`), WebSocket tickets (`ws_telemetry_tickets`), and append-only trigger-protected audit logs (`lock_access_history`, `lock_admin_actions`).
4. **SQLite-Backed Durable Objects (`worker/do/`):**
   - `LockCoordinatorDO`: Single-writer zone/door state machine (`LOCKED`, `UNLOCKED`, `LOCKDOWN`, `OFFLINE`), DO Alarms automatic relock, production-clock enforcement, and WebSocket Hibernation telemetry guarded by a two-phase revocation barrier, three-phase broadcasts, and bounded D1 leases.
   - `RiskWindowDO`: Namespace-isolated (`nonce`, `risk`, `ratelimit`) SQLite counters via collision-safe `encodeDoKey`, replay nonce deduplication, atomic velocity reservation, pre-proof rate limiting, and production clock trust.
   - `AuditCheckpointDO`: Skeleton reserved for Phase 9 centralized audit checkpointing.

---

## 2. Implemented Features Across Phases 0–8 & Security Batches A–E3

| Phase / Batch | Delivered Capabilities |
|---|---|
| **Phases 0–2.1** | Architecture docs, Vite/Wrangler/D1/DO setup, hostname-based Cloudflare Access RS256 JWKS auth, strict `(issuer, subject)` external identity mapping, multi-org admin scoping, isolated dev-only HS256 auth |
| **Phase 3** | Multi-tenant employee management, operational RBAC roles/permissions with privilege-escalation guards, facility zones, employee-zone grants, composite `(org_id, id)` FK tenant isolation |
| **Phase 4** | Browser Web Crypto ECDSA P-256 non-extractable keys in IndexedDB, single-use enrollment challenges, device trust lifecycle (`pending`, `trusted`, `quarantined`, `revoked`), `RiskWindowDO` replay prevention |
| **Phase 5** | Cloudflare Access WARP posture provider (`/cdn-cgi/access/get-identity`, `cf_warp`), dev-only simulated posture (`simulated_agent`, rejected in production), canonical 4-signal validation, forged-header guard |
| **Phases 6–6.1** | Versioned & prioritized Zero Trust policies, separated PEP/PDP enforcement, explicit actor vs. employee vs. device identity checks, deterministic policy tie-breaking |
| **Phase 7** | Deterministic `0–100` Adaptive Risk Engine (`v1.0.0-deterministic`), isolated 5m/15m `RiskWindowDO` windows, `max_risk_score` policy gate, `risk:read` summaries |
| **Phase 8** | Virtual smart lock registry, `LockCoordinatorDO` digital twin, PEP/PDP-gated `POST /api/locks/:doorId/access`, DO Alarm auto-relock (`1..300s`), emergency lockdown/release, read-only WS telemetry (`/api/ws/ticket` -> `/ws/locks`) |
| **Batches A–C** | `F1–F16` remediations: employee `(issuer, subject)` + `cf_device_id` binding, risk fail-closed, zone-precedence/deny-overrides, atomic risk reservation, `security_events`, `<= 65 KiB` body limit, overnight UTC windows, diagnostic redaction (`F10`), **`AEGISGATE-REQ-V2`** signing (rejecting `V1`), posture downgrade persistence, DO tenant binding |
| **Batches D, E1–E3, Hardening A–C** | DO-first request fencing (`P8-1`, `P8-4`), `zone:unlock`-only actuation (`P8-10`), durable admin action intent reconciliation (`P8-2`, `P8-3`), pre-proof rate limiting (`P8-5`), WS Origin & ticket race protection (`P8-6`, `P8-7`), serialized revocation barriers & 4s/2s bounded telemetry leases with healthy idle renewal (`MEDIUM-1`), production server/DO clock trust (`F15`, `P8-9`, `LOW-1`), collision-safe `encodeDoKey` (`P8-12`, `LOW-1`), append-only audit immutability triggers (`0017`), CORS & non-101 WS security headers (`LOW-2`), full `0001`–`0018` migration compatibility & integration test coverage |

---

## 3. Technology Stack

- **Frontend:** React 19, TypeScript 5.8, Tailwind CSS v4, Vite 8 (`@cloudflare/vite-plugin`), Web Crypto API + IndexedDB
- **Backend / Edge:** Cloudflare Workers, Cloudflare D1 (SQLite migrations `0001`–`0018`), SQLite-backed Durable Objects (`LockCoordinatorDO`, `RiskWindowDO`, `AuditCheckpointDO`)
- **Edge Zero Trust:** Cloudflare Access (JWKS RS256 + `/cdn-cgi/access/get-identity` WARP Device Posture)
- **Testing & CLI:** Vitest v5 (`@cloudflare/vitest-plugin` in Miniflare Workers runtime), Wrangler v4

---

## 4. Installation, Configuration & Local Setup

### Prerequisites
- Node.js 20+ and npm

### 1. Install Dependencies
```bash
npm install
```

### 2. Configure Local Environment Variables
Copy `.dev.vars.example` to `.dev.vars` (never commit `.dev.vars` or secrets):
```bash
cp .dev.vars.example .dev.vars
```

| Variable | Local Dev | Production / Staging |
|---|---|---|
| `ENVIRONMENT` | `development` | `production` (enforces Access JWTs, server `Date.now()`, disables test clocks & simulated posture) |
| `ALLOWED_ORIGIN` | `http://localhost:5173` | `https://<your-hostname>` (exact origin only; no `*`) |
| `CF_ACCESS_TEAM_DOMAIN` | `""` (or test team URL) | `https://<team>.cloudflareaccess.com` |
| `CF_ACCESS_AUD` | `""` (or test aud tag) | Cloudflare Access application AUD tag |
| `DEV_AUTH_SECRET` | `32+ char random string` | Unset (ignored unconditionally outside `development`) |
| `SIMULATED_POSTURE_ENABLED` | `true` | `false` |

### 3. Initialize Local D1 Schema & Optional Demo Seed Data
```bash
npx wrangler d1 migrations apply aegisgate-local --local
npx wrangler d1 migrations list aegisgate-local --local
# Optional local demo seed (NEVER apply seeds/local_seed.sql to staging/production):
npx wrangler d1 execute aegisgate-local --local --file=seeds/local_seed.sql
```

### 4. Local Development & Testing Commands
```bash
npm run dev         # Start local Vite + Cloudflare Worker dev server
npm run typecheck   # Run app + worker TypeScript checks
npm run build       # Build Worker + client bundles
npm test            # Execute full Vitest + Miniflare D1/DO integration suite
npx wrangler d1 migrations list aegisgate-local --local
```

---

## 5. Documentation & Staging Checklist

| Document | Scope |
|---|---|
| [PROGRESS.md](file:///d:/Projects/AEGISGATE/docs/PROGRESS.md) | Phase & Security Batch completion tracker, `F15` resolution, current test baseline |
| [SECURITY_DESIGN.md](file:///d:/Projects/AEGISGATE/docs/SECURITY_DESIGN.md) | Zero Trust security model, `AEGISGATE-REQ-V2`, DO isolation/clocks, fencing, revocation barriers/leases, STRIDE |
| [STAGING_CHECKLIST.md](file:///d:/Projects/AEGISGATE/docs/STAGING_CHECKLIST.md) | Step-by-step Cloudflare Access, WARP, D1 migration (`0001`–`0018`), DO compatibility, and smoke-test instructions |
| [ARCHITECTURE.md](file:///d:/Projects/AEGISGATE/docs/ARCHITECTURE.md) | Topology, component responsibilities, and DO vs. D1 partitioning |
| [DATABASE_DESIGN.md](file:///d:/Projects/AEGISGATE/docs/DATABASE_DESIGN.md) | D1 relational tables and Durable Object SQLite schemas |
| [REQUIREMENTS.md](file:///d:/Projects/AEGISGATE/docs/REQUIREMENTS.md) | Functional/non-functional budgets & real vs. simulated boundaries |
| [ROADMAP.md](file:///d:/Projects/AEGISGATE/docs/ROADMAP.md) | Phased delivery roadmap |

---

## 6. Security Boundaries & Limitations
- **No Physical Hardware Integration:** Smart locks, relays, auto-relock timers, and door telemetry exist solely inside `LockCoordinatorDO`; no physical relays, BLE/NFC readers, or fire-marshal fail-safes are connected.
- **Software Device Identity vs. Hardware Attestation:** Web Crypto ECDSA P-256 keys in IndexedDB simulate hardware device proof and do **not** provide TPM/Secure Enclave/WebAuthn hardware attestation.
- **Local Test Doubles vs. Live Cloudflare Edge:** Access RS256 JWKS verification and `/cdn-cgi/access/get-identity` WARP posture calls are verified locally against cryptographic keys and mocked HTTP handlers; live Cloudflare tenant verification must follow [STAGING_CHECKLIST.md](file:///d:/Projects/AEGISGATE/docs/STAGING_CHECKLIST.md).
- **Bounded Asymmetric-Outage Window:** If `LockCoordinatorDO` becomes temporarily unreachable during telemetry revocation after a concurrent broadcast D1 check already began, stale frame delivery is bounded to **`<= 2,000 ms`** (`MAX_BROADCAST_D1_AUTH_AGE_MS`) within the `4,000 ms` lease window (`TELEMETRY_LEASE_TTL_MS`).
- **Pending Phase 9 & Compliance Non-Claims:** Centralized hash-chained `audit_logs` + `AuditCheckpointDO` enforcement remain scheduled for Phase 9. AEGISGATE makes no SOC 2, ISO 27001, PCI-DSS, or UL physical-security compliance claims.
