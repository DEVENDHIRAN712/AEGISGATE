# System Architecture

## 1. High-Level Topology

AEGISGATE uses a **single-Worker edge architecture** backed by **Cloudflare Workers Static Assets**, **Cloudflare D1**, and **Cloudflare Durable Objects**, fronted by **Cloudflare Zero Trust (Access + WARP)** in production.

```mermaid
flowchart TB
    subgraph Client["Client & Operator Layer"]
        UI["React + TypeScript SPA (Admin, Policy, Lock Simulator)"]
        Agent["Device Posture Simulator / Registered Client"]
    end

    subgraph Edge["Cloudflare Edge & Zero Trust (Hostname-Based Access App)"]
        CFAccess["Cloudflare Access + WARP (IdP Auth & Edge Posture)"]
        Worker["Cloudflare Worker (run_worker_first: /api/*, /ws/* + ASSETS)"]
    end

    subgraph Core["Security & Decision Plane (Inside Worker)"]
        Auth["Auth & App-Identity Adapter (JWKS + D1 Employee)"]
        Posture["Device Identity (ECDSA) & Posture Evaluator"]
        Risk["Dynamic Risk Engine"]
        Policy["Zero Trust Policy Engine"]
        Detect["Anomaly Detector & Scoped Playbook Engine"]
    end

    subgraph State["Stateful & Persistent Plane"]
        RiskDO["RiskWindowDO (Sliding-Window Velocity)"]
        LockDO["LockCoordinatorDO (Smart Lock Twin + Read-Only WS)"]
        CheckDO["AuditCheckpointDO (Independent Signed Checkpoints)"]
        D1[("Cloudflare D1 (SQLite: RBAC, Devices, Policies, Audit Chain)")]
    end

    UI -->|"HTTPS + Access Cookie / WS Ticket"| CFAccess
    Agent -->|"Signed Device Request + Posture"| CFAccess
    CFAccess -->|"Cf-Access-Jwt-Assertion (HTTP & Hostname WS)"| Worker

    Worker --> Auth
    Auth --> Posture
    Posture --> Risk
    Risk -->|"Check burst / velocity"| RiskDO
    Risk --> Policy
    Policy -->|"Read RBAC, Policies, Devices"| D1
    Policy -->|"Execute Lock Command"| LockDO
    Policy --> Detect
    Detect -->|"Local Quarantine / Lockdown"| LockDO
    Detect -->|"Atomic batch(): Attempts, Alerts, Audit Chain"| D1
    D1 -.->|"Periodic tip digest"| CheckDO
    UI -.->|"Admin-only explicit revoke"| CFAccess
    LockDO -.->|"WebSocket Hibernation Telemetry Push"| UI
```

---

## 2. Access Evaluation & Lock Command Sequence

Every physical access request (unlock, zone entry, or admin override) passes through a strict **Verify-Score-Decide-Act-Audit** pipeline:

```mermaid
sequenceDiagram
    actor User as Employee / Simulator
    participant Edge as Cloudflare Access
    participant API as Worker API
    participant RDO as RiskWindowDO
    participant Policy as Risk & Policy Engine
    participant D1 as Cloudflare D1
    participant LDO as LockCoordinatorDO

    User->>Edge: POST /api/access/evaluate (zone, lock_id, device_id, sig, posture)
    Edge->>API: Forward with Cf-Access-Jwt-Assertion
    API->>API: Verify Access JWT (JWKS) + Device ECDSA Proof (nonce/ts)
    API->>D1: Fetch active employee, RBAC roles, device trust, zone, policies
    API->>RDO: Record attempt & query velocity / impossible-travel signals
    RDO-->>API: Burst count, recent zones, anomaly flags
    API->>Policy: Score posture (cf_warp vs simulated), risk (0-100), evaluate policy
    alt Policy == ALLOW
        Policy->>LDO: Command UNLOCK (actor, ttl_sec)
        LDO-->>Policy: State=unlocked, relock_alarm_set
        LDO-->>User: WebSocket broadcast lock state (read-only)
    else Policy == STEP_UP or DENY
        Policy->>Policy: Trigger Anomaly / Scoped Local Playbook if breached
        opt Critical Risk / Tamper
            Policy->>LDO: Command LOCKDOWN
            Policy->>D1: Quarantine device / Insert security_alert
        end
    end
    API->>D1: Atomic batch(): access_attempt + risk_assessment + SHA-256 audit_log
    API-->>User: 200/403 Decision + Risk Breakdown + Lock State
```

---

## 3. Module Definitions & Responsibilities

| Module | Location (Planned) | Responsibilities |
|---|---|---|
| **Frontend Console** | `web/` | React + TypeScript SPA: Security Operations Dashboard, Employee/RBAC Manager, Device & Posture Simulator, Policy Builder, Interactive Smart Lock Twin view (WebSocket), Audit Log Explorer. |
| **API Gateway & Router** | `worker/routes/` | Request routing, Zod validation, security headers, `ASSETS` fallback, WebSocket ticket issuance & upgrade forwarding to `LockCoordinatorDO`. |
| **Auth & App-Identity** | `worker/auth/` | Validates `Cf-Access-Jwt-Assertion` via team JWKS (never `ctx.access`, which Static Assets strips); enriches via `/cdn-cgi/access/get-identity`; maps to D1 `employees.status`; isolated local dev JWT mode. |
| **Device & Posture Module** | `worker/devices/` | Separates cryptographic device identity (ECDSA P-256 key enrollment & anti-replay proof) from posture evaluation (`cf_warp` vs. `simulated_agent` telemetry). |
| **Dynamic Risk Engine** | `worker/risk/` | Computes deterministic risk score (`0–100`) from posture deficits, zone sensitivity, time-of-day, failed-attempt bursts, and rapid cross-zone movement. |
| **Zero Trust Policy Engine** | `worker/policy/` | Evaluates prioritized policies against identity, RBAC permissions, device trust, posture pass/fail, and risk score; outputs `ALLOW`, `STEP_UP`, or `DENY`. |
| **Anomaly & Scoped Response** | `worker/security/` | Evaluates threat patterns (`brute_force`, `impossible_travel`, `posture_downgrade`, `tamper`), writes `security_alerts`, executes local containment only; exposes admin-gated CF Access `revoke_user`. |
| **Smart Lock Simulator (DO)** | `worker/do/LockCoordinatorDO.ts` | Digital twin per facility/zone lock group: maintains authoritative lock state, schedules auto-relock via DO Alarms, accepts simulated tamper/offline faults, broadcasts read-only telemetry via hibernatable WebSockets. |
| **Velocity Tracker (DO)** | `worker/do/RiskWindowDO.ts` | Per-actor/device sliding-window state in DO SQLite: tracks recent failures, replay nonces, and zone timestamps without consuming D1 write quota. |
| **Audit & Checkpoint Module** | `worker/audit/` & `AuditCheckpointDO` | Executes org-scoped transactional SHA-256 hash-chained writes in D1 (`UNIQUE(org_id, prev_hash)`) and stores independent signed tip checkpoints per `org_id` in `AuditCheckpointDO`. |

---

## 4. Justification for Cloudflare Durable Objects

Using Durable Objects selectively keeps AEGISGATE strongly consistent and free-tier compliant:

1. **Preventing Lock State Race Conditions (`LockCoordinatorDO`):**
   - Two concurrent requests (e.g., an employee unlock and an admin lockdown) cannot safely coordinate via D1 alone without optimistic locking retries. A single-writer DO serializes every state transition (`locked` ↔ `unlocked` ↔ `lockdown`) in memory + SQLite storage.
   - **Auto-Relock via DO Alarms:** Automatically returns `unlocked` doors to `locked` after `ttl_sec` with zero external cron jobs.
   - **Real-Time UI via WebSocket Hibernation:** Connected consoles receive instant lock state & alert updates while hibernated WebSockets incur zero compute duration charges.
2. **Protecting D1 Write Quotas (`RiskWindowDO`):**
   - High-frequency rate-limit and velocity checks (sliding 5-minute failure windows, last-seen zone timestamps) happen in DO storage instead of writing ephemeral counters to D1 (preserving D1's 100k rows/day Free Plan cap).

3. **Independent Audit Checkpoints (`AuditCheckpointDO`):**
   - Keyed per `org_id`, storing signed periodic `(last_seq, tip_hash)` checkpoints outside D1 to detect D1-only tampering, truncation, or rollback (note: does not protect against a full Cloudflare account compromise).

**Why not DO for everything?** Relational queries across employees, roles, policies, and filterable audit logs belong in **Cloudflare D1**, where SQL joins, indexes, and 5M reads/day shine.

---

## 5. Deployment, Static Assets & WebSocket Routing

- **Workers Static Assets + `run_worker_first`:** Vite builds `web/` into `./dist`; `wrangler.jsonc` configures:
  `"assets": { "directory": "./dist", "binding": "ASSETS", "not_found_handling": "single-page-application", "run_worker_first": ["/api/*", "/ws/*"] }`.
  Static UI files serve directly from the edge (zero Worker CPU), while `/api/*` and `/ws/*` always invoke the Worker first.
- **Why No `ctx.access`:** Workers using Static Assets run behind an internal asset router Worker that does not propagate `ctx.access` (`undefined`). Therefore, the Worker validates `Cf-Access-Jwt-Assertion` directly via JWKS.
- **Hostname-Based Access & WebSockets:** Worker-destination Access policies reject WebSocket upgrades with HTTP `403`. Production deployments MUST use a **hostname-based (self-hosted) Cloudflare Access application** on a custom domain/route, combined with Worker-validated short-lived WebSocket tickets (`/api/ws/ticket` → `/ws/locks?ticket=...`) and read-only telemetry frames.
- **Local Development & CI/CD:** `wrangler dev` runs the Worker, local D1 SQLite, and local Durable Objects offline with zero cloud spend; GitHub Actions runs typecheck, Vitest, and `wrangler deploy`.
