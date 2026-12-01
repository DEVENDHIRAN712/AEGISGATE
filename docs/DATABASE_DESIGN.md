# Database & State Design

AEGISGATE splits persistence cleanly between **Cloudflare D1 (SQLite)** for relational and audit records, and **Durable Object SQLite storage** for strongly consistent lock states and transient velocity windows.

---

## 1. Entity-Relationship Diagram (Cloudflare D1)

```mermaid
erDiagram
    EMPLOYEES ||--o{ EMPLOYEE_ROLES : assigned
    ROLES ||--o{ EMPLOYEE_ROLES : granted
    ROLES ||--o{ ROLE_PERMISSIONS : contains
    PERMISSIONS ||--o{ ROLE_PERMISSIONS : maps

    EMPLOYEES ||--o{ DEVICES : owns
    DEVICES ||--o{ POSTURE_REPORTS : submits

    ZONES ||--o{ SMART_LOCKS : contains
    ZONES ||--o{ POLICIES : governs

    EMPLOYEES ||--o{ ACCESS_ATTEMPTS : initiates
    DEVICES ||--o{ ACCESS_ATTEMPTS : uses
    SMART_LOCKS ||--o{ ACCESS_ATTEMPTS : targets
    POLICIES ||--o{ ACCESS_ATTEMPTS : evaluates

    ACCESS_ATTEMPTS ||--|| RISK_ASSESSMENTS : produces
    ACCESS_ATTEMPTS ||--o{ SECURITY_ALERTS : triggers
    SECURITY_ALERTS ||--o{ RESPONSE_ACTIONS : executes

    EMPLOYEES {
        TEXT id PK
        TEXT email UK
        TEXT full_name
        TEXT department
        TEXT status
        TEXT cf_user_uid
        INTEGER created_at
    }

    ROLES {
        TEXT id PK
        TEXT name UK
        TEXT description
        INTEGER priority
    }

    PERMISSIONS {
        TEXT id PK
        TEXT resource_action UK
        TEXT description
    }

    EMPLOYEE_ROLES {
        TEXT employee_id PK
        TEXT role_id PK
        INTEGER expires_at
    }

    ROLE_PERMISSIONS {
        TEXT role_id PK
        TEXT permission_id PK
    }

    DEVICES {
        TEXT id PK
        TEXT employee_id FK
        TEXT device_name
        TEXT platform
        TEXT public_key_jwk
        TEXT trust_status
        TEXT cf_device_id
        INTEGER last_seen_at
    }

    POSTURE_REPORTS {
        TEXT id PK
        TEXT device_id FK
        INTEGER posture_score
        TEXT posture_json
        TEXT source
        INTEGER evaluated_at
    }

    ZONES {
        TEXT id PK
        TEXT name UK
        TEXT facility
        INTEGER sensitivity_level
        TEXT status
    }

    SMART_LOCKS {
        TEXT id PK
        TEXT zone_id FK
        TEXT label
        TEXT do_instance_key
        TEXT last_known_state
        INTEGER relock_ttl_sec
    }

    POLICIES {
        TEXT id PK
        TEXT name
        TEXT zone_id FK
        TEXT required_role_id FK
        INTEGER min_posture_score
        INTEGER max_risk_score
        TEXT allowed_hours_json
        TEXT action_on_fail
        INTEGER priority
        INTEGER enabled
    }

    ACCESS_ATTEMPTS {
        TEXT id PK
        TEXT employee_id FK
        TEXT device_id FK
        TEXT lock_id FK
        TEXT matched_policy_id FK
        TEXT decision
        TEXT reason_code
        INTEGER risk_score
        INTEGER attempted_at
    }

    RISK_ASSESSMENTS {
        TEXT id PK
        TEXT attempt_id FK
        INTEGER total_score
        TEXT factors_json
        INTEGER computed_at
    }

    SECURITY_ALERTS {
        TEXT id PK
        TEXT attempt_id FK
        TEXT employee_id FK
        TEXT device_id FK
        TEXT zone_id FK
        TEXT alert_type
        TEXT severity
        TEXT status
        TEXT summary
        INTEGER detected_at
    }

    RESPONSE_ACTIONS {
        TEXT id PK
        TEXT alert_id FK
        TEXT action_type
        TEXT target_type
        TEXT target_id
        TEXT execution_status
        TEXT detail_json
        INTEGER executed_at
    }

    AUDIT_LOGS {
        INTEGER seq PK
        TEXT id UK
        TEXT org_id
        TEXT actor_id
        TEXT event_type
        TEXT target_type
        TEXT target_id
        TEXT payload_json
        TEXT prev_hash
        TEXT record_hash
        INTEGER created_at
    }

    AUDIT_CHECKPOINTS {
        TEXT id PK
        TEXT org_id
        INTEGER last_seq
        TEXT tip_hash
        TEXT signature_hmac
        INTEGER created_at
    }
```

---

## 2. Cloudflare D1 Table Responsibilities & Constraints

| Table | Key Purpose | Key Constraints / Enums |
|---|---|---|
| `employees` | Core workforce identities linked to Cloudflare Access `email` / `cf_user_uid`. | `status` in `('active','suspended','offboarded')` |
| `roles` & `permissions` | RBAC definitions (`unlock`, `lockdown`, `policy_admin`, `device_admin`, `audit_read`). | Composite PKs on `employee_roles` and `role_permissions` |
| `devices` | Registered endpoint inventory storing ECDSA P-256 `public_key_jwk`. | `trust_status` in `('pending','trusted','quarantined','revoked')` |
| `posture_reports` | Historical posture snapshots (`disk_encrypted`, `firewall`, `os_patch`, `warp`). | `posture_score` `0..100`; `source` in `('cf_warp','simulated_agent')` |
| `zones` & `smart_locks` | Physical facility topology and digital-twin lock metadata. | `sensitivity_level` `1..5`; `status` in `('normal','lockdown')` |
| `policies` | Ordered Zero Trust rules per zone (`priority ASC`, lower wins). | `action_on_fail` in `('DENY','STEP_UP')` |
| `access_attempts` | Immutable decision log for every physical unlock/entry request. | `decision` in `('ALLOW','STEP_UP','DENY')` |
| `risk_assessments` | Normalized risk factor breakdown (`factors_json`) tied 1:1 to `access_attempts`. | `total_score` `0..100` |
| `security_alerts` | Anomaly records (`brute_force`, `impossible_travel`, `posture_downgrade`, `tamper`). | `severity` in `('low','medium','high','critical')` |
| `response_actions` | Local containment records (`quarantine_device`, `suspend_employee`, `lockdown_zone`) and admin-only `cf_revoke_user`. | `execution_status` in `('success','failed','skipped_sim')` |
| `audit_logs` | Organization-scoped transactional SHA-256 ledger (`UNIQUE(org_id, prev_hash)` prevents per-tenant chain forks). | `seq` `INTEGER PRIMARY KEY AUTOINCREMENT`, `UNIQUE(org_id, prev_hash)`, `UNIQUE(org_id, record_hash)` |
| `audit_checkpoints` | Org-scoped signed chain-tip snapshots anchored alongside `AuditCheckpointDO` to detect D1-only truncation/rollback. | `UNIQUE(org_id, last_seq)`, `tip_hash`, `signature_hmac` |

---

## 3. Durable Object Storage Schemas

### `LockCoordinatorDO` (Keyed by `zone_id` or facility shard)
Stores authoritative live state in DO SQLite (`locks_state`, `lock_events_ring`):
- `lock_id`: TEXT PK
- `state`: `'locked' | 'unlocked' | 'lockdown' | 'offline' | 'tampered'`
- `battery_pct`: INTEGER (`0–100`, simulated)
- `tamper_flag`: INTEGER (`0 | 1`)
- `unlocked_by`: TEXT | NULL
- `relock_at`: INTEGER | NULL (epoch ms, enforced via `ctx.storage.setAlarm()`)
- `version`: INTEGER (monotonic counter for optimistic UI sync)

### `RiskWindowDO` (Keyed by `employee_id`)
Stores ephemeral sliding-window telemetry in DO SQLite (`recent_attempts`, `last_zone_seen`, `used_nonces`):
- `recent_attempts`: rolling timestamps + `decision` + `lock_id` over last 15 minutes (pruned on read/alarm).
- `last_zone_seen`: `{ zone_id, facility, timestamp_ms }` for impossible-travel velocity detection.
- `used_nonces`: short-lived anti-replay nonces (`±60s` window) and active WS ticket bindings.

### `AuditCheckpointDO` (Keyed by `org_id`)
Stores independent signed checkpoints (`org_id`, `last_seq`, `tip_hash`, `signature_hmac`, `checkpointed_at`) in DO SQLite every `N` audit records (or on critical security actions) to detect D1-only table truncation or chain rewrites.

---

## 4. Indexing & Free-Tier Quota Budget Strategy

### Critical Indexes
- `idx_devices_employee` on `devices(employee_id, trust_status)`
- `idx_posture_device_time` on `posture_reports(device_id, evaluated_at DESC)`
- `idx_policies_zone_prio` on `policies(zone_id, enabled, priority)`
- `idx_attempts_emp_time` on `access_attempts(employee_id, attempted_at DESC)`
- `idx_alerts_status_sev` on `security_alerts(status, severity, detected_at DESC)`
- `idx_audit_org_time` on `audit_logs(org_id, created_at DESC)`

### Verified Cloudflare Free-Tier Limits
- **Cloudflare D1:** `5,000,000` rows read/day (rows scanned), `100,000` rows written/day, `5 GB` storage/account, `500 MB` max/DB (`10` DBs/account), `50` queries/invocation, `7`-day Time Travel.
- **Durable Objects (SQLite-backed):** `100,000` requests/day (HTTP, RPC, WebSocket messages, Alarms), `13,000` GB-s/day compute (hibernated WebSockets incur zero idle duration), `5 GB` total account storage (`1 GB` max per SQLite-backed DO on Free Plan; `10 GB` per DO on Workers Paid; `100` classes/account), `8 MB` max string/BLOB/table row size, `32 MiB` WebSocket message limit.

### Staying Within Free-Tier Budgets
1. **Batch Read per Access Request:** Combine employee, roles, device, and latest posture into 2–3 indexed queries or `env.DB.batch([...])` (well below 50 queries/invocation and keeping scanned rows minimal).
2. **Offload Ephemeral State to DOs:** Failed-attempt counters, replay nonces, and WebSocket heartbeats stay in `RiskWindowDO` / `LockCoordinatorDO`, protecting D1's `100k` rows written/day cap.
3. **Selective Posture Retention:** Persist `posture_reports` only on posture state changes or access evaluations—not periodic polling.
4. **Transactional Hash Chaining & Checkpoints:** Execute `access_attempts`, `risk_assessments`, and `audit_logs` inside an atomic `env.DB.batch([...])` transaction. Because `(org_id, prev_hash)` is `UNIQUE` (seeded with per-org genesis `0x00...00`), concurrent tip conflicts fail atomically and retry cleanly on the new tip without forking the org chain; periodic checkpoints update the org's `AuditCheckpointDO` asynchronously to stay well under `100k` DO requests/day.
