import { describe, expect, it } from 'vitest';
import { env } from 'cloudflare:test';
import seedSql from '../../seeds/local_seed.sql?raw';
import type { Env } from '../../worker/env';

const migrationModules = (
  import.meta as unknown as {
    glob: (
      pattern: string,
      opts: { query: string; import: string; eager: boolean },
    ) => Record<string, string>;
  }
).glob('../../migrations/*.sql', {
  query: '?raw',
  import: 'default',
  eager: true,
});

const ORDERED_MIGRATIONS = Object.entries(migrationModules)
  .map(([path, sql]) => ({
    name: path.split('/').pop() ?? path,
    sql,
  }))
  .sort((a, b) => a.name.localeCompare(b.name));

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

async function applyMigrationSql(
  db: D1Database,
  migrationName: string,
  rawSql: string,
): Promise<void> {
  if (migrationName.startsWith('0017_')) {
    const cleaned = stripSqlComments(rawSql)
      .replace(/\r?\n/g, ' ')
      .trim();
    if (cleaned.length > 0) {
      await db.exec(cleaned);
    }
    return;
  }
  await applySqlScript(db, rawSql);
}

const EXPECTED_TABLES = [
  'organizations',
  'employees',
  'admin_identities',
  'organization_memberships',
  'admin_external_identities',
  'permissions',
  'roles',
  'role_permissions',
  'employee_roles',
  'zones',
  'employee_zone_access',
  'devices',
  'device_enrollment_challenges',
  'device_posture_evaluations',
  'device_posture_signals',
  'policies',
  'policy_decisions',
  'risk_assessments',
  'employee_external_identities',
  'security_events',
  'smart_locks',
  'lock_access_history',
  'lock_admin_actions',
  'ws_telemetry_tickets',
  'lock_access_requests',
  'lock_admin_action_intents',
];

const EXPECTED_INDEXES = [
  'idx_organizations_status',
  'idx_employees_org_status',
  'idx_admin_identities_email_status',
  'idx_org_memberships_admin_status',
  'idx_org_memberships_org_status',
  'idx_admin_ext_identities_admin',
  'idx_employees_org_id_unique',
  'idx_roles_org_priority',
  'idx_employee_roles_emp',
  'idx_zones_org_status',
  'idx_emp_zone_access_zone',
  'idx_devices_org_emp_status',
  'idx_devices_org_fingerprint',
  'idx_enroll_challenges_org_status',
  'idx_posture_evals_org_dev_time',
  'idx_posture_signals_org_dev_time',
  'idx_posture_signals_eval',
  'idx_policies_org_zone_prio',
  'idx_policy_decisions_org_time',
  'idx_policy_decisions_actor',
  'idx_risk_assessments_org_time',
  'idx_risk_assessments_org_emp_time',
  'idx_risk_assessments_org_dev_time',
  'idx_devices_org_cf_device_id',
  'idx_emp_ext_identities_emp',
  'idx_security_events_org_time',
  'idx_security_events_org_type',
  'idx_smart_locks_org_zone',
  'idx_lock_history_org_door_time',
  'idx_lock_history_org_zone_time',
  'idx_lock_admin_actions_org_time',
  'idx_ws_tickets_org_zone',
  'idx_lock_access_requests_org_status',
  'idx_lock_admin_intents_org_status',
];

const EXPECTED_TRIGGERS = [
  'prevent_lock_access_history_update',
  'prevent_lock_access_history_delete',
  'prevent_lock_admin_actions_update',
  'prevent_lock_admin_actions_delete',
];

describe('D1 Migration Compatibility (0001 through 0018 Upgrade & Schema Integrity)', () => {
  const typedEnv = env as unknown as Env;

  it('upgrades a representative pre-0015 database cleanly through 0018 while preserving existing data, triggers, indexes, and foreign keys', async () => {
    // 1. Confirm complete manifest parity: strictly 0001..0018 with no gaps
    expect(ORDERED_MIGRATIONS).toHaveLength(18);
    expect(ORDERED_MIGRATIONS.map((m) => m.name.slice(0, 4))).toEqual(
      Array.from({ length: 18 }, (_, idx) => String(idx + 1).padStart(4, '0')),
    );

    // 2. Verify the isolated test database starts completely empty
    const initialObjects = await typedEnv.DB.prepare(
      `SELECT name FROM sqlite_master WHERE type IN ('table', 'trigger') AND name NOT LIKE 'sqlite_%'`,
    ).all<{ name: string }>();
    expect(initialObjects.results).toHaveLength(0);

    // 3. Apply representative existing baseline schema (0001 through 0014) + local seed data
    for (const mig of ORDERED_MIGRATIONS.slice(0, 14)) {
      await applyMigrationSql(typedEnv.DB, mig.name, mig.sql);
    }
    await applySqlScript(typedEnv.DB, seedSql);

    // Seed representative pre-0015 operational & audit data prior to upgrade
    await typedEnv.DB.batch([
      typedEnv.DB.prepare(
        `INSERT INTO smart_locks (
           id, org_id, zone_id, name, description, do_instance_key, relock_ttl_sec,
           status, offline_mode, created_by, updated_by, created_at, updated_at, sync_status
         ) VALUES (
           'door-pre-upgrade-01', 'org-northstar', 'zone-ns-cryo', 'Pre-Upgrade Cryo Door',
           'Existing virtual lock before 0015', 'lock:org-northstar:zone-ns-cryo', 30,
           'active', 0, 'adm-alice', 'adm-alice', 1700000100, 1700000100, 'SYNCED'
         )`,
      ),
      typedEnv.DB.prepare(
        `INSERT INTO lock_access_history (
           id, org_id, request_id, decision_id, actor_admin_id, employee_id, device_id,
           door_id, zone_id, access_decision, lock_transition, resulting_state, reason_code, recorded_at
         ) VALUES (
           'lhist-pre-upgrade-01', 'org-northstar', 'req-pre-upgrade-01', 'dec-pre-upgrade-01',
           'adm-alice', 'emp-101', 'dev-pre-upgrade', 'door-pre-upgrade-01', 'zone-ns-cryo',
           'ALLOW', 'LOCKED_TO_UNLOCKED', 'UNLOCKED', 'authorized_unlock', 1700000110
         )`,
      ),
      typedEnv.DB.prepare(
        `INSERT INTO lock_admin_actions (
           id, org_id, actor_admin_id, zone_id, door_id, action_type, reason, affected_doors_count, created_at
         ) VALUES (
           'lact-pre-upgrade-01', 'org-northstar', 'adm-frank-owner', 'zone-ns-cryo',
           'door-pre-upgrade-01', 'DOOR_REGISTERED', 'Registered pre-0015', 1, 1700000100
         )`,
      ),
      typedEnv.DB.prepare(
        `INSERT INTO lock_admin_action_intents (
           id, org_id, actor_admin_id, zone_id, door_id, action_type, reason, status,
           affected_doors_count, audit_action_id, created_at, updated_at
         ) VALUES (
           'lint-pre-upgrade-01', 'org-northstar', 'adm-frank-owner', 'zone-ns-cryo',
           'door-pre-upgrade-01', 'DOOR_REGISTERED', 'Registered pre-0015', 'FINALIZED',
           1, 'lact-pre-upgrade-01', 1700000100, 1700000100
         )`,
      ),
      typedEnv.DB.prepare(
        `INSERT INTO ws_telemetry_tickets (
           id, org_id, admin_id, zone_id, token_hash, expires_at, created_at
         ) VALUES (
           'wst-pre-upgrade-01', 'org-northstar', 'adm-alice', 'zone-ns-cryo',
           'pre-upgrade-ticket-hash-0001', 1800000000, 1700000120
         )`,
      ),
      typedEnv.DB.prepare(
        `INSERT INTO security_events (
           id, org_id, actor_admin_id, zone_id, event_type, severity, reason_code, detail, created_at
         ) VALUES (
           'sevt-pre-upgrade-01', 'org-northstar', 'adm-alice', 'zone-ns-cryo',
           'device_auth_failed', 'MEDIUM', 'invalid_device_signature', 'Pre-upgrade event', 1700000130
         )`,
      ),
    ]);

    // 4. Apply remaining migrations (0015..0018) on top of populated pre-0015 data
    for (const mig of ORDERED_MIGRATIONS.slice(14)) {
      await applyMigrationSql(typedEnv.DB, mig.name, mig.sql);
    }

    // 5. Verify all pre-existing rows survived upgrade intact with new default columns populated
    const zoneRow = await typedEnv.DB.prepare(
      `SELECT id, status, telemetry_revocation_gen, telemetry_revocation_pending,
              last_telemetry_barrier_gen, telemetry_lease_until_ms
       FROM zones WHERE id = 'zone-ns-cryo'`,
    ).first<{
      id: string;
      status: string;
      telemetry_revocation_gen: number;
      telemetry_revocation_pending: number;
      last_telemetry_barrier_gen: number;
      telemetry_lease_until_ms: number;
    }>();
    expect(zoneRow).toEqual({
      id: 'zone-ns-cryo',
      status: 'normal',
      telemetry_revocation_gen: 1,
      telemetry_revocation_pending: 0,
      last_telemetry_barrier_gen: 0,
      telemetry_lease_until_ms: 0,
    });

    const lockRow = await typedEnv.DB.prepare(
      `SELECT id, name, sync_status FROM smart_locks WHERE id = 'door-pre-upgrade-01'`,
    ).first<{ id: string; name: string; sync_status: string }>();
    expect(lockRow).toEqual({
      id: 'door-pre-upgrade-01',
      name: 'Pre-Upgrade Cryo Door',
      sync_status: 'SYNCED',
    });

    const ticketRow = await typedEnv.DB.prepare(
      `SELECT id, issued_revocation_gen FROM ws_telemetry_tickets WHERE id = 'wst-pre-upgrade-01'`,
    ).first<{ id: string; issued_revocation_gen: number }>();
    expect(ticketRow).toEqual({
      id: 'wst-pre-upgrade-01',
      issued_revocation_gen: 1,
    });

    const histRow = await typedEnv.DB.prepare(
      `SELECT id, reason_code FROM lock_access_history WHERE id = 'lhist-pre-upgrade-01'`,
    ).first<{ id: string; reason_code: string }>();
    expect(histRow).toEqual({
      id: 'lhist-pre-upgrade-01',
      reason_code: 'authorized_unlock',
    });

    const adminActionRow = await typedEnv.DB.prepare(
      `SELECT id, action_type FROM lock_admin_actions WHERE id = 'lact-pre-upgrade-01'`,
    ).first<{ id: string; action_type: string }>();
    expect(adminActionRow).toEqual({
      id: 'lact-pre-upgrade-01',
      action_type: 'DOOR_REGISTERED',
    });

    const secEventRow = await typedEnv.DB.prepare(
      `SELECT id, reason_code FROM security_events WHERE id = 'sevt-pre-upgrade-01'`,
    ).first<{ id: string; reason_code: string }>();
    expect(secEventRow).toEqual({
      id: 'sevt-pre-upgrade-01',
      reason_code: 'invalid_device_signature',
    });

    // 6. Verify all expected tables, indexes, triggers, constraints, and FKs
    const schemaObjects = await typedEnv.DB.prepare(
      `SELECT type, name FROM sqlite_master WHERE type IN ('table', 'index', 'trigger')`,
    ).all<{ type: string; name: string }>();

    const tables = new Set(
      schemaObjects.results.filter((r) => r.type === 'table').map((r) => r.name),
    );
    const indexes = new Set(
      schemaObjects.results.filter((r) => r.type === 'index').map((r) => r.name),
    );
    const triggers = new Set(
      schemaObjects.results.filter((r) => r.type === 'trigger').map((r) => r.name),
    );

    for (const t of EXPECTED_TABLES) expect(tables.has(t), `missing table ${t}`).toBe(true);
    for (const idx of EXPECTED_INDEXES) expect(indexes.has(idx), `missing index ${idx}`).toBe(true);
    for (const trg of EXPECTED_TRIGGERS) expect(triggers.has(trg), `missing trigger ${trg}`).toBe(true);

    // 0017 immutability protects pre-upgrade audit rows against UPDATE, DELETE, and ON DELETE CASCADE
    await expect(
      typedEnv.DB.prepare(
        `UPDATE lock_access_history SET reason_code = 'tampered' WHERE id = 'lhist-pre-upgrade-01'`,
      ).run(),
    ).rejects.toThrow(/append-only/);
    await expect(
      typedEnv.DB.prepare(
        `DELETE FROM lock_admin_actions WHERE id = 'lact-pre-upgrade-01'`,
      ).run(),
    ).rejects.toThrow(/append-only/);
    await expect(
      typedEnv.DB.prepare(`DELETE FROM organizations WHERE id = 'org-northstar'`).run(),
    ).rejects.toThrow(/append-only/);

    // Constraints & FKs reject invalid states and orphan references
    await expect(
      typedEnv.DB.prepare(
        `INSERT INTO smart_locks (
           id, org_id, zone_id, name, description, do_instance_key, relock_ttl_sec,
           status, offline_mode, created_by, updated_by, created_at, updated_at, sync_status
         ) VALUES (
           'door-bad-sync', 'org-northstar', 'zone-ns-cryo', 'Bad Sync', '', 'k', 10,
           'active', 0, 'adm-alice', 'adm-alice', 1700000200, 1700000200, 'BOGUS'
         )`,
      ).run(),
    ).rejects.toThrow();

    await expect(
      typedEnv.DB.prepare(
        `INSERT INTO smart_locks (
           id, org_id, zone_id, name, description, do_instance_key, relock_ttl_sec,
           status, offline_mode, created_by, updated_by, created_at, updated_at
         ) VALUES (
           'door-bad-fk', 'org-nonexistent', 'zone-nonexistent', 'Bad FK', '', 'k', 10,
           'active', 0, 'adm-alice', 'adm-alice', 1700000200, 1700000200
         )`,
      ).run(),
    ).rejects.toThrow(/FOREIGN KEY/);

    const fkCheck = await typedEnv.DB.prepare('PRAGMA foreign_key_check').all();
    expect(fkCheck.results).toHaveLength(0);

    const fksOnSmartLocks = await typedEnv.DB.prepare(
      `PRAGMA foreign_key_list('smart_locks')`,
    ).all<{ table: string }>();
    expect(fksOnSmartLocks.results.map((r) => r.table)).toContain('zones');
    expect(fksOnSmartLocks.results.map((r) => r.table)).toContain('organizations');
  });
});
