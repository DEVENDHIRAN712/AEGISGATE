import { useMemo, useState } from 'react';
import type { MembershipRole } from '../../../shared/types/auth';
import type {
  EmployeeDetailResponse,
  EmployeeRecord,
  EmployeeStatus,
  RoleRecord,
  ZoneAccessLevel,
  ZoneRecord,
} from '../../../shared/types/rbac';
import type { AegisApiClient } from '../../api/client';
import {
  formatCreateErrorMessage,
  getAdminCapabilities,
  isPrivilegedOperationalRole,
  validateAssignEmployeeRoleForm,
  validateEmployeeForm,
  validateGrantZoneAccessForm,
  type AssignEmployeeRoleFormDraft,
  type EmployeeFormDraft,
} from '../../console/forms';
import {
  formatAssignmentExpirationLabel,
  formatEpochTimestamp,
} from '../../console/state';
import { useAsyncResource } from '../../hooks/useAsyncResource';
import {
  CreateActionButton,
  CreateWorkflowPanel,
  EmptyState,
  ErrorBanner,
  FieldLabel,
  FormFeedbackBanner,
  LoadingState,
  ModuleToolbar,
  Panel,
  StatusBadge,
  type FormFeedback,
} from '../ui';

const INITIAL_DRAFT: EmployeeFormDraft = {
  email: '',
  fullName: '',
  department: '',
  status: 'active',
};

const INITIAL_ASSIGN_ROLE_DRAFT: AssignEmployeeRoleFormDraft = {
  roleId: '',
  expiresAtIso: '',
};

interface ZoneGrantDraftState {
  zoneId: string;
  accessLevel: ZoneAccessLevel;
  expiresAtIso: string;
}

const INITIAL_ZONE_GRANT_DRAFT: ZoneGrantDraftState = {
  zoneId: '',
  accessLevel: 'entry',
  expiresAtIso: '',
};

export function EmployeesModule({
  client,
  orgId,
  adminRole = 'read_only',
}: {
  client: AegisApiClient;
  orgId: string;
  adminRole?: MembershipRole;
}) {
  const capabilities = getAdminCapabilities(adminRole);
  const [statusFilter, setStatusFilter] = useState<'all' | EmployeeStatus>(
    'all',
  );
  const [search, setSearch] = useState('');
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [createOpen, setCreateOpen] = useState(false);
  const [draft, setDraft] = useState<EmployeeFormDraft>(INITIAL_DRAFT);
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [formFeedback, setFormFeedback] = useState<FormFeedback | null>(null);
  const [bannerFeedback, setBannerFeedback] = useState<FormFeedback | null>(
    null,
  );
  const [submitting, setSubmitting] = useState(false);

  const [assignDraft, setAssignDraft] = useState<AssignEmployeeRoleFormDraft>(
    INITIAL_ASSIGN_ROLE_DRAFT,
  );
  const [assignErrors, setAssignErrors] = useState<Record<string, string>>({});
  const [assignFeedback, setAssignFeedback] = useState<FormFeedback | null>(
    null,
  );
  const [assigningRole, setAssigningRole] = useState(false);

  const [grantDraft, setGrantDraft] = useState<ZoneGrantDraftState>(
    INITIAL_ZONE_GRANT_DRAFT,
  );
  const [grantErrors, setGrantErrors] = useState<Record<string, string>>({});
  const [grantFeedback, setGrantFeedback] = useState<FormFeedback | null>(null);
  const [grantingZone, setGrantingZone] = useState(false);

  function selectEmployee(nextId: string | null) {
    setSelectedId(nextId);
    setAssignDraft(INITIAL_ASSIGN_ROLE_DRAFT);
    setAssignErrors({});
    setAssignFeedback(null);
    setGrantDraft(INITIAL_ZONE_GRANT_DRAFT);
    setGrantErrors({});
    setGrantFeedback(null);
  }

  const listState = useAsyncResource<{
    organizationId: string;
    employees: EmployeeRecord[];
  }>(
    () =>
      client.listEmployees(
        statusFilter === 'all' ? undefined : { status: statusFilter },
      ),
    [client, orgId, statusFilter],
  );

  const detailState = useAsyncResource<EmployeeDetailResponse | null>(
    () => (selectedId ? client.getEmployeeDetail(selectedId) : Promise.resolve(null)),
    [client, orgId, selectedId],
  );

  const rolesCatalogState = useAsyncResource<RoleRecord[] | null>(
    async () => {
      if (!capabilities.canManageRoles) return null;
      const res = await client.listRoles();
      return res.roles;
    },
    [client, orgId, capabilities.canManageRoles],
  );

  const zonesCatalogState = useAsyncResource<ZoneRecord[] | null>(
    async () => {
      if (!capabilities.canManageZones) return null;
      const res = await client.listZones();
      return res.zones;
    },
    [client, orgId, capabilities.canManageZones],
  );

  const availableRoles = rolesCatalogState.data ?? [];
  const availableZones = zonesCatalogState.data ?? [];

  const filteredEmployees = useMemo(() => {
    const items = listState.data?.employees ?? [];
    const q = search.trim().toLowerCase();
    if (!q) return items;
    return items.filter(
      (emp) =>
        emp.fullName.toLowerCase().includes(q) ||
        emp.email.toLowerCase().includes(q) ||
        emp.department.toLowerCase().includes(q),
    );
  }, [listState.data, search]);

  async function handleCreateSubmit() {
    setFormFeedback(null);
    const validated = validateEmployeeForm(draft);
    if (!validated.ok) {
      setFieldErrors(validated.fieldErrors);
      setFormFeedback({
        kind: 'error',
        title: 'Validation error',
        detail: validated.summary,
      });
      return;
    }

    setFieldErrors({});
    setSubmitting(true);
    try {
      const res = await client.createEmployee(validated.payload);
      setDraft(INITIAL_DRAFT);
      setCreateOpen(false);
      selectEmployee(res.employee.id);
      setBannerFeedback({
        kind: 'success',
        title: `Employee created: ${res.employee.fullName}`,
        detail: `${res.employee.email} added to ${res.employee.department} (${res.employee.status}).`,
      });
      listState.reload();
    } catch (err) {
      const formatted = formatCreateErrorMessage(err);
      setFormFeedback({
        kind: 'error',
        title: formatted.title,
        detail: formatted.detail,
      });
    } finally {
      setSubmitting(false);
    }
  }

  async function handleAssignRoleSubmit() {
    if (assigningRole || !detailState.data) return;
    setAssignFeedback(null);
    const validated = validateAssignEmployeeRoleForm(
      assignDraft,
      availableRoles,
      detailState.data.employee.status,
      adminRole,
    );
    if (!validated.ok) {
      setAssignErrors(validated.fieldErrors);
      setAssignFeedback({
        kind: 'error',
        title: 'Validation error',
        detail: validated.summary,
      });
      return;
    }

    setAssignErrors({});
    setAssigningRole(true);
    try {
      const res = await client.assignEmployeeRole(
        detailState.data.employee.id,
        validated.payload,
      );
      setAssignDraft(INITIAL_ASSIGN_ROLE_DRAFT);
      setAssignFeedback({
        kind: 'success',
        title: `Role assigned: ${res.assignment.roleName}`,
        detail: res.assignment.expiresAt
          ? `Expires ${formatEpochTimestamp(res.assignment.expiresAt)}.`
          : 'Permanent assignment (no expiration).',
      });
      detailState.reload();
    } catch (err) {
      const formatted = formatCreateErrorMessage(err);
      setAssignFeedback({
        kind: 'error',
        title: formatted.title,
        detail: formatted.detail,
      });
    } finally {
      setAssigningRole(false);
    }
  }

  async function handleGrantZoneSubmit() {
    if (grantingZone || !detailState.data) return;
    setGrantFeedback(null);
    const validated = validateGrantZoneAccessForm(
      {
        employeeId: detailState.data.employee.id,
        zoneId: grantDraft.zoneId,
        accessLevel: grantDraft.accessLevel,
        expiresAtIso: grantDraft.expiresAtIso,
      },
      availableZones,
      detailState.data.employee.status,
      adminRole,
    );
    if (!validated.ok) {
      setGrantErrors(validated.fieldErrors);
      setGrantFeedback({
        kind: 'error',
        title: 'Validation error',
        detail: validated.summary,
      });
      return;
    }

    setGrantErrors({});
    setGrantingZone(true);
    try {
      const res = await client.grantZoneAccess(
        validated.payload.zoneId,
        validated.payload.input,
      );
      const zoneName =
        availableZones.find((z) => z.id === res.assignment.zoneId)?.name ??
        res.assignment.zoneId;
      setGrantDraft(INITIAL_ZONE_GRANT_DRAFT);
      setGrantFeedback({
        kind: 'success',
        title: `Zone access granted: ${zoneName}`,
        detail: `Level '${res.assignment.accessLevel}'${
          res.assignment.expiresAt
            ? ` · Expires ${formatEpochTimestamp(res.assignment.expiresAt)}`
            : ' · No expiration'
        }.`,
      });
      detailState.reload();
    } catch (err) {
      const formatted = formatCreateErrorMessage(err);
      setGrantFeedback({
        kind: 'error',
        title: formatted.title,
        detail: formatted.detail,
      });
    } finally {
      setGrantingZone(false);
    }
  }

  return (
    <div className="space-y-6">
      <ModuleToolbar
        title="Employees"
        subtitle="Operational workforce records, assigned roles, and zone grants"
        loading={listState.loading}
        onRefresh={() => {
          listState.reload();
          if (selectedId) detailState.reload();
          if (capabilities.canManageRoles) rolesCatalogState.reload();
          if (capabilities.canManageZones) zonesCatalogState.reload();
        }}
        actions={
          capabilities.canManageEmployees ? (
            <CreateActionButton
              label="Add Employee"
              open={createOpen}
              disabled={submitting}
              onClick={() => {
                setCreateOpen((prev) => !prev);
                setFormFeedback(null);
                setFieldErrors({});
              }}
            />
          ) : undefined
        }
        filters={
          <>
            <input
              type="search"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Filter name, email, dept..."
              className="rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900 placeholder:text-slate-400 focus:border-slate-500 focus:outline-none"
            />
            <select
              aria-label="Employee status filter"
              value={statusFilter}
              onChange={(e) => {
                setStatusFilter(e.target.value as 'all' | EmployeeStatus);
                selectEmployee(null);
              }}
              className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-800 focus:border-slate-500 focus:outline-none"
            >
              <option value="all">All statuses</option>
              <option value="active">Active</option>
              <option value="suspended">Suspended</option>
              <option value="offboarded">Offboarded</option>
            </select>
          </>
        }
      />

      {bannerFeedback && (
        <FormFeedbackBanner
          feedback={bannerFeedback}
          onDismiss={() => setBannerFeedback(null)}
        />
      )}

      {createOpen && capabilities.canManageEmployees && (
        <CreateWorkflowPanel
          title="Register Employee"
          description="Create an organization-scoped workforce record in D1 via POST /api/employees."
          submitLabel="Create Employee"
          submitting={submitting}
          feedback={formFeedback}
          onCancel={() => {
            setCreateOpen(false);
            setFormFeedback(null);
            setFieldErrors({});
          }}
          onSubmit={handleCreateSubmit}
        >
          <div className="grid gap-4 sm:grid-cols-2">
            <FieldLabel
              label="Full Name"
              required
              error={fieldErrors.fullName}
            >
              <input
                type="text"
                value={draft.fullName}
                onChange={(e) =>
                  setDraft((d) => ({ ...d, fullName: e.target.value }))
                }
                placeholder="Ada Lovelace"
                maxLength={120}
                className="w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900 focus:border-slate-500 focus:outline-none"
              />
            </FieldLabel>
            <FieldLabel
              label="Corporate Email"
              required
              error={fieldErrors.email}
            >
              <input
                type="email"
                value={draft.email}
                onChange={(e) =>
                  setDraft((d) => ({ ...d, email: e.target.value }))
                }
                placeholder="ada.lovelace@example.com"
                maxLength={160}
                className="w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900 focus:border-slate-500 focus:outline-none"
              />
            </FieldLabel>
            <FieldLabel
              label="Department"
              required
              error={fieldErrors.department}
            >
              <input
                type="text"
                value={draft.department}
                onChange={(e) =>
                  setDraft((d) => ({ ...d, department: e.target.value }))
                }
                placeholder="Security Engineering"
                maxLength={80}
                className="w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900 focus:border-slate-500 focus:outline-none"
              />
            </FieldLabel>
            <FieldLabel label="Initial Status" error={fieldErrors.status}>
              <select
                value={draft.status}
                onChange={(e) =>
                  setDraft((d) => ({
                    ...d,
                    status: e.target.value as EmployeeStatus,
                  }))
                }
                className="w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900 focus:border-slate-500 focus:outline-none"
              >
                <option value="active">Active</option>
                <option value="suspended">Suspended</option>
              </select>
            </FieldLabel>
          </div>
        </CreateWorkflowPanel>
      )}

      {listState.error ? (
        <ErrorBanner error={listState.error} onRetry={listState.reload} />
      ) : listState.loading ? (
        <LoadingState label="Loading organization employees..." />
      ) : filteredEmployees.length === 0 ? (
        <EmptyState
          title="No matching employees"
          detail="No employee records matched the current organization filter."
        />
      ) : (
        <div className="grid gap-6 lg:grid-cols-3">
          <Panel
            title={`Workforce Directory (${filteredEmployees.length})`}
            className="lg:col-span-2"
          >
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead>
                  <tr className="border-b border-slate-200 text-xs font-medium uppercase tracking-wider text-slate-500">
                    <th className="pb-2.5 pr-4">Employee</th>
                    <th className="pb-2.5 pr-4">Department</th>
                    <th className="pb-2.5 pr-4">Status</th>
                    <th className="pb-2.5">Updated</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {filteredEmployees.map((emp) => {
                    const isSelected = emp.id === selectedId;
                    return (
                      <tr
                        key={emp.id}
                        onClick={() => selectEmployee(emp.id)}
                        className={`cursor-pointer transition ${
                          isSelected ? 'bg-slate-100/80' : 'hover:bg-slate-50'
                        }`}
                      >
                        <td className="py-3 pr-4">
                          <p className="font-medium text-slate-900">
                            {emp.fullName}
                          </p>
                          <p className="text-xs text-slate-500">{emp.email}</p>
                        </td>
                        <td className="py-3 pr-4 text-slate-700">
                          {emp.department}
                        </td>
                        <td className="py-3 pr-4">
                          <StatusBadge label={emp.status} showDot />
                        </td>
                        <td className="py-3 font-mono text-xs text-slate-500">
                          {formatEpochTimestamp(emp.updatedAt)}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </Panel>

          <Panel
            title="Employee RBAC & Zone Detail"
            description="Select an employee row to inspect permissions"
          >
            {!selectedId ? (
              <EmptyState
                title="No employee selected"
                detail="Choose an employee from the directory to view assigned roles, operational permissions, and zone grants."
              />
            ) : detailState.error ? (
              <ErrorBanner
                error={detailState.error}
                onRetry={detailState.reload}
              />
            ) : detailState.loading || !detailState.data ? (
              <LoadingState label="Loading employee details..." />
            ) : (
              <div className="space-y-4 text-sm">
                <div className="border-b border-slate-100 pb-3">
                  <div className="flex items-center justify-between gap-2">
                    <p className="font-semibold text-slate-900">
                      {detailState.data.employee.fullName}
                    </p>
                    <StatusBadge
                      label={detailState.data.employee.status}
                      showDot
                    />
                  </div>
                  <p className="mt-0.5 text-xs text-slate-500">
                    {detailState.data.employee.email}
                  </p>
                  <p className="mt-1 font-mono text-[11px] text-slate-400">
                    ID: {detailState.data.employee.id}
                  </p>
                </div>

                <div>
                  <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-500">
                    Assigned Roles ({detailState.data.roles.length})
                  </h3>
                  {detailState.data.roles.length === 0 ? (
                    <p className="mt-1.5 text-xs text-slate-500">
                      No operational roles assigned.
                    </p>
                  ) : (
                    <ul className="mt-2 space-y-1.5">
                      {detailState.data.roles.map((r) => {
                        const expiry = formatAssignmentExpirationLabel(
                          r.expiresAt,
                        );
                        return (
                          <li
                            key={r.roleId}
                            className="flex items-center justify-between gap-2 rounded border border-slate-100 bg-slate-50 px-2.5 py-1.5 text-xs"
                          >
                            <div>
                              <p className="font-medium text-slate-800">
                                {r.roleName}
                              </p>
                              <p
                                className={`font-mono text-[11px] ${
                                  expiry.isExpired
                                    ? 'text-rose-700'
                                    : 'text-slate-500'
                                }`}
                              >
                                {expiry.text}
                              </p>
                            </div>
                            <span className="font-mono text-slate-500">
                              P{r.priority}
                            </span>
                          </li>
                        );
                      })}
                    </ul>
                  )}
                </div>

                <div>
                  <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-500">
                    Effective Permissions (
                    {detailState.data.effectiveOperationalPermissions.length})
                  </h3>
                  {detailState.data.effectiveOperationalPermissions.length ===
                  0 ? (
                    <p className="mt-1.5 text-xs text-slate-500">None</p>
                  ) : (
                    <div className="mt-2 flex flex-wrap gap-1.5">
                      {detailState.data.effectiveOperationalPermissions.map(
                        (perm) => (
                          <StatusBadge key={perm} label={perm} tone="info" />
                        ),
                      )}
                    </div>
                  )}
                </div>

                <div>
                  <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-500">
                    Zone Access Grants ({detailState.data.zoneAccess.length})
                  </h3>
                  {detailState.data.zoneAccess.length === 0 ? (
                    <p className="mt-1.5 text-xs text-slate-500">
                      No zone access grants.
                    </p>
                  ) : (
                    <ul className="mt-2 space-y-1.5">
                      {detailState.data.zoneAccess.map((g) => {
                        const expiry = formatAssignmentExpirationLabel(
                          g.expiresAt,
                        );
                        return (
                          <li
                            key={`${g.zoneId}:${g.status}`}
                            className="flex items-center justify-between gap-2 rounded border border-slate-100 bg-slate-50 px-2.5 py-1.5 text-xs"
                          >
                            <div>
                              <p className="font-medium text-slate-800">
                                {g.zoneName ?? g.zoneId}
                              </p>
                              <p
                                className={`font-mono text-[11px] ${
                                  expiry.isExpired
                                    ? 'text-rose-700'
                                    : 'text-slate-500'
                                }`}
                              >
                                {g.accessLevel} · {expiry.text}
                              </p>
                            </div>
                            <StatusBadge label={g.status} />
                          </li>
                        );
                      })}
                    </ul>
                  )}
                </div>

                {capabilities.canManageRoles && (
                  <form
                    onSubmit={(e) => {
                      e.preventDefault();
                      void handleAssignRoleSubmit();
                    }}
                    noValidate
                    className="space-y-3 border-t border-slate-200 pt-4"
                  >
                    <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-700">
                      Assign Operational Role
                    </h3>

                    {detailState.data.employee.status !== 'active' && (
                      <p className="rounded border border-amber-200 bg-amber-50 px-2.5 py-1.5 text-xs text-amber-900">
                        Cannot assign operational roles while employee status is{' '}
                        <span className="font-mono font-medium">
                          {detailState.data.employee.status}
                        </span>
                        .
                      </p>
                    )}

                    {Boolean(rolesCatalogState.error) && (
                      <ErrorBanner
                        error={rolesCatalogState.error}
                        onRetry={rolesCatalogState.reload}
                      />
                    )}

                    {assignFeedback && (
                      <FormFeedbackBanner
                        feedback={assignFeedback}
                        onDismiss={() => setAssignFeedback(null)}
                      />
                    )}

                    <FieldLabel
                      label="Operational Role"
                      required
                      error={assignErrors.roleId ?? assignErrors.authority}
                    >
                      <select
                        aria-label="Operational Role to Assign"
                        value={assignDraft.roleId}
                        onChange={(e) =>
                          setAssignDraft((d) => ({
                            ...d,
                            roleId: e.target.value,
                          }))
                        }
                        disabled={
                          assigningRole ||
                          rolesCatalogState.loading ||
                          detailState.data.employee.status !== 'active'
                        }
                        className="w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 focus:border-slate-500 focus:outline-none disabled:bg-slate-100"
                      >
                        <option value="">
                          {rolesCatalogState.loading
                            ? 'Loading roles...'
                            : 'Select an operational role...'}
                        </option>
                        {availableRoles.map((r) => {
                          const priv = isPrivilegedOperationalRole(r);
                          const blocked =
                            priv && !capabilities.canAssignPrivilegedRoles;
                          return (
                            <option key={r.id} value={r.id} disabled={blocked}>
                              {r.name} (P{r.priority})
                              {priv ? ' · Privileged' : ''}
                              {blocked ? ' (Owner Only)' : ''}
                            </option>
                          );
                        })}
                      </select>
                    </FieldLabel>

                    <FieldLabel
                      label="Expiration (Optional)"
                      hint="Leave blank for no expiration. Selected time converts to UTC."
                      error={assignErrors.expiresAt}
                    >
                      <div className="flex items-center gap-1.5">
                        <input
                          type="datetime-local"
                          autoComplete="off"
                          aria-label="Role Assignment Expiration"
                          value={assignDraft.expiresAtIso}
                          onChange={(e) =>
                            setAssignDraft((d) => ({
                              ...d,
                              expiresAtIso: e.target.value,
                            }))
                          }
                          disabled={
                            assigningRole ||
                            detailState.data.employee.status !== 'active'
                          }
                          className="min-w-0 flex-1 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 focus:border-slate-500 focus:outline-none disabled:bg-slate-100"
                        />
                        {assignDraft.expiresAtIso && (
                          <button
                            type="button"
                            onClick={() =>
                              setAssignDraft((d) => ({ ...d, expiresAtIso: '' }))
                            }
                            disabled={assigningRole}
                            className="shrink-0 rounded-md border border-slate-300 bg-white px-2 py-1.5 text-[11px] font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
                          >
                            Clear
                          </button>
                        )}
                      </div>
                    </FieldLabel>

                    <button
                      type="submit"
                      disabled={
                        assigningRole ||
                        rolesCatalogState.loading ||
                        detailState.data.employee.status !== 'active' ||
                        availableRoles.length === 0
                      }
                      className="w-full rounded-md bg-slate-900 px-3 py-1.5 text-xs font-medium text-white shadow-2xs transition hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-55"
                    >
                      {assigningRole ? 'Assigning Role...' : 'Assign Role'}
                    </button>
                  </form>
                )}

                {capabilities.canManageZones && (
                  <form
                    onSubmit={(e) => {
                      e.preventDefault();
                      void handleGrantZoneSubmit();
                    }}
                    noValidate
                    className="space-y-3 border-t border-slate-200 pt-4"
                  >
                    <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-700">
                      Grant Zone Access
                    </h3>

                    {detailState.data.employee.status !== 'active' && (
                      <p className="rounded border border-amber-200 bg-amber-50 px-2.5 py-1.5 text-xs text-amber-900">
                        Cannot grant zone access while employee status is{' '}
                        <span className="font-mono font-medium">
                          {detailState.data.employee.status}
                        </span>
                        .
                      </p>
                    )}

                    {Boolean(zonesCatalogState.error) && (
                      <ErrorBanner
                        error={zonesCatalogState.error}
                        onRetry={zonesCatalogState.reload}
                      />
                    )}

                    {grantFeedback && (
                      <FormFeedbackBanner
                        feedback={grantFeedback}
                        onDismiss={() => setGrantFeedback(null)}
                      />
                    )}

                    <FieldLabel
                      label="Security Zone"
                      required
                      error={grantErrors.zoneId}
                    >
                      <select
                        aria-label="Security Zone to Grant"
                        value={grantDraft.zoneId}
                        onChange={(e) =>
                          setGrantDraft((d) => ({
                            ...d,
                            zoneId: e.target.value,
                          }))
                        }
                        disabled={
                          grantingZone ||
                          zonesCatalogState.loading ||
                          detailState.data.employee.status !== 'active'
                        }
                        className="w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 focus:border-slate-500 focus:outline-none disabled:bg-slate-100"
                      >
                        <option value="">
                          {zonesCatalogState.loading
                            ? 'Loading zones...'
                            : 'Select a security zone...'}
                        </option>
                        {availableZones.map((z) => (
                          <option
                            key={z.id}
                            value={z.id}
                            disabled={z.status === 'inactive'}
                          >
                            {z.name} ({z.facility} · L{z.sensitivityLevel}
                            {z.status === 'inactive' ? ' · Inactive' : ''})
                          </option>
                        ))}
                      </select>
                    </FieldLabel>

                    <FieldLabel
                      label="Access Level"
                      required
                      error={grantErrors.accessLevel}
                    >
                      <select
                        aria-label="Zone Access Level"
                        value={grantDraft.accessLevel}
                        onChange={(e) =>
                          setGrantDraft((d) => ({
                            ...d,
                            accessLevel: e.target.value as ZoneAccessLevel,
                          }))
                        }
                        disabled={
                          grantingZone ||
                          detailState.data.employee.status !== 'active'
                        }
                        className="w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 focus:border-slate-500 focus:outline-none disabled:bg-slate-100"
                      >
                        <option value="entry">entry (Standard Entry)</option>
                        <option value="escort">escort (Escorted Access)</option>
                        <option
                          value="restricted_override"
                          disabled={
                            !capabilities.canAssignRestrictedZoneOverride
                          }
                        >
                          restricted_override
                          {capabilities.canAssignRestrictedZoneOverride
                            ? ' (Admin/Owner)'
                            : ' (Admin/Owner Only)'}
                        </option>
                      </select>
                    </FieldLabel>

                    <FieldLabel
                      label="Expiration (Optional)"
                      hint="Leave blank for no expiration. Selected time converts to UTC."
                      error={grantErrors.expiresAt}
                    >
                      <div className="flex items-center gap-1.5">
                        <input
                          type="datetime-local"
                          autoComplete="off"
                          aria-label="Zone Access Expiration"
                          value={grantDraft.expiresAtIso}
                          onChange={(e) =>
                            setGrantDraft((d) => ({
                              ...d,
                              expiresAtIso: e.target.value,
                            }))
                          }
                          disabled={
                            grantingZone ||
                            detailState.data.employee.status !== 'active'
                          }
                          className="min-w-0 flex-1 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 focus:border-slate-500 focus:outline-none disabled:bg-slate-100"
                        />
                        {grantDraft.expiresAtIso && (
                          <button
                            type="button"
                            onClick={() =>
                              setGrantDraft((d) => ({ ...d, expiresAtIso: '' }))
                            }
                            disabled={grantingZone}
                            className="shrink-0 rounded-md border border-slate-300 bg-white px-2 py-1.5 text-[11px] font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
                          >
                            Clear
                          </button>
                        )}
                      </div>
                    </FieldLabel>

                    <button
                      type="submit"
                      disabled={
                        grantingZone ||
                        zonesCatalogState.loading ||
                        detailState.data.employee.status !== 'active' ||
                        availableZones.length === 0
                      }
                      className="w-full rounded-md bg-slate-900 px-3 py-1.5 text-xs font-medium text-white shadow-2xs transition hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-55"
                    >
                      {grantingZone
                        ? 'Granting Zone Access...'
                        : 'Grant Zone Access'}
                    </button>
                  </form>
                )}
              </div>
            )}
          </Panel>
        </div>
      )}
    </div>
  );
}
