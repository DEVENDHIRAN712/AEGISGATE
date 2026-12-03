import { useMemo, useState } from 'react';
import type {
  EmployeeDetailResponse,
  EmployeeRecord,
  EmployeeStatus,
} from '../../../shared/types/rbac';
import type { AegisApiClient } from '../../api/client';
import { formatEpochTimestamp } from '../../console/state';
import { useAsyncResource } from '../../hooks/useAsyncResource';
import {
  EmptyState,
  ErrorBanner,
  LoadingState,
  ModuleToolbar,
  Panel,
  StatusBadge,
} from '../ui';

export function EmployeesModule({
  client,
  orgId,
}: {
  client: AegisApiClient;
  orgId: string;
}) {
  const [statusFilter, setStatusFilter] = useState<'all' | EmployeeStatus>(
    'all',
  );
  const [search, setSearch] = useState('');
  const [selectedId, setSelectedId] = useState<string | null>(null);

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

  return (
    <div className="space-y-6">
      <ModuleToolbar
        title="Employees"
        subtitle="Operational workforce records, assigned roles, and zone grants"
        loading={listState.loading}
        onRefresh={() => {
          listState.reload();
          if (selectedId) detailState.reload();
        }}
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
                setSelectedId(null);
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
                        onClick={() => setSelectedId(emp.id)}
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
                      {detailState.data.roles.map((r) => (
                        <li
                          key={r.roleId}
                          className="flex items-center justify-between rounded border border-slate-100 bg-slate-50 px-2.5 py-1.5 text-xs"
                        >
                          <span className="font-medium text-slate-800">
                            {r.roleName}
                          </span>
                          <span className="font-mono text-slate-500">
                            P{r.priority}
                          </span>
                        </li>
                      ))}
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
                      {detailState.data.zoneAccess.map((g) => (
                        <li
                          key={`${g.zoneId}:${g.status}`}
                          className="flex items-center justify-between rounded border border-slate-100 bg-slate-50 px-2.5 py-1.5 text-xs"
                        >
                          <div>
                            <p className="font-medium text-slate-800">
                              {g.zoneName ?? g.zoneId}
                            </p>
                            <p className="font-mono text-[11px] text-slate-500">
                              {g.accessLevel}
                            </p>
                          </div>
                          <StatusBadge label={g.status} />
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              </div>
            )}
          </Panel>
        </div>
      )}
    </div>
  );
}
