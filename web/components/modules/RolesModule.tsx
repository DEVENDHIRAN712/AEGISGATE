import type { PermissionRecord } from '../../../shared/types/rbac';
import type { AegisApiClient, RolesListResponse } from '../../api/client';
import { formatRoleLabel } from '../../console/state';
import { useAsyncResource } from '../../hooks/useAsyncResource';
import {
  EmptyState,
  ErrorBanner,
  LoadingState,
  ModuleToolbar,
  Panel,
  StatusBadge,
} from '../ui';

export function RolesModule({
  client,
  orgId,
}: {
  client: AegisApiClient;
  orgId: string;
}) {
  const { data, loading, error, reload } = useAsyncResource<{
    rolesData: RolesListResponse;
    permissions: PermissionRecord[];
  }>(async () => {
    const [rolesData, permRes] = await Promise.all([
      client.listRoles(),
      client.listPermissions(),
    ]);
    return {
      rolesData,
      permissions: permRes.permissions,
    };
  }, [client, orgId]);

  const operationalPerms =
    data?.permissions.filter((p) => p.scope === 'operational') ?? [];
  const adminPerms =
    data?.permissions.filter((p) => p.scope === 'administrative') ?? [];

  return (
    <div className="space-y-6">
      <ModuleToolbar
        title="Roles & Permissions"
        subtitle="Administrative role authority and organization operational RBAC roles"
        loading={loading}
        onRefresh={reload}
      />

      {error ? (
        <ErrorBanner error={error} onRetry={reload} />
      ) : loading || !data ? (
        <LoadingState label="Loading roles and permissions..." />
      ) : (
        <div className="space-y-6">
          <Panel
            title="Current Administrator Context"
            description="Effective permissions bound to your active organization membership"
          >
            <div className="flex flex-wrap items-center gap-3">
              <StatusBadge
                label={formatRoleLabel(data.rolesData.adminContext.role)}
                tone="info"
                showDot
              />
              <span className="text-xs text-slate-500">
                {data.rolesData.adminContext.permissions.length} granted
                administrative permissions:
              </span>
            </div>
            <div className="mt-3 flex flex-wrap gap-1.5">
              {data.rolesData.adminContext.permissions.map((perm) => (
                <StatusBadge key={perm} label={perm} tone="neutral" />
              ))}
            </div>
          </Panel>

          <Panel
            title={`Operational Roles (${data.rolesData.roles.length})`}
            description="Roles assigned to workforce employees for zone and door policy evaluation"
          >
            {data.rolesData.roles.length === 0 ? (
              <EmptyState
                title="No operational roles defined"
                detail="This organization has no operational roles configured."
              />
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-sm">
                  <thead>
                    <tr className="border-b border-slate-200 text-xs font-medium uppercase tracking-wider text-slate-500">
                      <th className="pb-2.5 pr-4">Role</th>
                      <th className="pb-2.5 pr-4">Priority</th>
                      <th className="pb-2.5 pr-4">Type</th>
                      <th className="pb-2.5">Operational Permissions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {data.rolesData.roles.map((role) => (
                      <tr key={role.id}>
                        <td className="py-3 pr-4">
                          <p className="font-medium text-slate-900">
                            {role.name}
                          </p>
                          <p className="text-xs text-slate-500">
                            {role.description}
                          </p>
                        </td>
                        <td className="py-3 pr-4 font-mono text-xs text-slate-700">
                          {role.priority}
                        </td>
                        <td className="py-3 pr-4">
                          <StatusBadge
                            label={role.isSystem ? 'System' : 'Custom'}
                            tone={role.isSystem ? 'info' : 'neutral'}
                          />
                        </td>
                        <td className="py-3">
                          {role.permissions.length === 0 ? (
                            <span className="text-xs text-slate-400">None</span>
                          ) : (
                            <div className="flex flex-wrap gap-1.5">
                              {role.permissions.map((p) => (
                                <StatusBadge
                                  key={p.id}
                                  label={p.resourceAction}
                                  tone={p.isPrivileged ? 'warning' : 'success'}
                                />
                              ))}
                            </div>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Panel>

          <div className="grid gap-6 lg:grid-cols-2">
            <Panel
              title={`Operational Permissions (${operationalPerms.length})`}
              description="Permissions assignable to workforce roles and policies"
            >
              <div className="space-y-2">
                {operationalPerms.map((p) => (
                  <div
                    key={p.id}
                    className="flex items-start justify-between gap-3 rounded-md border border-slate-100 bg-slate-50/70 px-3 py-2"
                  >
                    <div>
                      <p className="font-mono text-xs font-medium text-slate-900">
                        {p.resourceAction}
                      </p>
                      <p className="text-xs text-slate-500">{p.description}</p>
                    </div>
                    {p.isPrivileged && (
                      <StatusBadge label="Privileged" tone="warning" />
                    )}
                  </div>
                ))}
              </div>
            </Panel>

            <Panel
              title={`Administrative Permissions (${adminPerms.length})`}
              description="Console and API capabilities bound strictly to admin roles"
            >
              <div className="space-y-2">
                {adminPerms.map((p) => (
                  <div
                    key={p.id}
                    className="flex items-start justify-between gap-3 rounded-md border border-slate-100 bg-slate-50/70 px-3 py-2"
                  >
                    <div>
                      <p className="font-mono text-xs font-medium text-slate-900">
                        {p.resourceAction}
                      </p>
                      <p className="text-xs text-slate-500">{p.description}</p>
                    </div>
                    {p.isPrivileged && (
                      <StatusBadge label="Privileged" tone="warning" />
                    )}
                  </div>
                ))}
              </div>
            </Panel>
          </div>
        </div>
      )}
    </div>
  );
}
