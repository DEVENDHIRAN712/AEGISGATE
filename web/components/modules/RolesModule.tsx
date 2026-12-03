import { useState } from 'react';
import type { MembershipRole } from '../../../shared/types/auth';
import type { PermissionRecord } from '../../../shared/types/rbac';
import type { AegisApiClient, RolesListResponse } from '../../api/client';
import {
  formatCreateErrorMessage,
  getAdminCapabilities,
  PRIVILEGED_OPERATIONAL_PERMISSIONS,
  validateRoleForm,
  type RoleFormDraft,
} from '../../console/forms';
import { formatRoleLabel } from '../../console/state';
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

const INITIAL_DRAFT: RoleFormDraft = {
  name: '',
  description: '',
  priority: '100',
  permissionIds: [],
};

export function RolesModule({
  client,
  orgId,
  adminRole = 'read_only',
}: {
  client: AegisApiClient;
  orgId: string;
  adminRole?: MembershipRole;
}) {
  const [createOpen, setCreateOpen] = useState(false);
  const [draft, setDraft] = useState<RoleFormDraft>(INITIAL_DRAFT);
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [formFeedback, setFormFeedback] = useState<FormFeedback | null>(null);
  const [bannerFeedback, setBannerFeedback] = useState<FormFeedback | null>(
    null,
  );
  const [submitting, setSubmitting] = useState(false);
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

  const effectiveRole = data?.rolesData.adminContext.role ?? adminRole;
  const capabilities = getAdminCapabilities(effectiveRole);

  const operationalPerms =
    data?.permissions.filter((p) => p.scope === 'operational') ?? [];
  const adminPerms =
    data?.permissions.filter((p) => p.scope === 'administrative') ?? [];

  function togglePermission(permId: string) {
    setDraft((d) => {
      const exists = d.permissionIds.includes(permId);
      return {
        ...d,
        permissionIds: exists
          ? d.permissionIds.filter((id) => id !== permId)
          : [...d.permissionIds, permId],
      };
    });
  }

  async function handleCreateSubmit() {
    setFormFeedback(null);
    const validated = validateRoleForm(draft, operationalPerms, effectiveRole);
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
      const res = await client.createRole(validated.payload);
      setDraft(INITIAL_DRAFT);
      setCreateOpen(false);
      setBannerFeedback({
        kind: 'success',
        title: `Operational role created: ${res.role.name}`,
        detail: `Priority ${res.role.priority} with ${res.role.permissions.length} assigned operational permission(s).`,
      });
      reload();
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

  return (
    <div className="space-y-6">
      <ModuleToolbar
        title="Roles & Permissions"
        subtitle="Administrative role authority and organization operational RBAC roles"
        loading={loading}
        onRefresh={reload}
        actions={
          capabilities.canManageRoles ? (
            <CreateActionButton
              label="Create Role"
              open={createOpen}
              disabled={submitting || !data}
              onClick={() => {
                setCreateOpen((prev) => !prev);
                setFormFeedback(null);
                setFieldErrors({});
              }}
            />
          ) : undefined
        }
      />

      {bannerFeedback && (
        <FormFeedbackBanner
          feedback={bannerFeedback}
          onDismiss={() => setBannerFeedback(null)}
        />
      )}

      {createOpen && capabilities.canManageRoles && data && (
        <CreateWorkflowPanel
          title="Create Operational Role"
          description="Define a custom workforce role using the operational permissions catalog via POST /api/roles."
          submitLabel="Create Role"
          submitting={submitting}
          feedback={formFeedback}
          onCancel={() => {
            setCreateOpen(false);
            setFormFeedback(null);
            setFieldErrors({});
          }}
          onSubmit={handleCreateSubmit}
        >
          <div className="grid gap-4 sm:grid-cols-3">
            <FieldLabel
              label="Role Name"
              required
              hint="Uppercase letters, digits, underscores (e.g. DATA_CENTER_TECH)"
              error={fieldErrors.name}
            >
              <input
                type="text"
                value={draft.name}
                onChange={(e) =>
                  setDraft((d) => ({
                    ...d,
                    name: e.target.value.toUpperCase(),
                  }))
                }
                placeholder="DATA_CENTER_TECH"
                maxLength={64}
                className="w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 font-mono text-sm text-slate-900 focus:border-slate-500 focus:outline-none"
              />
            </FieldLabel>
            <FieldLabel
              label="Priority"
              required
              hint={
                capabilities.canAssignPrivilegedRoles
                  ? '1-1000 (lower number = higher precedence).'
                  : 'security_admin requires priority >= 20; < 20 requires organization_owner.'
              }
              error={fieldErrors.priority ?? fieldErrors.authority}
            >
              <input
                type="number"
                min={capabilities.canAssignPrivilegedRoles ? 1 : 20}
                max={1000}
                value={draft.priority}
                onChange={(e) =>
                  setDraft((d) => ({ ...d, priority: e.target.value }))
                }
                className="w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 font-mono text-sm text-slate-900 focus:border-slate-500 focus:outline-none"
              />
            </FieldLabel>
            <FieldLabel
              label="Description"
              hint="Optional summary (max 200 chars)"
              error={fieldErrors.description}
            >
              <input
                type="text"
                value={draft.description}
                onChange={(e) =>
                  setDraft((d) => ({ ...d, description: e.target.value }))
                }
                placeholder="Physical access for server racks"
                maxLength={200}
                className="w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900 focus:border-slate-500 focus:outline-none"
              />
            </FieldLabel>
          </div>

          <div className="space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <p className="text-xs font-medium text-slate-700">
                Operational Permissions ({draft.permissionIds.length} selected)
              </p>
              {fieldErrors.permissionIds && (
                <p className="text-[11px] font-medium text-rose-700">
                  {fieldErrors.permissionIds}
                </p>
              )}
            </div>
            <div className="grid gap-2 sm:grid-cols-2">
              {operationalPerms.map((perm) => {
                const isPriv =
                  perm.isPrivileged ||
                  PRIVILEGED_OPERATIONAL_PERMISSIONS.has(perm.resourceAction);
                const disabledByRole =
                  isPriv && !capabilities.canAssignPrivilegedRoles;
                const checked = draft.permissionIds.includes(perm.id);
                return (
                  <label
                    key={perm.id}
                    className={`flex items-start gap-2.5 rounded-md border p-2.5 text-xs ${
                      disabledByRole
                        ? 'cursor-not-allowed border-slate-200 bg-slate-50 opacity-60'
                        : checked
                          ? 'cursor-pointer border-slate-900 bg-slate-50'
                          : 'cursor-pointer border-slate-200 bg-white hover:bg-slate-50'
                    }`}
                  >
                    <input
                      type="checkbox"
                      checked={checked}
                      disabled={disabledByRole}
                      onChange={() => togglePermission(perm.id)}
                      className="mt-0.5 rounded border-slate-300"
                    />
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="font-mono font-medium text-slate-900">
                          {perm.resourceAction}
                        </span>
                        {isPriv && (
                          <StatusBadge label="Owner Only" tone="warning" />
                        )}
                      </div>
                      <p className="mt-0.5 text-slate-500">
                        {perm.description}
                      </p>
                    </div>
                  </label>
                );
              })}
            </div>
          </div>
        </CreateWorkflowPanel>
      )}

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
