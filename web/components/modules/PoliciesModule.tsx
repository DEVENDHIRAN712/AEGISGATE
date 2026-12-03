import { useState } from 'react';
import type { MembershipRole } from '../../../shared/types/auth';
import type {
  PolicyDecisionResponse,
  PolicyRecord,
  PolicyStatus,
} from '../../../shared/types/policy';
import type { PostureCheckType } from '../../../shared/types/posture';
import type {
  PermissionRecord,
  RoleRecord,
  ZoneRecord,
} from '../../../shared/types/rbac';
import { ApiError, type AegisApiClient } from '../../api/client';
import {
  formatCreateErrorMessage,
  getAdminCapabilities,
  POLICY_POSTURE_CHECKS,
  PRIVILEGED_OPERATIONAL_PERMISSIONS,
  UTC_DAYS_OPTIONS,
  validatePolicyForm,
  type PolicyFormDraft,
} from '../../console/forms';
import { formatEpochTimestamp } from '../../console/state';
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

const INITIAL_DRAFT: PolicyFormDraft = {
  name: '',
  zoneId: '',
  requiredRoleId: '',
  requiredPermission: 'zone:enter',
  requireZoneAccessGrant: true,
  requiredPostureChecks: POLICY_POSTURE_CHECKS.map((c) => c.id),
  enableAllowedHours: false,
  daysUtc: [1, 2, 3, 4, 5],
  startHourUtc: '8',
  endHourUtc: '18',
  maxRiskScore: '59',
  priority: '100',
  effectiveFromIso: '',
  expiresAtIso: '',
};

function formatHoursWindow(policy: PolicyRecord): string {
  if (!policy.allowedHours) return '24/7 UTC';
  const { daysUtc, startHourUtc, endHourUtc } = policy.allowedHours;
  return `UTC ${String(startHourUtc).padStart(2, '0')}:00–${String(endHourUtc).padStart(2, '0')}:00 (${daysUtc.join(',')})`;
}

export function PoliciesModule({
  client,
  orgId,
  adminRole = 'read_only',
}: {
  client: AegisApiClient;
  orgId: string;
  adminRole?: MembershipRole;
}) {
  const capabilities = getAdminCapabilities(adminRole);
  const [statusFilter, setStatusFilter] = useState<'all' | PolicyStatus>('all');
  const [tab, setTab] = useState<'policies' | 'decisions'>('policies');
  const [createOpen, setCreateOpen] = useState(false);
  const [draft, setDraft] = useState<PolicyFormDraft>(INITIAL_DRAFT);
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [formFeedback, setFormFeedback] = useState<FormFeedback | null>(null);
  const [bannerFeedback, setBannerFeedback] = useState<FormFeedback | null>(
    null,
  );
  const [submitting, setSubmitting] = useState(false);

  const policiesState = useAsyncResource<{
    organizationId: string;
    policies: PolicyRecord[];
  }>(
    () =>
      client.listPolicies(
        statusFilter === 'all' ? undefined : { status: statusFilter },
      ),
    [client, orgId, statusFilter],
  );

  const decisionsState = useAsyncResource<{
    organizationId: string;
    decisions: PolicyDecisionResponse[];
  } | null>(
    () => (tab === 'decisions' ? client.listDecisions({ limit: 50 }) : Promise.resolve(null)),
    [client, orgId, tab],
  );

  const catalogState = useAsyncResource<{
    zones: ZoneRecord[];
    roles: RoleRecord[];
    operationalPerms: PermissionRecord[];
  } | null>(
    async () => {
      if (!capabilities.canManagePolicies) return null;
      const [zonesRes, rolesRes, permsRes] = await Promise.all([
        client.listZones(),
        client.listRoles(),
        client.listPermissions(),
      ]);
      return {
        zones: zonesRes.zones,
        roles: rolesRes.roles,
        operationalPerms: permsRes.permissions.filter(
          (p) => p.scope === 'operational',
        ),
      };
    },
    [client, orgId, capabilities.canManagePolicies],
  );

  const zones = catalogState.data?.zones ?? [];
  const roles = catalogState.data?.roles ?? [];
  const operationalPerms = catalogState.data?.operationalPerms ?? [];

  function togglePostureCheck(check: PostureCheckType) {
    setDraft((d) => {
      const exists = d.requiredPostureChecks.includes(check);
      return {
        ...d,
        requiredPostureChecks: exists
          ? d.requiredPostureChecks.filter((c) => c !== check)
          : [...d.requiredPostureChecks, check],
      };
    });
  }

  function toggleUtcDay(day: number) {
    setDraft((d) => {
      const exists = d.daysUtc.includes(day);
      return {
        ...d,
        daysUtc: exists
          ? d.daysUtc.filter((v) => v !== day)
          : [...d.daysUtc, day],
      };
    });
  }

  async function handleCreateSubmit() {
    setFormFeedback(null);
    const validated = validatePolicyForm(draft, zones, adminRole);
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
      const res = await client.createPolicy(validated.payload);
      setDraft(INITIAL_DRAFT);
      setCreateOpen(false);
      setTab('policies');
      setBannerFeedback({
        kind: 'success',
        title: `Policy created: ${res.policy.name} (v${res.policy.version})`,
        detail: `Priority ${res.policy.priority} · Action ${res.policy.requiredPermission} · Max Risk ${res.policy.maxRiskScore}/100.`,
      });
      policiesState.reload();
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

  const isLoading =
    tab === 'policies' ? policiesState.loading : decisionsState.loading;

  return (
    <div className="space-y-6">
      <ModuleToolbar
        title="Zero Trust Policies"
        subtitle="Versioned policy gates, posture checks, and PDP evaluation diagnostics"
        loading={isLoading}
        onRefresh={() => {
          policiesState.reload();
          if (tab === 'decisions') decisionsState.reload();
          if (capabilities.canManagePolicies) catalogState.reload();
        }}
        actions={
          capabilities.canManagePolicies ? (
            <CreateActionButton
              label="Create Policy"
              open={createOpen}
              disabled={submitting}
              onClick={() => {
                setCreateOpen((prev) => !prev);
                setTab('policies');
                setFormFeedback(null);
                setFieldErrors({});
              }}
            />
          ) : undefined
        }
        filters={
          <div className="flex flex-wrap items-center gap-2">
            <div className="inline-flex rounded-md border border-slate-300 bg-white p-0.5 text-xs">
              <button
                type="button"
                onClick={() => setTab('policies')}
                className={`rounded px-2.5 py-1 font-medium ${
                  tab === 'policies'
                    ? 'bg-slate-900 text-white'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                Policies
              </button>
              <button
                type="button"
                onClick={() => setTab('decisions')}
                className={`rounded px-2.5 py-1 font-medium ${
                  tab === 'decisions'
                    ? 'bg-slate-900 text-white'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                Decision Diagnostics
              </button>
            </div>
            {tab === 'policies' && (
              <select
                aria-label="Policy status filter"
                value={statusFilter}
                onChange={(e) =>
                  setStatusFilter(e.target.value as 'all' | PolicyStatus)
                }
                className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-800 focus:border-slate-500 focus:outline-none"
              >
                <option value="all">All statuses</option>
                <option value="active">Active</option>
                <option value="inactive">Inactive</option>
              </select>
            )}
          </div>
        }
      />

      {bannerFeedback && (
        <FormFeedbackBanner
          feedback={bannerFeedback}
          onDismiss={() => setBannerFeedback(null)}
        />
      )}

      {createOpen && capabilities.canManagePolicies && (
        <CreateWorkflowPanel
          title="Create Zero Trust Policy"
          description="Publish an organization-scoped PDP policy version via POST /api/policies."
          submitLabel="Create Policy"
          submitting={submitting}
          feedback={formFeedback}
          onCancel={() => {
            setCreateOpen(false);
            setFormFeedback(null);
            setFieldErrors({});
          }}
          onSubmit={handleCreateSubmit}
        >
          {Boolean(catalogState.error) && (
            <ErrorBanner
              error={catalogState.error}
              onRetry={catalogState.reload}
            />
          )}
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
            <FieldLabel label="Policy Name" required error={fieldErrors.name}>
              <input
                type="text"
                value={draft.name}
                onChange={(e) =>
                  setDraft((d) => ({ ...d, name: e.target.value }))
                }
                placeholder="Vault Daytime Entry Policy"
                maxLength={100}
                className="w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900 focus:border-slate-500 focus:outline-none"
              />
            </FieldLabel>

            <FieldLabel
              label="Target Zone"
              hint="Leave unselected for an organization-wide baseline policy."
              error={fieldErrors.authority}
            >
              <select
                value={draft.zoneId}
                onChange={(e) =>
                  setDraft((d) => ({ ...d, zoneId: e.target.value }))
                }
                className="w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900 focus:border-slate-500 focus:outline-none"
              >
                <option value="">Organization Default (All Zones)</option>
                {zones.map((z) => (
                  <option key={z.id} value={z.id}>
                    {z.name} ({z.facility} · L{z.sensitivityLevel})
                  </option>
                ))}
              </select>
            </FieldLabel>

            <FieldLabel
              label="Required Operational Role"
              hint="Optional role requirement on subject employee."
            >
              <select
                value={draft.requiredRoleId}
                onChange={(e) =>
                  setDraft((d) => ({ ...d, requiredRoleId: e.target.value }))
                }
                className="w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900 focus:border-slate-500 focus:outline-none"
              >
                <option value="">Any Active Role</option>
                {roles.map((r) => (
                  <option key={r.id} value={r.id}>
                    {r.name} (Priority {r.priority})
                  </option>
                ))}
              </select>
            </FieldLabel>

            <FieldLabel
              label="Required Permission"
              required
              error={fieldErrors.requiredPermission}
            >
              <select
                value={draft.requiredPermission}
                onChange={(e) =>
                  setDraft((d) => ({
                    ...d,
                    requiredPermission: e.target.value,
                  }))
                }
                className="w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 font-mono text-sm text-slate-900 focus:border-slate-500 focus:outline-none"
              >
                {operationalPerms.length === 0 ? (
                  <option value="zone:enter">zone:enter</option>
                ) : (
                  operationalPerms.map((p) => {
                    const isPriv =
                      p.isPrivileged ||
                      PRIVILEGED_OPERATIONAL_PERMISSIONS.has(p.resourceAction);
                    return (
                      <option
                        key={p.id}
                        value={p.resourceAction}
                        disabled={
                          isPriv && !capabilities.canManagePrivilegedPolicies
                        }
                      >
                        {p.resourceAction}
                        {isPriv ? ' (Owner Only)' : ''}
                      </option>
                    );
                  })
                )}
              </select>
            </FieldLabel>

            <FieldLabel
              label="Max Risk Score (0-100)"
              required
              error={fieldErrors.maxRiskScore}
            >
              <input
                type="number"
                min={0}
                max={100}
                value={draft.maxRiskScore}
                onChange={(e) =>
                  setDraft((d) => ({ ...d, maxRiskScore: e.target.value }))
                }
                className="w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 font-mono text-sm text-slate-900 focus:border-slate-500 focus:outline-none"
              />
            </FieldLabel>

            <FieldLabel
              label="Priority (1-1000)"
              required
              hint={
                capabilities.canManagePrivilegedPolicies
                  ? 'Lower number takes higher precedence.'
                  : 'Priority < 20 requires organization_owner.'
              }
              error={fieldErrors.priority}
            >
              <input
                type="number"
                min={capabilities.canManagePrivilegedPolicies ? 1 : 20}
                max={1000}
                value={draft.priority}
                onChange={(e) =>
                  setDraft((d) => ({ ...d, priority: e.target.value }))
                }
                className="w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 font-mono text-sm text-slate-900 focus:border-slate-500 focus:outline-none"
              />
            </FieldLabel>

            <FieldLabel
              label="Effective From (Optional)"
              hint="Converted to UTC epoch seconds."
              error={fieldErrors.effectiveFrom}
            >
              <input
                type="datetime-local"
                value={draft.effectiveFromIso}
                onChange={(e) =>
                  setDraft((d) => ({ ...d, effectiveFromIso: e.target.value }))
                }
                className="w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900 focus:border-slate-500 focus:outline-none"
              />
            </FieldLabel>

            <FieldLabel
              label="Expires At (Optional)"
              hint="Must be later than Effective From."
              error={fieldErrors.expiresAt}
            >
              <input
                type="datetime-local"
                value={draft.expiresAtIso}
                onChange={(e) =>
                  setDraft((d) => ({ ...d, expiresAtIso: e.target.value }))
                }
                className="w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900 focus:border-slate-500 focus:outline-none"
              />
            </FieldLabel>

            <div className="flex items-end pb-1">
              <label className="flex items-center gap-2 text-xs font-medium text-slate-700">
                <input
                  type="checkbox"
                  checked={draft.requireZoneAccessGrant}
                  onChange={(e) =>
                    setDraft((d) => ({
                      ...d,
                      requireZoneAccessGrant: e.target.checked,
                    }))
                  }
                  className="rounded border-slate-300"
                />
                Require explicit employee zone access grant
              </label>
            </div>
          </div>

          <div className="space-y-2 border-t border-slate-100 pt-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <p className="text-xs font-medium text-slate-700">
                Required Device Posture Checks (at least 1)
              </p>
              {fieldErrors.requiredPostureChecks && (
                <p className="text-[11px] font-medium text-rose-700">
                  {fieldErrors.requiredPostureChecks}
                </p>
              )}
            </div>
            <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
              {POLICY_POSTURE_CHECKS.map((check) => {
                const checked = draft.requiredPostureChecks.includes(check.id);
                return (
                  <label
                    key={check.id}
                    className={`flex cursor-pointer items-center gap-2 rounded-md border px-3 py-2 text-xs ${
                      checked
                        ? 'border-slate-900 bg-slate-50 font-medium text-slate-900'
                        : 'border-slate-200 bg-white text-slate-600'
                    }`}
                  >
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={() => togglePostureCheck(check.id)}
                      className="rounded border-slate-300"
                    />
                    <span>{check.label}</span>
                  </label>
                );
              })}
            </div>
          </div>

          <div className="space-y-3 border-t border-slate-100 pt-3">
            <label className="inline-flex items-center gap-2 text-xs font-medium text-slate-700">
              <input
                type="checkbox"
                checked={draft.enableAllowedHours}
                onChange={(e) =>
                  setDraft((d) => ({
                    ...d,
                    enableAllowedHours: e.target.checked,
                  }))
                }
                className="rounded border-slate-300"
              />
              Restrict entry to specific UTC hours and days
            </label>

            {draft.enableAllowedHours && (
              <div className="rounded-md border border-slate-200 bg-slate-50/70 p-3 space-y-3">
                <div className="flex flex-wrap gap-1.5">
                  {UTC_DAYS_OPTIONS.map((day) => {
                    const active = draft.daysUtc.includes(day.value);
                    return (
                      <button
                        key={day.value}
                        type="button"
                        onClick={() => toggleUtcDay(day.value)}
                        className={`rounded border px-2.5 py-1 text-xs font-medium ${
                          active
                            ? 'border-slate-900 bg-slate-900 text-white'
                            : 'border-slate-300 bg-white text-slate-700'
                        }`}
                      >
                        {day.label}
                      </button>
                    );
                  })}
                </div>
                <div className="grid gap-3 sm:grid-cols-2">
                  <FieldLabel label="Start Hour UTC (0-23)">
                    <input
                      type="number"
                      min={0}
                      max={23}
                      value={draft.startHourUtc}
                      onChange={(e) =>
                        setDraft((d) => ({
                          ...d,
                          startHourUtc: e.target.value,
                        }))
                      }
                      className="w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 font-mono text-sm text-slate-900"
                    />
                  </FieldLabel>
                  <FieldLabel label="End Hour UTC (1-24)">
                    <input
                      type="number"
                      min={1}
                      max={24}
                      value={draft.endHourUtc}
                      onChange={(e) =>
                        setDraft((d) => ({
                          ...d,
                          endHourUtc: e.target.value,
                        }))
                      }
                      className="w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 font-mono text-sm text-slate-900"
                    />
                  </FieldLabel>
                </div>
                {fieldErrors.allowedHours && (
                  <p className="text-[11px] font-medium text-rose-700">
                    {fieldErrors.allowedHours}
                  </p>
                )}
              </div>
            )}
          </div>
        </CreateWorkflowPanel>
      )}

      {tab === 'policies' ? (
        policiesState.error ? (
          <ErrorBanner
            error={policiesState.error}
            onRetry={policiesState.reload}
          />
        ) : policiesState.loading ? (
          <LoadingState label="Loading Zero Trust policies..." />
        ) : !policiesState.data || policiesState.data.policies.length === 0 ? (
          <EmptyState
            title="No policies found"
            detail="No Zero Trust policies matched the current filter."
          />
        ) : (
          <Panel title={`Configured Policies (${policiesState.data.policies.length})`}>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead>
                  <tr className="border-b border-slate-200 text-xs font-medium uppercase tracking-wider text-slate-500">
                    <th className="pb-2.5 pr-4">Policy</th>
                    <th className="pb-2.5 pr-4">Scope / Action</th>
                    <th className="pb-2.5 pr-4">Posture Gates</th>
                    <th className="pb-2.5 pr-4">Hours</th>
                    <th className="pb-2.5 pr-4">Max Risk</th>
                    <th className="pb-2.5">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {policiesState.data.policies.map((pol) => (
                    <tr key={pol.id}>
                      <td className="py-3 pr-4">
                        <p className="font-medium text-slate-900">
                          {pol.name}{' '}
                          <span className="font-mono text-xs text-slate-500">
                            v{pol.version}
                          </span>
                        </p>
                        <p className="font-mono text-[11px] text-slate-500">
                          Priority {pol.priority} · {pol.id}
                        </p>
                      </td>
                      <td className="py-3 pr-4 text-xs">
                        <p className="font-mono font-medium text-slate-800">
                          {pol.requiredPermission}
                        </p>
                        <p className="text-slate-500">
                          {pol.zoneId ? `Zone: ${pol.zoneId}` : 'Org Default'}
                          {pol.requireZoneAccessGrant ? ' · Grant required' : ''}
                        </p>
                      </td>
                      <td className="py-3 pr-4">
                        {pol.requiredPostureChecks.length === 0 ? (
                          <span className="text-xs text-slate-400">None</span>
                        ) : (
                          <div className="flex flex-wrap gap-1">
                            {pol.requiredPostureChecks.map((c) => (
                              <StatusBadge key={c} label={c} tone="neutral" />
                            ))}
                          </div>
                        )}
                      </td>
                      <td className="py-3 pr-4 font-mono text-xs text-slate-600">
                        {formatHoursWindow(pol)}
                      </td>
                      <td className="py-3 pr-4 font-mono text-xs text-slate-800">
                        {pol.maxRiskScore}/100
                      </td>
                      <td className="py-3">
                        <StatusBadge label={pol.status} showDot />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Panel>
        )
      ) : decisionsState.error ? (
        decisionsState.error instanceof ApiError &&
        decisionsState.error.status === 403 ? (
          <ErrorBanner error={decisionsState.error} />
        ) : (
          <ErrorBanner
            error={decisionsState.error}
            onRetry={decisionsState.reload}
          />
        )
      ) : decisionsState.loading || !decisionsState.data ? (
        <LoadingState label="Loading policy decision diagnostics..." />
      ) : decisionsState.data.decisions.length === 0 ? (
        <EmptyState
          title="No policy decisions recorded"
          detail="No access evaluations have been logged for this organization yet."
        />
      ) : (
        <Panel
          title={`Policy Decision Diagnostics (${decisionsState.data.decisions.length})`}
          description="Restricted to organization_owner and security_admin (decisions:diagnostics)"
        >
          <div className="space-y-3">
            {decisionsState.data.decisions.map((dec) => (
              <div
                key={dec.decisionId}
                className="rounded-md border border-slate-200 bg-slate-50/50 p-3.5 text-xs"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <StatusBadge label={dec.decision} showDot />
                    <span className="font-mono font-medium text-slate-800">
                      {dec.requestedAction}
                    </span>
                    {dec.riskScore !== null && (
                      <span className="font-mono text-slate-600">
                        Risk {dec.riskScore}/100
                      </span>
                    )}
                  </div>
                  <span className="font-mono text-slate-400">
                    {formatEpochTimestamp(dec.decidedAt)}
                  </span>
                </div>
                <p className="mt-1.5 text-slate-700">{dec.explanation}</p>
                <div className="mt-2 flex flex-wrap gap-1.5">
                  {dec.reasonCodes.map((rc) => (
                    <StatusBadge key={rc} label={rc} tone="neutral" />
                  ))}
                </div>
              </div>
            ))}
          </div>
        </Panel>
      )}
    </div>
  );
}
