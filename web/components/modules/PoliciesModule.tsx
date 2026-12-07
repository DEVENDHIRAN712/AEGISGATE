import { useState } from 'react';
import type { MembershipRole } from '../../../shared/types/auth';
import type { DeviceRecord } from '../../../shared/types/devices';
import type {
  AccessEnforcementResponse,
  PolicyDecisionResponse,
  PolicyRecord,
  PolicyStatus,
} from '../../../shared/types/policy';
import type { PostureCheckType } from '../../../shared/types/posture';
import type {
  EmployeeRecord,
  PermissionRecord,
  RoleRecord,
  ZoneRecord,
} from '../../../shared/types/rbac';
import { ApiError, type AegisApiClient } from '../../api/client';
import {
  executeSignedAccessEvaluation,
  isStagingDeviceWorkflowEligible,
  type SupportedAccessAction,
} from '../../console/deviceWorkflows';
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
import { getStoredDeviceKey } from '../../crypto/deviceKeys';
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

type AccessEvalOutcome =
  | { kind: 'decision'; response: AccessEnforcementResponse }
  | {
      kind: 'auth_failure';
      title: string;
      detail: string;
      decisionId?: string;
    };

export function PoliciesModule({
  client,
  orgId,
  adminRole = 'read_only',
  workflowHostname,
}: {
  client: AegisApiClient;
  orgId: string;
  adminRole?: MembershipRole;
  workflowHostname?: string;
}) {
  const resolvedHostname =
    workflowHostname ??
    (typeof window !== 'undefined' ? window.location.hostname : '');
  const resolvedProtocol =
    typeof window !== 'undefined' ? window.location.protocol : 'https:';
  const showSignedEvaluator = isStagingDeviceWorkflowEligible(
    resolvedHostname,
    adminRole,
  );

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

  const [evalDeviceId, setEvalDeviceId] = useState('');
  const [evalEmployeeId, setEvalEmployeeId] = useState('');
  const [evalZoneId, setEvalZoneId] = useState('');
  const [evalAction, setEvalAction] =
    useState<SupportedAccessAction>('zone:enter');
  const [evaluating, setEvaluating] = useState(false);
  const [evalOutcome, setEvalOutcome] = useState<AccessEvalOutcome | null>(null);
  const [decisionsRefreshTick, setDecisionsRefreshTick] = useState(0);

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
    [client, orgId, tab, decisionsRefreshTick],
  );

  const catalogState = useAsyncResource<{
    zones: ZoneRecord[];
    roles: RoleRecord[];
    operationalPerms: PermissionRecord[];
    devices: DeviceRecord[];
    employees: EmployeeRecord[];
  } | null>(
    async () => {
      if (!capabilities.canManagePolicies) return null;
      const [zonesRes, rolesRes, permsRes, devicesRes, employeesRes] =
        await Promise.all([
          client.listZones(),
          client.listRoles(),
          client.listPermissions(),
          showSignedEvaluator
            ? client.listDevices()
            : Promise.resolve({ organizationId: orgId, devices: [] as DeviceRecord[] }),
          showSignedEvaluator
            ? client.listEmployees()
            : Promise.resolve({ organizationId: orgId, employees: [] as EmployeeRecord[] }),
        ]);
      return {
        zones: zonesRes.zones,
        roles: rolesRes.roles,
        operationalPerms: permsRes.permissions.filter(
          (p) => p.scope === 'operational',
        ),
        devices: devicesRes.devices,
        employees: employeesRes.employees,
      };
    },
    [client, orgId, capabilities.canManagePolicies, showSignedEvaluator],
  );

  const zones = catalogState.data?.zones ?? [];
  const roles = catalogState.data?.roles ?? [];
  const operationalPerms = catalogState.data?.operationalPerms ?? [];
  const enrolledDevices = catalogState.data?.devices ?? [];
  const employees = catalogState.data?.employees ?? [];

  const effectiveEvalDevice =
    enrolledDevices.find((d) => d.id === evalDeviceId) ?? enrolledDevices[0];
  const effectiveEvalEmployeeId =
    evalEmployeeId || effectiveEvalDevice?.employeeId || employees[0]?.id || '';
  const effectiveEvalZoneId = evalZoneId || zones[0]?.id || '';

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

  async function handleSignedAccessEvaluate() {
    if (evaluating || !effectiveEvalDevice) return;
    setEvalOutcome(null);
    setEvaluating(true);
    try {
      const { result } = await executeSignedAccessEvaluation(
        client,
        { getStoredDeviceKey },
        {
          hostname: resolvedHostname,
          protocol: resolvedProtocol,
          role: adminRole,
          orgId,
          device: effectiveEvalDevice,
          employeeId: effectiveEvalEmployeeId,
          zoneId: effectiveEvalZoneId,
          action: evalAction,
        },
      );
      setEvalOutcome({ kind: 'decision', response: result });
    } catch (err) {
      if (err instanceof ApiError) {
        setEvalOutcome({
          kind: 'auth_failure',
          title: `Request Authentication / Device Signature Failure (HTTP ${err.status})`,
          detail: `${err.message} (${err.code}).`,
          decisionId: err.decisionId,
        });
      } else {
        setEvalOutcome({
          kind: 'auth_failure',
          title: 'Local Key / Signing Precondition Failed',
          detail:
            err instanceof Error
              ? err.message
              : 'Unable to sign request with local ECDSA P-256 device key.',
        });
      }
    } finally {
      setEvaluating(false);
      setDecisionsRefreshTick((n) => n + 1);
      if (tab === 'decisions') {
        decisionsState.reload();
      }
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

      {showSignedEvaluator && (
        <Panel
          title="Zero Trust Access Evaluation (Signed PEP → PDP)"
          description="Signs POST /api/access/evaluate with the enrolled device's non-extractable ECDSA P-256 V2 signature. Read-only decision testing only (never actuates smart locks)."
          action={<StatusBadge label="Staging Owner Tool" tone="info" />}
        >
          <form
            onSubmit={(e) => {
              e.preventDefault();
              void handleSignedAccessEvaluate();
            }}
            noValidate
            className="space-y-4"
          >
            <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
              <FieldLabel label="Enrolled Device" required>
                <select
                  aria-label="Evaluation Enrolled Device"
                  value={effectiveEvalDevice?.id ?? ''}
                  onChange={(e) => {
                    const nextDev = enrolledDevices.find(
                      (d) => d.id === e.target.value,
                    );
                    setEvalDeviceId(e.target.value);
                    if (nextDev) {
                      setEvalEmployeeId(nextDev.employeeId);
                    }
                  }}
                  disabled={enrolledDevices.length === 0 || evaluating}
                  className="w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900 focus:border-slate-500 focus:outline-none disabled:bg-slate-100"
                >
                  {enrolledDevices.length === 0 ? (
                    <option value="">No enrolled devices</option>
                  ) : (
                    enrolledDevices.map((dev) => (
                      <option key={dev.id} value={dev.id}>
                        {dev.deviceName} ({dev.trustStatus})
                      </option>
                    ))
                  )}
                </select>
              </FieldLabel>

              <FieldLabel
                label="Associated Employee"
                required
                hint={
                  effectiveEvalDevice &&
                  effectiveEvalEmployeeId &&
                  effectiveEvalEmployeeId !== effectiveEvalDevice.employeeId
                    ? 'Warning: differs from selected device owner (backend will reject).'
                    : 'Must match enrolled device owner on server.'
                }
              >
                <select
                  aria-label="Evaluation Employee"
                  value={effectiveEvalEmployeeId}
                  onChange={(e) => setEvalEmployeeId(e.target.value)}
                  disabled={employees.length === 0 || evaluating}
                  className="w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900 focus:border-slate-500 focus:outline-none disabled:bg-slate-100"
                >
                  {employees.length === 0 ? (
                    <option value="">No employees loaded</option>
                  ) : (
                    employees.map((emp) => (
                      <option key={emp.id} value={emp.id}>
                        {emp.fullName} ({emp.email})
                      </option>
                    ))
                  )}
                </select>
              </FieldLabel>

              <FieldLabel label="Target Security Zone" required>
                <select
                  aria-label="Evaluation Security Zone"
                  value={effectiveEvalZoneId}
                  onChange={(e) => setEvalZoneId(e.target.value)}
                  disabled={zones.length === 0 || evaluating}
                  className="w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900 focus:border-slate-500 focus:outline-none disabled:bg-slate-100"
                >
                  {zones.length === 0 ? (
                    <option value="">No zones available</option>
                  ) : (
                    zones.map((z) => (
                      <option key={z.id} value={z.id}>
                        {z.name} (L{z.sensitivityLevel})
                      </option>
                    ))
                  )}
                </select>
              </FieldLabel>

              <FieldLabel label="Requested Action" required>
                <select
                  aria-label="Evaluation Requested Action"
                  value={evalAction}
                  onChange={(e) =>
                    setEvalAction(e.target.value as SupportedAccessAction)
                  }
                  disabled={evaluating}
                  className="w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 font-mono text-sm text-slate-900 focus:border-slate-500 focus:outline-none"
                >
                  <option value="zone:enter">zone:enter</option>
                  <option value="zone:unlock">zone:unlock</option>
                </select>
              </FieldLabel>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3 border-t border-slate-100 pt-3">
              <p className="text-[11px] text-slate-500">
                Canonical V2 signed request targets staging Worker environment{' '}
                <span className="font-mono font-medium text-slate-700">
                  production
                </span>{' '}
                using Cloudflare Access session + non-extractable browser key.
              </p>
              <button
                type="submit"
                disabled={
                  evaluating ||
                  !effectiveEvalDevice ||
                  !effectiveEvalZoneId ||
                  !effectiveEvalEmployeeId
                }
                className="rounded-md bg-slate-900 px-4 py-1.5 text-xs font-medium text-white shadow-2xs transition hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-55"
              >
                {evaluating
                  ? 'Signing & Evaluating...'
                  : 'Run Signed Access Evaluation'}
              </button>
            </div>

            {evalOutcome?.kind === 'auth_failure' && (
              <div
                role="alert"
                className="rounded-lg border border-rose-200 bg-rose-50 px-4 py-3 text-xs text-rose-900"
              >
                <p className="font-semibold">{evalOutcome.title}</p>
                <p className="mt-0.5">{evalOutcome.detail}</p>
                {evalOutcome.decisionId && (
                  <p className="mt-1 font-mono text-[11px] opacity-85">
                    Security Event Decision ID: {evalOutcome.decisionId}
                  </p>
                )}
              </div>
            )}

            {evalOutcome?.kind === 'decision' && (
              <div
                role="status"
                className={`rounded-lg border px-4 py-3.5 text-xs ${
                  evalOutcome.response.decision === 'ALLOW'
                    ? 'border-emerald-200 bg-emerald-50/70 text-emerald-950'
                    : 'border-amber-200 bg-amber-50/70 text-amber-950'
                }`}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span className="font-semibold">
                      PEP → PDP Policy Decision
                    </span>
                    <StatusBadge
                      label={evalOutcome.response.decision}
                      showDot
                    />
                  </div>
                  <button
                    type="button"
                    onClick={() => setTab('decisions')}
                    className="rounded border border-current/25 bg-white/70 px-2.5 py-1 text-[11px] font-medium hover:bg-white"
                  >
                    Inspect in Decision Diagnostics →
                  </button>
                </div>

                <dl className="mt-3 grid gap-2 sm:grid-cols-2 lg:grid-cols-5">
                  <div>
                    <dt className="text-[11px] uppercase tracking-wider opacity-70">
                      Decision ID
                    </dt>
                    <dd className="mt-0.5 font-mono font-medium">
                      {evalOutcome.response.decisionId}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-[11px] uppercase tracking-wider opacity-70">
                      Requested Action
                    </dt>
                    <dd className="mt-0.5 font-mono font-medium">
                      {evalOutcome.response.requestedAction}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-[11px] uppercase tracking-wider opacity-70">
                      Zone
                    </dt>
                    <dd className="mt-0.5 font-mono font-medium">
                      {zones.find((z) => z.id === evalOutcome.response.zoneId)
                        ?.name ??
                        evalOutcome.response.zoneId ??
                        '—'}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-[11px] uppercase tracking-wider opacity-70">
                      Reason Code
                    </dt>
                    <dd className="mt-0.5 font-mono font-medium">
                      {evalOutcome.response.reasonCode}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-[11px] uppercase tracking-wider opacity-70">
                      Evaluated At
                    </dt>
                    <dd className="mt-0.5 font-mono">
                      {formatEpochTimestamp(evalOutcome.response.decidedAt)}
                    </dd>
                  </div>
                </dl>

                {evalOutcome.response.decision === 'DENY' && (
                  <p className="mt-2.5 border-t border-current/15 pt-2 text-[11px] opacity-90">
                    Existing policies require verified Cloudflare WARP posture checks (
                    <span className="font-mono">warp_connected</span>). Without live WARP posture telemetry, an authenticated and cleanly signed evaluation rightly returns <span className="font-mono font-semibold">DENY</span>.
                  </p>
                )}
              </div>
            )}
          </form>
        </Panel>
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
