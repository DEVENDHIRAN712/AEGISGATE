import { useState } from 'react';
import type { MembershipRole } from '../../../shared/types/auth';
import type {
  EmployeeZoneAccessRecord,
  ZoneRecord,
} from '../../../shared/types/rbac';
import type { AegisApiClient } from '../../api/client';
import {
  formatCreateErrorMessage,
  getAdminCapabilities,
  validateZoneForm,
  type ZoneFormDraft,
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

const INITIAL_DRAFT: ZoneFormDraft = {
  name: '',
  facility: '',
  sensitivityLevel: '2',
};

export function ZonesModule({
  client,
  orgId,
  adminRole = 'read_only',
}: {
  client: AegisApiClient;
  orgId: string;
  adminRole?: MembershipRole;
}) {
  const capabilities = getAdminCapabilities(adminRole);
  const [selectedZoneId, setSelectedZoneId] = useState<string | null>(null);
  const [createOpen, setCreateOpen] = useState(false);
  const [draft, setDraft] = useState<ZoneFormDraft>(INITIAL_DRAFT);
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [formFeedback, setFormFeedback] = useState<FormFeedback | null>(null);
  const [bannerFeedback, setBannerFeedback] = useState<FormFeedback | null>(
    null,
  );
  const [submitting, setSubmitting] = useState(false);

  const zonesState = useAsyncResource<{
    organizationId: string;
    zones: ZoneRecord[];
  }>(() => client.listZones(), [client, orgId]);

  const activeZoneId =
    selectedZoneId ?? zonesState.data?.zones[0]?.id ?? null;

  const accessState = useAsyncResource<{
    zoneId: string;
    assignments: EmployeeZoneAccessRecord[];
  } | null>(
    () =>
      activeZoneId
        ? client.listZoneAccess(activeZoneId)
        : Promise.resolve(null),
    [client, orgId, activeZoneId],
  );

  const selectedZone = zonesState.data?.zones.find((z) => z.id === activeZoneId);

  async function handleCreateSubmit() {
    setFormFeedback(null);
    const validated = validateZoneForm(draft, adminRole);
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
      const res = await client.createZone(validated.payload);
      setDraft(INITIAL_DRAFT);
      setCreateOpen(false);
      setSelectedZoneId(res.zone.id);
      setBannerFeedback({
        kind: 'success',
        title: `Facility zone created: ${res.zone.name}`,
        detail: `${res.zone.facility} · Sensitivity L${res.zone.sensitivityLevel} (${res.zone.status}).`,
      });
      zonesState.reload();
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
        title="Zones & Facility Access"
        subtitle="Physical security zones, sensitivity tiers, and authorized employee grants"
        loading={zonesState.loading || accessState.loading}
        onRefresh={() => {
          zonesState.reload();
          if (activeZoneId) accessState.reload();
        }}
        actions={
          capabilities.canManageZones ? (
            <CreateActionButton
              label="Create Zone"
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
      />

      {bannerFeedback && (
        <FormFeedbackBanner
          feedback={bannerFeedback}
          onDismiss={() => setBannerFeedback(null)}
        />
      )}

      {createOpen && capabilities.canManageZones && (
        <CreateWorkflowPanel
          title="Create Facility Security Zone"
          description="Register an organization-scoped physical zone via POST /api/zones."
          submitLabel="Create Zone"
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
            <FieldLabel label="Zone Name" required error={fieldErrors.name}>
              <input
                type="text"
                value={draft.name}
                onChange={(e) =>
                  setDraft((d) => ({ ...d, name: e.target.value }))
                }
                placeholder="Core Server Vault"
                maxLength={100}
                className="w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900 focus:border-slate-500 focus:outline-none"
              />
            </FieldLabel>
            <FieldLabel
              label="Facility / Building"
              required
              error={fieldErrors.facility}
            >
              <input
                type="text"
                value={draft.facility}
                onChange={(e) =>
                  setDraft((d) => ({ ...d, facility: e.target.value }))
                }
                placeholder="HQ Building A — Floor 3"
                maxLength={100}
                className="w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900 focus:border-slate-500 focus:outline-none"
              />
            </FieldLabel>
            <FieldLabel
              label="Sensitivity Level"
              required
              hint={
                capabilities.canCreateLevel5Zone
                  ? 'Integer 1 (Low) through 5 (Maximum Security).'
                  : 'Level 5 zones require security_admin or organization_owner.'
              }
              error={fieldErrors.sensitivityLevel}
            >
              <select
                value={draft.sensitivityLevel}
                onChange={(e) =>
                  setDraft((d) => ({ ...d, sensitivityLevel: e.target.value }))
                }
                className="w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900 focus:border-slate-500 focus:outline-none"
              >
                <option value="1">L1 — General Facility</option>
                <option value="2">L2 — Standard Operations</option>
                <option value="3">L3 — Restricted Zone</option>
                <option value="4">L4 — High Security</option>
                <option
                  value="5"
                  disabled={!capabilities.canCreateLevel5Zone}
                >
                  L5 — Critical Vault (Admin/Owner Only)
                </option>
              </select>
            </FieldLabel>
          </div>
        </CreateWorkflowPanel>
      )}

      {zonesState.error ? (
        <ErrorBanner error={zonesState.error} onRetry={zonesState.reload} />
      ) : zonesState.loading ? (
        <LoadingState label="Loading facility zones..." />
      ) : !zonesState.data || zonesState.data.zones.length === 0 ? (
        <EmptyState
          title="No security zones found"
          detail="This organization has no configured zones."
        />
      ) : (
        <div className="grid gap-6 lg:grid-cols-5">
          <Panel
            title={`Facility Zones (${zonesState.data.zones.length})`}
            className="lg:col-span-2"
          >
            <div className="space-y-2">
              {zonesState.data.zones.map((zone) => {
                const isSelected = zone.id === activeZoneId;
                return (
                  <button
                    key={zone.id}
                    type="button"
                    onClick={() => setSelectedZoneId(zone.id)}
                    className={`w-full rounded-lg border px-3.5 py-3 text-left transition ${
                      isSelected
                        ? 'border-slate-900 bg-slate-50'
                        : 'border-slate-200 bg-white hover:bg-slate-50'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-medium text-slate-900">
                        {zone.name}
                      </span>
                      <StatusBadge label={zone.status} showDot />
                    </div>
                    <div className="mt-1.5 flex items-center justify-between text-xs text-slate-500">
                      <span>{zone.facility}</span>
                      <span className="font-mono">
                        Sensitivity L{zone.sensitivityLevel}
                      </span>
                    </div>
                  </button>
                );
              })}
            </div>
          </Panel>

          <Panel
            title={
              selectedZone
                ? `Zone Access Assignments — ${selectedZone.name}`
                : 'Zone Access Assignments'
            }
            description={
              selectedZone
                ? `Zone ID: ${selectedZone.id} · Created ${formatEpochTimestamp(selectedZone.createdAt)}`
                : undefined
            }
            className="lg:col-span-3"
          >
            {accessState.error ? (
              <ErrorBanner
                error={accessState.error}
                onRetry={accessState.reload}
              />
            ) : accessState.loading ? (
              <LoadingState label="Loading zone access grants..." />
            ) : !accessState.data ||
              accessState.data.assignments.length === 0 ? (
              <EmptyState
                title="No employee access assignments"
                detail="No employees currently hold zone access grants for this zone."
              />
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-sm">
                  <thead>
                    <tr className="border-b border-slate-200 text-xs font-medium uppercase tracking-wider text-slate-500">
                      <th className="pb-2.5 pr-4">Employee ID</th>
                      <th className="pb-2.5 pr-4">Access Level</th>
                      <th className="pb-2.5 pr-4">Status</th>
                      <th className="pb-2.5 pr-4">Granted By</th>
                      <th className="pb-2.5">Expires</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {accessState.data.assignments.map((a) => (
                      <tr key={`${a.employeeId}:${a.zoneId}:${a.createdAt}`}>
                        <td className="py-2.5 pr-4 font-mono text-xs text-slate-800">
                          {a.employeeId}
                        </td>
                        <td className="py-2.5 pr-4 font-mono text-xs text-slate-700">
                          {a.accessLevel}
                        </td>
                        <td className="py-2.5 pr-4">
                          <StatusBadge label={a.status} showDot />
                        </td>
                        <td className="py-2.5 pr-4 font-mono text-xs text-slate-600">
                          {a.grantedBy}
                        </td>
                        <td className="py-2.5 font-mono text-xs text-slate-500">
                          {a.expiresAt
                            ? formatEpochTimestamp(a.expiresAt)
                            : 'No expiry'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Panel>
        </div>
      )}
    </div>
  );
}
