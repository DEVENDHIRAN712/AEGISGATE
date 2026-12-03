import { useState } from 'react';
import type {
  EmployeeZoneAccessRecord,
  ZoneRecord,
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

export function ZonesModule({
  client,
  orgId,
}: {
  client: AegisApiClient;
  orgId: string;
}) {
  const [selectedZoneId, setSelectedZoneId] = useState<string | null>(null);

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
      />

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
