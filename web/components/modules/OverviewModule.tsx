import type { AuthorizedOrganization } from '../../../shared/types/auth';
import type { DeviceRecord } from '../../../shared/types/devices';
import type { HealthResponse, ReadyResponse } from '../../../shared/types/health';
import type { SmartLockWithStatus } from '../../../shared/types/locks';
import type { PolicyRecord } from '../../../shared/types/policy';
import type { EmployeeRecord, ZoneRecord } from '../../../shared/types/rbac';
import type { RiskSummaryResponse } from '../../../shared/types/risk';
import type { SecurityEventRecord } from '../../../shared/types/security';
import { ApiError, type AegisApiClient } from '../../api/client';
import { formatEpochTimestamp, type ConsoleModuleId } from '../../console/state';
import { useAsyncResource } from '../../hooks/useAsyncResource';
import {
  EmptyState,
  LoadingState,
  ModuleToolbar,
  Panel,
  StatCard,
  StatusBadge,
} from '../ui';

type SettledSlice<T> =
  | { ok: true; value: T }
  | { ok: false; forbidden: boolean; message: string };

async function settleSlice<T>(promise: Promise<T>): Promise<SettledSlice<T>> {
  try {
    return { ok: true, value: await promise };
  } catch (err) {
    return {
      ok: false,
      forbidden: err instanceof ApiError && err.status === 403,
      message: err instanceof Error ? err.message : 'Request failed',
    };
  }
}

interface OverviewBundle {
  employees: SettledSlice<EmployeeRecord[]>;
  zones: SettledSlice<ZoneRecord[]>;
  devices: SettledSlice<DeviceRecord[]>;
  policies: SettledSlice<PolicyRecord[]>;
  locks: SettledSlice<SmartLockWithStatus[]>;
  riskSummary: SettledSlice<RiskSummaryResponse>;
  securityEvents: SettledSlice<SecurityEventRecord[]>;
  health: SettledSlice<HealthResponse>;
  ready: SettledSlice<ReadyResponse>;
}

function sliceCount<T>(
  slice: SettledSlice<T[]> | undefined,
  predicate?: (item: T) => boolean,
): string {
  if (!slice) return '—';
  if (!slice.ok) return slice.forbidden ? 'Restricted' : 'Unavailable';
  if (!predicate) return String(slice.value.length);
  return String(slice.value.filter(predicate).length);
}

export function OverviewModule({
  client,
  organization,
  onNavigate,
}: {
  client: AegisApiClient;
  organization: AuthorizedOrganization;
  onNavigate: (module: ConsoleModuleId) => void;
}) {
  const { data, loading, reload } = useAsyncResource<OverviewBundle>(async () => {
    const [
      employees,
      zones,
      devices,
      policies,
      locks,
      riskSummary,
      securityEvents,
      health,
      ready,
    ] = await Promise.all([
      settleSlice(client.listEmployees().then((r) => r.employees)),
      settleSlice(client.listZones().then((r) => r.zones)),
      settleSlice(client.listDevices().then((r) => r.devices)),
      settleSlice(client.listPolicies().then((r) => r.policies)),
      settleSlice(client.listLocks().then((r) => r.locks)),
      settleSlice(client.getRiskSummary()),
      settleSlice(client.listSecurityEvents({ limit: 8 }).then((r) => r.events)),
      settleSlice(client.getHealth()),
      settleSlice(client.getReady()),
    ]);
    return {
      employees,
      zones,
      devices,
      policies,
      locks,
      riskSummary,
      securityEvents,
      health,
      ready,
    };
  }, [client, organization.id]);

  const activeZonesLockdown =
    data?.zones.ok ? data.zones.value.filter((z) => z.status === 'lockdown').length : 0;
  const readyState = data?.ready.ok ? data.ready.value.status : null;

  return (
    <div className="space-y-6">
      <ModuleToolbar
        title="Security Operations Overview"
        subtitle={`Live organization telemetry for ${organization.name} (${organization.slug})`}
        loading={loading}
        onRefresh={reload}
      />

      {loading && !data ? (
        <LoadingState label="Loading organization overview..." />
      ) : (
        <>
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <StatCard
              label="Active Employees"
              value={sliceCount(data?.employees, (e) => e.status === 'active')}
              sublabel={
                data?.employees.ok
                  ? `${data.employees.value.length} total registered`
                  : undefined
              }
              tone="info"
            />
            <StatCard
              label="Facility Zones"
              value={sliceCount(data?.zones)}
              sublabel={
                data?.zones.ok
                  ? activeZonesLockdown > 0
                    ? `${activeZonesLockdown} in LOCKDOWN`
                    : 'All zones normal or inactive'
                  : undefined
              }
              tone={activeZonesLockdown > 0 ? 'danger' : 'success'}
            />
            <StatCard
              label="Trusted Devices"
              value={sliceCount(data?.devices, (d) => d.trustStatus === 'trusted')}
              sublabel={
                data?.devices.ok
                  ? `${data.devices.value.length} total enrolled`
                  : undefined
              }
              tone="success"
            />
            <StatCard
              label="Active Policies"
              value={sliceCount(data?.policies, (p) => p.status === 'active')}
              sublabel={
                data?.policies.ok
                  ? `${data.policies.value.length} total policy versions`
                  : undefined
              }
              tone="neutral"
            />
            <StatCard
              label="Smart Locks"
              value={sliceCount(data?.locks)}
              sublabel={
                data?.locks.ok
                  ? `${data.locks.value.filter((l) => l.liveStatus.lockState === 'UNLOCKED').length} unlocked · ${data.locks.value.filter((l) => l.liveStatus.lockState === 'LOCKDOWN').length} lockdown`
                  : undefined
              }
              tone={
                data?.locks.ok &&
                data.locks.value.some((l) => l.liveStatus.lockState === 'LOCKDOWN')
                  ? 'danger'
                  : 'info'
              }
            />
            <StatCard
              label="Risk Assessments"
              value={
                !data
                  ? '—'
                  : data.riskSummary.ok
                    ? data.riskSummary.value.totalAssessments
                    : data.riskSummary.forbidden
                      ? 'Restricted'
                      : 'Unavailable'
              }
              sublabel={
                data?.riskSummary.ok
                  ? `Average score: ${data.riskSummary.value.averageScore} / 100`
                  : undefined
              }
              tone={
                data?.riskSummary.ok && data.riskSummary.value.averageScore >= 60
                  ? 'warning'
                  : 'neutral'
              }
            />
            <StatCard
              label="Recent Security Events"
              value={sliceCount(data?.securityEvents)}
              sublabel="Latest organization window"
              tone={
                data?.securityEvents.ok &&
                data.securityEvents.value.some(
                  (e) => e.severity === 'HIGH' || e.severity === 'CRITICAL',
                )
                  ? 'warning'
                  : 'neutral'
              }
            />
            <StatCard
              label="Platform Readiness"
              value={
                readyState === 'ready'
                  ? 'Ready'
                  : readyState === 'degraded'
                    ? 'Degraded'
                    : '—'
              }
              sublabel={
                data?.health.ok
                  ? `Environment: ${data.health.value.environment}`
                  : undefined
              }
              tone={readyState === 'ready' ? 'success' : 'danger'}
            />
          </div>

          <div className="grid gap-6 lg:grid-cols-2">
            <Panel
              title="Security Zones"
              description="Current lock and operational state per physical zone"
              action={
                <button
                  type="button"
                  onClick={() => onNavigate('zones')}
                  className="text-xs font-medium text-slate-600 hover:text-slate-900"
                >
                  View all zones →
                </button>
              }
            >
              {!data ? null : !data.zones.ok ? (
                <EmptyState
                  title={
                    data.zones.forbidden
                      ? 'Zones access restricted'
                      : 'Zones unavailable'
                  }
                  detail={data.zones.message}
                />
              ) : data.zones.value.length === 0 ? (
                <EmptyState
                  title="No zones configured"
                  detail="This organization does not have any facility zones defined yet."
                />
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-sm">
                    <thead>
                      <tr className="border-b border-slate-200 text-xs font-medium uppercase tracking-wider text-slate-500">
                        <th className="pb-2 pr-4">Zone</th>
                        <th className="pb-2 pr-4">Facility</th>
                        <th className="pb-2 pr-4">Sensitivity</th>
                        <th className="pb-2">Status</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100">
                      {data.zones.value.slice(0, 6).map((z) => (
                        <tr key={z.id}>
                          <td className="py-2.5 pr-4 font-medium text-slate-900">
                            {z.name}
                          </td>
                          <td className="py-2.5 pr-4 text-slate-600">
                            {z.facility}
                          </td>
                          <td className="py-2.5 pr-4 font-mono text-xs text-slate-700">
                            L{z.sensitivityLevel}
                          </td>
                          <td className="py-2.5">
                            <StatusBadge label={z.status} showDot />
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </Panel>

            <Panel
              title="Recent Security Events"
              description="Latest Zero Trust PEP, signature, and telemetry containment events"
              action={
                <button
                  type="button"
                  onClick={() => onNavigate('risk')}
                  className="text-xs font-medium text-slate-600 hover:text-slate-900"
                >
                  Open Risk & Security →
                </button>
              }
            >
              {!data ? null : !data.securityEvents.ok ? (
                <EmptyState
                  title={
                    data.securityEvents.forbidden
                      ? 'Security events restricted (requires risk:read)'
                      : 'Security events unavailable'
                  }
                  detail={data.securityEvents.message}
                />
              ) : data.securityEvents.value.length === 0 ? (
                <EmptyState
                  title="No security events recorded"
                  detail="No PEP denials, revocation events, or security incidents have been recorded."
                />
              ) : (
                <div className="space-y-2.5">
                  {data.securityEvents.value.slice(0, 5).map((ev) => (
                    <div
                      key={ev.id}
                      className="flex items-start justify-between gap-3 rounded-md border border-slate-100 bg-slate-50/70 px-3 py-2.5"
                    >
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-2">
                          <StatusBadge label={ev.severity} />
                          <span className="font-mono text-xs font-medium text-slate-800">
                            {ev.reasonCode}
                          </span>
                        </div>
                        <p className="mt-1 truncate text-xs text-slate-600">
                          {ev.detail ?? ev.eventType}
                        </p>
                      </div>
                      <span className="shrink-0 font-mono text-[11px] text-slate-400">
                        {formatEpochTimestamp(ev.createdAt)}
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </Panel>
          </div>
        </>
      )}
    </div>
  );
}
