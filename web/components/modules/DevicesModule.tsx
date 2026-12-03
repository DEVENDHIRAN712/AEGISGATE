import { useState } from 'react';
import type { DeviceRecord, DeviceTrustStatus } from '../../../shared/types/devices';
import type {
  DevicePostureInspectResponse,
  PostureEvaluationResponse,
} from '../../../shared/types/posture';
import type { AegisApiClient } from '../../api/client';
import { formatEpochTimestamp, truncateMiddle } from '../../console/state';
import { useAsyncResource } from '../../hooks/useAsyncResource';
import {
  EmptyState,
  ErrorBanner,
  LoadingState,
  ModuleToolbar,
  Panel,
  StatusBadge,
} from '../ui';

export function DevicesModule({
  client,
  orgId,
}: {
  client: AegisApiClient;
  orgId: string;
}) {
  const [statusFilter, setStatusFilter] = useState<'all' | DeviceTrustStatus>(
    'all',
  );
  const [selectedDeviceId, setSelectedDeviceId] = useState<string | null>(null);

  const devicesState = useAsyncResource<{
    organizationId: string;
    devices: DeviceRecord[];
  }>(
    () =>
      client.listDevices(
        statusFilter === 'all' ? undefined : { status: statusFilter },
      ),
    [client, orgId, statusFilter],
  );

  const postureState = useAsyncResource<{
    inspect: DevicePostureInspectResponse;
    history: PostureEvaluationResponse[];
  } | null>(async () => {
    if (!selectedDeviceId) return null;
    const [inspect, histRes] = await Promise.all([
      client.inspectDevicePosture(selectedDeviceId),
      client.getDevicePostureHistory(selectedDeviceId),
    ]);
    return { inspect, history: histRes.history };
  }, [client, orgId, selectedDeviceId]);

  const selectedDevice = devicesState.data?.devices.find(
    (d) => d.id === selectedDeviceId,
  );

  return (
    <div className="space-y-6">
      <ModuleToolbar
        title="Device Management"
        subtitle="Cryptographic P-256 device identities, Cloudflare device bindings, and posture"
        loading={devicesState.loading}
        onRefresh={() => {
          devicesState.reload();
          if (selectedDeviceId) postureState.reload();
        }}
        filters={
          <select
            aria-label="Device trust status filter"
            value={statusFilter}
            onChange={(e) => {
              setStatusFilter(e.target.value as 'all' | DeviceTrustStatus);
              setSelectedDeviceId(null);
            }}
            className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-800 focus:border-slate-500 focus:outline-none"
          >
            <option value="all">All trust states</option>
            <option value="trusted">Trusted</option>
            <option value="pending">Pending</option>
            <option value="quarantined">Quarantined</option>
            <option value="revoked">Revoked</option>
          </select>
        }
      />

      {devicesState.error ? (
        <ErrorBanner
          error={devicesState.error}
          onRetry={devicesState.reload}
        />
      ) : devicesState.loading ? (
        <LoadingState label="Loading enrolled devices..." />
      ) : !devicesState.data || devicesState.data.devices.length === 0 ? (
        <EmptyState
          title="No devices registered"
          detail="No enrolled devices matched the current organization filter."
        />
      ) : (
        <div className="grid gap-6 lg:grid-cols-3">
          <Panel
            title={`Enrolled Devices (${devicesState.data.devices.length})`}
            className="lg:col-span-2"
          >
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead>
                  <tr className="border-b border-slate-200 text-xs font-medium uppercase tracking-wider text-slate-500">
                    <th className="pb-2.5 pr-4">Device</th>
                    <th className="pb-2.5 pr-4">Employee</th>
                    <th className="pb-2.5 pr-4">Key Fingerprint</th>
                    <th className="pb-2.5 pr-4">CF Device ID</th>
                    <th className="pb-2.5">Trust</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {devicesState.data.devices.map((dev) => {
                    const isSelected = dev.id === selectedDeviceId;
                    return (
                      <tr
                        key={dev.id}
                        onClick={() => setSelectedDeviceId(dev.id)}
                        className={`cursor-pointer transition ${
                          isSelected ? 'bg-slate-100/80' : 'hover:bg-slate-50'
                        }`}
                      >
                        <td className="py-3 pr-4">
                          <p className="font-medium text-slate-900">
                            {dev.deviceName}
                          </p>
                          <p className="font-mono text-[11px] text-slate-500">
                            {dev.platform} · {dev.attestationKind}
                          </p>
                        </td>
                        <td className="py-3 pr-4 font-mono text-xs text-slate-700">
                          {dev.employeeId}
                        </td>
                        <td className="py-3 pr-4 font-mono text-xs text-slate-600">
                          {truncateMiddle(dev.keyFingerprint, 10, 6)}
                        </td>
                        <td className="py-3 pr-4 font-mono text-xs text-slate-600">
                          {dev.cfDeviceId ?? 'Unbound'}
                        </td>
                        <td className="py-3">
                          <StatusBadge label={dev.trustStatus} showDot />
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </Panel>

          <Panel
            title="Device Posture Inspection"
            description="Select a device row to inspect endpoint posture"
          >
            {!selectedDeviceId ? (
              <EmptyState
                title="No device selected"
                detail="Select a device from the list to inspect its latest WARP / endpoint posture signals and evaluation history."
              />
            ) : postureState.error ? (
              <ErrorBanner
                error={postureState.error}
                onRetry={postureState.reload}
              />
            ) : postureState.loading || !postureState.data ? (
              <LoadingState label="Loading device posture..." />
            ) : (
              <div className="space-y-4 text-xs">
                {selectedDevice && (
                  <div className="border-b border-slate-100 pb-3">
                    <p className="text-sm font-semibold text-slate-900">
                      {selectedDevice.deviceName}
                    </p>
                    <p className="mt-0.5 font-mono text-[11px] text-slate-500">
                      Enrolled {formatEpochTimestamp(selectedDevice.enrolledAt)}
                    </p>
                  </div>
                )}

                <div className="flex items-center justify-between rounded-md border border-slate-200 bg-slate-50 px-3 py-2">
                  <span className="font-medium text-slate-700">
                    Effective Posture
                  </span>
                  <div className="flex items-center gap-2">
                    <StatusBadge
                      label={postureState.data.inspect.effectiveStatus}
                      showDot
                    />
                    {postureState.data.inspect.isStale && (
                      <StatusBadge label="STALE" tone="warning" />
                    )}
                  </div>
                </div>

                {!postureState.data.inspect.latestEvaluation ? (
                  <EmptyState
                    title="No posture evaluation"
                    detail="This device has not completed a posture evaluation yet."
                  />
                ) : (
                  <div className="space-y-2">
                    <div className="flex items-center justify-between text-slate-500">
                      <span>
                        Provider:{' '}
                        <strong className="font-mono text-slate-800">
                          {postureState.data.inspect.latestEvaluation.provider}
                        </strong>
                      </span>
                      <span className="font-mono">
                        {formatEpochTimestamp(
                          postureState.data.inspect.latestEvaluation.evaluatedAt,
                        )}
                      </span>
                    </div>
                    {postureState.data.inspect.latestEvaluation.checks.map(
                      (chk) => (
                        <div
                          key={chk.id}
                          className="flex items-center justify-between rounded border border-slate-100 bg-white px-2.5 py-2"
                        >
                          <span className="font-mono text-slate-700">
                            {chk.checkType}
                          </span>
                          <StatusBadge label={chk.evaluationStatus} showDot />
                        </div>
                      ),
                    )}
                  </div>
                )}

                <div>
                  <h3 className="font-semibold uppercase tracking-wider text-slate-500">
                    Recent Evaluations ({postureState.data.history.length})
                  </h3>
                  {postureState.data.history.length === 0 ? (
                    <p className="mt-1 text-slate-400">No history recorded.</p>
                  ) : (
                    <ul className="mt-2 space-y-1.5">
                      {postureState.data.history.slice(0, 5).map((ev) => (
                        <li
                          key={ev.evaluationId}
                          className="flex items-center justify-between rounded border border-slate-100 bg-slate-50 px-2.5 py-1.5"
                        >
                          <StatusBadge label={ev.overallStatus} />
                          <span className="font-mono text-slate-500">
                            {formatEpochTimestamp(ev.evaluatedAt)}
                          </span>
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
