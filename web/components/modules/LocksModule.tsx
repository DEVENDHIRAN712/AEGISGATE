import { useState } from 'react';
import type {
  LockAccessHistoryRecord,
  LockAdminActionRecord,
  SmartLockRegistryStatus,
  SmartLockWithStatus,
} from '../../../shared/types/locks';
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

export function LocksModule({
  client,
  orgId,
}: {
  client: AegisApiClient;
  orgId: string;
}) {
  const [tab, setTab] = useState<'doors' | 'history' | 'actions'>('doors');
  const [statusFilter, setStatusFilter] = useState<
    'all' | SmartLockRegistryStatus
  >('all');

  const locksState = useAsyncResource<{
    organizationId: string;
    locks: SmartLockWithStatus[];
  }>(
    () =>
      client.listLocks(
        statusFilter === 'all' ? undefined : { status: statusFilter },
      ),
    [client, orgId, statusFilter],
  );

  const historyState = useAsyncResource<{
    organizationId: string;
    history: LockAccessHistoryRecord[];
  } | null>(
    () => (tab === 'history' ? client.listLockHistory() : Promise.resolve(null)),
    [client, orgId, tab],
  );

  const actionsState = useAsyncResource<{
    organizationId: string;
    actions: LockAdminActionRecord[];
  } | null>(
    () =>
      tab === 'actions'
        ? client.listLockAdminActions()
        : Promise.resolve(null),
    [client, orgId, tab],
  );

  const isLoading =
    tab === 'doors'
      ? locksState.loading
      : tab === 'history'
        ? historyState.loading
        : actionsState.loading;

  return (
    <div className="space-y-6">
      <ModuleToolbar
        title="Smart Locks"
        subtitle="LockCoordinatorDO digital-twin state, access transitions, and immutable admin audits"
        loading={isLoading}
        onRefresh={() => {
          locksState.reload();
          if (tab === 'history') historyState.reload();
          if (tab === 'actions') actionsState.reload();
        }}
        filters={
          <div className="flex flex-wrap items-center gap-2">
            <div className="inline-flex rounded-md border border-slate-300 bg-white p-0.5 text-xs">
              {(
                [
                  ['doors', 'Virtual Doors'],
                  ['history', 'Access History'],
                  ['actions', 'Admin Actions'],
                ] as const
              ).map(([id, label]) => (
                <button
                  key={id}
                  type="button"
                  onClick={() => setTab(id)}
                  className={`rounded px-2.5 py-1 font-medium ${
                    tab === id
                      ? 'bg-slate-900 text-white'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>
            {tab === 'doors' && (
              <select
                aria-label="Lock registry status filter"
                value={statusFilter}
                onChange={(e) =>
                  setStatusFilter(
                    e.target.value as 'all' | SmartLockRegistryStatus,
                  )
                }
                className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-800 focus:border-slate-500 focus:outline-none"
              >
                <option value="all">All doors</option>
                <option value="active">Active</option>
                <option value="inactive">Inactive</option>
              </select>
            )}
          </div>
        }
      />

      {tab === 'doors' &&
        (locksState.error ? (
          <ErrorBanner error={locksState.error} onRetry={locksState.reload} />
        ) : locksState.loading ? (
          <LoadingState label="Loading smart locks..." />
        ) : !locksState.data || locksState.data.locks.length === 0 ? (
          <EmptyState
            title="No smart locks registered"
            detail="No virtual smart lock doors have been registered for this organization."
          />
        ) : (
          <Panel title={`Registered Smart Locks (${locksState.data.locks.length})`}>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead>
                  <tr className="border-b border-slate-200 text-xs font-medium uppercase tracking-wider text-slate-500">
                    <th className="pb-2.5 pr-4">Door</th>
                    <th className="pb-2.5 pr-4">Zone</th>
                    <th className="pb-2.5 pr-4">Live State</th>
                    <th className="pb-2.5 pr-4">Registry</th>
                    <th className="pb-2.5 pr-4">Relock TTL</th>
                    <th className="pb-2.5">Updated</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {locksState.data.locks.map(({ door, liveStatus }) => (
                    <tr key={door.id}>
                      <td className="py-3 pr-4">
                        <p className="font-medium text-slate-900">{door.name}</p>
                        <p className="font-mono text-[11px] text-slate-500">
                          {door.id}
                          {liveStatus.lockdownReason
                            ? ` · ${liveStatus.lockdownReason}`
                            : ''}
                        </p>
                      </td>
                      <td className="py-3 pr-4 font-mono text-xs text-slate-700">
                        {door.zoneId}
                      </td>
                      <td className="py-3 pr-4">
                        <StatusBadge label={liveStatus.lockState} showDot />
                      </td>
                      <td className="py-3 pr-4">
                        <StatusBadge label={door.status} />
                      </td>
                      <td className="py-3 pr-4 font-mono text-xs text-slate-700">
                        {liveStatus.relockTtlSec}s
                        {liveStatus.relockAt
                          ? ` (relock ${formatEpochTimestamp(liveStatus.relockAt)})`
                          : ''}
                      </td>
                      <td className="py-3 font-mono text-xs text-slate-500">
                        {formatEpochTimestamp(liveStatus.updatedAt)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Panel>
        ))}

      {tab === 'history' &&
        (historyState.error ? (
          <ErrorBanner
            error={historyState.error}
            onRetry={historyState.reload}
          />
        ) : historyState.loading || !historyState.data ? (
          <LoadingState label="Loading lock access history..." />
        ) : historyState.data.history.length === 0 ? (
          <EmptyState
            title="No lock access history"
            detail="No door unlock attempts have been recorded yet."
          />
        ) : (
          <Panel
            title={`Append-Only Access History (${historyState.data.history.length})`}
          >
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead>
                  <tr className="border-b border-slate-200 text-xs font-medium uppercase tracking-wider text-slate-500">
                    <th className="pb-2.5 pr-4">Decision</th>
                    <th className="pb-2.5 pr-4">Transition</th>
                    <th className="pb-2.5 pr-4">Door / Zone</th>
                    <th className="pb-2.5 pr-4">Reason</th>
                    <th className="pb-2.5">Recorded</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {historyState.data.history.map((h) => (
                    <tr key={h.id}>
                      <td className="py-2.5 pr-4">
                        <StatusBadge label={h.accessDecision} showDot />
                      </td>
                      <td className="py-2.5 pr-4">
                        <StatusBadge label={h.lockTransition} />
                      </td>
                      <td className="py-2.5 pr-4 font-mono text-xs text-slate-700">
                        {h.doorId} ({h.zoneId})
                      </td>
                      <td className="py-2.5 pr-4 font-mono text-xs text-slate-600">
                        {h.reasonCode}
                      </td>
                      <td className="py-2.5 font-mono text-xs text-slate-500">
                        {formatEpochTimestamp(h.recordedAt)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Panel>
        ))}

      {tab === 'actions' &&
        (actionsState.error ? (
          <ErrorBanner
            error={actionsState.error}
            onRetry={actionsState.reload}
          />
        ) : actionsState.loading || !actionsState.data ? (
          <LoadingState label="Loading admin action audit log..." />
        ) : actionsState.data.actions.length === 0 ? (
          <EmptyState
            title="No admin actions recorded"
            detail="No lock administrative actions have been logged yet."
          />
        ) : (
          <Panel
            title={`Append-Only Admin Actions (${actionsState.data.actions.length})`}
          >
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead>
                  <tr className="border-b border-slate-200 text-xs font-medium uppercase tracking-wider text-slate-500">
                    <th className="pb-2.5 pr-4">Action Type</th>
                    <th className="pb-2.5 pr-4">Admin</th>
                    <th className="pb-2.5 pr-4">Scope</th>
                    <th className="pb-2.5 pr-4">Reason</th>
                    <th className="pb-2.5">Recorded</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {actionsState.data.actions.map((act) => (
                    <tr key={act.id}>
                      <td className="py-2.5 pr-4 font-mono text-xs font-medium text-slate-900">
                        {act.actionType}
                      </td>
                      <td className="py-2.5 pr-4 font-mono text-xs text-slate-700">
                        {act.actorAdminId}
                      </td>
                      <td className="py-2.5 pr-4 font-mono text-xs text-slate-600">
                        {act.zoneId}
                        {act.doorId ? ` / ${act.doorId}` : ''} (
                        {act.affectedDoorsCount})
                      </td>
                      <td className="py-2.5 pr-4 text-xs text-slate-700">
                        {act.reason}
                      </td>
                      <td className="py-2.5 font-mono text-xs text-slate-500">
                        {formatEpochTimestamp(act.createdAt)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Panel>
        ))}
    </div>
  );
}
