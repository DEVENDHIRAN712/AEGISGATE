import { useState } from 'react';
import type { MembershipRole } from '../../../shared/types/auth';
import type {
  LockAccessHistoryRecord,
  LockAdminActionRecord,
  SmartLockRegistryStatus,
  SmartLockWithStatus,
} from '../../../shared/types/locks';
import type { ZoneRecord } from '../../../shared/types/rbac';
import type { AegisApiClient } from '../../api/client';
import {
  formatCreateErrorMessage,
  getAdminCapabilities,
  validateLockForm,
  type LockFormDraft,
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

const INITIAL_DRAFT: LockFormDraft = {
  zoneId: '',
  name: '',
  description: '',
  relockTtlSec: '10',
  offlineMode: false,
};

export function LocksModule({
  client,
  orgId,
  adminRole = 'read_only',
}: {
  client: AegisApiClient;
  orgId: string;
  adminRole?: MembershipRole;
}) {
  const capabilities = getAdminCapabilities(adminRole);
  const [tab, setTab] = useState<'doors' | 'history' | 'actions'>('doors');
  const [statusFilter, setStatusFilter] = useState<
    'all' | SmartLockRegistryStatus
  >('all');
  const [createOpen, setCreateOpen] = useState(false);
  const [draft, setDraft] = useState<LockFormDraft>(INITIAL_DRAFT);
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [formFeedback, setFormFeedback] = useState<FormFeedback | null>(null);
  const [bannerFeedback, setBannerFeedback] = useState<FormFeedback | null>(
    null,
  );
  const [submitting, setSubmitting] = useState(false);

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

  const zonesState = useAsyncResource<ZoneRecord[] | null>(
    async () => {
      if (!capabilities.canManageLocks) return null;
      const res = await client.listZones();
      return res.zones;
    },
    [client, orgId, capabilities.canManageLocks],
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

  const availableZones = zonesState.data ?? [];
  const effectiveDraft: LockFormDraft = {
    ...draft,
    zoneId: draft.zoneId || availableZones[0]?.id || '',
  };

  async function handleCreateSubmit() {
    setFormFeedback(null);
    const validated = validateLockForm(effectiveDraft);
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
      const res = await client.registerLock(validated.payload);
      setDraft({ ...INITIAL_DRAFT, zoneId: availableZones[0]?.id ?? '' });
      setCreateOpen(false);
      setTab('doors');
      setBannerFeedback({
        kind: 'success',
        title: `Smart lock registered: ${res.door.name}`,
        detail: `Synchronized with LockCoordinatorDO · Live state ${res.liveStatus.lockState} · Relock TTL ${res.door.relockTtlSec}s.`,
      });
      locksState.reload();
      if (tab === 'actions') actionsState.reload();
    } catch (err) {
      const formatted = formatCreateErrorMessage(err);
      if (formatted.requiresRefresh) {
        setDraft({ ...INITIAL_DRAFT, zoneId: availableZones[0]?.id ?? '' });
        setCreateOpen(false);
        setBannerFeedback({
          kind: 'warning',
          title: formatted.title,
          detail: formatted.detail,
        });
        locksState.reload();
        actionsState.reload();
      } else {
        setFormFeedback({
          kind: 'error',
          title: formatted.title,
          detail: formatted.detail,
        });
      }
    } finally {
      setSubmitting(false);
    }
  }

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
          if (capabilities.canManageLocks) zonesState.reload();
          if (tab === 'history') historyState.reload();
          if (tab === 'actions') actionsState.reload();
        }}
        actions={
          capabilities.canManageLocks ? (
            <CreateActionButton
              label="Register Smart Lock"
              open={createOpen}
              disabled={submitting}
              onClick={() => {
                setCreateOpen((prev) => !prev);
                setTab('doors');
                setFormFeedback(null);
                setFieldErrors({});
              }}
            />
          ) : undefined
        }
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

      {bannerFeedback && (
        <FormFeedbackBanner
          feedback={bannerFeedback}
          onDismiss={() => setBannerFeedback(null)}
        />
      )}

      {createOpen && capabilities.canManageLocks && (
        <CreateWorkflowPanel
          title="Register Virtual Smart Lock"
          description="Register and synchronize a zone door twin with LockCoordinatorDO via POST /api/locks."
          submitLabel="Register Smart Lock"
          submitting={submitting}
          feedback={formFeedback}
          onCancel={() => {
            setCreateOpen(false);
            setFormFeedback(null);
            setFieldErrors({});
          }}
          onSubmit={handleCreateSubmit}
        >
          {Boolean(zonesState.error) && (
            <ErrorBanner error={zonesState.error} onRetry={zonesState.reload} />
          )}
          <div className="grid gap-4 sm:grid-cols-2">
            <FieldLabel
              label="Target Facility Zone"
              required
              hint={
                availableZones.length === 0
                  ? 'Create a facility zone first before registering a lock.'
                  : 'Door inherits zone lockdown and authorization boundaries.'
              }
              error={fieldErrors.zoneId}
            >
              <select
                value={effectiveDraft.zoneId}
                onChange={(e) =>
                  setDraft((d) => ({ ...d, zoneId: e.target.value }))
                }
                disabled={availableZones.length === 0}
                className="w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900 focus:border-slate-500 focus:outline-none disabled:bg-slate-100"
              >
                {availableZones.length === 0 ? (
                  <option value="">No zones available</option>
                ) : (
                  availableZones.map((z) => (
                    <option key={z.id} value={z.id}>
                      {z.name} ({z.facility} · L{z.sensitivityLevel} · {z.status})
                    </option>
                  ))
                )}
              </select>
            </FieldLabel>

            <FieldLabel
              label="Door / Lock Name"
              required
              error={fieldErrors.name}
            >
              <input
                type="text"
                value={draft.name}
                onChange={(e) =>
                  setDraft((d) => ({ ...d, name: e.target.value }))
                }
                placeholder="North Vault Mantrap Door"
                maxLength={100}
                className="w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900 focus:border-slate-500 focus:outline-none"
              />
            </FieldLabel>

            <FieldLabel
              label="Description (Optional)"
              error={fieldErrors.description}
            >
              <input
                type="text"
                value={draft.description}
                onChange={(e) =>
                  setDraft((d) => ({ ...d, description: e.target.value }))
                }
                placeholder="Primary biometric airlock entry"
                maxLength={240}
                className="w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900 focus:border-slate-500 focus:outline-none"
              />
            </FieldLabel>

            <FieldLabel
              label="Auto-Relock TTL (seconds)"
              required
              hint="Integer between 1 and 300 seconds (default 10s)."
              error={fieldErrors.relockTtlSec}
            >
              <input
                type="number"
                min={1}
                max={300}
                value={draft.relockTtlSec}
                onChange={(e) =>
                  setDraft((d) => ({ ...d, relockTtlSec: e.target.value }))
                }
                className="w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 font-mono text-sm text-slate-900 focus:border-slate-500 focus:outline-none"
              />
            </FieldLabel>
          </div>

          <label className="inline-flex items-center gap-2 text-xs font-medium text-slate-700">
            <input
              type="checkbox"
              checked={draft.offlineMode}
              onChange={(e) =>
                setDraft((d) => ({ ...d, offlineMode: e.target.checked }))
              }
              className="rounded border-slate-300"
            />
            Start door twin in offline fail-safe mode
          </label>
        </CreateWorkflowPanel>
      )}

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
