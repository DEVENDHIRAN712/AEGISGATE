import { useState } from 'react';
import type {
  PolicyDecisionResponse,
  PolicyRecord,
  PolicyStatus,
} from '../../../shared/types/policy';
import { ApiError, type AegisApiClient } from '../../api/client';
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

function formatHoursWindow(policy: PolicyRecord): string {
  if (!policy.allowedHours) return '24/7 UTC';
  const { daysUtc, startHourUtc, endHourUtc } = policy.allowedHours;
  return `UTC ${String(startHourUtc).padStart(2, '0')}:00–${String(endHourUtc).padStart(2, '0')}:00 (${daysUtc.join(',')})`;
}

export function PoliciesModule({
  client,
  orgId,
}: {
  client: AegisApiClient;
  orgId: string;
}) {
  const [statusFilter, setStatusFilter] = useState<'all' | PolicyStatus>('all');
  const [tab, setTab] = useState<'policies' | 'decisions'>('policies');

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
        }}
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
