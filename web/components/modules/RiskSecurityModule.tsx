import { useState } from 'react';
import type {
  RiskAssessmentRecord,
  RiskClassification,
  RiskSummaryResponse,
} from '../../../shared/types/risk';
import type { SecurityEventRecord } from '../../../shared/types/security';
import type { AegisApiClient } from '../../api/client';
import { formatEpochTimestamp } from '../../console/state';
import { useAsyncResource } from '../../hooks/useAsyncResource';
import {
  EmptyState,
  ErrorBanner,
  LoadingState,
  ModuleToolbar,
  Panel,
  StatCard,
  StatusBadge,
} from '../ui';

export function RiskSecurityModule({
  client,
  orgId,
}: {
  client: AegisApiClient;
  orgId: string;
}) {
  const [tab, setTab] = useState<'events' | 'assessments'>('events');
  const [classification, setClassification] = useState<
    'all' | RiskClassification
  >('all');

  const bundleState = useAsyncResource<{
    summary: RiskSummaryResponse;
    assessments: RiskAssessmentRecord[];
    events: SecurityEventRecord[];
  }>(async () => {
    const [summary, assessmentsRes, eventsRes] = await Promise.all([
      client.getRiskSummary(),
      client.listRiskAssessments(
        classification === 'all' ? undefined : { classification },
      ),
      client.listSecurityEvents({ limit: 50 }),
    ]);
    return {
      summary,
      assessments: assessmentsRes.assessments,
      events: eventsRes.events,
    };
  }, [client, orgId, classification]);

  return (
    <div className="space-y-6">
      <ModuleToolbar
        title="Risk & Security Events"
        subtitle="Deterministic Zero Trust risk scores and persistent security events"
        loading={bundleState.loading}
        onRefresh={bundleState.reload}
        filters={
          <div className="flex flex-wrap items-center gap-2">
            <div className="inline-flex rounded-md border border-slate-300 bg-white p-0.5 text-xs">
              <button
                type="button"
                onClick={() => setTab('events')}
                className={`rounded px-2.5 py-1 font-medium ${
                  tab === 'events'
                    ? 'bg-slate-900 text-white'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                Security Events
              </button>
              <button
                type="button"
                onClick={() => setTab('assessments')}
                className={`rounded px-2.5 py-1 font-medium ${
                  tab === 'assessments'
                    ? 'bg-slate-900 text-white'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                Risk Assessments
              </button>
            </div>
            {tab === 'assessments' && (
              <select
                aria-label="Risk classification filter"
                value={classification}
                onChange={(e) =>
                  setClassification(
                    e.target.value as 'all' | RiskClassification,
                  )
                }
                className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-800 focus:border-slate-500 focus:outline-none"
              >
                <option value="all">All classifications</option>
                <option value="LOW">LOW</option>
                <option value="MEDIUM">MEDIUM</option>
                <option value="HIGH">HIGH</option>
                <option value="CRITICAL">CRITICAL</option>
              </select>
            )}
          </div>
        }
      />

      {bundleState.error ? (
        <ErrorBanner
          error={bundleState.error}
          onRetry={bundleState.reload}
        />
      ) : bundleState.loading || !bundleState.data ? (
        <LoadingState label="Loading risk and security telemetry..." />
      ) : (
        <>
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-5">
            <StatCard
              label="Total Assessments"
              value={bundleState.data.summary.totalAssessments}
              sublabel={`Avg score ${bundleState.data.summary.averageScore}/100`}
              tone="info"
            />
            <StatCard
              label="Low Risk"
              value={bundleState.data.summary.byClassification.LOW}
              tone="success"
            />
            <StatCard
              label="Medium Risk"
              value={bundleState.data.summary.byClassification.MEDIUM}
              tone="warning"
            />
            <StatCard
              label="High Risk"
              value={bundleState.data.summary.byClassification.HIGH}
              tone="warning"
            />
            <StatCard
              label="Critical Risk"
              value={bundleState.data.summary.byClassification.CRITICAL}
              tone="danger"
            />
          </div>

          {tab === 'events' ? (
            <Panel
              title={`Security Events (${bundleState.data.events.length})`}
              description="PEP denials, signature/replay rejections, and telemetry revocations"
            >
              {bundleState.data.events.length === 0 ? (
                <EmptyState
                  title="No security events recorded"
                  detail="No security events have been recorded in this organization."
                />
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-sm">
                    <thead>
                      <tr className="border-b border-slate-200 text-xs font-medium uppercase tracking-wider text-slate-500">
                        <th className="pb-2.5 pr-4">Severity</th>
                        <th className="pb-2.5 pr-4">Event / Reason</th>
                        <th className="pb-2.5 pr-4">Context</th>
                        <th className="pb-2.5 pr-4">Detail</th>
                        <th className="pb-2.5">Occurred</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100">
                      {bundleState.data.events.map((ev) => (
                        <tr key={ev.id}>
                          <td className="py-2.5 pr-4">
                            <StatusBadge label={ev.severity} showDot />
                          </td>
                          <td className="py-2.5 pr-4">
                            <p className="font-mono text-xs font-medium text-slate-900">
                              {ev.reasonCode}
                            </p>
                            <p className="font-mono text-[11px] text-slate-500">
                              {ev.eventType}
                            </p>
                          </td>
                          <td className="py-2.5 pr-4 font-mono text-xs text-slate-600">
                            {[ev.zoneId, ev.actorAdminId, ev.deviceId]
                              .filter(Boolean)
                              .join(' · ') || '—'}
                          </td>
                          <td className="py-2.5 pr-4 text-xs text-slate-700">
                            {ev.detail ?? '—'}
                          </td>
                          <td className="py-2.5 font-mono text-xs text-slate-500">
                            {formatEpochTimestamp(ev.createdAt)}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </Panel>
          ) : (
            <Panel
              title={`Risk Assessments (${bundleState.data.assessments.length})`}
              description="Weighted Zero Trust risk evaluations across employees and devices"
            >
              {bundleState.data.assessments.length === 0 ? (
                <EmptyState
                  title="No risk assessments recorded"
                  detail="No risk assessments matched the current filter."
                />
              ) : (
                <div className="space-y-3">
                  {bundleState.data.assessments.map((a) => (
                    <div
                      key={a.id}
                      className="rounded-md border border-slate-200 bg-slate-50/50 p-3.5 text-xs"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-2">
                          <StatusBadge label={a.classification} showDot />
                          <span className="font-mono font-semibold text-slate-900">
                            Score {a.riskScore}/100
                          </span>
                          <span className="font-mono text-slate-600">
                            emp={a.employeeId} · dev={a.deviceId}
                            {a.zoneId ? ` · zone=${a.zoneId}` : ''}
                          </span>
                        </div>
                        <span className="font-mono text-slate-400">
                          {formatEpochTimestamp(a.assessedAt)}
                        </span>
                      </div>
                      {a.signals.length > 0 && (
                        <div className="mt-2 flex flex-wrap gap-1.5">
                          {a.signals.map((sig, idx) => (
                            <StatusBadge
                              key={`${a.id}:${sig.signal}:${idx}`}
                              label={`${sig.signal} (+${sig.scoreContribution})`}
                              tone={
                                sig.scoreContribution > 0 ? 'warning' : 'neutral'
                              }
                            />
                          ))}
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </Panel>
          )}
        </>
      )}
    </div>
  );
}
