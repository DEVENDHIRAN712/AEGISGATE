import type { ComponentCheck, HealthResponse, ReadyResponse } from '../../../shared/types/health';
import type { AegisApiClient } from '../../api/client';
import { formatEpochTimestamp } from '../../console/state';
import { useAsyncResource } from '../../hooks/useAsyncResource';
import {
  ErrorBanner,
  LoadingState,
  ModuleToolbar,
  Panel,
  StatCard,
  StatusBadge,
} from '../ui';

function BindingCheckCard({
  name,
  role,
  check,
}: {
  name: string;
  role: string;
  check?: ComponentCheck;
}) {
  const statusLabel = !check
    ? 'Unknown'
    : check.status === 'ok'
      ? 'Healthy'
      : 'Error';
  return (
    <div className="flex items-start justify-between gap-3 rounded-lg border border-slate-200 bg-slate-50/60 p-4">
      <div>
        <p className="text-sm font-semibold text-slate-900">{name}</p>
        <p className="mt-0.5 text-xs text-slate-500">{role}</p>
        {check?.detail && (
          <p className="mt-1.5 font-mono text-[11px] text-slate-600">
            {check.detail}
          </p>
        )}
      </div>
      <StatusBadge
        label={statusLabel}
        tone={
          !check ? 'neutral' : check.status === 'ok' ? 'success' : 'danger'
        }
        showDot
      />
    </div>
  );
}

export function HealthModule({ client }: { client: AegisApiClient }) {
  const { data, loading, error, reload } = useAsyncResource<{
    health: HealthResponse;
    ready: ReadyResponse;
  }>(async () => {
    const [health, ready] = await Promise.all([
      client.getHealth(),
      client.getReady(),
    ]);
    return { health, ready };
  }, [client]);

  const isReady = data?.ready.status === 'ready';

  return (
    <div className="space-y-6">
      <ModuleToolbar
        title="Infrastructure Health"
        subtitle="Live Cloudflare Worker runtime, D1 database, and Durable Object bindings"
        loading={loading}
        onRefresh={reload}
      />

      {error ? (
        <ErrorBanner error={error} onRetry={reload} />
      ) : loading || !data ? (
        <LoadingState label="Probing edge infrastructure bindings..." />
      ) : (
        <div className="space-y-6">
          <div className="grid gap-4 sm:grid-cols-3">
            <StatCard
              label="Edge Worker"
              value={data.health.status === 'ok' ? 'Online' : 'Offline'}
              sublabel={`Service: ${data.health.service}`}
              tone={data.health.status === 'ok' ? 'success' : 'danger'}
            />
            <StatCard
              label="Readiness State"
              value={isReady ? 'Ready' : 'Degraded'}
              sublabel={`Checked ${formatEpochTimestamp(data.ready.timestamp)}`}
              tone={isReady ? 'success' : 'danger'}
            />
            <StatCard
              label="Worker Environment"
              value={data.health.environment}
              sublabel="Runtime binding mode"
              tone="info"
            />
          </div>

          <Panel
            title="Storage & Coordination Bindings"
            description="Verified via /api/health and /api/ready"
          >
            <div className="grid gap-4 sm:grid-cols-2">
              <BindingCheckCard
                name="Cloudflare D1 (DB)"
                role="Primary multi-tenant SQLite relational & append-only audit database"
                check={data.ready.checks.d1}
              />
              <BindingCheckCard
                name="LockCoordinatorDO"
                role="Single-writer zone/door state machine, alarms, and WS telemetry"
                check={data.ready.checks.durableObjects.lockCoordinator}
              />
              <BindingCheckCard
                name="RiskWindowDO"
                role="Namespace-isolated replay nonces, rolling risk counters, and rate limits"
                check={data.ready.checks.durableObjects.riskWindow}
              />
              <BindingCheckCard
                name="AuditCheckpointDO"
                role="Independent audit checkpoint store (Phase 9 checkpoint target)"
                check={data.ready.checks.durableObjects.auditCheckpoint}
              />
            </div>
          </Panel>
        </div>
      )}
    </div>
  );
}
