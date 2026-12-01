import { useCallback, useEffect, useState } from 'react';
import type {
  ComponentCheck,
  HealthResponse,
  ReadyResponse,
} from '../shared/types/health';

function StatusBadge({
  ok,
  label,
}: {
  ok: boolean | null;
  label: string;
}) {
  const classes =
    ok === null
      ? 'bg-slate-800 text-slate-300 border-slate-700'
      : ok
        ? 'bg-emerald-950/60 text-emerald-300 border-emerald-700/60'
        : 'bg-rose-950/60 text-rose-300 border-rose-700/60';

  return (
    <span
      className={`inline-flex items-center gap-2 rounded-full border px-3 py-1 text-xs font-medium ${classes}`}
    >
      <span
        className={`h-2 w-2 rounded-full ${
          ok === null
            ? 'bg-slate-400'
            : ok
              ? 'bg-emerald-400'
              : 'bg-rose-400'
        }`}
      />
      {label}
    </span>
  );
}

function CheckRow({ name, check }: { name: string; check?: ComponentCheck }) {
  const isOk = check ? check.status === 'ok' : null;
  return (
    <div className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-900/60 px-4 py-3">
      <div>
        <p className="text-sm font-medium text-slate-200">{name}</p>
        {check?.detail && (
          <p className="text-xs text-slate-400">{check.detail}</p>
        )}
      </div>
      <StatusBadge
        ok={isOk}
        label={isOk === null ? 'Checking' : isOk ? 'Online' : 'Error'}
      />
    </div>
  );
}

export function App() {
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [ready, setReady] = useState<ReadyResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const fetchStatus = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [healthRes, readyRes] = await Promise.all([
        fetch('/api/health'),
        fetch('/api/ready'),
      ]);

      if (!healthRes.ok) {
        throw new Error(`Health check failed (${healthRes.status})`);
      }

      const healthData = (await healthRes.json()) as HealthResponse;
      const readyData = (await readyRes.json()) as ReadyResponse;
      setHealth(healthData);
      setReady(readyData);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Backend unreachable');
      setHealth(null);
      setReady(null);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void fetchStatus();
  }, [fetchStatus]);

  const backendConnected = health?.status === 'ok' && !error;
  const systemReady = ready?.status === 'ready' && !error;

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <header className="border-b border-slate-800 bg-slate-900/70">
        <div className="mx-auto flex max-w-5xl items-center justify-between px-6 py-4">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-cyan-500/40 bg-cyan-950/60 text-sm font-bold text-cyan-300">
              AG
            </div>
            <div>
              <h1 className="text-base font-semibold tracking-wide text-slate-100">
                AEGISGATE
              </h1>
              <p className="text-xs text-slate-400">
                Zero Trust Connected Access-Control Platform
              </p>
            </div>
          </div>
          <div className="flex items-center gap-3">
            <StatusBadge
              ok={loading ? null : systemReady}
              label={
                loading
                  ? 'Checking System'
                  : systemReady
                    ? 'System Ready'
                    : 'Degraded'
              }
            />
            <button
              type="button"
              onClick={() => void fetchStatus()}
              disabled={loading}
              className="rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:bg-slate-700 disabled:opacity-50"
            >
              {loading ? 'Refreshing...' : 'Refresh'}
            </button>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-5xl space-y-6 px-6 py-8">
        {error && (
          <div className="rounded-lg border border-rose-800 bg-rose-950/50 px-4 py-3 text-sm text-rose-200">
            Backend connection error: {error}
          </div>
        )}

        <section className="grid gap-4 sm:grid-cols-3">
          <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-5">
            <p className="text-xs font-medium uppercase tracking-wider text-slate-400">
              System Status
            </p>
            <p className="mt-2 text-xl font-semibold text-slate-100">
              {loading
                ? 'Checking...'
                : systemReady
                  ? 'Operational'
                  : 'Degraded'}
            </p>
            <p className="mt-1 text-xs text-slate-400">
              Phase 1 Infrastructure Foundation
            </p>
          </div>

          <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-5">
            <p className="text-xs font-medium uppercase tracking-wider text-slate-400">
              Backend Connection
            </p>
            <p className="mt-2 text-xl font-semibold text-slate-100">
              {loading
                ? 'Connecting...'
                : backendConnected
                  ? 'Connected'
                  : 'Disconnected'}
            </p>
            <p className="mt-1 text-xs text-slate-400">
              Cloudflare Worker Edge API
            </p>
          </div>

          <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-5">
            <p className="text-xs font-medium uppercase tracking-wider text-slate-400">
              Environment
            </p>
            <p className="mt-2 text-xl font-semibold capitalize text-cyan-300">
              {health?.environment ?? 'unknown'}
            </p>
            <p className="mt-1 text-xs text-slate-400">
              Local Wrangler / Vite Runtime
            </p>
          </div>
        </section>

        <section className="rounded-xl border border-slate-800 bg-slate-900/40 p-6">
          <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-300">
            Infrastructure Bindings
          </h2>
          <div className="mt-4 grid gap-3 sm:grid-cols-2">
            <CheckRow name="Cloudflare D1 (DB)" check={ready?.checks.d1} />
            <CheckRow
              name="LockCoordinatorDO"
              check={ready?.checks.durableObjects.lockCoordinator}
            />
            <CheckRow
              name="RiskWindowDO"
              check={ready?.checks.durableObjects.riskWindow}
            />
            <CheckRow
              name="AuditCheckpointDO"
              check={ready?.checks.durableObjects.auditCheckpoint}
            />
          </div>
        </section>
      </main>
    </div>
  );
}
