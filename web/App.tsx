import { useCallback, useEffect, useMemo, useState } from 'react';
import type { AuthMeResponse, AuthorizedOrganization } from '../shared/types/auth';
import { AegisApiClient, createApiClient } from './api/client';
import {
  CONSOLE_MODULES,
  deriveStartupSessionFromAuth,
  deriveStartupSessionFromError,
  formatRoleCapabilitySummary,
  formatRoleLabel,
  type ConsoleModuleId,
  type StartupSessionState,
} from './console/state';
import { StatusBadge } from './components/ui';
import { DevicesModule } from './components/modules/DevicesModule';
import { EmployeesModule } from './components/modules/EmployeesModule';
import { HealthModule } from './components/modules/HealthModule';
import { LocksModule } from './components/modules/LocksModule';
import { OverviewModule } from './components/modules/OverviewModule';
import { PoliciesModule } from './components/modules/PoliciesModule';
import { RiskSecurityModule } from './components/modules/RiskSecurityModule';
import { RolesModule } from './components/modules/RolesModule';
import { ZonesModule } from './components/modules/ZonesModule';

function AuthGateCard({
  title,
  badgeLabel,
  badgeTone,
  message,
  detail,
  onRetry,
}: {
  title: string;
  badgeLabel: string;
  badgeTone: 'neutral' | 'warning' | 'danger' | 'info';
  message: string;
  detail?: string;
  onRetry?: () => void;
}) {
  return (
    <div className="flex min-h-screen items-center justify-center bg-slate-50 px-4">
      <div className="w-full max-w-md rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
        <div className="flex items-center justify-between gap-3 border-b border-slate-100 pb-4">
          <div className="flex items-center gap-2.5">
            <div className="flex h-8 w-8 items-center justify-center rounded-md bg-slate-900 text-xs font-bold tracking-wider text-white">
              AG
            </div>
            <div>
              <p className="text-sm font-semibold text-slate-900">AEGISGATE</p>
              <p className="text-xs text-slate-500">Administrator Console</p>
            </div>
          </div>
          <StatusBadge label={badgeLabel} tone={badgeTone} showDot />
        </div>

        <h1 className="mt-5 text-base font-semibold text-slate-900">{title}</h1>
        <p className="mt-1.5 text-sm text-slate-600">{message}</p>
        {detail && (
          <p className="mt-2 rounded-md border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-xs text-slate-600">
            {detail}
          </p>
        )}

        {onRetry && (
          <div className="mt-5 flex justify-end">
            <button
              type="button"
              onClick={onRetry}
              className="rounded-md bg-slate-900 px-3.5 py-2 text-xs font-medium text-white transition hover:bg-slate-800"
            >
              Retry Session Check
            </button>
          </div>
        )}
      </div>
    </div>
  );
}

function OrgSelectionScreen({
  auth,
  onSelectOrg,
}: {
  auth: AuthMeResponse;
  onSelectOrg: (orgId: string) => void;
}) {
  return (
    <div className="flex min-h-screen items-center justify-center bg-slate-50 px-4">
      <div className="w-full max-w-lg rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
        <div className="border-b border-slate-100 pb-4">
          <p className="text-xs font-medium uppercase tracking-wider text-slate-500">
            Organization Context Required
          </p>
          <h1 className="mt-1 text-lg font-semibold text-slate-900">
            Select Active Organization
          </h1>
          <p className="mt-1 text-sm text-slate-600">
            Signed in as{' '}
            <span className="font-medium text-slate-900">
              {auth.administrator.displayName}
            </span>{' '}
            ({auth.administrator.email}). Choose the organization tenant to
            administer.
          </p>
        </div>

        <div className="mt-4 space-y-2.5">
          {auth.organizations.map((org) => (
            <button
              key={org.id}
              type="button"
              onClick={() => onSelectOrg(org.id)}
              className="flex w-full items-center justify-between rounded-lg border border-slate-200 bg-white px-4 py-3 text-left transition hover:border-slate-400 hover:bg-slate-50"
            >
              <div>
                <p className="text-sm font-semibold text-slate-900">
                  {org.name}
                </p>
                <p className="font-mono text-xs text-slate-500">
                  {org.slug} · {org.id}
                </p>
              </div>
              <div className="flex items-center gap-2">
                <StatusBadge label={formatRoleLabel(org.role)} tone="info" />
                <StatusBadge label={org.status} showDot />
              </div>
            </button>
          ))}
        </div>
      </div>
    </div>
  );
}

function ActiveModuleView({
  moduleId,
  client,
  organization,
  adminEmail,
  onNavigate,
}: {
  moduleId: ConsoleModuleId;
  client: AegisApiClient;
  organization: AuthorizedOrganization;
  adminEmail: string;
  onNavigate: (module: ConsoleModuleId) => void;
}) {
  switch (moduleId) {
    case 'overview':
      return (
        <OverviewModule
          key={`overview:${organization.id}`}
          client={client}
          organization={organization}
          onNavigate={onNavigate}
        />
      );
    case 'employees':
      return (
        <EmployeesModule
          key={`employees:${organization.id}`}
          client={client}
          orgId={organization.id}
          adminRole={organization.role}
          adminEmail={adminEmail}
        />
      );
    case 'zones':
      return (
        <ZonesModule
          key={`zones:${organization.id}`}
          client={client}
          orgId={organization.id}
          adminRole={organization.role}
        />
      );
    case 'roles':
      return (
        <RolesModule
          key={`roles:${organization.id}`}
          client={client}
          orgId={organization.id}
          adminRole={organization.role}
        />
      );
    case 'policies':
      return (
        <PoliciesModule
          key={`policies:${organization.id}`}
          client={client}
          orgId={organization.id}
          adminRole={organization.role}
        />
      );
    case 'devices':
      return (
        <DevicesModule
          key={`devices:${organization.id}`}
          client={client}
          orgId={organization.id}
          adminRole={organization.role}
          adminEmail={adminEmail}
        />
      );
    case 'locks':
      return (
        <LocksModule
          key={`locks:${organization.id}`}
          client={client}
          orgId={organization.id}
          adminRole={organization.role}
        />
      );
    case 'risk':
      return (
        <RiskSecurityModule
          key={`risk:${organization.id}`}
          client={client}
          orgId={organization.id}
        />
      );
    case 'health':
      return <HealthModule key={`health:${organization.id}`} client={client} />;
  }
}

export function App({
  apiClient,
}: {
  apiClient?: AegisApiClient;
} = {}) {
  const client = useMemo(
    () => apiClient ?? createApiClient(),
    [apiClient],
  );
  const [session, setSession] = useState<StartupSessionState>({
    status: 'loading',
  });
  const [selectedOrgId, setSelectedOrgId] = useState<string | null>(() =>
    client.getOrganizationId(),
  );
  const [activeModule, setActiveModule] = useState<ConsoleModuleId>('overview');
  const [mobileNavOpen, setMobileNavOpen] = useState(false);

  const loadSession = useCallback(
    async (orgIdOverride?: string | null) => {
      setSession({ status: 'loading' });
      const targetOrgId =
        orgIdOverride !== undefined ? orgIdOverride : selectedOrgId;
      client.setOrganizationId(targetOrgId);
      try {
        const auth = await client.getAuthMe(targetOrgId);
        if (auth.activeOrganization) {
          client.setOrganizationId(auth.activeOrganization.id);
          setSelectedOrgId(auth.activeOrganization.id);
        }
        setSession(deriveStartupSessionFromAuth(auth));
      } catch (err) {
        setSession(deriveStartupSessionFromError(err));
      }
    },
    [client, selectedOrgId],
  );

  useEffect(() => {
    void loadSession();
  }, [loadSession]);

  if (session.status === 'loading') {
    return (
      <AuthGateCard
        title="Verifying Administrator Session"
        badgeLabel="Authenticating"
        badgeTone="info"
        message="Checking your Cloudflare Access session and organization membership via /api/auth/me..."
      />
    );
  }

  if (session.status === 'unauthenticated') {
    return (
      <AuthGateCard
        title="Cloudflare Access Authentication Required"
        badgeLabel="401 Unauthenticated"
        badgeTone="danger"
        message="No active Cloudflare Access session was accepted for the AEGISGATE administrator console. Sign in through Cloudflare Access and retry."
        detail={`Code: ${session.code} — ${session.message}`}
        onRetry={() => void loadSession()}
      />
    );
  }

  if (session.status === 'forbidden') {
    return (
      <AuthGateCard
        title="Administrator Access Denied"
        badgeLabel="403 Forbidden"
        badgeTone="warning"
        message="Your verified identity is not authorized for the requested organization or administrator role."
        detail={`Code: ${session.code} — ${session.message}`}
        onRetry={() => void loadSession(null)}
      />
    );
  }

  if (session.status === 'error') {
    return (
      <AuthGateCard
        title="Unable to Verify Session"
        badgeLabel="Connection Error"
        badgeTone="danger"
        message="The AEGISGATE console could not complete startup authentication."
        detail={`${session.code}: ${session.message}`}
        onRetry={() => void loadSession()}
      />
    );
  }

  if (session.status === 'org_selection_required') {
    return (
      <OrgSelectionScreen
        auth={session.auth}
        onSelectOrg={(orgId) => {
          setSelectedOrgId(orgId);
          void loadSession(orgId);
        }}
      />
    );
  }

  const { auth } = session;
  const activeOrg = auth.activeOrganization!;

  const navContent = (
    <nav aria-label="Primary sections" className="flex-1 space-y-1 px-3 py-4">
      {CONSOLE_MODULES.map((item) => {
        const active = item.id === activeModule;
        return (
          <button
            key={item.id}
            type="button"
            onClick={() => {
              setActiveModule(item.id);
              setMobileNavOpen(false);
            }}
            aria-current={active ? 'page' : undefined}
            className={`flex w-full items-center justify-between rounded-md px-3 py-2 text-left text-sm font-medium transition ${
              active
                ? 'bg-slate-900 text-white'
                : 'text-slate-700 hover:bg-slate-100 hover:text-slate-900'
            }`}
          >
            <span>{item.label}</span>
          </button>
        );
      })}
    </nav>
  );

  return (
    <div className="flex min-h-screen bg-slate-50 text-slate-900">
      {/* Desktop sidebar */}
      <aside className="hidden w-64 shrink-0 flex-col border-r border-slate-200 bg-white lg:flex">
        <div className="flex items-center gap-2.5 border-b border-slate-200 px-5 py-4">
          <div className="flex h-8 w-8 items-center justify-center rounded-md bg-slate-900 text-xs font-bold tracking-wider text-white">
            AG
          </div>
          <div>
            <p className="text-sm font-semibold tracking-tight text-slate-900">
              AEGISGATE
            </p>
            <p className="text-[11px] font-medium text-slate-500">
              Zero Trust Admin Console
            </p>
          </div>
        </div>
        {navContent}
        <div className="border-t border-slate-200 px-4 py-3 text-xs text-slate-500">
          <p className="font-medium text-slate-700">
            Auth: {auth.authMethod === 'cloudflare_access' ? 'Cloudflare Access' : 'Dev Token'}
          </p>
          <p className="mt-0.5 font-medium text-slate-700">
            Role: {formatRoleLabel(activeOrg.role)}
          </p>
          <p className="mt-0.5 text-[11px] leading-snug text-slate-500">
            {formatRoleCapabilitySummary(activeOrg.role)}
          </p>
        </div>
      </aside>

      {/* Mobile navigation drawer */}
      {mobileNavOpen && (
        <div className="fixed inset-0 z-40 flex lg:hidden">
          <div
            className="fixed inset-0 bg-slate-900/40"
            onClick={() => setMobileNavOpen(false)}
          />
          <aside className="relative z-50 flex w-64 flex-col border-r border-slate-200 bg-white shadow-lg">
            <div className="flex items-center justify-between border-b border-slate-200 px-4 py-3.5">
              <span className="text-sm font-semibold text-slate-900">
                AEGISGATE Navigation
              </span>
              <button
                type="button"
                onClick={() => setMobileNavOpen(false)}
                className="rounded px-2 py-1 text-xs font-medium text-slate-600 hover:bg-slate-100"
              >
                Close
              </button>
            </div>
            {navContent}
          </aside>
        </div>
      )}

      {/* Main content area */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-20 border-b border-slate-200 bg-white">
          <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 sm:px-6">
            <div className="flex items-center gap-3">
              <button
                type="button"
                onClick={() => setMobileNavOpen(true)}
                className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 lg:hidden"
              >
                Menu
              </button>

              {auth.organizations.length > 1 ? (
                <div className="flex items-center gap-2">
                  <label
                    htmlFor="org-switcher"
                    className="hidden text-xs font-medium text-slate-500 sm:inline"
                  >
                    Organization
                  </label>
                  <select
                    id="org-switcher"
                    value={activeOrg.id}
                    onChange={(e) => {
                      const nextOrgId = e.target.value;
                      setSelectedOrgId(nextOrgId);
                      void loadSession(nextOrgId);
                    }}
                    className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-900 focus:border-slate-500 focus:outline-none"
                  >
                    {auth.organizations.map((org) => (
                      <option key={org.id} value={org.id}>
                        {org.name} ({org.slug})
                      </option>
                    ))}
                  </select>
                </div>
              ) : (
                <div className="flex items-center gap-2">
                  <span className="text-sm font-semibold text-slate-900">
                    {activeOrg.name}
                  </span>
                  <span className="hidden font-mono text-xs text-slate-500 sm:inline">
                    {activeOrg.slug}
                  </span>
                </div>
              )}

              <StatusBadge label={formatRoleLabel(activeOrg.role)} tone="info" />
            </div>

            <div className="flex items-center gap-3">
              <div className="text-right">
                <p className="text-xs font-medium text-slate-900">
                  {auth.administrator.displayName}
                </p>
                <p className="text-[11px] text-slate-500">
                  {auth.administrator.email}
                </p>
              </div>
              <StatusBadge label={auth.administrator.status} showDot />
            </div>
          </div>
        </header>

        <main className="mx-auto w-full max-w-7xl flex-1 px-4 py-6 sm:px-6">
          <ActiveModuleView
            moduleId={activeModule}
            client={client}
            organization={activeOrg}
            adminEmail={auth.administrator.email}
            onNavigate={setActiveModule}
          />
        </main>
      </div>
    </div>
  );
}
