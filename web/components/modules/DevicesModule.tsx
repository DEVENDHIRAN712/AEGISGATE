import { useState } from 'react';
import type { MembershipRole } from '../../../shared/types/auth';
import type { DeviceRecord, DeviceTrustStatus } from '../../../shared/types/devices';
import type {
  DevicePostureInspectResponse,
  PostureCheckType,
  PostureEvaluationResponse,
} from '../../../shared/types/posture';
import type { EmployeeDetailResponse, EmployeeRecord } from '../../../shared/types/rbac';
import type { AegisApiClient } from '../../api/client';
import {
  bindDeviceCloudflareWarpId,
  enrollStagingBrowserDevice,
  evaluateLiveCloudflarePosture,
  isStagingDeviceWorkflowEligible,
  SOFTWARE_ATTESTATION_NOTICE,
  type DeviceKeyStoreAdapter,
} from '../../console/deviceWorkflows';
import { formatCreateErrorMessage } from '../../console/forms';
import { formatEpochTimestamp, truncateMiddle } from '../../console/state';
import {
  bindStoredDeviceId,
  generateAndStoreDeviceKeyPair,
  getStoredDeviceKey,
  signEnrollmentChallenge,
} from '../../crypto/deviceKeys';
import { useAsyncResource } from '../../hooks/useAsyncResource';
import {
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

const ALL_POSTURE_CHECKS: readonly PostureCheckType[] = [
  'warp_connected',
  'disk_encryption',
  'firewall',
  'os_compliance',
];

const INDEXED_DB_KEY_STORE: DeviceKeyStoreAdapter = {
  generateAndStoreDeviceKeyPair,
  getStoredDeviceKey,
  bindStoredDeviceId,
  signEnrollmentChallenge,
};

export function DevicesModule({
  client,
  orgId,
  adminRole = 'read_only',
  adminEmail,
  workflowHostname,
}: {
  client: AegisApiClient;
  orgId: string;
  adminRole?: MembershipRole;
  adminEmail?: string;
  workflowHostname?: string;
}) {
  const resolvedHostname =
    workflowHostname ??
    (typeof window !== 'undefined' ? window.location.hostname : '');
  const showStagingEnrollment = isStagingDeviceWorkflowEligible(
    resolvedHostname,
    adminRole,
  );

  const [statusFilter, setStatusFilter] = useState<'all' | DeviceTrustStatus>(
    'all',
  );
  const [selectedDeviceId, setSelectedDeviceId] = useState<string | null>(null);
  const [selectedEmployeeId, setSelectedEmployeeId] = useState('');
  const [deviceName, setDeviceName] = useState('');
  const [enrolling, setEnrolling] = useState(false);
  const [enrollFeedback, setEnrollFeedback] = useState<FormFeedback | null>(
    null,
  );

  const [warpDeviceId, setWarpDeviceId] = useState('');
  const [cfWarpInput, setCfWarpInput] = useState('');
  const [bindingWarp, setBindingWarp] = useState(false);
  const [warpFeedback, setWarpFeedback] = useState<FormFeedback | null>(null);

  const [evaluatingPosture, setEvaluatingPosture] = useState(false);
  const [postureEvalFeedback, setPostureEvalFeedback] =
    useState<FormFeedback | null>(null);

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

  const activeEmployeesState = useAsyncResource<EmployeeRecord[] | null>(
    async () => {
      if (!showStagingEnrollment) return null;
      const res = await client.listEmployees({ status: 'active' });
      return res.employees;
    },
    [client, orgId, showStagingEnrollment],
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
  const activeEmployees = activeEmployeesState.data ?? [];
  const effectiveEmployeeId =
    selectedEmployeeId || activeEmployees[0]?.id || '';

  const allEnrolledDevices = devicesState.data?.devices ?? [];
  const effectiveWarpDevice =
    allEnrolledDevices.find((d) => d.id === warpDeviceId) ??
    allEnrolledDevices.find((d) => d.trustStatus !== 'revoked') ??
    allEnrolledDevices[0] ??
    null;

  const warpEmployeeDetailState = useAsyncResource<EmployeeDetailResponse | null>(
    () =>
      showStagingEnrollment && effectiveWarpDevice
        ? client.getEmployeeDetail(effectiveWarpDevice.employeeId)
        : Promise.resolve(null),
    [client, orgId, showStagingEnrollment, effectiveWarpDevice?.employeeId],
  );

  async function handleWarpBindSubmit() {
    if (bindingWarp || !effectiveWarpDevice) return;
    setWarpFeedback(null);
    setBindingWarp(true);
    try {
      const res = await bindDeviceCloudflareWarpId(client, {
        hostname: resolvedHostname,
        role: adminRole,
        device: effectiveWarpDevice,
        cfDeviceId: cfWarpInput,
      });
      setCfWarpInput('');
      setSelectedDeviceId(res.device.id);
      setWarpFeedback({
        kind: 'success',
        title: `Cloudflare WARP device bound to ${res.device.deviceName}`,
        detail: `WARP Device ID ${res.device.cfDeviceId} · Identity ${res.device.cfIdentityIssuer ?? '—'} (${res.device.cfIdentitySubject ?? '—'}).`,
      });
      devicesState.reload();
      if (selectedDeviceId === res.device.id) postureState.reload();
    } catch (err) {
      const formatted = formatCreateErrorMessage(err);
      setWarpFeedback({
        kind: 'error',
        title: formatted.title,
        detail: formatted.detail,
      });
    } finally {
      setBindingWarp(false);
    }
  }

  async function handleEvaluateLivePosture() {
    if (evaluatingPosture || !selectedDevice) return;
    setPostureEvalFeedback(null);
    setEvaluatingPosture(true);
    try {
      const res = await evaluateLiveCloudflarePosture(client, {
        hostname: resolvedHostname,
        role: adminRole,
        device: selectedDevice,
      });
      postureState.reload();
      setPostureEvalFeedback({
        kind: res.evaluation.overallStatus === 'PASS' ? 'success' : 'warning',
        title: `Live Cloudflare posture evaluated: ${res.evaluation.overallStatus}`,
        detail: `Provider: ${res.evaluation.provider} · Reason: ${res.evaluation.reasonCode}`,
      });
    } catch (err) {
      const formatted = formatCreateErrorMessage(err);
      setPostureEvalFeedback({
        kind: 'error',
        title: formatted.title,
        detail: formatted.detail,
      });
    } finally {
      setEvaluatingPosture(false);
    }
  }

  async function handleEnrollSubmit() {
    if (enrolling) return;
    setEnrollFeedback(null);
    setEnrolling(true);
    try {
      const existingDevices =
        statusFilter === 'all' && devicesState.data
          ? devicesState.data.devices
          : (await client.listDevices()).devices;

      const { device } = await enrollStagingBrowserDevice(
        client,
        INDEXED_DB_KEY_STORE,
        {
          hostname: resolvedHostname,
          role: adminRole,
          orgId,
          employeeId: effectiveEmployeeId,
          deviceName,
          existingDevices,
        },
      );
      setDeviceName('');
      setSelectedDeviceId(device.id);
      setEnrollFeedback({
        kind: 'success',
        title: `Device enrolled: ${device.deviceName}`,
        detail: `ID ${device.id} · Platform ${device.platform} · Fingerprint ${truncateMiddle(device.keyFingerprint, 12, 8)} bound in IndexedDB.`,
      });
      devicesState.reload();
    } catch (err) {
      const formatted = formatCreateErrorMessage(err);
      setEnrollFeedback({
        kind: 'error',
        title: formatted.title,
        detail: formatted.detail,
      });
    } finally {
      setEnrolling(false);
    }
  }

  return (
    <div className="space-y-6">
      <ModuleToolbar
        title="Device Management"
        subtitle="Cryptographic P-256 device identities, Cloudflare device bindings, and posture"
        loading={devicesState.loading}
        onRefresh={() => {
          devicesState.reload();
          if (showStagingEnrollment) {
            activeEmployeesState.reload();
            warpEmployeeDetailState.reload();
          }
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

      {showStagingEnrollment && (
        <Panel
          title="Browser Device Enrollment (Staging)"
          description="Generates a non-extractable ECDSA P-256 identity in browser IndexedDB and completes signed challenge enrollment."
          action={<StatusBadge label="Staging Owner Tool" tone="info" />}
        >
          <form
            onSubmit={(e) => {
              e.preventDefault();
              void handleEnrollSubmit();
            }}
            noValidate
            className="space-y-4"
          >
            <div className="rounded-md border border-amber-200 bg-amber-50/70 px-3.5 py-2.5 text-xs text-amber-900">
              <span className="font-semibold">Attestation Scope:</span>{' '}
              {SOFTWARE_ATTESTATION_NOTICE}
            </div>

            {enrollFeedback && (
              <FormFeedbackBanner
                feedback={enrollFeedback}
                onDismiss={() => setEnrollFeedback(null)}
              />
            )}

            {Boolean(activeEmployeesState.error) && (
              <ErrorBanner
                error={activeEmployeesState.error}
                onRetry={activeEmployeesState.reload}
              />
            )}

            <div className="grid gap-4 sm:grid-cols-3">
              <FieldLabel
                label="Active Employee"
                required
                hint={
                  activeEmployees.length === 0
                    ? 'Create or activate an employee before enrolling a device.'
                    : 'Private key is scoped per employee in IndexedDB.'
                }
              >
                <select
                  aria-label="Enrollment Employee"
                  value={effectiveEmployeeId}
                  onChange={(e) => setSelectedEmployeeId(e.target.value)}
                  disabled={activeEmployees.length === 0 || enrolling}
                  className="w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900 focus:border-slate-500 focus:outline-none disabled:bg-slate-100"
                >
                  {activeEmployees.length === 0 ? (
                    <option value="">No active employees</option>
                  ) : (
                    activeEmployees.map((emp) => (
                      <option key={emp.id} value={emp.id}>
                        {emp.fullName} ({emp.email})
                      </option>
                    ))
                  )}
                </select>
              </FieldLabel>

              <FieldLabel
                label="Device Name"
                required
                hint="Descriptive workstation or browser label (max 100 chars)."
              >
                <input
                  type="text"
                  value={deviceName}
                  onChange={(e) => setDeviceName(e.target.value)}
                  disabled={enrolling}
                  placeholder="Chrome Staging Workstation"
                  maxLength={100}
                  className="w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900 focus:border-slate-500 focus:outline-none disabled:bg-slate-100"
                />
              </FieldLabel>

              <FieldLabel
                label="Platform"
                hint="Fixed software browser key binding."
              >
                <input
                  type="text"
                  value="web_browser"
                  readOnly
                  className="w-full rounded-md border border-slate-200 bg-slate-50 px-3 py-1.5 font-mono text-sm text-slate-600"
                />
              </FieldLabel>
            </div>

            <div className="flex items-center justify-end border-t border-slate-100 pt-3">
              <button
                type="submit"
                disabled={enrolling || activeEmployees.length === 0}
                className="rounded-md bg-slate-900 px-4 py-1.5 text-xs font-medium text-white shadow-2xs transition hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-55"
              >
                {enrolling
                  ? 'Enrolling Browser Keypair...'
                  : 'Enroll Browser Device'}
              </button>
            </div>
          </form>
        </Panel>
      )}

      {showStagingEnrollment && (
        <Panel
          title="Cloudflare WARP Device Binding (Staging)"
          description="Binds a verified Cloudflare WARP Device ID to an enrolled browser device after verifying your Cloudflare Access JWT against the associated employee."
          action={<StatusBadge label="Staging Owner Tool" tone="info" />}
        >
          <form
            onSubmit={(e) => {
              e.preventDefault();
              void handleWarpBindSubmit();
            }}
            noValidate
            className="space-y-4"
          >
            {warpFeedback && (
              <FormFeedbackBanner
                feedback={warpFeedback}
                onDismiss={() => setWarpFeedback(null)}
              />
            )}

            <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
              <FieldLabel label="AEGISGATE Browser Device" required>
                <select
                  aria-label="WARP Binding Target Device"
                  value={effectiveWarpDevice?.id ?? ''}
                  onChange={(e) => {
                    setWarpDeviceId(e.target.value);
                    setWarpFeedback(null);
                  }}
                  disabled={allEnrolledDevices.length === 0 || bindingWarp}
                  className="w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900 focus:border-slate-500 focus:outline-none disabled:bg-slate-100"
                >
                  {allEnrolledDevices.length === 0 ? (
                    <option value="">No enrolled devices</option>
                  ) : (
                    allEnrolledDevices.map((dev) => (
                      <option key={dev.id} value={dev.id}>
                        {dev.deviceName} ({dev.trustStatus})
                      </option>
                    ))
                  )}
                </select>
              </FieldLabel>

              <FieldLabel
                label="Associated Employee & Identity"
                hint={
                  warpEmployeeDetailState.loading
                    ? 'Checking bound identity...'
                    : warpEmployeeDetailState.data
                      ? (warpEmployeeDetailState.data.externalIdentities?.length ??
                          0) > 0
                        ? 'Cloudflare Access identity bound'
                        : 'Bind employee identity in Employees module first'
                      : undefined
                }
              >
                <input
                  type="text"
                  readOnly
                  value={
                    warpEmployeeDetailState.data
                      ? `${warpEmployeeDetailState.data.employee.fullName} (${warpEmployeeDetailState.data.employee.email})`
                      : effectiveWarpDevice?.employeeId ?? '—'
                  }
                  className="w-full rounded-md border border-slate-200 bg-slate-50 px-3 py-1.5 text-xs text-slate-700"
                />
              </FieldLabel>

              <FieldLabel label="Current Binding Status">
                <div className="flex h-[34px] items-center gap-2 rounded-md border border-slate-200 bg-slate-50 px-3 text-xs">
                  <StatusBadge
                    label={effectiveWarpDevice?.cfDeviceId ? 'Bound' : 'Unbound'}
                    tone={effectiveWarpDevice?.cfDeviceId ? 'success' : 'neutral'}
                    showDot
                  />
                  <span className="truncate font-mono text-[11px] text-slate-600">
                    {effectiveWarpDevice?.cfDeviceId ?? 'No WARP ID'}
                  </span>
                </div>
              </FieldLabel>

              <FieldLabel
                label="Cloudflare WARP Device ID"
                required
                hint="Exact WARP registration Device ID (e.g. from warp-cli settings)."
              >
                <input
                  type="text"
                  aria-label="Cloudflare WARP Device ID"
                  value={cfWarpInput}
                  onChange={(e) => setCfWarpInput(e.target.value)}
                  disabled={
                    bindingWarp ||
                    !effectiveWarpDevice ||
                    effectiveWarpDevice.trustStatus === 'revoked'
                  }
                  placeholder="01a2591e-ff31-1985-877a-7d2214be199a"
                  maxLength={128}
                  className="w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 font-mono text-xs text-slate-900 focus:border-slate-500 focus:outline-none disabled:bg-slate-100"
                />
              </FieldLabel>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3 border-t border-slate-100 pt-3">
              <p className="text-[11px] text-slate-500">
                Cloudflare Identity:{' '}
                <span className="font-mono font-medium text-slate-700">
                  {adminEmail ?? 'Verified server edge JWT'}
                </span>
                {' · '}Requires employee identity binding + non-revoked device.
              </p>
              <button
                type="submit"
                disabled={
                  bindingWarp ||
                  !effectiveWarpDevice ||
                  effectiveWarpDevice.trustStatus === 'revoked' ||
                  !cfWarpInput.trim()
                }
                className="rounded-md bg-slate-900 px-4 py-1.5 text-xs font-medium text-white shadow-2xs transition hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-55"
              >
                {bindingWarp
                  ? 'Verifying & Binding WARP ID...'
                  : 'Bind Cloudflare WARP Device'}
              </button>
            </div>
          </form>
        </Panel>
      )}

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
                        onClick={() => {
                          setSelectedDeviceId(dev.id);
                          setPostureEvalFeedback(null);
                        }}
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
                  <div className="space-y-3 border-b border-slate-100 pb-3">
                    <div>
                      <p className="text-sm font-semibold text-slate-900">
                        {selectedDevice.deviceName}
                      </p>
                      <p className="mt-0.5 font-mono text-[11px] text-slate-500">
                        Enrolled {formatEpochTimestamp(selectedDevice.enrolledAt)}
                      </p>
                    </div>

                    {showStagingEnrollment && (
                      <div className="space-y-2 rounded-md border border-slate-200 bg-slate-50/70 p-2.5">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="font-medium text-slate-700">
                            Live Cloudflare Access / WARP Check
                          </span>
                          <StatusBadge label="Staging Owner" tone="info" />
                        </div>
                        <button
                          type="button"
                          onClick={() => void handleEvaluateLivePosture()}
                          disabled={
                            evaluatingPosture ||
                            selectedDevice.trustStatus !== 'trusted'
                          }
                          className="w-full rounded-md bg-slate-900 px-3 py-1.5 text-xs font-medium text-white shadow-2xs transition hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-55"
                        >
                          {evaluatingPosture
                            ? 'Evaluating Live Cloudflare Posture...'
                            : 'Evaluate Live Cloudflare Posture'}
                        </button>
                        {selectedDevice.trustStatus !== 'trusted' ? (
                          <p className="text-[11px] text-amber-700">
                            Device trustStatus is{' '}
                            <span className="font-mono">
                              {selectedDevice.trustStatus}
                            </span>
                            ; only trusted, non-revoked devices can be evaluated.
                          </p>
                        ) : !selectedDevice.cfDeviceId ? (
                          <p className="text-[11px] text-slate-500">
                            No Cloudflare WARP Device ID bound yet; evaluation will fail closed as UNKNOWN until bound.
                          </p>
                        ) : null}
                        {postureEvalFeedback && (
                          <FormFeedbackBanner
                            feedback={postureEvalFeedback}
                            onDismiss={() => setPostureEvalFeedback(null)}
                          />
                        )}
                      </div>
                    )}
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
                    <div className="rounded-md border border-slate-200 bg-white px-2.5 py-2 space-y-1.5">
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
                      <div className="flex items-center justify-between text-slate-500">
                        <span>Overall Status:</span>
                        <StatusBadge
                          label={
                            postureState.data.inspect.latestEvaluation
                              .overallStatus
                          }
                          showDot
                        />
                      </div>
                      <div className="flex items-center justify-between gap-2 text-slate-500">
                        <span>Reason Code:</span>
                        <span className="truncate font-mono text-slate-800">
                          {postureState.data.inspect.latestEvaluation.reasonCode}
                        </span>
                      </div>
                    </div>
                    {ALL_POSTURE_CHECKS.map((checkType) => {
                      const chk =
                        postureState.data?.inspect.latestEvaluation?.checks.find(
                          (item) => item.checkType === checkType,
                        );
                      return (
                        <div
                          key={chk?.id ?? checkType}
                          className="flex items-center justify-between rounded border border-slate-100 bg-white px-2.5 py-2"
                        >
                          <span className="font-mono text-slate-700">
                            {checkType}
                          </span>
                          <StatusBadge
                            label={chk?.evaluationStatus ?? 'UNKNOWN'}
                            showDot
                          />
                        </div>
                      );
                    })}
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
