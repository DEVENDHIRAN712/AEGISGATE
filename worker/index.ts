import type { Env } from './env';
import type { AuthMiddlewareOptions } from './auth/middleware';
import { handleAccessEvaluate } from './routes/access';
import { handleAuthMe } from './routes/auth';
import {
  handleGetDecisionDiagnostic,
  handleListDecisionDiagnostics,
} from './routes/decisions';
import {
  handleBindCloudflareDevice,
  handleCompleteEnrollment,
  handleGetDevice,
  handleGetDeviceStatus,
  handleInitiateEnrollment,
  handleListDevices,
  handleRevokeDevice,
  handleVerifySignedDeviceRequest,
} from './routes/devices';
import {
  handleAssignEmployeeRole,
  handleBindEmployeeIdentity,
  handleCreateEmployee,
  handleDeactivateEmployee,
  handleGetEmployee,
  handleListEmployees,
  handleRevokeEmployeeRole,
  handleUpdateEmployee,
} from './routes/employees';
import { handleHealth, handleReady } from './routes/health';
import {
  handleCreatePolicy,
  handleGetPolicy,
  handleListPolicies,
  handleSetPolicyStatus,
  handleUpdatePolicyVersion,
} from './routes/policies';
import {
  handleGetRiskAssessment,
  handleGetRiskSummary,
  handleListRiskAssessments,
} from './routes/risk';
import { handleListSecurityEvents } from './routes/securityEvents';
import {
  handleAssignRolePermissions,
  handleCreateRole,
  handleListPermissions,
  handleListRoles,
} from './routes/rbac';
import {
  handleDevicePostureHistory,
  handleEvaluatePosture,
  handleInspectDevicePosture,
  handleSimulatePosture,
} from './routes/posture';
import {
  handleCreateZone,
  handleGrantZoneAccess,
  handleListZoneAccess,
  handleListZones,
  handleRevokeZoneAccess,
} from './routes/zones';
import {
  handleActivateZoneLockdown,
  handleDeactivateLock,
  handleDoorAccessRequest,
  handleGetLock,
  handleGetLockStatus,
  handleListLockAdminActions,
  handleListLockHistory,
  handleListLocks,
  handleManualRelock,
  handleRegisterLock,
  handleReleaseZoneLockdown,
  handleUpdateLock,
} from './routes/locks';
import {
  handleIssueWsTicket,
  handleRevokeZoneTelemetry,
  handleWsLockTelemetryUpgrade,
} from './routes/telemetry';
import { handleRouteError } from './utils/http';

export { LockCoordinatorDO } from './do/LockCoordinatorDO';
export { RiskWindowDO } from './do/RiskWindowDO';
export { AuditCheckpointDO } from './do/AuditCheckpointDO';

const SECURITY_HEADERS: Record<string, string> = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
};

function resolveCorsHeaders(
  request: Request,
  env: Env,
): Record<string, string> {
  const origin = request.headers.get('Origin');
  const allowedOrigin = env.ALLOWED_ORIGIN?.trim();

  if (!origin || !allowedOrigin || origin !== allowedOrigin) {
    return {};
  }

  return {
    'Access-Control-Allow-Origin': allowedOrigin,
    'Access-Control-Allow-Methods': 'GET, POST, PATCH, DELETE, OPTIONS',
    'Access-Control-Allow-Headers':
      'Content-Type, Authorization, Cf-Access-Jwt-Assertion, X-Org-Id, X-Device-Id, X-Device-Timestamp, X-Device-Nonce, X-Device-Signature, X-Device-Signature-Version, X-Device-Access-Jwt',
    Vary: 'Origin',
  };
}

function withHeaders(
  response: Response,
  extraHeaders: Record<string, string>,
): Response {
  if (response.status === 101) {
    return response;
  }
  const headers = new Headers(response.headers);
  for (const [key, value] of Object.entries(SECURITY_HEADERS)) {
    headers.set(key, value);
  }
  for (const [key, value] of Object.entries(extraHeaders)) {
    headers.set(key, value);
  }
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

async function routeApi(
  request: Request,
  url: URL,
  env: Env,
  authOptions?: AuthMiddlewareOptions,
): Promise<Response> {
  const path = url.pathname;
  const method = request.method;

  if (path === '/api/health' && method === 'GET') {
    return handleHealth(env);
  }
  if (path === '/api/ready' && method === 'GET') {
    return handleReady(env);
  }
  if (path === '/api/auth/me' && method === 'GET') {
    return handleAuthMe(request, env, authOptions);
  }

  // Employees
  if (path === '/api/employees' && method === 'GET') {
    return handleListEmployees(request, env, authOptions);
  }
  if (path === '/api/employees' && method === 'POST') {
    return handleCreateEmployee(request, env, authOptions);
  }
  const empDeactivateMatch = /^\/api\/employees\/([^/]+)\/deactivate$/.exec(
    path,
  );
  if (empDeactivateMatch && method === 'POST') {
    return handleDeactivateEmployee(
      request,
      env,
      decodeURIComponent(empDeactivateMatch[1]),
      authOptions,
    );
  }
  const empRolesMatch = /^\/api\/employees\/([^/]+)\/roles$/.exec(path);
  if (empRolesMatch && method === 'POST') {
    return handleAssignEmployeeRole(
      request,
      env,
      decodeURIComponent(empRolesMatch[1]),
      authOptions,
    );
  }
  const empRoleDelMatch = /^\/api\/employees\/([^/]+)\/roles\/([^/]+)$/.exec(
    path,
  );
  if (empRoleDelMatch && method === 'DELETE') {
    return handleRevokeEmployeeRole(
      request,
      env,
      decodeURIComponent(empRoleDelMatch[1]),
      decodeURIComponent(empRoleDelMatch[2]),
      authOptions,
    );
  }
  const empIdentityMatch = /^\/api\/employees\/([^/]+)\/identity$/.exec(path);
  if (empIdentityMatch && method === 'POST') {
    return handleBindEmployeeIdentity(
      request,
      env,
      decodeURIComponent(empIdentityMatch[1]),
      authOptions,
    );
  }
  const empByIdMatch = /^\/api\/employees\/([^/]+)$/.exec(path);
  if (empByIdMatch && method === 'GET') {
    return handleGetEmployee(
      request,
      env,
      decodeURIComponent(empByIdMatch[1]),
      authOptions,
    );
  }
  if (empByIdMatch && method === 'PATCH') {
    return handleUpdateEmployee(
      request,
      env,
      decodeURIComponent(empByIdMatch[1]),
      authOptions,
    );
  }

  // RBAC Roles & Permissions
  if (path === '/api/roles' && method === 'GET') {
    return handleListRoles(request, env, authOptions);
  }
  if (path === '/api/roles' && method === 'POST') {
    return handleCreateRole(request, env, authOptions);
  }
  const rolePermsMatch = /^\/api\/roles\/([^/]+)\/permissions$/.exec(path);
  if (rolePermsMatch && method === 'POST') {
    return handleAssignRolePermissions(
      request,
      env,
      decodeURIComponent(rolePermsMatch[1]),
      authOptions,
    );
  }
  if (path === '/api/permissions' && method === 'GET') {
    return handleListPermissions(request, env, authOptions);
  }

  // Zones & Employee-Zone Access
  if (path === '/api/zones' && method === 'GET') {
    return handleListZones(request, env, authOptions);
  }
  if (path === '/api/zones' && method === 'POST') {
    return handleCreateZone(request, env, authOptions);
  }
  const zoneAccessRevokePost = /^\/api\/zones\/([^/]+)\/access\/revoke$/.exec(
    path,
  );
  if (zoneAccessRevokePost && method === 'POST') {
    return handleRevokeZoneAccess(
      request,
      env,
      decodeURIComponent(zoneAccessRevokePost[1]),
      undefined,
      authOptions,
    );
  }
  const zoneAccessDel = /^\/api\/zones\/([^/]+)\/access\/([^/]+)$/.exec(path);
  if (zoneAccessDel && method === 'DELETE') {
    return handleRevokeZoneAccess(
      request,
      env,
      decodeURIComponent(zoneAccessDel[1]),
      decodeURIComponent(zoneAccessDel[2]),
      authOptions,
    );
  }
  const zoneAccessMatch = /^\/api\/zones\/([^/]+)\/access$/.exec(path);
  if (zoneAccessMatch && method === 'GET') {
    return handleListZoneAccess(
      request,
      env,
      decodeURIComponent(zoneAccessMatch[1]),
      authOptions,
    );
  }
  if (zoneAccessMatch && method === 'POST') {
    return handleGrantZoneAccess(
      request,
      env,
      decodeURIComponent(zoneAccessMatch[1]),
      authOptions,
    );
  }
  const zoneLockdownReleaseMatch =
    /^\/api\/zones\/([^/]+)\/lockdown\/release$/.exec(path);
  if (zoneLockdownReleaseMatch && method === 'POST') {
    return handleReleaseZoneLockdown(
      request,
      env,
      decodeURIComponent(zoneLockdownReleaseMatch[1]),
      authOptions,
    );
  }
  const zoneLockdownMatch = /^\/api\/zones\/([^/]+)\/lockdown$/.exec(path);
  if (zoneLockdownMatch && method === 'POST') {
    return handleActivateZoneLockdown(
      request,
      env,
      decodeURIComponent(zoneLockdownMatch[1]),
      authOptions,
    );
  }
  const zoneTelemetryRevokeMatch =
    /^\/api\/zones\/([^/]+)\/telemetry\/revoke$/.exec(path);
  if (zoneTelemetryRevokeMatch && method === 'POST') {
    return handleRevokeZoneTelemetry(
      request,
      env,
      decodeURIComponent(zoneTelemetryRevokeMatch[1]),
      authOptions,
    );
  }

  // Devices & Cryptographic Identity
  if (path === '/api/devices/enroll/initiate' && method === 'POST') {
    return handleInitiateEnrollment(request, env, authOptions);
  }
  if (path === '/api/devices/enroll/complete' && method === 'POST') {
    return handleCompleteEnrollment(request, env, authOptions);
  }
  if (path === '/api/devices/verify' && method === 'POST') {
    return handleVerifySignedDeviceRequest(request, env, authOptions);
  }
  if (path === '/api/devices' && method === 'GET') {
    return handleListDevices(request, env, authOptions);
  }

  // Device Security Posture Verification
  if (path === '/api/posture/evaluate' && method === 'POST') {
    return handleEvaluatePosture(request, env, authOptions);
  }
  if (path === '/api/posture/simulate' && method === 'POST') {
    return handleSimulatePosture(request, env, authOptions);
  }
  const devPostureHistoryMatch = /^\/api\/devices\/([^/]+)\/posture\/history$/.exec(
    path,
  );
  if (devPostureHistoryMatch && method === 'GET') {
    return handleDevicePostureHistory(
      request,
      env,
      decodeURIComponent(devPostureHistoryMatch[1]),
      authOptions,
    );
  }
  const devPostureMatch = /^\/api\/devices\/([^/]+)\/posture$/.exec(path);
  if (devPostureMatch && method === 'GET') {
    return handleInspectDevicePosture(
      request,
      env,
      decodeURIComponent(devPostureMatch[1]),
      authOptions,
    );
  }
  const devBindCfMatch = /^\/api\/devices\/([^/]+)\/cloudflare-binding$/.exec(
    path,
  );
  if (devBindCfMatch && method === 'POST') {
    return handleBindCloudflareDevice(
      request,
      env,
      decodeURIComponent(devBindCfMatch[1]),
      authOptions,
    );
  }
  const devRevokeMatch = /^\/api\/devices\/([^/]+)\/revoke$/.exec(path);
  if (devRevokeMatch && method === 'POST') {
    return handleRevokeDevice(
      request,
      env,
      decodeURIComponent(devRevokeMatch[1]),
      authOptions,
    );
  }
  const devStatusMatch = /^\/api\/devices\/([^/]+)\/status$/.exec(path);
  if (devStatusMatch && method === 'GET') {
    return handleGetDeviceStatus(
      request,
      env,
      decodeURIComponent(devStatusMatch[1]),
      authOptions,
    );
  }
  const devByIdMatch = /^\/api\/devices\/([^/]+)$/.exec(path);
  if (devByIdMatch && method === 'GET') {
    return handleGetDevice(
      request,
      env,
      decodeURIComponent(devByIdMatch[1]),
      authOptions,
    );
  }

  // Zero Trust Policies & Access Evaluation (PEP -> PDP)
  if (path === '/api/policies' && method === 'GET') {
    return handleListPolicies(request, env, authOptions);
  }
  if (path === '/api/policies' && method === 'POST') {
    return handleCreatePolicy(request, env, authOptions);
  }
  const polActivateMatch = /^\/api\/policies\/([^/]+)\/activate$/.exec(path);
  if (polActivateMatch && method === 'POST') {
    return handleSetPolicyStatus(
      request,
      env,
      decodeURIComponent(polActivateMatch[1]),
      'active',
      authOptions,
    );
  }
  const polDeactivateMatch = /^\/api\/policies\/([^/]+)\/deactivate$/.exec(path);
  if (polDeactivateMatch && method === 'POST') {
    return handleSetPolicyStatus(
      request,
      env,
      decodeURIComponent(polDeactivateMatch[1]),
      'inactive',
      authOptions,
    );
  }
  const polByIdMatch = /^\/api\/policies\/([^/]+)$/.exec(path);
  if (polByIdMatch && method === 'GET') {
    return handleGetPolicy(
      request,
      env,
      decodeURIComponent(polByIdMatch[1]),
      authOptions,
    );
  }
  if (polByIdMatch && method === 'PATCH') {
    return handleUpdatePolicyVersion(
      request,
      env,
      decodeURIComponent(polByIdMatch[1]),
      authOptions,
    );
  }
  if (path === '/api/access/evaluate' && method === 'POST') {
    return handleAccessEvaluate(request, env, authOptions);
  }
  if (path === '/api/decisions' && method === 'GET') {
    return handleListDecisionDiagnostics(request, env, authOptions);
  }
  const decisionByIdMatch = /^\/api\/decisions\/([^/]+)$/.exec(path);
  if (decisionByIdMatch && method === 'GET') {
    return handleGetDecisionDiagnostic(
      request,
      env,
      decodeURIComponent(decisionByIdMatch[1]),
      authOptions,
    );
  }

  // Adaptive Risk Intelligence
  if (path === '/api/risk/summary' && method === 'GET') {
    return handleGetRiskSummary(request, env, authOptions);
  }
  if (path === '/api/risk/assessments' && method === 'GET') {
    return handleListRiskAssessments(request, env, authOptions);
  }
  const riskByIdMatch = /^\/api\/risk\/assessments\/([^/]+)$/.exec(path);
  if (riskByIdMatch && method === 'GET') {
    return handleGetRiskAssessment(
      request,
      env,
      decodeURIComponent(riskByIdMatch[1]),
      authOptions,
    );
  }

  // Persistent Security Events
  if (path === '/api/security/events' && method === 'GET') {
    return handleListSecurityEvents(request, env, authOptions);
  }

  // Phase 8: Smart Lock Simulation Registry, Zero Trust Door Control & Telemetry Tickets
  if (path === '/api/ws/ticket' && method === 'POST') {
    return handleIssueWsTicket(request, env, authOptions);
  }
  if (path === '/api/locks' && method === 'GET') {
    return handleListLocks(request, env, authOptions);
  }
  if (path === '/api/locks' && method === 'POST') {
    return handleRegisterLock(request, env, authOptions);
  }
  if (path === '/api/locks/history' && method === 'GET') {
    return handleListLockHistory(request, env, undefined, authOptions);
  }
  if (path === '/api/locks/admin-actions' && method === 'GET') {
    return handleListLockAdminActions(request, env, authOptions);
  }
  const lockAccessMatch = /^\/api\/locks\/([^/]+)\/access$/.exec(path);
  if (lockAccessMatch && method === 'POST') {
    return handleDoorAccessRequest(
      request,
      env,
      decodeURIComponent(lockAccessMatch[1]),
      authOptions,
    );
  }
  const lockManualRelockMatch = /^\/api\/locks\/([^/]+)\/lock$/.exec(path);
  if (lockManualRelockMatch && method === 'POST') {
    return handleManualRelock(
      request,
      env,
      decodeURIComponent(lockManualRelockMatch[1]),
      authOptions,
    );
  }
  const lockDeactivateMatch = /^\/api\/locks\/([^/]+)\/deactivate$/.exec(path);
  if (lockDeactivateMatch && method === 'POST') {
    return handleDeactivateLock(
      request,
      env,
      decodeURIComponent(lockDeactivateMatch[1]),
      authOptions,
    );
  }
  const lockStatusMatch = /^\/api\/locks\/([^/]+)\/status$/.exec(path);
  if (lockStatusMatch && method === 'GET') {
    return handleGetLockStatus(
      request,
      env,
      decodeURIComponent(lockStatusMatch[1]),
      authOptions,
    );
  }
  const lockHistoryMatch = /^\/api\/locks\/([^/]+)\/history$/.exec(path);
  if (lockHistoryMatch && method === 'GET') {
    return handleListLockHistory(
      request,
      env,
      decodeURIComponent(lockHistoryMatch[1]),
      authOptions,
    );
  }
  const lockByIdMatch = /^\/api\/locks\/([^/]+)$/.exec(path);
  if (lockByIdMatch && method === 'GET') {
    return handleGetLock(
      request,
      env,
      decodeURIComponent(lockByIdMatch[1]),
      authOptions,
    );
  }
  if (lockByIdMatch && method === 'PATCH') {
    return handleUpdateLock(
      request,
      env,
      decodeURIComponent(lockByIdMatch[1]),
      authOptions,
    );
  }

  return Response.json({ error: 'Not Found' }, { status: 404 });
}

export async function handleWorkerFetch(
  request: Request,
  env: Env,
  authOptions?: AuthMiddlewareOptions,
): Promise<Response> {
  const url = new URL(request.url);
  const corsHeaders = resolveCorsHeaders(request, env);

  if (request.method === 'OPTIONS' && url.pathname.startsWith('/api/')) {
    return withHeaders(new Response(null, { status: 204 }), corsHeaders);
  }

  if (url.pathname.startsWith('/api/')) {
    try {
      const response = await routeApi(request, url, env, authOptions);
      return withHeaders(response, corsHeaders);
    } catch (err) {
      return withHeaders(handleRouteError(err), corsHeaders);
    }
  }

  if (url.pathname === '/ws/locks' && request.method === 'GET') {
    try {
      const response = await handleWsLockTelemetryUpgrade(
        request,
        url,
        env,
        authOptions,
      );
      return withHeaders(response, {});
    } catch (err) {
      return withHeaders(handleRouteError(err), {});
    }
  }

  if (env.ASSETS) {
    return withHeaders(await env.ASSETS.fetch(request), {});
  }

  return withHeaders(new Response('Not Found', { status: 404 }), {});
}

export default {
  fetch(request: Request, env: Env): Promise<Response> {
    return handleWorkerFetch(request, env);
  },
};
