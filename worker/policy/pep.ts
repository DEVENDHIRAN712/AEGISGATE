import type { AccessEnforcementResponse } from '../../shared/types/policy';
import { authorize } from '../auth/authorize';
import { AuthError } from '../auth/jwt';
import type { AuthMiddlewareOptions } from '../auth/middleware';
import { verifySignedDeviceRequest } from '../devices/requestAuth';
import type { Env } from '../env';
import { assertNoForgedPostureHeaders } from '../posture/engine';
import {
  classifySecurityEventSeverity,
  recordSecurityEvent,
} from '../security/events';
import { HttpError, optionalString, requireNonEmptyString } from '../utils/http';
import { evaluateZeroTrustPolicy } from './pdp';

/**
 * Policy Enforcement Point (PEP):
 * 1. Authenticates caller and verifies active organization + 'access:evaluate'.
 * 2. Rejects forged client posture headers (persisting security event once org context is verified).
 * 3. Verifies cryptographic ECDSA P-256 V2 device proof + RiskWindowDO replay nonce.
 * 4. Invokes PDP with verified context only (never client-supplied claims).
 * 5. Returns minimal enforcement decision to callers (withholding internal diagnostics — F10),
 *    while preserving complete internal audit trails in D1.
 */
export async function enforceAccessEvaluation(
  request: Request,
  env: Env,
  authOptions?: AuthMiddlewareOptions,
): Promise<Response> {
  const nowMs = authOptions?.nowMs ?? Date.now();
  const nowSec = Math.floor(nowMs / 1000);

  let verifiedOrgId: string | null = null;
  let verifiedAdminId: string | null = null;
  let verifiedEmployeeId: string | null = null;
  let verifiedDeviceId: string | null = null;
  let parsedZoneId: string | null = null;

  try {
    const { adminContext, organization } = await authorize(
      request,
      env,
      'access:evaluate',
      authOptions,
    );
    verifiedOrgId = organization.id;
    verifiedAdminId = adminContext.administrator.id;

    assertNoForgedPostureHeaders(request);

    const { device, rawBodyBytes } = await verifySignedDeviceRequest(
      request,
      env,
      organization.id,
      { nowMs },
    );
    verifiedEmployeeId = device.employeeId;
    verifiedDeviceId = device.deviceId;

    let bodyObj: Record<string, unknown>;
    try {
      const parsed: unknown = JSON.parse(new TextDecoder().decode(rawBodyBytes));
      if (
        typeof parsed !== 'object' ||
        parsed === null ||
        Array.isArray(parsed)
      ) {
        throw new Error('Invalid JSON object');
      }
      bodyObj = parsed as Record<string, unknown>;
    } catch {
      throw new HttpError(
        400,
        'invalid_json',
        'Request body must be a valid JSON object',
      );
    }

    parsedZoneId = optionalString(bodyObj, 'zoneId', 128) ?? null;

    // Never allow client-supplied identity/org overrides against verified device & org context
    const claimedEmployeeId = optionalString(bodyObj, 'employeeId', 128);
    if (claimedEmployeeId && claimedEmployeeId !== device.employeeId) {
      throw new AuthError(
        403,
        'employee_device_mismatch',
        'Client-supplied employeeId does not match registered device owner',
      );
    }
    const claimedDeviceId = optionalString(bodyObj, 'deviceId', 128);
    if (claimedDeviceId && claimedDeviceId !== device.deviceId) {
      throw new AuthError(
        403,
        'device_identity_mismatch',
        'Client-supplied deviceId does not match signed device header',
      );
    }
    const claimedOrgId = optionalString(bodyObj, 'orgId', 128);
    if (claimedOrgId && claimedOrgId !== organization.id) {
      throw new AuthError(
        403,
        'cross_organization_denied',
        'Client-supplied orgId does not match active organization',
      );
    }

    const zoneId = requireNonEmptyString(bodyObj, 'zoneId', 128);
    const requestedAction =
      optionalString(bodyObj, 'action', 64) ?? 'zone:enter';

    const pdpResult = await evaluateZeroTrustPolicy(env, {
      orgId: organization.id,
      actorAdminId: adminContext.administrator.id,
      employeeId: device.employeeId,
      deviceId: device.deviceId,
      zoneId,
      requestedAction,
      nowMs,
    });

    // F10: Return strictly minimal enforcement outcome without risk scores,
    // policy IDs/versions, thresholds, priorities, or internal conditions.
    const enforcementResponse: AccessEnforcementResponse = {
      decisionId: pdpResult.decisionId,
      decision: pdpResult.decision,
      decidedAt: pdpResult.decidedAt,
      orgId: pdpResult.orgId,
      zoneId: pdpResult.zoneId,
      requestedAction: pdpResult.requestedAction,
      reasonCode:
        pdpResult.decision === 'ALLOW' ? 'access_allowed' : 'access_denied',
      enforcementAction: pdpResult.enforcementAction,
    };

    return Response.json(enforcementResponse, {
      status: pdpResult.decision === 'ALLOW' ? 200 : 403,
    });
  } catch (err) {
    if (err instanceof HttpError) {
      return Response.json(
        { error: err.message, code: err.code },
        { status: err.status },
      );
    }

    if (err instanceof AuthError) {
      const decisionId = `dec-${crypto.randomUUID()}`;
      if (verifiedOrgId) {
        const headerDeviceId =
          verifiedDeviceId ?? request.headers.get('X-Device-Id')?.trim() ?? null;
        const internalReason = err.internalCode ?? err.code;
        const internalDetail = err.internalDetail ?? err.message;
        try {
          await recordSecurityEvent(env.DB, {
            orgId: verifiedOrgId,
            actorAdminId: verifiedAdminId,
            employeeId: verifiedEmployeeId,
            deviceId: headerDeviceId,
            zoneId: parsedZoneId,
            eventType: 'pep_enforcement_denial',
            severity: classifySecurityEventSeverity(internalReason),
            reasonCode: internalReason,
            detail: internalDetail,
            decisionId,
            createdAtSec: nowSec,
          });
        } catch {
          // Never mask fail-closed denial if security_events insert fails
        }
      }

      // Sanitized external PEP denial payload (no internal diagnostic leakage)
      const externalCode =
        err.status === 401 ? err.code : 'access_denied';
      const externalMessage =
        err.status === 401 ? err.message : 'Access denied';
      const denied: AccessEnforcementResponse = {
        decisionId,
        decision: 'DENY',
        decidedAt: nowSec,
        orgId: verifiedOrgId ?? 'restricted',
        zoneId: null,
        requestedAction: 'unknown',
        reasonCode: externalCode,
        enforcementAction: 'NONE_PHASE_6',
      };
      return Response.json(
        { ...denied, error: externalMessage, code: externalCode },
        { status: err.status },
      );
    }

    return Response.json(
      {
        decision: 'DENY',
        reasonCode: 'pep_internal_error',
        enforcementAction: 'NONE_PHASE_6',
      },
      { status: 500 },
    );
  }
}
