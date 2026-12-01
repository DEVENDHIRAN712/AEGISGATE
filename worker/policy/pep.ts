import type { PolicyDecisionResponse } from '../../shared/types/policy';
import { authorize } from '../auth/authorize';
import { AuthError } from '../auth/jwt';
import type { AuthMiddlewareOptions } from '../auth/middleware';
import { verifySignedDeviceRequest } from '../devices/requestAuth';
import type { Env } from '../env';
import { assertNoForgedPostureHeaders } from '../posture/engine';
import { HttpError, optionalString, requireNonEmptyString } from '../utils/http';
import { evaluateZeroTrustPolicy } from './pdp';

/**
 * Policy Enforcement Point (PEP):
 * 1. Authenticates caller and verifies active organization + 'access:evaluate'.
 * 2. Rejects forged client posture headers.
 * 3. Verifies cryptographic ECDSA P-256 device proof + RiskWindowDO replay nonce.
 * 4. Invokes PDP with verified context only (never client-supplied claims).
 * 5. Enforces ALLOW (200) vs DENY (403) without unlocking simulated doors in Phase 6.
 */
export async function enforceAccessEvaluation(
  request: Request,
  env: Env,
  authOptions?: AuthMiddlewareOptions,
): Promise<Response> {
  const nowMs = authOptions?.nowMs ?? Date.now();
  const nowSec = Math.floor(nowMs / 1000);

  try {
    assertNoForgedPostureHeaders(request);

    const { adminContext, organization } = await authorize(
      request,
      env,
      'access:evaluate',
      authOptions,
    );

    const { device, rawBodyBytes } = await verifySignedDeviceRequest(
      request,
      env,
      organization.id,
      { nowMs },
    );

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

    return Response.json(pdpResult, {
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
      // Fail closed with sanitized PEP decision payload
      const denied: PolicyDecisionResponse = {
        decisionId: `dec-${crypto.randomUUID()}`,
        decision: 'DENY',
        decidedAt: nowSec,
        orgId: 'restricted',
        actorAdminId: null,
        subjectEmployeeId: null,
        zoneId: null,
        requestedAction: 'unknown',
        policyId: null,
        policyVersion: null,
        riskAssessmentId: null,
        riskScore: null,
        evaluatedConditions: [
          {
            condition: 'pep_precondition',
            passed: false,
            detail: err.message,
          },
        ],
        reasonCodes: [err.code],
        explanation: `Access denied at enforcement point: ${err.code}.`,
        enforcementAction: 'NONE_PHASE_6',
      };
      return Response.json(
        { ...denied, error: err.message, code: err.code },
        { status: err.status },
      );
    }

    return Response.json(
      {
        decision: 'DENY',
        reasonCodes: ['pep_internal_error'],
        explanation: 'Access denied: enforcement failed closed.',
        enforcementAction: 'NONE_PHASE_6',
      },
      { status: 500 },
    );
  }
}
