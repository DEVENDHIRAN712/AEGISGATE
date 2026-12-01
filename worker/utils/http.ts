import { AuthError } from '../auth/jwt';

export class HttpError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.name = 'HttpError';
    this.status = status;
    this.code = code;
  }
}

export async function parseJsonBody(
  request: Request,
): Promise<Record<string, unknown>> {
  let raw: unknown;
  try {
    raw = await request.json();
  } catch {
    throw new HttpError(400, 'invalid_json', 'Request body must be valid JSON');
  }
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    throw new HttpError(
      400,
      'invalid_payload',
      'Request body must be a JSON object',
    );
  }
  return raw as Record<string, unknown>;
}

export function requireNonEmptyString(
  obj: Record<string, unknown>,
  field: string,
  maxLength = 160,
): string {
  const val = obj[field];
  if (typeof val !== 'string' || val.trim().length === 0) {
    throw new HttpError(
      400,
      'validation_error',
      `Field '${field}' must be a non-empty string`,
    );
  }
  const trimmed = val.trim();
  if (trimmed.length > maxLength) {
    throw new HttpError(
      400,
      'validation_error',
      `Field '${field}' exceeds maximum length (${maxLength})`,
    );
  }
  return trimmed;
}

export function optionalString(
  obj: Record<string, unknown>,
  field: string,
  maxLength = 256,
): string | undefined {
  const val = obj[field];
  if (val === undefined) return undefined;
  if (typeof val !== 'string' || val.trim().length === 0) {
    throw new HttpError(
      400,
      'validation_error',
      `Field '${field}' must be a non-empty string when provided`,
    );
  }
  const trimmed = val.trim();
  if (trimmed.length > maxLength) {
    throw new HttpError(
      400,
      'validation_error',
      `Field '${field}' exceeds maximum length (${maxLength})`,
    );
  }
  return trimmed;
}

export function handleRouteError(err: unknown): Response {
  if (err instanceof AuthError || err instanceof HttpError) {
    return Response.json(
      { error: err.message, code: err.code },
      { status: err.status },
    );
  }
  return Response.json(
    { error: 'Internal server error', code: 'internal_error' },
    { status: 500 },
  );
}
