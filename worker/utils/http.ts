import { AuthError } from '../auth/jwt';

export const MAX_REQUEST_BODY_BYTES = 65_536;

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

/**
 * Reads a request body safely with a hard byte cap:
 * - Rejects oversized Content-Length early before streaming.
 * - Enforces cumulative streamed byte cap for chunked/unknown-length bodies.
 */
export async function readBoundedBodyBytes(
  request: Request,
  maxBytes = MAX_REQUEST_BODY_BYTES,
): Promise<Uint8Array> {
  const contentLengthHeader = request.headers.get('Content-Length')?.trim();
  if (contentLengthHeader !== undefined) {
    if (!/^\d+$/.test(contentLengthHeader)) {
      throw new HttpError(
        400,
        'invalid_content_length',
        'Invalid Content-Length header',
      );
    }
    const declaredLength = Number(contentLengthHeader);
    if (!Number.isSafeInteger(declaredLength) || declaredLength > maxBytes) {
      throw new HttpError(
        413,
        'payload_too_large',
        `Request payload exceeds maximum allowed size (${maxBytes} bytes)`,
      );
    }
  }

  if (!request.body) {
    return new Uint8Array(0);
  }

  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;

      totalBytes += value.byteLength;
      if (totalBytes > maxBytes) {
        await reader.cancel('Payload exceeds maximum allowed size').catch(() => {});
        throw new HttpError(
          413,
          'payload_too_large',
          `Request payload exceeds maximum allowed size (${maxBytes} bytes)`,
        );
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  if (chunks.length === 0) {
    return new Uint8Array(0);
  }
  if (chunks.length === 1) {
    return chunks[0];
  }

  const combined = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return combined;
}

export async function readBoundedBodyText(
  request: Request,
  maxBytes = MAX_REQUEST_BODY_BYTES,
): Promise<string> {
  const bytes = await readBoundedBodyBytes(request, maxBytes);
  return new TextDecoder().decode(bytes);
}

export async function parseJsonBody(
  request: Request,
  maxBytes = MAX_REQUEST_BODY_BYTES,
): Promise<Record<string, unknown>> {
  const text = await readBoundedBodyText(request, maxBytes);
  let raw: unknown;
  try {
    raw = JSON.parse(text);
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
