import type { ReactNode } from 'react';
import { ApiError } from '../api/client';

export type BadgeTone = 'neutral' | 'success' | 'warning' | 'danger' | 'info';

const TONE_CLASSES: Record<BadgeTone, string> = {
  neutral: 'border-slate-200 bg-slate-100 text-slate-700',
  success: 'border-emerald-200 bg-emerald-50 text-emerald-700',
  warning: 'border-amber-200 bg-amber-50 text-amber-800',
  danger: 'border-rose-200 bg-rose-50 text-rose-700',
  info: 'border-sky-200 bg-sky-50 text-sky-700',
};

const DOT_CLASSES: Record<BadgeTone, string> = {
  neutral: 'bg-slate-400',
  success: 'bg-emerald-500',
  warning: 'bg-amber-500',
  danger: 'bg-rose-500',
  info: 'bg-sky-500',
};

const STATUS_TONE_MAP: Record<string, BadgeTone> = {
  active: 'success',
  trusted: 'success',
  ok: 'success',
  ready: 'success',
  normal: 'success',
  ALLOW: 'success',
  PASS: 'success',
  LOCKED: 'success',
  LOCKED_TO_UNLOCKED: 'info',
  UNLOCKED: 'info',
  LOW: 'success',
  MEDIUM: 'warning',
  HIGH: 'warning',
  STALE: 'warning',
  pending: 'warning',
  quarantined: 'warning',
  suspended: 'warning',
  LOCKDOWN: 'danger',
  DENY: 'danger',
  FAIL: 'danger',
  CRITICAL: 'danger',
  revoked: 'danger',
  offboarded: 'danger',
  disabled: 'danger',
  error: 'danger',
  degraded: 'danger',
  inactive: 'neutral',
  OFFLINE: 'neutral',
  UNKNOWN: 'neutral',
};

export function getStatusTone(status: string | null | undefined): BadgeTone {
  if (!status) return 'neutral';
  return STATUS_TONE_MAP[status] ?? 'neutral';
}

export function StatusBadge({
  label,
  tone,
  showDot = false,
}: {
  label: string;
  tone?: BadgeTone;
  showDot?: boolean;
}) {
  const resolved = tone ?? getStatusTone(label);
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-xs font-medium whitespace-nowrap ${TONE_CLASSES[resolved]}`}
    >
      {showDot && (
        <span className={`h-1.5 w-1.5 rounded-full ${DOT_CLASSES[resolved]}`} />
      )}
      {label}
    </span>
  );
}

export function Panel({
  title,
  description,
  action,
  children,
  className = '',
}: {
  title?: string;
  description?: string;
  action?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section
      className={`rounded-lg border border-slate-200 bg-white shadow-xs ${className}`}
    >
      {(title || description || action) && (
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 px-5 py-3.5">
          <div>
            {title && (
              <h2 className="text-sm font-semibold text-slate-900">{title}</h2>
            )}
            {description && (
              <p className="mt-0.5 text-xs text-slate-500">{description}</p>
            )}
          </div>
          {action}
        </div>
      )}
      <div className="p-5">{children}</div>
    </section>
  );
}

export function StatCard({
  label,
  value,
  sublabel,
  tone = 'neutral',
}: {
  label: string;
  value: string | number;
  sublabel?: string;
  tone?: BadgeTone;
}) {
  const accentBar: Record<BadgeTone, string> = {
    neutral: 'bg-slate-300',
    success: 'bg-emerald-500',
    warning: 'bg-amber-500',
    danger: 'bg-rose-500',
    info: 'bg-sky-500',
  };

  return (
    <div className="relative overflow-hidden rounded-lg border border-slate-200 bg-white p-4 shadow-xs">
      <div className={`absolute inset-y-0 left-0 w-1 ${accentBar[tone]}`} />
      <p className="text-xs font-medium uppercase tracking-wider text-slate-500">
        {label}
      </p>
      <p className="mt-1.5 text-2xl font-semibold tabular-nums text-slate-900">
        {value}
      </p>
      {sublabel && <p className="mt-1 text-xs text-slate-500">{sublabel}</p>}
    </div>
  );
}

export function ErrorBanner({
  error,
  onRetry,
}: {
  error: unknown;
  onRetry?: () => void;
}) {
  const isForbidden = error instanceof ApiError && error.status === 403;
  const code = error instanceof ApiError ? error.code : null;
  const message =
    error instanceof Error ? error.message : 'An unexpected error occurred';

  return (
    <div
      className={`flex flex-wrap items-center justify-between gap-3 rounded-lg border px-4 py-3 text-sm ${
        isForbidden
          ? 'border-amber-200 bg-amber-50 text-amber-900'
          : 'border-rose-200 bg-rose-50 text-rose-900'
      }`}
    >
      <div>
        <p className="font-medium">
          {isForbidden ? 'Insufficient Permission (403)' : 'Request Error'}
          {code ? ` — ${code}` : ''}
        </p>
        <p className="mt-0.5 text-xs opacity-90">{message}</p>
      </div>
      {onRetry && !isForbidden && (
        <button
          type="button"
          onClick={onRetry}
          className="rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
        >
          Retry
        </button>
      )}
    </div>
  );
}

export function EmptyState({
  title,
  detail,
}: {
  title: string;
  detail: string;
}) {
  return (
    <div className="rounded-lg border border-dashed border-slate-200 bg-slate-50/70 px-6 py-10 text-center">
      <p className="text-sm font-medium text-slate-700">{title}</p>
      <p className="mt-1 text-xs text-slate-500">{detail}</p>
    </div>
  );
}

export function LoadingState({ label = 'Loading records...' }: { label?: string }) {
  return (
    <div className="flex items-center justify-center rounded-lg border border-slate-200 bg-white px-6 py-12 text-sm text-slate-500">
      {label}
    </div>
  );
}

export function ModuleToolbar({
  title,
  subtitle,
  loading,
  onRefresh,
  filters,
  actions,
}: {
  title: string;
  subtitle: string;
  loading: boolean;
  onRefresh: () => void;
  filters?: ReactNode;
  actions?: ReactNode;
}) {
  return (
    <div className="flex flex-wrap items-end justify-between gap-4">
      <div>
        <h1 className="text-xl font-semibold tracking-tight text-slate-900">
          {title}
        </h1>
        <p className="mt-0.5 text-sm text-slate-500">{subtitle}</p>
      </div>
      <div className="flex flex-wrap items-center gap-2.5">
        {filters}
        <button
          type="button"
          onClick={onRefresh}
          disabled={loading}
          className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 shadow-2xs transition hover:bg-slate-50 disabled:opacity-50"
        >
          {loading ? 'Refreshing...' : 'Refresh'}
        </button>
        {actions}
      </div>
    </div>
  );
}

export interface FormFeedback {
  kind: 'success' | 'error' | 'warning';
  title: string;
  detail?: string;
}

export function FormFeedbackBanner({
  feedback,
  onDismiss,
}: {
  feedback: FormFeedback;
  onDismiss?: () => void;
}) {
  const palette: Record<FormFeedback['kind'], string> = {
    success: 'border-emerald-200 bg-emerald-50 text-emerald-900',
    warning: 'border-amber-200 bg-amber-50 text-amber-900',
    error: 'border-rose-200 bg-rose-50 text-rose-900',
  };

  return (
    <div
      role={feedback.kind === 'error' ? 'alert' : 'status'}
      className={`flex flex-wrap items-start justify-between gap-3 rounded-lg border px-4 py-3 text-sm ${palette[feedback.kind]}`}
    >
      <div>
        <p className="font-medium">{feedback.title}</p>
        {feedback.detail && (
          <p className="mt-0.5 text-xs opacity-90">{feedback.detail}</p>
        )}
      </div>
      {onDismiss && (
        <button
          type="button"
          onClick={onDismiss}
          className="rounded border border-current/20 bg-white/60 px-2 py-0.5 text-xs font-medium hover:bg-white"
        >
          Dismiss
        </button>
      )}
    </div>
  );
}

export function CreateActionButton({
  label,
  open,
  disabled,
  onClick,
}: {
  label: string;
  open: boolean;
  disabled?: boolean;
  onClick: () => void;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      disabled={disabled}
      className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium shadow-2xs transition disabled:cursor-not-allowed disabled:opacity-50 ${
        open
          ? 'border border-slate-300 bg-slate-100 text-slate-800 hover:bg-slate-200'
          : 'bg-slate-900 text-white hover:bg-slate-800'
      }`}
    >
      {open ? 'Close Form' : label}
    </button>
  );
}

export function FieldLabel({
  label,
  required,
  hint,
  error,
  children,
}: {
  label: string;
  required?: boolean;
  hint?: string;
  error?: string;
  children: ReactNode;
}) {
  return (
    <label className="block space-y-1">
      <span className="flex items-center justify-between text-xs font-medium text-slate-700">
        <span>
          {label}
          {required && <span className="ml-0.5 text-rose-600">*</span>}
        </span>
      </span>
      {children}
      {error ? (
        <span className="block text-[11px] font-medium text-rose-700">
          {error}
        </span>
      ) : (
        hint && <span className="block text-[11px] text-slate-500">{hint}</span>
      )}
    </label>
  );
}

export function CreateWorkflowPanel({
  title,
  description,
  submitLabel,
  submitting,
  feedback,
  onCancel,
  onSubmit,
  children,
}: {
  title: string;
  description: string;
  submitLabel: string;
  submitting: boolean;
  feedback: FormFeedback | null;
  onCancel: () => void;
  onSubmit: () => void;
  children: ReactNode;
}) {
  return (
    <Panel title={title} description={description}>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          if (!submitting) {
            onSubmit();
          }
        }}
        noValidate
        className="space-y-4"
      >
        {feedback && <FormFeedbackBanner feedback={feedback} />}
        {children}
        <div className="flex flex-wrap items-center justify-end gap-2.5 border-t border-slate-100 pt-4">
          <button
            type="button"
            onClick={onCancel}
            disabled={submitting}
            className="rounded-md border border-slate-300 bg-white px-3.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
          >
            Cancel
          </button>
          <button
            type="submit"
            disabled={submitting}
            className="rounded-md bg-slate-900 px-4 py-1.5 text-xs font-medium text-white shadow-2xs transition hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-60"
          >
            {submitting ? 'Submitting...' : submitLabel}
          </button>
        </div>
      </form>
    </Panel>
  );
}
