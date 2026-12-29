import type { AlertSeverity, AlertStatus } from '../types'

const severityClasses: Record<AlertSeverity, string> = {
  Critical: 'border-red-500/50 bg-red-500/10 text-red-300',
  High: 'border-orange-500/50 bg-orange-500/10 text-orange-300',
  Medium: 'border-amber-500/50 bg-amber-500/10 text-amber-300',
  Low: 'border-sky-500/50 bg-sky-500/10 text-sky-300',
  Informational: 'border-slate-600 bg-slate-800 text-slate-300',
}

const statusClasses: Record<AlertStatus, string> = {
  New: 'border-sky-500/40 bg-sky-500/10 text-sky-300',
  Acknowledged: 'border-indigo-500/40 bg-indigo-500/10 text-indigo-300',
  Investigating: 'border-amber-500/40 bg-amber-500/10 text-amber-300',
  Resolved: 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300',
  'False Positive': 'border-slate-600 bg-slate-800 text-slate-400',
}

export function SeverityBadge({ severity }: { severity: AlertSeverity }) {
  return (
    <span
      className={`rounded border px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wide ${
        severityClasses[severity] ?? severityClasses.Informational
      }`}
    >
      {severity}
    </span>
  )
}

export function StatusBadge({ status }: { status: AlertStatus }) {
  return (
    <span
      className={`rounded-full border px-2 py-0.5 text-[11px] font-medium ${
        statusClasses[status] ?? statusClasses['False Positive']
      }`}
    >
      {status}
    </span>
  )
}
