import type { IncidentStatus } from '../types'

const statusClasses: Record<IncidentStatus, string> = {
  Detection: 'border-sky-500/40 bg-sky-500/10 text-sky-300',
  Triage: 'border-indigo-500/40 bg-indigo-500/10 text-indigo-300',
  Investigation: 'border-amber-500/40 bg-amber-500/10 text-amber-300',
  'Containment Recommendation': 'border-orange-500/40 bg-orange-500/10 text-orange-300',
  Resolution: 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300',
  Closure: 'border-slate-600 bg-slate-800 text-slate-400',
}

export function IncidentStatusBadge({ status }: { status: IncidentStatus }) {
  return (
    <span
      className={`rounded-full border px-2 py-0.5 text-[11px] font-medium ${
        statusClasses[status] ?? statusClasses.Closure
      }`}
    >
      {status}
    </span>
  )
}
