interface PostureSample {
  resource?: string
  severity?: string
  title?: string
}

interface EvidenceCheck {
  check_id: string
  result?: string
  failed_findings?: number
  sample?: PostureSample[]
  title?: string
  checked?: number
  failed?: number
  failures?: Array<Record<string, unknown>>
}

function asChecks(value: unknown): EvidenceCheck[] {
  if (!Array.isArray(value)) return []
  return value.filter(
    (item): item is EvidenceCheck =>
      typeof item === 'object' && item !== null && 'check_id' in item,
  )
}

function formatFailure(failure: Record<string, unknown>): string {
  const parts: string[] = []
  if (typeof failure.reference === 'string') {
    parts.push(failure.reference)
  } else if (typeof failure.incident_id === 'number') {
    parts.push(`Incident #${failure.incident_id}`)
  }
  if (typeof failure.alert_id === 'number') {
    parts.push(`Alert #${failure.alert_id}`)
  }
  if (typeof failure.title === 'string') parts.push(failure.title)
  const extras: string[] = []
  if (typeof failure.severity === 'string') extras.push(failure.severity)
  if (typeof failure.status === 'string') extras.push(failure.status)
  if (typeof failure.notes === 'number') {
    extras.push(`${failure.notes} ${failure.notes === 1 ? 'note' : 'notes'}`)
  }
  return extras.length > 0 ? `${parts.join(' — ')} (${extras.join(', ')})` : parts.join(' — ')
}

export function ComplianceEvidence({
  evidence,
}: {
  evidence: Record<string, unknown> | null
}) {
  if (!evidence) {
    return <p className="text-xs text-slate-500">No evidence stored.</p>
  }
  const source = typeof evidence.source === 'string' ? evidence.source : 'unknown'
  const checks = asChecks(evidence.checks)

  if (checks.length === 0) {
    const note = typeof evidence.note === 'string' ? evidence.note : 'No check details stored.'
    return <p className="text-xs text-slate-400">{note}</p>
  }

  return (
    <div className="space-y-2">
      {checks.map((check) => {
        const samples = check.sample ?? []
        const failures = check.failures ?? []
        return (
          <div
            key={check.check_id}
            className="rounded-md border border-slate-800 bg-slate-950/40 px-3 py-2 text-xs"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-medium text-slate-200">
                {source === 'operations' && check.title
                  ? `${check.check_id} — ${check.title}`
                  : check.check_id}
              </span>
              <span className="text-slate-400">
                {check.result ?? 'Unknown'}
                {typeof check.failed_findings === 'number' && check.failed_findings > 0
                  ? ` · ${check.failed_findings} ${check.failed_findings === 1 ? 'finding' : 'findings'}`
                  : ''}
                {typeof check.failed === 'number'
                  ? ` · ${check.failed} failed of ${check.checked ?? 0} checked`
                  : ''}
              </span>
            </div>

            {samples.length > 0 && (
              <ul className="mt-1.5 space-y-1 text-slate-400">
                {samples.map((sample, index) => (
                  <li key={index}>
                    {sample.resource ?? 'Unknown resource'}
                    {sample.title ? ` — ${sample.title}` : ''}
                    {sample.severity ? ` (${sample.severity})` : ''}
                  </li>
                ))}
              </ul>
            )}

            {failures.length > 0 && (
              <ul className="mt-1.5 space-y-1 text-slate-400">
                {failures.map((failure, index) => (
                  <li key={index}>{formatFailure(failure)}</li>
                ))}
              </ul>
            )}
          </div>
        )
      })}
    </div>
  )
}
