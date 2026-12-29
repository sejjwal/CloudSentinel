import { Writable } from '../pages/Operations'
import { useCallback, useEffect, useState } from 'react'
import type { FormEvent } from 'react'
import { X } from 'lucide-react'
import { getAlert, updateAlertStatus } from '../services/api'
import type { AlertDetail, AlertStatus } from '../types'
import { formatTimestamp } from '../utils/format'
import { SeverityBadge, StatusBadge } from './AlertBadges'

const NEXT_STATUSES: Record<AlertStatus, AlertStatus[]> = {
  New: ['Acknowledged', 'Investigating', 'False Positive'],
  Acknowledged: ['Investigating', 'Resolved', 'False Positive'],
  Investigating: ['Acknowledged', 'Resolved', 'False Positive'],
  Resolved: ['Investigating'],
  'False Positive': ['Investigating'],
}

const NOTE_REQUIRED: AlertStatus[] = ['Resolved', 'False Positive']

interface AlertDetailPanelProps {
  alertId: number
  onClose: () => void
  onStatusChanged: (alert: AlertDetail) => void
}

export function AlertDetailPanel({
  alertId,
  onClose,
  onStatusChanged,
}: AlertDetailPanelProps) {
  const [alert, setAlert] = useState<AlertDetail | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [nextStatus, setNextStatus] = useState<AlertStatus | ''>('')
  const [note, setNote] = useState('')
  const [saving, setSaving] = useState(false)
  const [formError, setFormError] = useState<string | null>(null)
  const [savedMessage, setSavedMessage] = useState<string | null>(null)

  const loadDetail = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const detail = await getAlert(alertId)
      setAlert(detail)
      setNextStatus(NEXT_STATUSES[detail.status]?.[0] ?? '')
    } catch (err) {
      setAlert(null)
      setError(err instanceof Error ? err.message : 'Unknown error')
    } finally {
      setLoading(false)
    }
  }, [alertId])

  useEffect(() => {
    setNote('')
    setFormError(null)
    setSavedMessage(null)
    void loadDetail()
  }, [alertId, loadDetail])

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!alert || !nextStatus) return
    setSaving(true)
    setFormError(null)
    setSavedMessage(null)
    try {
      const updated = await updateAlertStatus(alert.id, nextStatus, note)
      setAlert(updated)
      setNextStatus(NEXT_STATUSES[updated.status]?.[0] ?? '')
      setNote('')
      setSavedMessage(`Status changed to ${updated.status}.`)
      onStatusChanged(updated)
    } catch (err) {
      setFormError(err instanceof Error ? err.message : 'Unknown error')
    } finally {
      setSaving(false)
    }
  }

  const allowedStatuses = alert ? (NEXT_STATUSES[alert.status] ?? []) : []
  const noteIsRequired = Boolean(nextStatus && NOTE_REQUIRED.includes(nextStatus))

  return (
    <aside
      aria-label="Alert details"
      className="w-full shrink-0 rounded-lg border border-slate-800 bg-slate-900/60 lg:w-[420px]"
    >
      <div className="flex items-start justify-between gap-3 border-b border-slate-800 px-4 py-3">
        <h2 className="text-sm font-semibold text-slate-200">Alert details</h2>
        <button
          type="button"
          onClick={onClose}
          aria-label="Close alert details"
          className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-slate-200"
        >
          <X className="h-4 w-4" aria-hidden="true" />
        </button>
      </div>

      <div className="max-h-[70vh] space-y-4 overflow-y-auto p-4">
        {loading && (
          <div role="status" className="text-sm text-slate-400">
            Loading alert…
          </div>
        )}

        {error && !loading && (
          <div
            role="alert"
            className="rounded-md border border-red-500/30 bg-red-500/5 p-3 text-sm text-red-300"
          >
            {error}
          </div>
        )}

        {alert && !loading && !error && (
          <>
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <SeverityBadge severity={alert.severity} />
                <StatusBadge status={alert.status} />
                <span className="text-[11px] text-slate-500">{alert.rule_id}</span>
              </div>
              <h3 className="mt-2 text-base font-semibold text-slate-100">{alert.title}</h3>
              <div className="mt-1 flex flex-wrap gap-x-3 gap-y-1 text-xs text-slate-400">
                <span>Risk score {Math.round(alert.risk_score)}</span>
                <span>Confidence {Math.round(alert.confidence * 100)}%</span>
                {alert.affected_resource && <span>Resource: {alert.affected_resource}</span>}
              </div>
            </div>

            <section>
              <h4 className="text-xs font-semibold uppercase tracking-wide text-slate-500">
                Description
              </h4>
              <p className="mt-1 text-sm text-slate-300">{alert.description}</p>
            </section>

            <section>
              <h4 className="text-xs font-semibold uppercase tracking-wide text-slate-500">
                Detection reason
              </h4>
              <p className="mt-1 text-sm text-slate-300">{alert.detection_reason}</p>
            </section>

            {alert.investigation_steps && alert.investigation_steps.length > 0 && (
              <section>
                <h4 className="text-xs font-semibold uppercase tracking-wide text-slate-500">
                  Investigation steps
                </h4>
                <ol className="mt-1 list-decimal space-y-1 pl-5 text-sm text-slate-300">
                  {alert.investigation_steps.map((step, index) => (
                    <li key={index}>{step}</li>
                  ))}
                </ol>
              </section>
            )}

            {alert.resolution && (
              <section>
                <h4 className="text-xs font-semibold uppercase tracking-wide text-slate-500">
                  Resolution note
                </h4>
                <p className="mt-1 text-sm text-slate-300">{alert.resolution}</p>
              </section>
            )}

            <Writable><section className="rounded-md border border-slate-800 bg-slate-950/40 p-3">
              <h4 className="text-xs font-semibold uppercase tracking-wide text-slate-500">
                Update status
              </h4>
              <form onSubmit={handleSubmit} className="mt-2 space-y-2">
                <label className="block text-xs text-slate-400">
                  New status
                  <select
                    aria-label="New status"
                    value={nextStatus}
                    onChange={(event) => setNextStatus(event.target.value as AlertStatus)}
                    className="mt-1 w-full rounded-md border border-slate-700 bg-slate-950 px-2.5 py-2 text-sm text-slate-100"
                  >
                    {allowedStatuses.map((status) => (
                      <option key={status} value={status}>
                        {status}
                      </option>
                    ))}
                  </select>
                </label>
                <label className="block text-xs text-slate-400">
                  Note {noteIsRequired ? '(required)' : '(optional)'}
                  <textarea
                    aria-label="Status change note"
                    value={note}
                    onChange={(event) => setNote(event.target.value)}
                    rows={3}
                    maxLength={1000}
                    placeholder={
                      noteIsRequired
                        ? 'Explain the resolution for the audit trail.'
                        : 'Optional analyst note for the audit trail.'
                    }
                    className="mt-1 w-full rounded-md border border-slate-700 bg-slate-950 px-2.5 py-2 text-sm text-slate-100"
                  />
                </label>
                {formError && (
                  <div
                    role="alert"
                    className="rounded border border-red-500/30 bg-red-500/5 px-2.5 py-2 text-xs text-red-300"
                  >
                    {formError}
                  </div>
                )}
                {savedMessage && (
                  <div
                    role="status"
                    className="rounded border border-emerald-500/30 bg-emerald-500/5 px-2.5 py-2 text-xs text-emerald-300"
                  >
                    {savedMessage}
                  </div>
                )}
                <button
                  type="submit"
                  disabled={saving || !nextStatus}
                  className="inline-flex items-center justify-center rounded-md bg-sky-500/90 px-3 py-1.5 text-xs font-medium text-slate-950 hover:bg-sky-400 disabled:cursor-not-allowed disabled:opacity-50"
                >
                  {saving ? 'Saving…' : 'Update status'}
                </button>
              </form>
            </section></Writable>

            <section>
              <h4 className="text-xs font-semibold uppercase tracking-wide text-slate-500">
                Status history
              </h4>
              <ol aria-label="Status history" className="mt-2 space-y-2">
                {alert.status_history.map((entry) => (
                  <li
                    key={entry.id}
                    className="rounded-md border border-slate-800 bg-slate-950/40 px-3 py-2 text-xs"
                  >
                    <div className="flex items-center justify-between gap-2 text-slate-300">
                      <span>
                        {entry.from_status
                          ? `${entry.from_status} → ${entry.to_status}`
                          : entry.to_status}
                      </span>
                      <span className="text-slate-500">
                        {formatTimestamp(entry.changed_at)}
                      </span>
                    </div>
                    {entry.note && <p className="mt-1 text-slate-400">{entry.note}</p>}
                  </li>
                ))}
              </ol>
            </section>
          </>
        )}
      </div>
    </aside>
  )
}
