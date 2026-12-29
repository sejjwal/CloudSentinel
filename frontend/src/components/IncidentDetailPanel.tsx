import { Writable } from '../pages/Operations'
import { useCallback, useEffect, useState } from 'react'
import type { FormEvent } from 'react'
import { X } from 'lucide-react'
import { addIncidentNote, getIncident, updateIncidentStatus } from '../services/api'
import type { IncidentDetail, IncidentStatus } from '../types'
import { formatTimestamp } from '../utils/format'
import { SeverityBadge } from './AlertBadges'
import { IncidentStatusBadge } from './IncidentBadges'

const NEXT_STAGES: Record<IncidentStatus, IncidentStatus[]> = {
  Detection: ['Triage'],
  Triage: ['Investigation'],
  Investigation: ['Containment Recommendation'],
  'Containment Recommendation': ['Resolution'],
  Resolution: ['Closure'],
  Closure: ['Investigation'],
}

const STAGE_NOTE_REQUIRED: IncidentStatus[] = ['Containment Recommendation', 'Resolution']

const EVENT_LABELS: Record<string, string> = {
  incident_created: 'Incident created',
  status_changed: 'Stage changed',
  note_added: 'Note added',
  alerts_linked: 'Alerts linked',
}

interface IncidentDetailPanelProps {
  incidentId: number
  onClose: () => void
  onUpdated: (incident: IncidentDetail) => void
}

export function IncidentDetailPanel({
  incidentId,
  onClose,
  onUpdated,
}: IncidentDetailPanelProps) {
  const [incident, setIncident] = useState<IncidentDetail | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const [nextStatus, setNextStatus] = useState<IncidentStatus | ''>('')
  const [stageNote, setStageNote] = useState('')
  const [savingStage, setSavingStage] = useState(false)
  const [stageError, setStageError] = useState<string | null>(null)
  const [stageMessage, setStageMessage] = useState<string | null>(null)

  const [noteText, setNoteText] = useState('')
  const [savingNote, setSavingNote] = useState(false)
  const [noteError, setNoteError] = useState<string | null>(null)
  const [noteMessage, setNoteMessage] = useState<string | null>(null)

  const loadDetail = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const detail = await getIncident(incidentId)
      setIncident(detail)
      setNextStatus(NEXT_STAGES[detail.status]?.[0] ?? '')
    } catch (err) {
      setIncident(null)
      setError(err instanceof Error ? err.message : 'Unknown error')
    } finally {
      setLoading(false)
    }
  }, [incidentId])

  useEffect(() => {
    setStageNote('')
    setStageError(null)
    setStageMessage(null)
    setNoteText('')
    setNoteError(null)
    setNoteMessage(null)
    void loadDetail()
  }, [incidentId, loadDetail])

  async function handleStageSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!incident || !nextStatus) return
    setSavingStage(true)
    setStageError(null)
    setStageMessage(null)
    try {
      const updated = await updateIncidentStatus(incident.id, nextStatus, stageNote)
      setIncident(updated)
      setNextStatus(NEXT_STAGES[updated.status]?.[0] ?? '')
      setStageNote('')
      setStageMessage(`Stage changed to ${updated.status}.`)
      onUpdated(updated)
    } catch (err) {
      setStageError(err instanceof Error ? err.message : 'Unknown error')
    } finally {
      setSavingStage(false)
    }
  }

  async function handleNoteSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!incident) return
    setSavingNote(true)
    setNoteError(null)
    setNoteMessage(null)
    try {
      await addIncidentNote(incident.id, noteText)
      const refreshed = await getIncident(incident.id)
      setIncident(refreshed)
      setNextStatus(NEXT_STAGES[refreshed.status]?.[0] ?? '')
      setNoteText('')
      setNoteMessage('Note added.')
      onUpdated(refreshed)
    } catch (err) {
      setNoteError(err instanceof Error ? err.message : 'Unknown error')
    } finally {
      setSavingNote(false)
    }
  }

  const allowedStages = incident ? (NEXT_STAGES[incident.status] ?? []) : []
  const stageNoteIsRequired = Boolean(nextStatus && STAGE_NOTE_REQUIRED.includes(nextStatus))

  return (
    <aside
      aria-label="Incident details"
      className="w-full shrink-0 rounded-lg border border-slate-800 bg-slate-900/60 lg:w-[460px]"
    >
      <div className="flex items-start justify-between gap-3 border-b border-slate-800 px-4 py-3">
        <h2 className="text-sm font-semibold text-slate-200">Incident details</h2>
        <button
          type="button"
          onClick={onClose}
          aria-label="Close incident details"
          className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-slate-200"
        >
          <X className="h-4 w-4" aria-hidden="true" />
        </button>
      </div>

      <div className="max-h-[70vh] space-y-4 overflow-y-auto p-4">
        {loading && (
          <div role="status" className="text-sm text-slate-400">
            Loading incident…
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

        {incident && !loading && !error && (
          <>
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <SeverityBadge severity={incident.severity} />
                <IncidentStatusBadge status={incident.status} />
                <span className="text-[11px] text-slate-500">{incident.reference}</span>
              </div>
              <h3 className="mt-2 text-base font-semibold text-slate-100">{incident.title}</h3>
              <div className="mt-1 flex flex-wrap gap-x-3 gap-y-1 text-xs text-slate-400">
                <span>Opened {formatTimestamp(incident.created_at)}</span>
                {incident.closed_at && <span>Closed {formatTimestamp(incident.closed_at)}</span>}
              </div>
            </div>

            <section>
              <h4 className="text-xs font-semibold uppercase tracking-wide text-slate-500">
                Description
              </h4>
              <p className="mt-1 text-sm text-slate-300">{incident.description}</p>
            </section>

            {incident.alerts.length > 0 && (
              <section>
                <h4 className="text-xs font-semibold uppercase tracking-wide text-slate-500">
                  Linked alerts
                </h4>
                <ul aria-label="Linked alerts" className="mt-1 space-y-1.5">
                  {incident.alerts.map((alert) => (
                    <li
                      key={alert.id}
                      className="rounded-md border border-slate-800 bg-slate-950/40 px-3 py-2 text-xs"
                    >
                      <div className="flex flex-wrap items-center gap-2">
                        <SeverityBadge severity={alert.severity} />
                        <span className="text-slate-300">Alert #{alert.id}</span>
                        <span className="text-slate-500">{alert.rule_id}</span>
                      </div>
                      <div className="mt-1 text-slate-300">{alert.title}</div>
                      {alert.affected_resource && (
                        <div className="mt-1 text-slate-500">
                          Resource: {alert.affected_resource}
                        </div>
                      )}
                    </li>
                  ))}
                </ul>
              </section>
            )}

            {incident.resolution_details && (
              <section>
                <h4 className="text-xs font-semibold uppercase tracking-wide text-slate-500">
                  Resolution details
                </h4>
                <p className="mt-1 text-sm text-slate-300">{incident.resolution_details}</p>
              </section>
            )}

            <Writable><section className="rounded-md border border-slate-800 bg-slate-950/40 p-3">
              <h4 className="text-xs font-semibold uppercase tracking-wide text-slate-500">
                Move stage
              </h4>
              <form onSubmit={handleStageSubmit} className="mt-2 space-y-2">
                <label className="block text-xs text-slate-400">
                  Next stage
                  <select
                    aria-label="Next stage"
                    value={nextStatus}
                    onChange={(event) => setNextStatus(event.target.value as IncidentStatus)}
                    className="mt-1 w-full rounded-md border border-slate-700 bg-slate-950 px-2.5 py-2 text-sm text-slate-100"
                  >
                    {allowedStages.map((stage) => (
                      <option key={stage} value={stage}>
                        {stage}
                      </option>
                    ))}
                  </select>
                </label>
                <label className="block text-xs text-slate-400">
                  Stage note {stageNoteIsRequired ? '(required)' : '(optional)'}
                  <textarea
                    aria-label="Stage note"
                    value={stageNote}
                    onChange={(event) => setStageNote(event.target.value)}
                    rows={3}
                    maxLength={4000}
                    placeholder={
                      stageNoteIsRequired
                        ? 'Required for Containment Recommendation and Resolution.'
                        : 'Optional note for the timeline and audit trail.'
                    }
                    className="mt-1 w-full rounded-md border border-slate-700 bg-slate-950 px-2.5 py-2 text-sm text-slate-100"
                  />
                </label>
                {stageError && (
                  <div
                    role="alert"
                    className="rounded border border-red-500/30 bg-red-500/5 px-2.5 py-2 text-xs text-red-300"
                  >
                    {stageError}
                  </div>
                )}
                {stageMessage && (
                  <div
                    role="status"
                    className="rounded border border-emerald-500/30 bg-emerald-500/5 px-2.5 py-2 text-xs text-emerald-300"
                  >
                    {stageMessage}
                  </div>
                )}
                <button
                  type="submit"
                  disabled={savingStage || !nextStatus}
                  className="inline-flex items-center justify-center rounded-md bg-sky-500/90 px-3 py-1.5 text-xs font-medium text-slate-950 hover:bg-sky-400 disabled:cursor-not-allowed disabled:opacity-50"
                >
                  {savingStage ? 'Saving…' : 'Update stage'}
                </button>
              </form>
            </section></Writable>

            <section>
              <h4 className="text-xs font-semibold uppercase tracking-wide text-slate-500">
                Timeline
              </h4>
              <ol aria-label="Incident timeline" className="mt-2 space-y-2">
                {incident.timeline.map((entry) => (
                  <li
                    key={entry.id}
                    className="rounded-md border border-slate-800 bg-slate-950/40 px-3 py-2 text-xs"
                  >
                    <div className="flex items-center justify-between gap-2 text-slate-300">
                      <span className="font-medium">
                        {EVENT_LABELS[entry.event_type] ?? entry.event_type}
                      </span>
                      <span className="text-slate-500">
                        {formatTimestamp(entry.created_at)}
                      </span>
                    </div>
                    <p className="mt-1 text-slate-400">{entry.description}</p>
                  </li>
                ))}
              </ol>
            </section>

            <section>
              <h4 className="text-xs font-semibold uppercase tracking-wide text-slate-500">
                Investigation notes
              </h4>
              <Writable><form
                onSubmit={handleNoteSubmit}
                className="mt-2 space-y-2 rounded-md border border-slate-800 bg-slate-950/40 p-3"
              >
                <label className="block text-xs text-slate-400">
                  New note
                  <textarea
                    aria-label="Investigation note"
                    value={noteText}
                    onChange={(event) => setNoteText(event.target.value)}
                    rows={3}
                    maxLength={4000}
                    placeholder="Add findings for the investigation record."
                    className="mt-1 w-full rounded-md border border-slate-700 bg-slate-950 px-2.5 py-2 text-sm text-slate-100"
                  />
                </label>
                {noteError && (
                  <div
                    role="alert"
                    className="rounded border border-red-500/30 bg-red-500/5 px-2.5 py-2 text-xs text-red-300"
                  >
                    {noteError}
                  </div>
                )}
                {noteMessage && (
                  <div
                    role="status"
                    className="rounded border border-emerald-500/30 bg-emerald-500/5 px-2.5 py-2 text-xs text-emerald-300"
                  >
                    {noteMessage}
                  </div>
                )}
                <button
                  type="submit"
                  disabled={savingNote || !noteText.trim()}
                  className="inline-flex items-center justify-center rounded-md bg-sky-500/90 px-3 py-1.5 text-xs font-medium text-slate-950 hover:bg-sky-400 disabled:cursor-not-allowed disabled:opacity-50"
                >
                  {savingNote ? 'Saving…' : 'Add note'}
                </button>
              </form></Writable>
              {incident.notes.length === 0 ? (
                <p className="mt-2 text-xs text-slate-500">No notes yet.</p>
              ) : (
                <ul aria-label="Incident notes" className="mt-2 space-y-2">
                  {incident.notes.map((note) => (
                    <li
                      key={note.id}
                      className="rounded-md border border-slate-800 bg-slate-950/40 px-3 py-2 text-xs"
                    >
                      <p className="text-slate-300">{note.content}</p>
                      <div className="mt-1 text-slate-500">
                        {formatTimestamp(note.created_at)}
                      </div>
                    </li>
                  ))}
                </ul>
              )}
            </section>
          </>
        )}
      </div>
    </aside>
  )
}
