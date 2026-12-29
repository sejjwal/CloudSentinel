import { Writable } from '../pages/Operations'
import { useCallback, useEffect, useState } from 'react'
import type { FormEvent } from 'react'
import { ChevronLeft, ChevronRight, Plus, RefreshCw, Search } from 'lucide-react'
import { SeverityBadge } from '../components/AlertBadges'
import { IncidentStatusBadge } from '../components/IncidentBadges'
import { IncidentDetailPanel } from '../components/IncidentDetailPanel'
import { createIncident, listAlerts, listIncidents } from '../services/api'
import type {
  AlertItem,
  AlertSeverity,
  IncidentDetail,
  IncidentItem,
  IncidentStatus,
} from '../types'
import { formatTimestamp } from '../utils/format'

const PAGE_SIZE = 10
const STATUSES: IncidentStatus[] = [
  'Detection',
  'Triage',
  'Investigation',
  'Containment Recommendation',
  'Resolution',
  'Closure',
]
const SEVERITIES: AlertSeverity[] = ['Critical', 'High', 'Medium', 'Low', 'Informational']

export function Incidents() {
  const [items, setItems] = useState<IncidentItem[]>([])
  const [total, setTotal] = useState(0)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [offset, setOffset] = useState(0)
  const [statusFilter, setStatusFilter] = useState('')
  const [severityFilter, setSeverityFilter] = useState('')
  const [searchInput, setSearchInput] = useState('')
  const [appliedSearch, setAppliedSearch] = useState('')
  const [selectedId, setSelectedId] = useState<number | null>(null)

  const [createOpen, setCreateOpen] = useState(false)
  const [alerts, setAlerts] = useState<AlertItem[] | null>(null)
  const [alertsLoading, setAlertsLoading] = useState(false)
  const [alertsError, setAlertsError] = useState<string | null>(null)
  const [selectedAlertId, setSelectedAlertId] = useState('')
  const [createTitle, setCreateTitle] = useState('')
  const [creating, setCreating] = useState(false)
  const [createError, setCreateError] = useState<string | null>(null)

  const load = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const page = await listIncidents({
        limit: PAGE_SIZE,
        offset,
        status: statusFilter || undefined,
        severity: severityFilter || undefined,
        q: appliedSearch || undefined,
      })
      setItems(page.items)
      setTotal(page.total)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unknown error')
      setItems([])
    } finally {
      setLoading(false)
    }
  }, [offset, statusFilter, severityFilter, appliedSearch])

  useEffect(() => {
    void load()
  }, [load])

  useEffect(() => {
    if (!createOpen || alerts !== null) return
    let cancelled = false
    setAlertsLoading(true)
    setAlertsError(null)
    listAlerts({ limit: 100 })
      .then((page) => {
        if (!cancelled) setAlerts(page.items)
      })
      .catch((err) => {
        if (!cancelled) {
          setAlertsError(err instanceof Error ? err.message : 'Unknown error')
        }
      })
      .finally(() => {
        if (!cancelled) setAlertsLoading(false)
      })
    return () => {
      cancelled = true
    }
  }, [createOpen, alerts])

  function handleSearchSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setOffset(0)
    setAppliedSearch(searchInput.trim())
  }

  function handleReset() {
    setStatusFilter('')
    setSeverityFilter('')
    setSearchInput('')
    setAppliedSearch('')
    setOffset(0)
  }

  function handleIncidentUpdated(updated: IncidentDetail) {
    setItems((current) => current.map((item) => (item.id === updated.id ? updated : item)))
    void load()
  }

  function toggleCreateForm() {
    setCreateError(null)
    setCreateOpen((open) => !open)
  }

  async function handleCreateSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!selectedAlertId) {
      setCreateError('Choose an alert first.')
      return
    }
    setCreating(true)
    setCreateError(null)
    try {
      const title = createTitle.trim()
      const created = await createIncident({
        alert_ids: [Number(selectedAlertId)],
        ...(title ? { title } : {}),
      })
      setCreateOpen(false)
      setSelectedAlertId('')
      setCreateTitle('')
      setSelectedId(created.id)
      void load()
    } catch (err) {
      setCreateError(err instanceof Error ? err.message : 'Unknown error')
    } finally {
      setCreating(false)
    }
  }

  const from = total === 0 ? 0 : offset + 1
  const to = Math.min(offset + items.length, total)
  const hasFilters = Boolean(statusFilter || severityFilter || appliedSearch)
  const showDemoBanner = items.some((item) => item.is_demo)

  return (
    <div className="mx-auto max-w-6xl space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold">Incidents</h1>
          <p className="mt-1 text-sm text-slate-400">
            Investigation records opened from alerts. Move incidents through the workflow,
            keep notes and review the timeline. No containment action is taken
            automatically.
          </p>
        </div>
        <div className="flex gap-2">
          <Writable><button
            type="button"
            onClick={toggleCreateForm}
            className="inline-flex items-center gap-1.5 rounded-md bg-sky-500/90 px-3 py-1.5 text-xs font-medium text-slate-950 hover:bg-sky-400"
          >
            <Plus className="h-3.5 w-3.5" aria-hidden="true" />
            New incident
          </button></Writable>
          <button
            type="button"
            onClick={() => void load()}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 px-3 py-1.5 text-xs text-slate-300 hover:bg-slate-800"
          >
            <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
            Refresh
          </button>
        </div>
      </div>

      {showDemoBanner && (
        <div
          data-testid="incident-demo-banner"
          className="rounded-md border border-amber-500/30 bg-amber-500/5 px-4 py-2.5 text-xs text-amber-300"
        >
          DEMO DATA — synthetic incidents linked to demo alerts. Not from a real AWS
          account.
        </div>
      )}

      {createOpen && (
        <form
          aria-label="Create incident from alert"
          onSubmit={handleCreateSubmit}
          className="space-y-3 rounded-lg border border-slate-800 bg-slate-900/60 p-4"
        >
          <div className="flex items-center justify-between gap-3">
            <h2 className="text-sm font-semibold text-slate-200">Create incident from an alert</h2>
            <button
              type="button"
              onClick={toggleCreateForm}
              className="rounded-md px-2 py-1 text-xs text-slate-400 hover:bg-slate-800 hover:text-slate-200"
            >
              Cancel
            </button>
          </div>

          {alertsLoading && (
            <div role="status" className="text-xs text-slate-400">
              Loading alerts…
            </div>
          )}

          {alertsError && (
            <div
              role="alert"
              className="rounded border border-red-500/30 bg-red-500/5 px-2.5 py-2 text-xs text-red-300"
            >
              {alertsError}
            </div>
          )}

          <div className="grid gap-3 sm:grid-cols-2">
            <label className="flex flex-col gap-1 text-xs text-slate-400">
              Alert
              <select
                aria-label="Choose alert"
                value={selectedAlertId}
                onChange={(event) => setSelectedAlertId(event.target.value)}
                className="rounded-md border border-slate-700 bg-slate-950 px-2.5 py-2 text-sm text-slate-100"
              >
                <option value="">Select an alert</option>
                {(alerts ?? []).map((alert) => (
                  <option key={alert.id} value={String(alert.id)}>
                    #{alert.id} — {alert.title} ({alert.severity}, {alert.status})
                  </option>
                ))}
              </select>
            </label>

            <label className="flex flex-col gap-1 text-xs text-slate-400">
              Incident title (optional)
              <input
                aria-label="Incident title"
                type="text"
                value={createTitle}
                onChange={(event) => setCreateTitle(event.target.value)}
                maxLength={250}
                placeholder="Defaults to the alert title"
                className="rounded-md border border-slate-700 bg-slate-950 px-2.5 py-2 text-sm text-slate-100 placeholder:text-slate-600"
              />
            </label>
          </div>

          {alerts !== null && alerts.length === 0 && (
            <p className="text-xs text-slate-400">
              No alerts are available. In demo mode, run the demo ingestion and detection
              engine to create alerts first.
            </p>
          )}

          {createError && (
            <div
              role="alert"
              className="rounded border border-red-500/30 bg-red-500/5 px-2.5 py-2 text-xs text-red-300"
            >
              {createError}
            </div>
          )}

          <button
            type="submit"
            disabled={creating || !selectedAlertId}
            className="inline-flex items-center justify-center rounded-md bg-sky-500/90 px-3 py-1.5 text-xs font-medium text-slate-950 hover:bg-sky-400 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {creating ? 'Creating…' : 'Create incident'}
          </button>
        </form>
      )}

      <form
        onSubmit={handleSearchSubmit}
        className="flex flex-col gap-3 rounded-lg border border-slate-800 bg-slate-900/40 p-4 sm:flex-row sm:items-end"
      >
        <label className="flex flex-col gap-1 text-xs text-slate-400">
          Status
          <select
            aria-label="Filter incidents by status"
            value={statusFilter}
            onChange={(event) => {
              setStatusFilter(event.target.value)
              setOffset(0)
            }}
            className="rounded-md border border-slate-700 bg-slate-950 px-2.5 py-2 text-sm text-slate-100"
          >
            <option value="">All statuses</option>
            {STATUSES.map((status) => (
              <option key={status} value={status}>
                {status}
              </option>
            ))}
          </select>
        </label>

        <label className="flex flex-col gap-1 text-xs text-slate-400">
          Severity
          <select
            aria-label="Filter incidents by severity"
            value={severityFilter}
            onChange={(event) => {
              setSeverityFilter(event.target.value)
              setOffset(0)
            }}
            className="rounded-md border border-slate-700 bg-slate-950 px-2.5 py-2 text-sm text-slate-100"
          >
            <option value="">All severities</option>
            {SEVERITIES.map((severity) => (
              <option key={severity} value={severity}>
                {severity}
              </option>
            ))}
          </select>
        </label>

        <label className="flex flex-1 flex-col gap-1 text-xs text-slate-400">
          Search
          <input
            aria-label="Search incidents"
            type="search"
            value={searchInput}
            onChange={(event) => setSearchInput(event.target.value)}
            placeholder="Reference, title, or description"
            className="rounded-md border border-slate-700 bg-slate-950 px-2.5 py-2 text-sm text-slate-100 placeholder:text-slate-600"
          />
        </label>

        <div className="flex gap-2">
          <button
            type="submit"
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 px-3 py-2 text-xs text-slate-300 hover:bg-slate-800"
          >
            <Search className="h-3.5 w-3.5" aria-hidden="true" />
            Search
          </button>
          {hasFilters && (
            <button
              type="button"
              onClick={handleReset}
              className="rounded-md px-3 py-2 text-xs text-slate-400 hover:bg-slate-800 hover:text-slate-200"
            >
              Clear
            </button>
          )}
        </div>
      </form>

      {loading && items.length === 0 && (
        <div
          role="status"
          className="rounded-lg border border-slate-800 bg-slate-900/60 p-5 text-sm text-slate-400"
        >
          Loading incidents…
        </div>
      )}

      {error && !loading && (
        <div
          role="alert"
          className="flex items-start justify-between gap-4 rounded-lg border border-red-500/30 bg-red-500/5 p-5"
        >
          <div>
            <div className="text-sm font-medium text-red-300">Could not load incidents</div>
            <p className="mt-1 text-sm text-slate-400">{error}</p>
          </div>
          <button
            type="button"
            onClick={() => void load()}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 px-3 py-1.5 text-xs text-slate-300 hover:bg-slate-800"
          >
            <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
            Retry
          </button>
        </div>
      )}

      {!loading && !error && items.length === 0 && (
        <div className="rounded-lg border border-slate-800 bg-slate-900/40 p-8 text-center text-sm text-slate-400">
          {hasFilters
            ? 'No incidents match the current filters.'
            : 'No incidents yet. Use "New incident" to open one from an alert.'}
        </div>
      )}

      {!error && items.length > 0 && (
        <>
          <div className="flex flex-col gap-4 lg:flex-row">
            <section className="min-w-0 flex-1 space-y-2" aria-label="Incident list">
              {items.map((incident) => (
                <button
                  key={incident.id}
                  type="button"
                  onClick={() => setSelectedId(incident.id)}
                  aria-pressed={selectedId === incident.id}
                  className={`block w-full rounded-lg border px-4 py-3 text-left transition-colors ${
                    selectedId === incident.id
                      ? 'border-sky-500/50 bg-sky-500/5'
                      : 'border-slate-800 bg-slate-900/40 hover:border-slate-700 hover:bg-slate-900/70'
                  }`}
                >
                  <div className="flex flex-wrap items-center gap-2">
                    <SeverityBadge severity={incident.severity} />
                    <IncidentStatusBadge status={incident.status} />
                    <span className="text-[11px] text-slate-500">{incident.reference}</span>
                  </div>
                  <div className="mt-2 truncate text-sm font-medium text-slate-100">
                    {incident.title}
                  </div>
                  <div className="mt-1 flex flex-wrap gap-x-3 gap-y-1 text-xs text-slate-500">
                    <span>
                      {incident.alert_ids.length}{' '}
                      {incident.alert_ids.length === 1 ? 'alert' : 'alerts'}
                    </span>
                    <span>Updated {formatTimestamp(incident.updated_at)}</span>
                  </div>
                </button>
              ))}
            </section>

            {selectedId !== null && (
              <IncidentDetailPanel
                incidentId={selectedId}
                onClose={() => setSelectedId(null)}
                onUpdated={handleIncidentUpdated}
              />
            )}
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3 text-xs text-slate-400">
            <span>
              Showing {from}–{to} of {total} incidents
            </span>
            <div className="flex gap-2">
              <button
                type="button"
                disabled={offset === 0}
                onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}
                className="inline-flex items-center gap-1 rounded-md border border-slate-700 px-3 py-1.5 text-slate-300 hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-40"
              >
                <ChevronLeft className="h-3.5 w-3.5" aria-hidden="true" />
                Previous
              </button>
              <button
                type="button"
                disabled={offset + PAGE_SIZE >= total}
                onClick={() => setOffset(offset + PAGE_SIZE)}
                className="inline-flex items-center gap-1 rounded-md border border-slate-700 px-3 py-1.5 text-slate-300 hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-40"
              >
                Next
                <ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
            </div>
          </div>
        </>
      )}
    </div>
  )
}
