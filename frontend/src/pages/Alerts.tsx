import { useCallback, useEffect, useState } from 'react'
import type { FormEvent } from 'react'
import { ChevronLeft, ChevronRight, RefreshCw, Search } from 'lucide-react'
import { SeverityBadge, StatusBadge } from '../components/AlertBadges'
import { AlertDetailPanel } from '../components/AlertDetailPanel'
import { listAlerts } from '../services/api'
import type { AlertDetail, AlertItem, AlertStatus } from '../types'
import { formatTimestamp } from '../utils/format'

const PAGE_SIZE = 10
const STATUSES: AlertStatus[] = [
  'New',
  'Acknowledged',
  'Investigating',
  'Resolved',
  'False Positive',
]
const SEVERITIES = ['Critical', 'High', 'Medium', 'Low', 'Informational'] as const

export function Alerts() {
  const [items, setItems] = useState<AlertItem[]>([])
  const [total, setTotal] = useState(0)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [offset, setOffset] = useState(0)
  const [statusFilter, setStatusFilter] = useState('')
  const [severityFilter, setSeverityFilter] = useState('')
  const [searchInput, setSearchInput] = useState('')
  const [appliedSearch, setAppliedSearch] = useState('')
  const [selectedId, setSelectedId] = useState<number | null>(null)

  const load = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const page = await listAlerts({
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

  function handleStatusChanged(updated: AlertDetail) {
    setItems((current) => current.map((item) => (item.id === updated.id ? updated : item)))
    void load()
  }

  const from = total === 0 ? 0 : offset + 1
  const to = Math.min(offset + items.length, total)
  const hasFilters = Boolean(statusFilter || severityFilter || appliedSearch)
  const showDemoBanner = items.some((item) => item.is_demo)

  return (
    <div className="mx-auto max-w-6xl space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold">Alerts</h1>
          <p className="mt-1 text-sm text-slate-400">
            Detection results for triage. Every status change is recorded in the alert
            history and the audit trail.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void load()}
          className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 px-3 py-1.5 text-xs text-slate-300 hover:bg-slate-800"
        >
          <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
          Refresh
        </button>
      </div>

      {showDemoBanner && (
        <div
          data-testid="demo-data-banner"
          className="rounded-md border border-amber-500/30 bg-amber-500/5 px-4 py-2.5 text-xs text-amber-300"
        >
          DEMO DATA — synthetic alerts from sample fixtures. Not from a real AWS account.
        </div>
      )}

      <form
        onSubmit={handleSearchSubmit}
        className="flex flex-col gap-3 rounded-lg border border-slate-800 bg-slate-900/40 p-4 sm:flex-row sm:items-end"
      >
        <label className="flex flex-col gap-1 text-xs text-slate-400">
          Status
          <select
            aria-label="Filter by status"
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
            aria-label="Filter by severity"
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
            aria-label="Search alerts"
            type="search"
            value={searchInput}
            onChange={(event) => setSearchInput(event.target.value)}
            placeholder="Title, reason, or resource"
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
          Loading alerts…
        </div>
      )}

      {error && !loading && (
        <div
          role="alert"
          className="flex items-start justify-between gap-4 rounded-lg border border-red-500/30 bg-red-500/5 p-5"
        >
          <div>
            <div className="text-sm font-medium text-red-300">Could not load alerts</div>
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
            ? 'No alerts match the current filters.'
            : 'No alerts yet. In demo mode, run the demo ingestion and detection engine to create alerts.'}
        </div>
      )}

      {!error && items.length > 0 && (
        <>
          <div className="flex flex-col gap-4 lg:flex-row">
            <section className="min-w-0 flex-1 space-y-2" aria-label="Alert list">
              {items.map((alert) => (
                <button
                  key={alert.id}
                  type="button"
                  onClick={() => setSelectedId(alert.id)}
                  aria-pressed={selectedId === alert.id}
                  className={`block w-full rounded-lg border px-4 py-3 text-left transition-colors ${
                    selectedId === alert.id
                      ? 'border-sky-500/50 bg-sky-500/5'
                      : 'border-slate-800 bg-slate-900/40 hover:border-slate-700 hover:bg-slate-900/70'
                  }`}
                >
                  <div className="flex flex-wrap items-center gap-2">
                    <SeverityBadge severity={alert.severity} />
                    <StatusBadge status={alert.status} />
                    <span className="text-[11px] text-slate-500">{alert.rule_id}</span>
                  </div>
                  <div className="mt-2 truncate text-sm font-medium text-slate-100">
                    {alert.title}
                  </div>
                  <div className="mt-1 flex flex-wrap gap-x-3 gap-y-1 text-xs text-slate-500">
                    <span>Risk {Math.round(alert.risk_score)}</span>
                    {alert.affected_resource && (
                      <span className="truncate">Resource: {alert.affected_resource}</span>
                    )}
                    <span>{formatTimestamp(alert.created_at)}</span>
                  </div>
                </button>
              ))}
            </section>

            {selectedId !== null && (
              <AlertDetailPanel
                alertId={selectedId}
                onClose={() => setSelectedId(null)}
                onStatusChanged={handleStatusChanged}
              />
            )}
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3 text-xs text-slate-400">
            <span>
              Showing {from}–{to} of {total} alerts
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
