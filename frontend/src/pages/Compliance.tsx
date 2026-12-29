import { Writable } from '../pages/Operations'
import { useCallback, useEffect, useState } from 'react'
import { Info, Play, RefreshCw } from 'lucide-react'
import { ComplianceEvidence } from '../components/ComplianceEvidence'
import { SeverityBadge } from '../components/AlertBadges'
import {
  getComplianceAssessment,
  getComplianceCatalog,
  listComplianceAssessments,
  runComplianceAssessment,
} from '../services/api'
import type {
  AlertSeverity,
  ComplianceAssessment,
  ComplianceAssessmentDetail,
  ComplianceCatalog,
  ComplianceCheck,
  ComplianceScope,
} from '../types'
import { formatTimestamp } from '../utils/format'

const SCOPES: Array<{ value: ComplianceScope; label: string }> = [
  { value: 'full', label: 'Full (posture + operations)' },
  { value: 'posture', label: 'Posture checks only' },
  { value: 'operations', label: 'Alerts and incidents only' },
]
const DEFAULT_FRAMEWORKS = ['CIS', 'NIST', 'SOC2']
const HISTORY_LIMIT = 50

const FRAMEWORK_SHORT: Record<string, string> = {
  CIS: 'CIS',
  NIST: 'NIST',
  SOC2: 'SOC 2',
}

export function Compliance() {
  const [catalog, setCatalog] = useState<ComplianceCatalog | null>(null)
  const [assessments, setAssessments] = useState<ComplianceAssessment[]>([])
  const [listLoading, setListLoading] = useState(true)
  const [listError, setListError] = useState<string | null>(null)
  const [selectedId, setSelectedId] = useState<number | null>(null)
  const [detail, setDetail] = useState<ComplianceAssessmentDetail | null>(null)
  const [detailLoading, setDetailLoading] = useState(false)
  const [detailError, setDetailError] = useState<string | null>(null)

  const [scope, setScope] = useState<ComplianceScope>('full')
  const [selectedFrameworks, setSelectedFrameworks] = useState<string[]>(DEFAULT_FRAMEWORKS)
  const [running, setRunning] = useState(false)
  const [runError, setRunError] = useState<string | null>(null)

  const loadDetail = useCallback(async (id: number) => {
    setDetailLoading(true)
    setDetailError(null)
    try {
      const data = await getComplianceAssessment(id)
      setDetail(data)
    } catch (err) {
      setDetail(null)
      setDetailError(err instanceof Error ? err.message : 'Unknown error')
    } finally {
      setDetailLoading(false)
    }
  }, [])

  const loadList = useCallback(async (): Promise<ComplianceAssessment[]> => {
    setListLoading(true)
    setListError(null)
    try {
      const page = await listComplianceAssessments({ limit: HISTORY_LIMIT })
      setAssessments(page.items)
      return page.items
    } catch (err) {
      setListError(err instanceof Error ? err.message : 'Unknown error')
      setAssessments([])
      return []
    } finally {
      setListLoading(false)
    }
  }, [])

  useEffect(() => {
    let cancelled = false
    getComplianceCatalog()
      .then((data) => {
        if (!cancelled) setCatalog(data)
      })
      .catch(() => {
        // The catalog is optional for display; the run request still works.
      })
    void (async () => {
      const items = await loadList()
      if (!cancelled && items.length > 0) {
        setSelectedId(items[0].id)
        void loadDetail(items[0].id)
      }
    })()
    return () => {
      cancelled = true
    }
  }, [loadList, loadDetail])

  function handleSelect(id: number) {
    setSelectedId(id)
    void loadDetail(id)
  }

  function toggleFramework(key: string) {
    setSelectedFrameworks((current) =>
      current.includes(key) ? current.filter((item) => item !== key) : [...current, key],
    )
  }

  async function handleRun() {
    if (selectedFrameworks.length === 0) {
      setRunError('Choose at least one framework.')
      return
    }
    setRunning(true)
    setRunError(null)
    try {
      const created = await runComplianceAssessment({
        scope,
        frameworks: selectedFrameworks,
      })
      setDetail(created)
      setDetailError(null)
      setSelectedId(created.id)
      await loadList()
    } catch (err) {
      setRunError(err instanceof Error ? err.message : 'Unknown error')
    } finally {
      setRunning(false)
    }
  }

  const frameworkOptions =
    catalog?.frameworks.map((framework) => ({
      key: framework.key,
      label: FRAMEWORK_SHORT[framework.key] ?? framework.key,
      name: framework.name,
    })) ??
    DEFAULT_FRAMEWORKS.map((key) => ({
      key,
      label: FRAMEWORK_SHORT[key] ?? key,
      name: key,
    }))

  const failedChecks: ComplianceCheck[] =
    detail?.checks.filter((check) => check.result === 'Fail') ?? []
  const showDemoBanner =
    assessments.some((item) => item.mode === 'demo') || detail?.mode === 'demo'

  return (
    <div className="mx-auto max-w-6xl space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold">Compliance</h1>
          <p className="mt-1 text-sm text-slate-400">
            Run a read-only assessment against mapped controls. Results use existing
            posture checks and alert or incident records. The mapping is indicative and
            is not a certification.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void loadList()}
          className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 px-3 py-1.5 text-xs text-slate-300 hover:bg-slate-800"
        >
          <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
          Refresh
        </button>
      </div>

      {showDemoBanner && (
        <div
          data-testid="compliance-demo-banner"
          className="rounded-md border border-amber-500/30 bg-amber-500/5 px-4 py-2.5 text-xs text-amber-300"
        >
          DEMO DATA — synthetic demo evidence from sample fixtures. Not from a real AWS
          account.
        </div>
      )}

      {catalog?.disclaimer && (
        <div className="flex items-start gap-2 rounded-md border border-slate-800 bg-slate-900/40 px-4 py-2.5 text-xs text-slate-400">
          <Info className="mt-0.5 h-3.5 w-3.5 shrink-0 text-sky-400" aria-hidden="true" />
          <span>{catalog.disclaimer}</span>
        </div>
      )}

      <Writable><section
        aria-label="Run assessment"
        className="space-y-3 rounded-lg border border-slate-800 bg-slate-900/60 p-4"
      >
        <h2 className="text-sm font-semibold text-slate-200">Run a new assessment</h2>
        <div className="flex flex-col gap-3 sm:flex-row sm:items-end">
          <label className="flex flex-col gap-1 text-xs text-slate-400">
            Scope
            <select
              aria-label="Assessment scope"
              value={scope}
              onChange={(event) => setScope(event.target.value as ComplianceScope)}
              className="rounded-md border border-slate-700 bg-slate-950 px-2.5 py-2 text-sm text-slate-100"
            >
              {SCOPES.map((item) => (
                <option key={item.value} value={item.value}>
                  {item.label}
                </option>
              ))}
            </select>
          </label>

          <fieldset className="flex flex-1 flex-wrap gap-x-4 gap-y-2">
            <legend className="mb-1 text-xs text-slate-400">Frameworks</legend>
            {frameworkOptions.map((framework) => (
              <label
                key={framework.key}
                className="inline-flex items-center gap-2 text-sm text-slate-300"
                title={framework.name}
              >
                <input
                  type="checkbox"
                  checked={selectedFrameworks.includes(framework.key)}
                  onChange={() => toggleFramework(framework.key)}
                  className="h-3.5 w-3.5 rounded border-slate-600 bg-slate-950"
                />
                {framework.label}
              </label>
            ))}
          </fieldset>

          <button
            type="button"
            onClick={() => void handleRun()}
            disabled={running}
            className="inline-flex items-center justify-center gap-1.5 rounded-md bg-sky-500/90 px-3 py-2 text-xs font-medium text-slate-950 hover:bg-sky-400 disabled:cursor-not-allowed disabled:opacity-50"
          >
            <Play className="h-3.5 w-3.5" aria-hidden="true" />
            {running ? 'Running assessment…' : 'Run assessment'}
          </button>
        </div>

        {runError && (
          <div
            role="alert"
            className="rounded border border-red-500/30 bg-red-500/5 px-2.5 py-2 text-xs text-red-300"
          >
            {runError}
          </div>
        )}
      </section></Writable>

      {listLoading && assessments.length === 0 && (
        <div
          role="status"
          className="rounded-lg border border-slate-800 bg-slate-900/60 p-5 text-sm text-slate-400"
        >
          Loading assessments…
        </div>
      )}

      {listError && !listLoading && (
        <div
          role="alert"
          className="flex items-start justify-between gap-4 rounded-lg border border-red-500/30 bg-red-500/5 p-5"
        >
          <div>
            <div className="text-sm font-medium text-red-300">
              Could not load assessments
            </div>
            <p className="mt-1 text-sm text-slate-400">{listError}</p>
          </div>
          <button
            type="button"
            onClick={() => void loadList()}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 px-3 py-1.5 text-xs text-slate-300 hover:bg-slate-800"
          >
            <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
            Retry
          </button>
        </div>
      )}

      {!listLoading && !listError && assessments.length === 0 && (
        <div className="rounded-lg border border-slate-800 bg-slate-900/40 p-8 text-center text-sm text-slate-400">
          No assessments yet. Use &quot;Run assessment&quot; to evaluate the mapped
          controls.
        </div>
      )}

      {!listError && assessments.length > 0 && (
        <div className="flex flex-col gap-4 lg:flex-row">
          <section
            aria-label="Past assessments"
            className="w-full shrink-0 space-y-2 lg:w-72"
          >
            <h2 className="text-xs font-semibold uppercase tracking-wide text-slate-500">
              Past assessments
            </h2>
            {assessments.map((assessment) => (
              <button
                key={assessment.id}
                type="button"
                onClick={() => handleSelect(assessment.id)}
                aria-pressed={selectedId === assessment.id}
                className={`block w-full rounded-lg border px-3 py-2.5 text-left transition-colors ${
                  selectedId === assessment.id
                    ? 'border-sky-500/50 bg-sky-500/5'
                    : 'border-slate-800 bg-slate-900/40 hover:border-slate-700 hover:bg-slate-900/70'
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-sm font-medium text-slate-100">
                    Assessment #{assessment.id}
                  </span>
                  <span className="text-xs text-slate-400">
                    {assessment.summary.pass_rate}%
                  </span>
                </div>
                <div className="mt-1 text-xs text-slate-500">
                  {formatTimestamp(assessment.created_at)}
                </div>
                <div className="mt-1 text-xs text-slate-400">
                  {assessment.checks_passed} passed · {assessment.checks_failed} failed
                  {assessment.checks_manual > 0
                    ? ` · ${assessment.checks_manual} manual`
                    : ''}
                </div>
              </button>
            ))}
          </section>

          <section aria-label="Assessment details" className="min-w-0 flex-1 space-y-4">
            {detailLoading && (
              <div
                role="status"
                className="rounded-lg border border-slate-800 bg-slate-900/60 p-5 text-sm text-slate-400"
              >
                Loading assessment…
              </div>
            )}

            {detailError && !detailLoading && (
              <div
                role="alert"
                className="rounded-lg border border-red-500/30 bg-red-500/5 p-4 text-sm text-red-300"
              >
                {detailError}
              </div>
            )}

            {detail && !detailLoading && !detailError && (
              <>
                <div className="rounded-lg border border-slate-800 bg-slate-900/40 p-4">
                  <div className="flex flex-wrap items-baseline justify-between gap-2">
                    <h2 className="text-base font-semibold text-slate-100">
                      Assessment #{detail.id}
                    </h2>
                    <span className="text-xs text-slate-500">
                      {formatTimestamp(detail.created_at)} · scope: {detail.scope} ·{' '}
                      {detail.mode.toUpperCase()} mode
                    </span>
                  </div>

                  <dl className="mt-3 grid grid-cols-2 gap-3 sm:grid-cols-4">
                    <div className="rounded-md border border-slate-800 bg-slate-950/40 px-3 py-2">
                      <dt className="text-[11px] uppercase tracking-wide text-slate-500">
                        Pass rate
                      </dt>
                      <dd className="mt-0.5 text-lg font-semibold text-slate-100">
                        {detail.summary.pass_rate}%
                      </dd>
                    </div>
                    <div className="rounded-md border border-slate-800 bg-slate-950/40 px-3 py-2">
                      <dt className="text-[11px] uppercase tracking-wide text-slate-500">
                        Passed
                      </dt>
                      <dd className="mt-0.5 text-lg font-semibold text-emerald-300">
                        {detail.summary.passed}
                      </dd>
                    </div>
                    <div className="rounded-md border border-slate-800 bg-slate-950/40 px-3 py-2">
                      <dt className="text-[11px] uppercase tracking-wide text-slate-500">
                        Failed
                      </dt>
                      <dd className="mt-0.5 text-lg font-semibold text-red-300">
                        {detail.summary.failed}
                      </dd>
                    </div>
                    <div className="rounded-md border border-slate-800 bg-slate-950/40 px-3 py-2">
                      <dt className="text-[11px] uppercase tracking-wide text-slate-500">
                        Total controls
                      </dt>
                      <dd className="mt-0.5 text-lg font-semibold text-slate-100">
                        {detail.summary.total}
                        {detail.summary.manual > 0
                          ? ` (${detail.summary.manual} manual)`
                          : ''}
                      </dd>
                    </div>
                  </dl>
                </div>

                <div>
                  <h3 className="text-xs font-semibold uppercase tracking-wide text-slate-500">
                    Framework scores
                  </h3>
                  <div className="mt-2 grid gap-3 sm:grid-cols-3">
                    {detail.summary.by_framework.map((framework) => (
                      <div
                        key={framework.key}
                        data-testid="framework-score"
                        className="rounded-lg border border-slate-800 bg-slate-900/40 p-3"
                      >
                        <div className="flex items-baseline justify-between gap-2">
                          <span className="text-sm font-medium text-slate-200">
                            {framework.name}
                          </span>
                        </div>
                        <div className="mt-2 flex items-baseline gap-2">
                          <span className="text-2xl font-semibold text-slate-100">
                            {framework.pass_rate}%
                          </span>
                          <span className="text-xs text-slate-500">pass rate</span>
                        </div>
                        <div
                          aria-hidden="true"
                          className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-slate-800"
                        >
                          <div
                            className="h-full rounded-full bg-emerald-400"
                            style={{ width: `${Math.min(100, framework.pass_rate)}%` }}
                          />
                        </div>
                        <div className="mt-2 text-xs text-slate-400">
                          {framework.passed} passed · {framework.failed} failed
                          {framework.manual > 0
                            ? ` · ${framework.manual} manual`
                            : ''}{' '}
                          of {framework.total}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>

                <div>
                  <h3 className="text-xs font-semibold uppercase tracking-wide text-slate-500">
                    Failed controls ({failedChecks.length})
                  </h3>
                  {failedChecks.length === 0 ? (
                    <p className="mt-2 rounded-lg border border-slate-800 bg-slate-900/40 p-4 text-sm text-slate-400">
                      No failed controls in this assessment.
                    </p>
                  ) : (
                    <ul className="mt-2 space-y-3">
                      {failedChecks.map((check) => (
                        <li
                          key={check.id}
                          className="rounded-lg border border-slate-800 bg-slate-900/40 p-4"
                        >
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[11px] font-medium text-slate-300">
                              {FRAMEWORK_SHORT[check.framework] ?? check.framework}
                            </span>
                            <span className="text-sm font-semibold text-slate-100">
                              {check.control_id}
                            </span>
                            <SeverityBadge
                              severity={check.risk_level as AlertSeverity}
                            />
                            <span className="rounded-full border border-red-500/40 bg-red-500/10 px-2 py-0.5 text-[11px] font-medium text-red-300">
                              {check.result}
                            </span>
                            <span className="text-[11px] text-slate-500">
                              {check.check_key}
                            </span>
                          </div>
                          <p className="mt-1.5 text-sm text-slate-300">
                            {check.control_description}
                          </p>
                          {check.remediation && (
                            <p className="mt-1 text-xs text-slate-400">
                              Remediation: {check.remediation}
                            </p>
                          )}
                          <div className="mt-3">
                            <h4 className="mb-1.5 text-[11px] font-semibold uppercase tracking-wide text-slate-500">
                              Evidence
                            </h4>
                            <ComplianceEvidence evidence={check.evidence} />
                          </div>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              </>
            )}
          </section>
        </div>
      )}
    </div>
  )
}
