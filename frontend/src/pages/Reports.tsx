import { useCallback, useEffect, useState } from 'react'
import { Download, Info, RefreshCw } from 'lucide-react'
import {
  downloadReport,
  getReportCatalog,
  listComplianceAssessments,
} from '../services/api'
import { saveFile } from '../utils/download'
import { formatTimestamp } from '../utils/format'
import type {
  ComplianceAssessment,
  ReportCatalog,
  ReportFormat,
  ReportType,
} from '../types'

export function Reports({ mode }: { mode: string | null }) {
  const [catalog, setCatalog] = useState<ReportCatalog | null>(null)
  const [catalogLoading, setCatalogLoading] = useState(true)
  const [catalogError, setCatalogError] = useState<string | null>(null)

  const [assessments, setAssessments] = useState<ComplianceAssessment[]>([])
  const [assessmentsLoading, setAssessmentsLoading] = useState(true)
  const [assessmentsError, setAssessmentsError] = useState<string | null>(null)
  const [assessmentId, setAssessmentId] = useState<number | null>(null)

  const [reportType, setReportType] = useState<ReportType>('alerts')
  const [format, setFormat] = useState<ReportFormat>('json')
  const [downloading, setDownloading] = useState(false)
  const [downloadError, setDownloadError] = useState<string | null>(null)
  const [lastDownload, setLastDownload] = useState<string | null>(null)

  const loadCatalog = useCallback(async () => {
    setCatalogLoading(true)
    setCatalogError(null)
    try {
      setCatalog(await getReportCatalog())
    } catch (err) {
      setCatalogError(err instanceof Error ? err.message : 'Unknown error')
    } finally {
      setCatalogLoading(false)
    }
  }, [])

  const loadAssessments = useCallback(async () => {
    setAssessmentsLoading(true)
    setAssessmentsError(null)
    try {
      const page = await listComplianceAssessments({ limit: 50 })
      setAssessments(page.items)
      setAssessmentId(page.items[0]?.id ?? null)
    } catch (err) {
      setAssessments([])
      setAssessmentId(null)
      setAssessmentsError(err instanceof Error ? err.message : 'Unknown error')
    } finally {
      setAssessmentsLoading(false)
    }
  }, [])

  useEffect(() => {
    void loadCatalog()
    void loadAssessments()
  }, [loadCatalog, loadAssessments])

  async function handleDownload() {
    if (reportType === 'assessments' && assessmentId === null) return
    setDownloading(true)
    setDownloadError(null)
    try {
      const selectedAssessment = reportType === 'assessments' ? assessmentId : null
      const result = await downloadReport(reportType, format, selectedAssessment)
      saveFile(result.blob, result.filename)
      setLastDownload(result.filename)
    } catch (err) {
      setDownloadError(err instanceof Error ? err.message : 'Unknown error')
    } finally {
      setDownloading(false)
    }
  }

  const canDownload = reportType !== 'assessments' || assessmentId !== null

  return (
    <div className="mx-auto max-w-4xl space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold">Reports</h1>
          <p className="mt-1 text-sm text-slate-400">
            Export alerts, incidents, posture findings and compliance assessment results as
            downloadable files. Reports use the current operating mode only.
          </p>
        </div>
        <button
          type="button"
          onClick={() => {
            void loadCatalog()
            void loadAssessments()
          }}
          className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 px-3 py-1.5 text-xs text-slate-300 hover:bg-slate-800"
        >
          <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
          Refresh
        </button>
      </div>

      {mode === 'demo' && (
        <div
          data-testid="reports-demo-banner"
          className="rounded-md border border-amber-500/30 bg-amber-500/5 px-4 py-2.5 text-xs text-amber-300"
        >
          DEMO DATA — synthetic demo records from sample fixtures. Not from a real AWS
          account.
        </div>
      )}

      {catalog?.notice && (
        <div className="flex items-start gap-2 rounded-md border border-slate-800 bg-slate-900/40 px-4 py-2.5 text-xs text-slate-400">
          <Info className="mt-0.5 h-3.5 w-3.5 shrink-0 text-sky-400" aria-hidden="true" />
          <span>{catalog.notice}</span>
        </div>
      )}

      {catalogLoading && !catalog && (
        <div
          role="status"
          className="rounded-lg border border-slate-800 bg-slate-900/60 p-5 text-sm text-slate-400"
        >
          Loading report options…
        </div>
      )}

      {catalogError && !catalogLoading && (
        <div
          role="alert"
          className="flex items-start justify-between gap-4 rounded-lg border border-red-500/30 bg-red-500/5 p-5"
        >
          <div>
            <div className="text-sm font-medium text-red-300">
              Could not load report options
            </div>
            <p className="mt-1 text-sm text-slate-400">{catalogError}</p>
          </div>
          <button
            type="button"
            onClick={() => void loadCatalog()}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 px-3 py-1.5 text-xs text-slate-300 hover:bg-slate-800"
          >
            <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
            Retry
          </button>
        </div>
      )}

      {!catalogLoading && !catalogError && catalog && (
        <section
          aria-label="Export report"
          className="space-y-4 rounded-lg border border-slate-800 bg-slate-900/60 p-4"
        >
          <fieldset>
            <legend className="text-xs font-semibold uppercase tracking-wide text-slate-500">
              Report type
            </legend>
            <div className="mt-2 grid gap-2 sm:grid-cols-2">
              {catalog.reports.map((report) => (
                <label
                  key={report.key}
                  className={`flex cursor-pointer items-start gap-2.5 rounded-lg border px-3 py-2.5 text-sm ${
                    reportType === report.key
                      ? 'border-sky-500/50 bg-sky-500/5'
                      : 'border-slate-800 bg-slate-950/40 hover:border-slate-700'
                  }`}
                >
                  <input
                    type="radio"
                    name="report-type"
                    value={report.key}
                    checked={reportType === report.key}
                    onChange={() => {
                      setReportType(report.key)
                      setDownloadError(null)
                    }}
                    className="mt-0.5 h-3.5 w-3.5 border-slate-600 bg-slate-950"
                  />
                  <span>
                    <span className="block font-medium text-slate-100">{report.name}</span>
                    <span className="mt-0.5 block text-xs text-slate-400">
                      {report.description}
                    </span>
                  </span>
                </label>
              ))}
            </div>
          </fieldset>

          <div className="flex flex-col gap-3 sm:flex-row sm:items-end">
            <label className="flex flex-col gap-1 text-xs text-slate-400">
              Format
              <select
                aria-label="Report format"
                value={format}
                onChange={(event) => setFormat(event.target.value as ReportFormat)}
                className="rounded-md border border-slate-700 bg-slate-950 px-2.5 py-2 text-sm text-slate-100"
              >
                {catalog.formats.map((item) => (
                  <option key={item} value={item}>
                    {item.toUpperCase()}
                  </option>
                ))}
              </select>
            </label>

            {reportType === 'assessments' && (
              <label className="flex flex-1 flex-col gap-1 text-xs text-slate-400">
                Assessment
                <select
                  aria-label="Assessment"
                  value={assessmentId ?? ''}
                  disabled={assessments.length === 0}
                  onChange={(event) =>
                    setAssessmentId(
                      event.target.value ? Number(event.target.value) : null,
                    )
                  }
                  className="rounded-md border border-slate-700 bg-slate-950 px-2.5 py-2 text-sm text-slate-100 disabled:opacity-50"
                >
                  {assessments.length === 0 && <option value="">No assessments</option>}
                  {assessments.map((assessment) => (
                    <option key={assessment.id} value={assessment.id}>
                      Assessment #{assessment.id} · {assessment.scope} ·{' '}
                      {formatTimestamp(assessment.created_at)}
                    </option>
                  ))}
                </select>
              </label>
            )}

            <button
              type="button"
              onClick={() => void handleDownload()}
              disabled={downloading || !canDownload}
              className="inline-flex items-center justify-center gap-1.5 rounded-md bg-sky-500/90 px-3 py-2 text-xs font-medium text-slate-950 hover:bg-sky-400 disabled:cursor-not-allowed disabled:opacity-50"
            >
              <Download className="h-3.5 w-3.5" aria-hidden="true" />
              {downloading ? 'Preparing download…' : `Download ${format.toUpperCase()}`}
            </button>
          </div>

          {reportType === 'assessments' && !assessmentsLoading && (
            <>
              {assessmentsError && (
                <div
                  role="alert"
                  className="rounded border border-red-500/30 bg-red-500/5 px-2.5 py-2 text-xs text-red-300"
                >
                  Could not load assessments: {assessmentsError}
                </div>
              )}
              {!assessmentsError && assessments.length === 0 && (
                <p className="text-xs text-slate-400">
                  No assessments exist yet. Run an assessment on the Compliance page first.
                </p>
              )}
            </>
          )}

          {downloadError && (
            <div
              role="alert"
              className="rounded border border-red-500/30 bg-red-500/5 px-2.5 py-2 text-xs text-red-300"
            >
              Download failed: {downloadError}
            </div>
          )}

          {lastDownload && !downloadError && (
            <div
              role="status"
              className="rounded border border-emerald-500/30 bg-emerald-500/5 px-2.5 py-2 text-xs text-emerald-300"
            >
              Downloaded {lastDownload}
            </div>
          )}
        </section>
      )}
    </div>
  )
}
