import { Summary } from './Operations'
import type { ReactNode } from 'react'
import { RefreshCw, Server, Database, ShieldAlert, ShieldCheck } from 'lucide-react'
import { StatusIcon } from '../components/Layout'
import type { HealthState } from '../hooks/useHealth'

export function Overview({ health }: { health: HealthState }) {
  const { data, error, loading, refresh } = health

  return (
    <div className="mx-auto max-w-5xl space-y-6">
      <div>
        <h1 className="text-xl font-semibold">Overview</h1>
        <p className="mt-1 text-sm text-slate-400">
          Platform status for this CloudSentinel deployment.
        </p>
      </div>

      {loading && (
        <div
          role="status"
          className="rounded-lg border border-slate-800 bg-slate-900/60 p-5 text-sm text-slate-400"
        >
          Checking API health…
        </div>
      )}

      {error && !loading && (
        <div
          role="alert"
          className="flex items-start justify-between gap-4 rounded-lg border border-red-500/30 bg-red-500/5 p-5"
        >
          <div>
            <div className="text-sm font-medium text-red-300">API unavailable</div>
            <p className="mt-1 text-sm text-slate-400">{error}</p>
            <p className="mt-2 text-xs text-slate-500">
              Start the backend on port 8000, then retry.
            </p>
          </div>
          <button
            type="button"
            onClick={refresh}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 px-3 py-1.5 text-xs text-slate-300 hover:bg-slate-800"
          >
            <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
            Retry
          </button>
        </div>
      )}

      {data && !loading && !error && (
        <>
          <div className="flex items-center justify-between rounded-lg border border-emerald-500/25 bg-emerald-500/5 px-4 py-3">
            <div className="flex items-center gap-2 text-sm text-emerald-300">
              <ShieldCheck className="h-4 w-4" aria-hidden="true" />
              Backend connected — {data.service} v{data.version}
            </div>
            <button
              type="button"
              onClick={refresh}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 px-3 py-1.5 text-xs text-slate-300 hover:bg-slate-800"
            >
              <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
              Refresh
            </button>
          </div>

          <section className="grid gap-4 sm:grid-cols-3">
            <StatusCard
              label="API service"
              value={data.status === 'ok' ? 'Operational' : 'Degraded'}
              ok={data.status === 'ok'}
              icon={<Server className="h-4 w-4 text-slate-400" aria-hidden="true" />}
            />
            <StatusCard
              label="Database"
              value={data.database === 'ok' ? 'Connected' : 'Unavailable'}
              ok={data.database === 'ok'}
              icon={<Database className="h-4 w-4 text-slate-400" aria-hidden="true" />}
            />
            <StatusCard
              label="Operating mode"
              value={data.mode === 'demo' ? 'Demo (sample data only)' : 'Live (AWS telemetry)'}
              ok
              icon={<ShieldAlert className="h-4 w-4 text-slate-400" aria-hidden="true" />}
            />
          </section>

          <Summary/>
        </>
      )}
    </div>
  )
}

function StatusCard({
  label,
  value,
  ok,
  icon,
}: {
  label: string
  value: string
  ok: boolean
  icon: ReactNode
}) {
  return (
    <div className="rounded-lg border border-slate-800 bg-slate-900/40 p-4">
      <div className="flex items-center justify-between">
        <span className="text-xs uppercase tracking-wide text-slate-500">{label}</span>
        {icon}
      </div>
      <div className="mt-2 flex items-center gap-2">
        <StatusIcon ok={ok} />
        <span className="text-sm font-medium text-slate-100">{value}</span>
      </div>
    </div>
  )
}
