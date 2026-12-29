import {
  createContext,
  useContext,
  useEffect,
  useState,
  ReactNode,
  FormEvent,
} from 'react'
import {
  request,
  listAlerts,
  listIncidents,
  listComplianceAssessments,
} from '../services/api'

export const CanWrite = createContext(true)
export function Writable({ children }: { children: ReactNode }) {
  return useContext(CanWrite) ? <>{children}</> : null
}
const panel =
  'rounded-lg border border-slate-800 bg-slate-900/60 p-4 space-y-3 break-words'
const time = (date?: string) =>
  date ? new Date(date).toLocaleString() : 'Never'
function useData<T>(load: () => Promise<T>) {
  const [data, set] = useState<T>()
  const [error, fail] = useState('')
  const [version, refresh] = useState(0)
  useEffect(() => {
    let current = true
    set(undefined)
    fail('')
    load()
      .then((d) => {
        if (current) set(d)
      })
      .catch((e) => {
        if (current) fail(e.message)
      })
    return () => {
      current = false
    }
  }, [version])
  const reload = () => refresh((v) => v + 1)
  return {
    data,
    reload,
    state: error ? (
      <p role="alert">
        {error} <button onClick={reload}>Retry</button>
      </p>
    ) : !data ? (
      <p role="status">Loading…</p>
    ) : null,
  }
}
type Status = {
  aws_region: string
  mode: string
  aws_configured: boolean
  counts: { cloudtrail_events: number; guardduty_findings: number }
  last_cloudtrail_sync_at: string
  last_guardduty_sync_at: string
}
function Integration({ s }: { s: Status }) {
  return (
    <section className={panel}>
      <h2>AWS · {s.aws_region}</h2>
      <p>
        {s.mode === 'demo'
          ? 'Demo fixtures only'
          : s.aws_configured
            ? 'Live credentials configured · connectivity unverified'
            : 'Live · credential chain status unknown'}
      </p>
      <p>
        CloudTrail · {s.counts.cloudtrail_events} events · Last sync{' '}
        {time(s.last_cloudtrail_sync_at)}
      </p>
      <p>
        GuardDuty · {s.counts.guardduty_findings} findings · Last sync{' '}
        {time(s.last_guardduty_sync_at)}
      </p>
    </section>
  )
}
export function Summary() {
  const { data, state } = useData(() =>
    Promise.all([
      listAlerts({ limit: 5 }),
      listAlerts({ severity: 'Critical', limit: 1 }),
      listAlerts({ severity: 'High', limit: 1 }),
      listIncidents({ limit: 1 }),
      listIncidents({ limit: 1, status: 'Closure' }),
      listComplianceAssessments({ limit: 1 }),
      request<Status>('/aws/status'),
    ]),
  )
  if (!data) return state
  const [alerts, critical, high, incidents, closed, history, status] = data
  if (!Array.isArray(history?.items) || !Array.isArray(alerts?.items) || !status?.counts ||
      [alerts, critical, high, incidents, closed].some(page => !Number.isFinite(page?.total))) {
    return <p role="alert">Incomplete dashboard response. Refresh to retry.</p>
  }
  const last = history.items[0]
  return (
    <div className="operations space-y-4">
      <section className="grid grid-cols-2 gap-3 md:grid-cols-4">
        {Object.entries({
          'Total alerts': alerts.total,
          Critical: critical.total,
          High: high.total,
          'Open incidents': incidents.total - closed.total,
        }).map(([k, v]) => (
          <div className={panel} key={k}>
            {k}
            <div className="text-2xl text-sky-300">{v}</div>
          </div>
        ))}
      </section>
      <section className={panel}>
        <h2>Recent alerts and risk scores</h2>
        {alerts.items.map((a) => (
          <p key={a.id}>
            {time(a.created_at)} · {a.title} · {a.severity} · Risk{' '}
            {a.risk_score}
          </p>
        ))}
        {!alerts.total && 'No alerts yet.'}
      </section>
      <section className={panel}>
        <h2>Compliance · selected controls</h2>
        {last ? (
          <p>
            {time(last.created_at)} · {last.checks_passed} passed ·{' '}
            {last.checks_failed} failed · {last.checks_manual} manual
          </p>
        ) : (
          'No assessments recorded.'
        )}
      </section>
      <Integration s={status} />
    </div>
  )
}
type EventRow = {
  id: number
  event_time: string
  event_name: string
  title: string
  last_seen_at: string
  ingested_at: string
}
type Events = { items: EventRow[] }
export function Threats({
  admin,
  write,
  alerts,
}: {
  admin: boolean
  write: boolean
  alerts: () => void
}) {
  const { data, state, reload } = useData(() =>
    Promise.all([
      request<Status>('/aws/status'),
      request<Events>('/aws/cloudtrail?limit=5'),
      request<Events>('/aws/guardduty?limit=5'),
    ]),
  )
  const [busy, set] = useState(false),
    [notice, show] = useState('')
  async function run(path: string) {
    set(true)
    show('Running…')
    try {
      const r = await request<{
        alerts_created: number
        duplicates: number
        ingested: number
        updated: number
        skipped: number
        errors: string[]
      }>(path, { method: 'POST' })
      show(
        path === '/detections/run'
          ? `Created ${r.alerts_created} alerts · ${r.duplicates} duplicates`
          : `${path.split('/')[2]} · ${r.ingested} ingested · ${r.updated} updated · ${r.duplicates} duplicates · ${r.skipped} skipped · ${r.errors.length} errors`,
      )
      reload()
    } catch (e) {
      show((e as Error).message)
    } finally {
      set(false)
    }
  }
  return (
    <div className="operations space-y-4">
      <h1>Threat Monitoring</h1>
      <div className="flex flex-wrap gap-2">
        {admin && (
          <>
            <button
              disabled={busy}
              onClick={() => run('/aws/cloudtrail/ingest')}
            >
              Ingest CloudTrail
            </button>
            <button
              disabled={busy}
              onClick={() => run('/aws/guardduty/ingest')}
            >
              Ingest GuardDuty
            </button>
          </>
        )}
        {write && (
          <button disabled={busy} onClick={() => run('/detections/run')}>
            Run detections
          </button>
        )}
        <button onClick={alerts}>Review alerts</button>
      </div>
      <p role="status">{notice}</p>
      {state}
      {data && (
        <>
          <Integration s={data[0]} />
          {[data[1], data[2]].map((rows, i) => (
            <section className={panel} key={i}>
              <h2>{i ? 'Recent findings' : 'Recent events'}</h2>
              {rows.items.map((r) => (
                <p key={r.id}>
                  {time(r.event_time || r.last_seen_at || r.ingested_at)} ·{' '}
                  {r.title || r.event_name}
                </p>
              ))}
              {!rows.items.length && 'No records ingested.'}
            </section>
          ))}
        </>
      )}
    </div>
  )
}
type Report = {
  mode: string
  category: string
  generated_at: string
  summary: { checks_passed: number; checks_failed: number }
  findings: {
    check_id: string
    title: string
    resource: string
    severity: string
    evidence: unknown
    remediation: string
  }[]
}
export function Posture() {
  const [report, set] = useState<Report>(),
    [busy, wait] = useState(false),
    [error, fail] = useState(''),
    [severity, filter] = useState(''),
    [status, select] = useState('All')
  async function assess(path: string) {
    wait(true)
    fail('')
    set(undefined)
    try {
      set(await request<Report>('/aws/' + path))
    } catch (e) {
      fail((e as Error).message)
    } finally {
      wait(false)
    }
  }
  const results = report?.findings.filter(
    (r) => !severity || severity === r.severity,
  )
  return (
    <div className="operations space-y-4">
      <h1>Cloud Posture</h1>
      <div className="flex gap-2 flex-wrap">
        {Object.entries({
          IAM: 'iam',
          S3: 's3',
          CloudTrail: 'cloudtrail/configuration',
        }).map(([label, path]) => (
          <button disabled={busy} key={label} onClick={() => assess(path)}>
            Assess {label}
          </button>
        ))}
      </div>
      {error && <p role="alert">{error}</p>}
      {busy ? (
        <p role="status">Assessing…</p>
      ) : (
        !report && !error && 'Choose a service to assess.'
      )}
      {report && (
        <>
          <section className={panel}>
            <h2>
              {report.category.toUpperCase()} · {report.mode} ·{' '}
              {time(report.generated_at)}
            </h2>
            <label>
              Status{' '}
              <select value={status} onChange={(e) => select(e.target.value)}>
                {['All', 'Passed', 'Failed'].map((x) => (
                  <option key={x}>{x}</option>
                ))}
              </select>
            </label>
            {status !== 'Passed' && (
              <label>
                {' '}
                Severity{' '}
                <select
                  value={severity}
                  onChange={(e) => filter(e.target.value)}
                >
                  <option value="">All</option>
                  {['Critical', 'High', 'Medium', 'Low', 'Informational'].map(
                    (x) => (
                      <option key={x}>{x}</option>
                    ),
                  )}
                </select>
              </label>
            )}
            {status !== 'Failed' && (
              <p>
                {report.summary.checks_passed} passed · Only aggregate pass
                counts are available.
              </p>
            )}
            {status !== 'Passed' && (
              <p>
                {report.summary.checks_failed} failed checks · {results?.length}{' '}
                matching findings
              </p>
            )}
          </section>
          {status !== 'Passed' &&
            results?.map((r, i) => (
              <article key={i} className={panel}>
                <h2>
                  {r.severity} · {r.title}
                </h2>
                <p>{r.resource}</p>
                <p>{r.remediation}</p>
                <details>
                  <summary>Evidence · {r.check_id}</summary>
                  <pre className="whitespace-pre-wrap">
                    {JSON.stringify(r.evidence, null, 2)}
                  </pre>
                </details>
              </article>
            ))}
        </>
      )}
    </div>
  )
}
type Account = {
  id: number
  username: string
  email: string
  role: string
  is_active: boolean
}
type Audit = {
  id: number
  occurred_at: string
  actor_username: string
  action: string
  outcome: string
  entity_id: string
}
const roles = ['Read-only Viewer', 'Security Analyst', 'Administrator'].map(
  (r) => <option key={r}>{r}</option>,
)
function Password() {
  return (
    <input
      required
      type="password"
      name="password"
      aria-label="New password"
      placeholder="New password"
      autoComplete="new-password"
      minLength={12}
      maxLength={128}
    />
  )
}
export function Administration() {
  const { data, state, reload } = useData(() =>
    Promise.all([
      request<Account[]>('/auth/users'),
      request<Audit[]>('/auth/audit'),
    ]),
  )
  const [busy, set] = useState(false),
    [message, show] = useState('')
  async function save(path: string, body: object, form?: HTMLFormElement) {
    set(true)
    show('')
    try {
      await request('/auth/users' + path, {
        method: path ? 'PATCH' : 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      })
      form?.reset()
      show('Account saved.')
      reload()
    } catch (e) {
      show((e as Error).message)
    } finally {
      set(false)
    }
  }
  function submit(e: FormEvent<HTMLFormElement>, path = '') {
    e.preventDefault()
    const form = e.currentTarget
    void save(path, Object.fromEntries(new FormData(form)), form)
  }
  return (
    <div className="operations space-y-4">
      <h1>Administration</h1>
      <p>
        Use 12–128 characters with mixed case, a number and a symbol. Account
        changes revoke existing sessions.
      </p>
      <fieldset disabled={busy} className="space-y-4 min-w-0">
        <form className={panel} onSubmit={(e) => submit(e)}>
          <h2>Create account</h2>
          <div className="flex flex-wrap gap-2">
            <input
              required
              name="username"
              aria-label="Username"
              placeholder="Username"
              pattern="[A-Za-z0-9_.\-]{1,64}"
            />
            <input
              required
              name="email"
              aria-label="Email"
              type="email"
              placeholder="Email"
            />
            <Password />
            <select name="role" aria-label="Role">
              {roles}
            </select>
            <button>Create user</button>
          </div>
        </form>
        <p role="status">{busy ? 'Saving…' : message}</p>
        {state}
        {data?.[0].map((u) => (
          <section className={panel} key={u.id}>
            <h2>
              {u.username} · {u.email} · {u.is_active ? 'Active' : 'Disabled'}
            </h2>
            <div className="flex flex-wrap gap-2">
              <select
                aria-label={'Role for ' + u.username}
                value={u.role}
                onChange={(e) =>
                  save('/' + u.id + '/role', { role: e.target.value })
                }
              >
                {roles}
              </select>
              <button
                onClick={() =>
                  save('/' + u.id + '/active', { is_active: !u.is_active })
                }
              >
                {u.is_active ? 'Deactivate' : 'Activate'}
              </button>
              <form onSubmit={(e) => submit(e, '/' + u.id + '/password')}>
                <Password /> <button>Reset password</button>
              </form>
            </div>
          </section>
        ))}
      </fieldset>
      <section className={panel}>
        <h2>Audit log · latest 500</h2>
        {data?.[1].map((a) => (
          <p key={a.id}>
            {time(a.occurred_at)} · {a.actor_username} · {a.action}{' '}
            {a.entity_id} · {a.outcome}
          </p>
        ))}
      </section>
    </div>
  )
}
