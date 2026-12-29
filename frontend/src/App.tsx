import { FormEvent, useEffect, useState } from 'react'
import { Layout } from './components/Layout'
import type { AppPage } from './components/Layout'
import { Alerts } from './pages/Alerts'
import { Compliance } from './pages/Compliance'
import { Incidents } from './pages/Incidents'
import { Overview } from './pages/Overview'
import { Reports } from './pages/Reports'
import { useHealth } from './hooks/useHealth'
import { Administration, Threats, Posture, CanWrite } from './pages/Operations'
import {
  request,
  ApiError,
  getAccessToken,
  login,
  setAccessToken,
} from './services/api'

function SignIn({ onSignedIn, warning }: { onSignedIn: () => void; warning: boolean }) {
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  async function submit(event: FormEvent) {
    event.preventDefault()
    setBusy(true)
    setError('')
    try {
      await login(username, password)
      onSignedIn()
    } catch (reason) {
      setError(reason instanceof ApiError ? reason.message : 'Sign in failed.')
    } finally {
      setBusy(false)
    }
  }
  return (
    <main className="flex min-h-screen items-center justify-center bg-slate-950 px-5 text-slate-100">
      <form
        onSubmit={submit}
        className="w-full max-w-sm space-y-4 rounded-xl border border-slate-800 bg-slate-900/70 p-7"
      >
        <h1 className="text-xl font-semibold">CloudSentinel</h1>
        <p className="text-sm text-slate-400">
          Sign in to your security workspace.
        </p>
        {warning && (
          <p role="alert" className="text-sm text-amber-300">
            Signed out locally. Server revocation was not confirmed. When connected,
            sign in and sign out again to revoke outstanding sessions.
          </p>
        )}
        <label className="block text-sm">
          Username
          <input
            autoComplete="username"
            required
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            className="mt-1 w-full rounded-md border border-slate-700 bg-slate-950 p-2"
          />
        </label>
        <label className="block text-sm">
          Password
          <input
            autoComplete="current-password"
            type="password"
            required
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            className="mt-1 w-full rounded-md border border-slate-700 bg-slate-950 p-2"
          />
        </label>
        {error && (
          <p role="alert" className="text-sm text-rose-300">
            {error}
          </p>
        )}
        <button
          disabled={busy}
          className="w-full rounded-md bg-sky-400 p-2 font-medium text-slate-950 disabled:opacity-50"
        >
          {busy ? 'Signing in…' : 'Sign in'}
        </button>
      </form>
    </main>
  )
}

export default function App() {
  const [token, setToken] = useState<string | null>(getAccessToken())
  useEffect(() => {
    const expired = () => setToken(null)
    window.addEventListener('cloudsentinel:unauthorized', expired)
    return () =>
      window.removeEventListener('cloudsentinel:unauthorized', expired)
  }, [])
  const [logoutWarning, setLogoutWarning] = useState(false)
  const health = useHealth()
  const [page, setPage] = useState<AppPage>('overview')
  const [profile, setProfile] = useState<{ session: string; role: string }>()
  const [failure, setFailure] = useState(false)
  useEffect(() => {
    let current = true
    setProfile(undefined)
    setFailure(false)
    setPage('overview')
    if (token)
      request<{ role: string }>('/auth/me')
        .then((user) => {
          if (current) setProfile({ session: token, role: user.role })
        })
        .catch(() => {
          if (current) setFailure(true)
        })
    return () => {
      current = false
    }
  }, [token])
  const role = profile?.session === token ? profile?.role : undefined
  const admin = role === 'Administrator'
  const write = admin || role === 'Security Analyst'
  if (!token) return <SignIn warning={logoutWarning} onSignedIn={() => setToken(getAccessToken())} />
  return (
    <CanWrite.Provider value={write}>
      <Layout
        role={role}
        mode={health.data?.mode ?? null}
        activePage={page}
        onNavigate={setPage}
        onLogout={async () => {
          try {
            const response = await fetch(
              `${import.meta.env.VITE_API_BASE_URL ?? '/api'}/auth/logout`,
              {
                method: 'POST',
                headers: { Authorization: `Bearer ${token}` },
                keepalive: true,
                signal: AbortSignal.timeout(8000),
              },
            )
            setLogoutWarning(response.status !== 204 && response.status !== 401)
          } catch {
            setLogoutWarning(true)
          } finally {
            setAccessToken(null)
            setToken(null)
          }
        }}
      >
        {failure && health.data && (
          <p role="alert">Profile unavailable. Refresh to retry.</p>
        )}
        {page === 'admin' && admin && <Administration />}
        {page === 'threats' && (
          <Threats
            admin={admin}
            write={write}
            alerts={() => setPage('alerts')}
          />
        )}
        {page === 'posture' && <Posture />}
        {page === 'overview' && <Overview health={health} />}
        {page === 'alerts' && <Alerts />}
        {page === 'incidents' && <Incidents />}
        {page === 'compliance' && <Compliance />}
        {page === 'reports' && <Reports mode={health.data?.mode ?? null} />}
      </Layout>
    </CanWrite.Provider>
  )
}
