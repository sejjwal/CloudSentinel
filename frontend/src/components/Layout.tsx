import type { ReactNode } from 'react'
import {
  Activity,
  AlertTriangle,
  Bell,
  ClipboardCheck,
  FileBarChart,
  LayoutDashboard,
  Radar,
  ShieldCheck,
  Siren,
} from 'lucide-react'

export type AppPage =
  | 'overview'
  | 'alerts'
  | 'incidents'
  | 'compliance'
  | 'reports'
  | 'threats'
  | 'posture'
  | 'admin'

interface LayoutProps {
  role?: string
  children: ReactNode
  mode: string | null
  activePage: AppPage
  onNavigate: (page: AppPage) => void
  onLogout: () => void
}

const navItems: Array<{
  label: string
  icon: typeof LayoutDashboard
  page?: AppPage
}> = [
  { label: 'Overview', icon: LayoutDashboard, page: 'overview' },
  { label: 'Threat Monitoring', icon: Radar, page: 'threats' },
  { label: 'Alerts', icon: Bell, page: 'alerts' },
  { label: 'Incidents', icon: Siren, page: 'incidents' },
  { label: 'Compliance', icon: ClipboardCheck, page: 'compliance' },
  { label: 'Cloud Posture', icon: ShieldCheck, page: 'posture' },
  { label: 'Administration', icon: ShieldCheck, page: 'admin' },
  { label: 'Reports', icon: FileBarChart, page: 'reports' },
]

export function Layout({
  role,
  children,
  mode,
  activePage,
  onNavigate,
  onLogout,
}: LayoutProps) {
  const visible = navItems.filter(
    (item) => item.page !== 'admin' || role === 'Administrator',
  )
  return (
    <div className="flex min-h-screen bg-slate-950 text-slate-100">
      <aside className="hidden w-60 shrink-0 flex-col border-r border-slate-800 bg-slate-900/60 md:flex">
        <div className="flex items-center gap-2.5 border-b border-slate-800 px-5 py-4">
          <ShieldCheck className="h-6 w-6 text-sky-400" aria-hidden="true" />
          <div>
            <div className="text-sm font-semibold tracking-wide">
              CloudSentinel
            </div>
            <div className="text-[11px] text-slate-500">
              Cloud Security Monitoring
            </div>
          </div>
        </div>
        <nav className="flex-1 space-y-1 p-3" aria-label="Main navigation">
          {visible.map((item) => {
            const Icon = item.icon
            if (item.page) {
              const isActive = item.page === activePage
              return (
                <button
                  key={item.label}
                  type="button"
                  onClick={() => onNavigate(item.page!)}
                  aria-current={isActive ? 'page' : undefined}
                  className={
                    isActive
                      ? 'flex w-full items-center gap-3 rounded-md bg-sky-500/10 px-3 py-2 text-sm font-medium text-sky-300'
                      : 'flex w-full items-center gap-3 rounded-md px-3 py-2 text-sm text-slate-300 hover:bg-slate-800 hover:text-slate-100'
                  }
                >
                  <Icon className="h-4 w-4" aria-hidden="true" />
                  {item.label}
                </button>
              )
            }
          })}
        </nav>
        <div className="border-t border-slate-800 px-5 py-3 text-[11px] text-slate-500">
          {role || 'Profile unavailable'}
        </div>
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex items-center justify-between border-b border-slate-800 bg-slate-900/40 px-5 py-3">
          <div className="flex items-center gap-2 md:hidden">
            <ShieldCheck className="h-5 w-5 text-sky-400" aria-hidden="true" />
            <span className="text-sm font-semibold">CloudSentinel</span>
          </div>
          <div className="hidden text-xs text-slate-500 md:block">
            Security Operations Console
          </div>
          <div className="flex items-center gap-3">
            {mode && (
              <span
                data-testid="mode-indicator"
                className={
                  mode === 'live'
                    ? 'rounded-full border border-emerald-500/40 bg-emerald-500/10 px-2.5 py-0.5 text-[11px] font-semibold tracking-wide text-emerald-300'
                    : 'rounded-full border border-amber-500/40 bg-amber-500/10 px-2.5 py-0.5 text-[11px] font-semibold tracking-wide text-amber-300'
                }
              >
                {mode.toUpperCase()} MODE
              </span>
            )}
            <button
              type="button"
              onClick={onLogout}
              className="text-xs text-slate-400 hover:text-slate-100"
            >
              Sign out
            </button>
          </div>
        </header>
        <select
          aria-label="Navigation"
          className="md:hidden bg-slate-900 p-3"
          value={activePage}
          onChange={(e) => onNavigate(e.target.value as AppPage)}
        >
          {visible.map((i) => (
            <option key={i.page} value={i.page}>
              {i.label}
            </option>
          ))}
        </select>
        <main className="flex-1 overflow-y-auto p-5 md:p-6">{children}</main>
      </div>
    </div>
  )
}

export function StatusIcon({ ok }: { ok: boolean }) {
  return ok ? (
    <Activity className="h-4 w-4 text-emerald-400" aria-hidden="true" />
  ) : (
    <AlertTriangle className="h-4 w-4 text-amber-400" aria-hidden="true" />
  )
}
