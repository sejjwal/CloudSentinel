import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import App from './App'

const health = {
  status: 'ok',
  service: 'CloudSentinel',
  version: '0.5.0',
  mode: 'demo',
  database: 'ok',
}

function mockFetch(response: Partial<Response> & { json: () => Promise<unknown> }) {
  vi.stubGlobal('fetch', vi.fn().mockResolvedValue(response))
}

beforeEach(() => sessionStorage.setItem('cloudsentinel.access_token', 'test-token'))

describe('Overview', () => {
  it('requires sign in and stores the returned access token', async () => {
    sessionStorage.clear()
    const user = userEvent.setup()
    vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => {
      if (String(input).endsWith('/api/auth/login')) return { ok: true, status: 200, json: async () => ({ access_token: 'signed-in-token' }) }
      return { ok: true, status: 200, json: async () => health }
    }))
    render(<App />)
    await user.type(screen.getByLabelText('Username'), 'analyst')
    await user.type(screen.getByLabelText('Password'), 'Secure-Analyst-2026!')
    await user.click(screen.getByRole('button', { name: 'Sign in' }))
    expect(sessionStorage.getItem('cloudsentinel.access_token')).toBe('signed-in-token')
    expect(await screen.findByText(/Backend connected/)).toBeInTheDocument()
  })
  it('renders backend health and demo mode indicator', async () => {
    mockFetch({ ok: true, status: 200, json: async () => health })
    render(<App />)

    expect(await screen.findByText(/Backend connected/)).toBeInTheDocument()
    expect(screen.getByTestId('mode-indicator')).toHaveTextContent('DEMO MODE')
    expect(screen.getByText(/Demo \(sample data only\)/)).toBeInTheDocument()
  })

  it('shows an error state when the API is unreachable', async () => {
    vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new TypeError('fetch failed')))
    render(<App />)

    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent('API unavailable')
    expect(alert).toHaveTextContent('Cannot reach the CloudSentinel API.')
    expect(screen.getByRole('button', { name: /retry/i })).toBeInTheDocument()
  })

  it('shows an error state for a non-2xx API response', async () => {
    mockFetch({ ok: false, status: 503, json: async () => ({ detail: 'Database unavailable' }) })
    render(<App />)

    expect(await screen.findByRole('alert')).toHaveTextContent('Database unavailable')
  })

  it('navigates from Overview to the Alerts page', async () => {
    const user = userEvent.setup()
    const alert = {
      id: 1,
      rule_id: 'RULE-001',
      title: 'Demo alert title',
      description: 'Synthetic demo alert.',
      severity: 'Critical',
      risk_score: 96,
      confidence: 0.9,
      scoring_factors: null,
      status: 'New',
      affected_resource: 'arn:aws:iam::111122223333:root',
      detection_reason: 'Root activity.',
      investigation_steps: ['Review the root activity.'],
      cloud_event_id: 1,
      guardduty_finding_id: null,
      assigned_to: null,
      is_demo: true,
      resolution: null,
      acknowledged_at: null,
      resolved_at: null,
      created_at: '2026-12-20T14:00:00Z',
      updated_at: '2026-12-20T14:00:00Z',
    }
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input)
        if (url.endsWith('/api/health')) {
          return { ok: true, status: 200, json: async () => health }
        }
        if (url.includes('/api/alerts')) {
          return {
            ok: true,
            status: 200,
            json: async () => ({ items: [alert], total: 1, limit: 10, offset: 0 }),
          }
        }
        throw new Error(`Unexpected fetch: ${url}`)
      }),
    )

    render(<App />)
    expect(await screen.findByText(/Backend connected/)).toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: 'Alerts' }))

    expect(await screen.findByRole('heading', { name: 'Alerts' })).toBeInTheDocument()
    expect(await screen.findByText('Demo alert title')).toBeInTheDocument()
    expect(screen.getByTestId('demo-data-banner')).toHaveTextContent('DEMO DATA')
  })

  it('navigates from Overview to the Incidents page', async () => {
    const user = userEvent.setup()
    const incident = {
      id: 1,
      reference: 'INC-000001',
      title: 'Demo incident title',
      description: 'Synthetic demo incident.',
      severity: 'High',
      status: 'Detection',
      owner_id: null,
      resolution_details: null,
      is_demo: true,
      alert_ids: [1],
      closed_at: null,
      created_at: '2026-12-24T09:00:00Z',
      updated_at: '2026-12-24T09:00:00Z',
    }
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input)
        if (url.endsWith('/api/health')) {
          return { ok: true, status: 200, json: async () => health }
        }
        if (url.includes('/api/incidents')) {
          return {
            ok: true,
            status: 200,
            json: async () => ({ items: [incident], total: 1, limit: 10, offset: 0 }),
          }
        }
        throw new Error(`Unexpected fetch: ${url}`)
      }),
    )

    render(<App />)
    expect(await screen.findByText(/Backend connected/)).toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: 'Incidents' }))

    expect(await screen.findByRole('heading', { name: 'Incidents' })).toBeInTheDocument()
    expect(await screen.findByText('Demo incident title')).toBeInTheDocument()
    expect(screen.getByTestId('incident-demo-banner')).toHaveTextContent('DEMO DATA')
  })

  it('navigates from Overview to the Compliance page', async () => {
    const user = userEvent.setup()
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input)
        if (url.endsWith('/api/health')) {
          return { ok: true, status: 200, json: async () => health }
        }
        if (url.endsWith('/api/compliance/frameworks')) {
          return {
            ok: true,
            status: 200,
            json: async () => ({ disclaimer: 'Indicative mapping only.', frameworks: [] }),
          }
        }
        if (url.includes('/api/compliance/assessments')) {
          return {
            ok: true,
            status: 200,
            json: async () => ({ items: [], total: 0, limit: 50, offset: 0 }),
          }
        }
        throw new Error(`Unexpected fetch: ${url}`)
      }),
    )

    render(<App />)
    expect(await screen.findByText(/Backend connected/)).toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: 'Compliance' }))

    expect(await screen.findByRole('heading', { name: 'Compliance' })).toBeInTheDocument()
    expect(
      await screen.findByText(/No assessments yet\. Use "Run assessment"/),
    ).toBeInTheDocument()
  })

  it('navigates from Overview to the Reports page', async () => {
    const user = userEvent.setup()
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input)
        if (url.endsWith('/api/health')) {
          return { ok: true, status: 200, json: async () => health }
        }
        if (url.endsWith('/api/reports')) {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              reports: [
                { key: 'alerts', name: 'Alert register', description: 'All alerts.' },
              ],
              formats: ['json', 'csv'],
              notice: 'Read-only export from CloudSentinel.',
            }),
          }
        }
        if (url.includes('/api/compliance/assessments')) {
          return {
            ok: true,
            status: 200,
            json: async () => ({ items: [], total: 0, limit: 50, offset: 0 }),
          }
        }
        throw new Error(`Unexpected fetch: ${url}`)
      }),
    )

    render(<App />)
    expect(await screen.findByText(/Backend connected/)).toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: 'Reports' }))

    expect(await screen.findByRole('heading', { name: 'Reports' })).toBeInTheDocument()
    expect(await screen.findByRole('radio', { name: /Alert register/ })).toBeInTheDocument()
    expect(screen.getByTestId('reports-demo-banner')).toHaveTextContent('DEMO DATA')
  })
})

it.each(['offline', 'server error', 'success'])('clears the session after logout (%s)', async outcome => {
  vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => {
    if (String(input).endsWith('/auth/logout')) {
      if (outcome === 'offline') throw new TypeError('offline')
      return { status: outcome === 'success' ? 204 : 503 }
    }
    return { ok: true, status: 200, json: async () => health }
  }))
  render(<App />)
  await userEvent.click(await screen.findByRole('button', { name: 'Sign out' }))
  await screen.findByRole('button', { name: 'Sign in' })
  expect(sessionStorage.getItem('cloudsentinel.access_token')).toBeNull()
  expect(Boolean(screen.queryByText(/Server revocation was not confirmed/))).toBe(outcome !== 'success')
})
