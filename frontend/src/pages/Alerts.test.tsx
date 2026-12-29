import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { Alerts } from './Alerts'
import type { AlertDetail, AlertItem } from '../types'

function makeAlert(overrides: Partial<AlertItem> = {}): AlertItem {
  return {
    id: 1,
    rule_id: 'RULE-001',
    title: 'Root account activity detected',
    description: 'Suspicious root activity requires investigation.',
    severity: 'Critical',
    risk_score: 96,
    confidence: 0.9,
    scoring_factors: null,
    status: 'New',
    affected_resource: 'arn:aws:iam::111122223333:root',
    detection_reason: 'Root console login observed.',
    investigation_steps: ['Confirm whether the root login was planned.'],
    cloud_event_id: 1,
    guardduty_finding_id: null,
    assigned_to: null,
    is_demo: true,
    resolution: null,
    acknowledged_at: null,
    resolved_at: null,
    created_at: '2026-12-20T14:00:00Z',
    updated_at: '2026-12-20T14:00:00Z',
    ...overrides,
  }
}

function makeDetail(
  alert: AlertItem,
  history: AlertDetail['status_history'],
): AlertDetail {
  return { ...alert, status_history: history }
}

function jsonResponse(body: unknown, ok = true, status = 200) {
  return { ok, status, json: async () => body }
}

afterEach(() => {
  vi.unstubAllGlobals()
})

describe('Alerts page', () => {
  it('lists demo alerts, labels demo data, and applies pagination and filters', async () => {
    const user = userEvent.setup()
    const calls: string[] = []
    const listBody = {
      items: [
        makeAlert({ id: 1, title: 'Root account activity detected' }),
        makeAlert({
          id: 2,
          title: 'Failed console sign-in burst',
          severity: 'High',
          status: 'Acknowledged',
          rule_id: 'RULE-003',
        }),
      ],
      total: 26,
      limit: 10,
      offset: 0,
    }
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        calls.push(String(input))
        return jsonResponse(listBody)
      }),
    )

    render(<Alerts />)

    expect(await screen.findByText('Root account activity detected')).toBeInTheDocument()
    expect(screen.getByText('Failed console sign-in burst')).toBeInTheDocument()
    expect(screen.getByTestId('demo-data-banner')).toHaveTextContent('DEMO DATA')
    expect(screen.getByText('Showing 1–2 of 26 alerts')).toBeInTheDocument()
    expect(calls[0]).toContain('/alerts?limit=10&offset=0')

    await user.click(screen.getByRole('button', { name: /next/i }))
    await waitFor(() =>
      expect(calls.some((url) => url.includes('offset=10'))).toBe(true),
    )

    await user.selectOptions(screen.getByLabelText('Filter by status'), 'Resolved')
    await waitFor(() =>
      expect(
        calls.some((url) => url.includes('status=Resolved') && url.includes('offset=0')),
      ).toBe(true),
    )

    await user.selectOptions(screen.getByLabelText('Filter by severity'), 'Critical')
    await waitFor(() =>
      expect(calls.some((url) => url.includes('severity=Critical'))).toBe(true),
    )

    await user.type(screen.getByLabelText('Search alerts'), 'root')
    await user.click(screen.getByRole('button', { name: /^search$/i }))
    await waitFor(() => expect(calls.some((url) => url.includes('q=root'))).toBe(true))

    await user.click(screen.getByRole('button', { name: /^clear$/i }))
    await waitFor(() =>
      expect(calls[calls.length - 1]).toContain('/alerts?limit=10&offset=0'),
    )
  })

  it('opens alert details and submits a status change with a note', async () => {
    const user = userEvent.setup()
    const item = makeAlert({
      id: 5,
      title: 'IAM policy change',
      severity: 'High',
      rule_id: 'RULE-010',
      status: 'New',
    })
    const initialHistory: AlertDetail['status_history'] = [
      {
        id: 1,
        from_status: null,
        to_status: 'New',
        changed_by: null,
        note: 'Alert created by the detection engine.',
        changed_at: '2026-12-20T14:00:00Z',
      },
    ]
    const updatedAlert: AlertItem = {
      ...item,
      status: 'Investigating',
      acknowledged_at: '2026-12-24T10:00:00Z',
    }
    const updatedHistory: AlertDetail['status_history'] = [
      ...initialHistory,
      {
        id: 2,
        from_status: 'New',
        to_status: 'Investigating',
        changed_by: null,
        note: 'Taking ownership.',
        changed_at: '2026-12-24T10:00:00Z',
      },
    ]
    const patches: Array<{ url: string; body: unknown }> = []
    let currentItem = item

    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input)
        if (url.endsWith('/alerts/5/status') && init?.method === 'PATCH') {
          patches.push({ url, body: JSON.parse(String(init.body)) })
          currentItem = updatedAlert
          return jsonResponse(makeDetail(updatedAlert, updatedHistory))
        }
        if (url.endsWith('/alerts/5')) {
          return jsonResponse(
            currentItem === updatedAlert
              ? makeDetail(updatedAlert, updatedHistory)
              : makeDetail(item, initialHistory),
          )
        }
        if (url.includes('/alerts')) {
          return jsonResponse({ items: [currentItem], total: 1, limit: 10, offset: 0 })
        }
        throw new Error(`Unexpected fetch: ${url}`)
      }),
    )

    render(<Alerts />)

    await user.click(await screen.findByRole('button', { name: /IAM policy change/i }))

    const panel = await screen.findByLabelText('Alert details')
    expect(
      await within(panel).findByText('Alert created by the detection engine.'),
    ).toBeInTheDocument()

    await user.selectOptions(within(panel).getByLabelText('New status'), 'Investigating')
    await user.type(within(panel).getByLabelText('Status change note'), 'Taking ownership.')
    await user.click(within(panel).getByRole('button', { name: /update status/i }))

    await waitFor(() => expect(patches).toHaveLength(1))
    expect(patches[0].body).toEqual({
      status: 'Investigating',
      note: 'Taking ownership.',
    })
    expect(
      await within(panel).findByText('Status changed to Investigating.'),
    ).toBeInTheDocument()
    expect(within(panel).getByText('New → Investigating')).toBeInTheDocument()
    expect(within(panel).getByText('Taking ownership.')).toBeInTheDocument()
  })

  it('shows an error state when the alert list cannot be loaded', async () => {
    vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new TypeError('fetch failed')))
    render(<Alerts />)

    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent('Could not load alerts')
    expect(alert).toHaveTextContent('Cannot reach the CloudSentinel API.')
    expect(screen.getByRole('button', { name: /retry/i })).toBeInTheDocument()
  })
})
