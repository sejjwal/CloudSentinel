import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { Reports } from './Reports'
import type { ComplianceAssessment, ReportCatalog } from '../types'

const catalog: ReportCatalog = {
  notice: 'Read-only export from CloudSentinel.',
  formats: ['json', 'csv'],
  reports: [
    {
      key: 'alerts',
      name: 'Alert register',
      description: 'All alerts in the current mode.',
    },
    {
      key: 'incidents',
      name: 'Incident register',
      description: 'All incidents with linked alerts.',
    },
    {
      key: 'posture',
      name: 'Posture findings',
      description: 'Failed configuration checks.',
    },
    {
      key: 'assessments',
      name: 'Compliance assessment',
      description: 'A stored assessment with scores.',
    },
  ],
}

const assessments: ComplianceAssessment[] = [
  {
    id: 8,
    mode: 'demo',
    scope: 'full',
    status: 'completed',
    summary: {
      frameworks: ['CIS'],
      total: 11,
      passed: 2,
      failed: 9,
      manual: 0,
      pass_rate: 18.2,
      by_framework: [],
      failed_by_risk_level: {},
    },
    checks_total: 11,
    checks_passed: 2,
    checks_failed: 9,
    checks_manual: 0,
    created_by: null,
    created_at: '2026-12-24T11:00:00Z',
  },
  {
    id: 7,
    mode: 'demo',
    scope: 'operations',
    status: 'completed',
    summary: {
      frameworks: ['NIST'],
      total: 4,
      passed: 2,
      failed: 2,
      manual: 0,
      pass_rate: 50,
      by_framework: [],
      failed_by_risk_level: {},
    },
    checks_total: 4,
    checks_passed: 2,
    checks_failed: 2,
    checks_manual: 0,
    created_by: null,
    created_at: '2026-12-23T09:00:00Z',
  },
]

function jsonResponse(body: unknown, ok = true, status = 200) {
  return { ok, status, json: async () => body }
}

function fileResponse(filename: string, body = 'id,title\n1,Example\n') {
  return {
    ok: true,
    status: 200,
    headers: {
      get: (name: string) =>
        name.toLowerCase() === 'content-disposition'
          ? `attachment; filename="${filename}"`
          : null,
    },
    blob: async () => new Blob([body], { type: 'text/csv' }),
    json: async () => ({}),
  }
}

beforeEach(() => {
  Object.defineProperty(URL, 'createObjectURL', {
    value: vi.fn(() => 'blob:report'),
    configurable: true,
    writable: true,
  })
  Object.defineProperty(URL, 'revokeObjectURL', {
    value: vi.fn(),
    configurable: true,
    writable: true,
  })
})

afterEach(() => {
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
})

describe('Reports page', () => {
  it('downloads an alerts CSV report with the server file name', async () => {
    const user = userEvent.setup()
    const calls: string[] = []
    const clicked: string[] = []
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (
      this: HTMLAnchorElement,
    ) {
      clicked.push(this.download)
    })
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input)
        calls.push(url)
        if (url.endsWith('/reports')) return jsonResponse(catalog)
        if (url.includes('/compliance/assessments')) {
          return jsonResponse({ items: assessments, total: 2, limit: 50, offset: 0 })
        }
        if (url.includes('/reports/alerts')) {
          return fileResponse('cloudsentinel-alerts-demo-20261225-120000.csv')
        }
        throw new Error(`Unexpected fetch: ${url}`)
      }),
    )

    render(<Reports mode="demo" />)

    expect(
      await screen.findByText('Read-only export from CloudSentinel.'),
    ).toBeInTheDocument()
    expect(screen.getByTestId('reports-demo-banner')).toHaveTextContent('DEMO DATA')
    expect(screen.getByRole('radio', { name: /Alert register/ })).toBeChecked()

    await user.selectOptions(screen.getByLabelText('Report format'), 'csv')
    await user.click(screen.getByRole('button', { name: 'Download CSV' }))

    await waitFor(() =>
      expect(calls.some((url) => url.endsWith('/reports/alerts?format=csv'))).toBe(true),
    )
    expect(
      await screen.findByText('Downloaded cloudsentinel-alerts-demo-20261225-120000.csv'),
    ).toBeInTheDocument()
    expect(clicked).toEqual(['cloudsentinel-alerts-demo-20261225-120000.csv'])
  })

  it('exports the selected compliance assessment', async () => {
    const user = userEvent.setup()
    const calls: string[] = []
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => undefined)
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input)
        calls.push(url)
        if (url.endsWith('/reports')) return jsonResponse(catalog)
        if (url.includes('/compliance/assessments')) {
          return jsonResponse({ items: assessments, total: 2, limit: 50, offset: 0 })
        }
        if (url.includes('/reports/assessments')) {
          return fileResponse('cloudsentinel-assessments-demo-20261225-120000.json')
        }
        throw new Error(`Unexpected fetch: ${url}`)
      }),
    )

    render(<Reports mode="live" />)

    expect(
      await screen.findByText('Read-only export from CloudSentinel.'),
    ).toBeInTheDocument()
    expect(screen.queryByTestId('reports-demo-banner')).not.toBeInTheDocument()

    await user.click(screen.getByRole('radio', { name: /Compliance assessment/ }))
    const select = await screen.findByLabelText('Assessment')
    await waitFor(() => expect(select).toHaveValue('8'))
    expect(within(select).getByRole('option', { name: /Assessment #8/ })).toBeInTheDocument()
    expect(within(select).getByRole('option', { name: /Assessment #7/ })).toBeInTheDocument()

    await user.selectOptions(select, '7')
    await user.click(screen.getByRole('button', { name: 'Download JSON' }))

    await waitFor(() =>
      expect(
        calls.some((url) =>
          url.endsWith('/reports/assessments?format=json&assessment_id=7'),
        ),
      ).toBe(true),
    )
    expect(
      await screen.findByText('Downloaded cloudsentinel-assessments-demo-20261225-120000.json'),
    ).toBeInTheDocument()
  })

  it('disables the assessment download when no assessments exist', async () => {
    const user = userEvent.setup()
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input)
        if (url.endsWith('/reports')) return jsonResponse(catalog)
        if (url.includes('/compliance/assessments')) {
          return jsonResponse({ items: [], total: 0, limit: 50, offset: 0 })
        }
        throw new Error(`Unexpected fetch: ${url}`)
      }),
    )

    render(<Reports mode="demo" />)
    await screen.findByText('Read-only export from CloudSentinel.')
    await user.click(screen.getByRole('radio', { name: /Compliance assessment/ }))

    expect(
      await screen.findByText(/No assessments exist yet\. Run an assessment on the Compliance page first\./),
    ).toBeInTheDocument()
    expect(screen.getByLabelText('Assessment')).toBeDisabled()
    expect(screen.getByRole('button', { name: 'Download JSON' })).toBeDisabled()
  })

  it('shows an error when the download fails', async () => {
    const user = userEvent.setup()
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input)
        if (url.endsWith('/reports')) return jsonResponse(catalog)
        if (url.includes('/compliance/assessments')) {
          return jsonResponse({ items: assessments, total: 2, limit: 50, offset: 0 })
        }
        if (url.includes('/reports/alerts')) {
          return jsonResponse({ detail: 'Report export failed.' }, false, 502)
        }
        throw new Error(`Unexpected fetch: ${url}`)
      }),
    )

    render(<Reports mode="demo" />)
    await screen.findByText('Read-only export from CloudSentinel.')
    await user.click(screen.getByRole('button', { name: 'Download JSON' }))

    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent('Download failed: Report export failed.')
  })
})
