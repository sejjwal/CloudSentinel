import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { Compliance } from './Compliance'
import type {
  ComplianceAssessment,
  ComplianceAssessmentDetail,
  ComplianceCheck,
  ComplianceSummary,
} from '../types'

const summary: ComplianceSummary = {
  frameworks: ['CIS', 'NIST', 'SOC2'],
  total: 30,
  passed: 2,
  failed: 28,
  manual: 0,
  pass_rate: 6.7,
  by_framework: [
    {
      key: 'CIS',
      name: 'CIS AWS Foundations Benchmark v2.0',
      total: 11,
      passed: 0,
      failed: 11,
      manual: 0,
      pass_rate: 0,
    },
    {
      key: 'NIST',
      name: 'NIST SP 800-53 Rev. 5',
      total: 11,
      passed: 1,
      failed: 10,
      manual: 0,
      pass_rate: 9.1,
    },
    {
      key: 'SOC2',
      name: 'SOC 2 Trust Services Criteria (2017)',
      total: 8,
      passed: 1,
      failed: 7,
      manual: 0,
      pass_rate: 12.5,
    },
  ],
  failed_by_risk_level: { Critical: 5, High: 12, Medium: 9, Low: 2, Informational: 0 },
}

function makeAssessment(
  overrides: Partial<ComplianceAssessment> = {},
): ComplianceAssessment {
  return {
    id: 1,
    mode: 'demo',
    scope: 'full',
    status: 'completed',
    summary,
    checks_total: 30,
    checks_passed: 2,
    checks_failed: 28,
    checks_manual: 0,
    created_by: null,
    created_at: '2026-12-24T11:00:00Z',
    ...overrides,
  }
}

function makeChecks(): ComplianceCheck[] {
  return [
    {
      id: 1,
      framework: 'CIS',
      control_id: '1.05',
      control_description: "Ensure MFA is enabled for the 'root' user account",
      check_key: 'IAM-001',
      automated: true,
      result: 'Fail',
      risk_level: 'Critical',
      evidence: {
        source: 'posture',
        checks: [
          {
            check_id: 'IAM-001',
            result: 'Fail',
            failed_findings: 1,
            sample: [
              {
                resource: 'arn:aws:iam::111122223333:root',
                severity: 'Critical',
                title: 'Root account does not have MFA enabled',
              },
            ],
          },
        ],
        failed_check_ids: ['IAM-001'],
        reports: {
          iam: { mode: 'demo', checks_evaluated: 8, checks_failed: 8 },
        },
      },
      remediation: 'Enable MFA for the root user account.',
      evaluated_at: '2026-12-24T11:00:00Z',
    },
    {
      id: 2,
      framework: 'NIST',
      control_id: 'IR-4',
      control_description: 'Incident handling',
      check_key: 'INCIDENT-001,INCIDENT-002',
      automated: true,
      result: 'Pass',
      risk_level: 'High',
      evidence: { source: 'operations', checks: [] },
      remediation: 'Document incidents.',
      evaluated_at: '2026-12-24T11:00:00Z',
    },
    {
      id: 3,
      framework: 'NIST',
      control_id: 'AU-6',
      control_description: 'Audit record review, analysis, and reporting',
      check_key: 'ALERT-001,ALERT-002',
      automated: true,
      result: 'Fail',
      risk_level: 'High',
      evidence: {
        source: 'operations',
        checks: [
          {
            check_id: 'ALERT-001',
            title: 'Critical and High alerts are triaged',
            result: 'Fail',
            checked: 22,
            failed: 21,
            failures: [
              {
                alert_id: 4,
                rule_id: 'RULE-001',
                title: 'Root console login observed',
                severity: 'Critical',
                status: 'New',
              },
            ],
          },
        ],
        failed_check_ids: ['ALERT-001'],
      },
      remediation: 'Triage Critical and High alerts.',
      evaluated_at: '2026-12-24T11:00:00Z',
    },
  ]
}

function makeDetail(
  assessment: ComplianceAssessment,
  overrides: Partial<ComplianceAssessmentDetail> = {},
): ComplianceAssessmentDetail {
  return { ...assessment, checks: makeChecks(), ...overrides }
}

function jsonResponse(body: unknown, ok = true, status = 200) {
  return { ok, status, json: async () => body }
}

const catalog = {
  disclaimer: 'Indicative mapping only. Not a certification.',
  frameworks: [
    { key: 'CIS', name: 'CIS AWS Foundations Benchmark v2.0', description: '', controls: [] },
    { key: 'NIST', name: 'NIST SP 800-53 Rev. 5', description: '', controls: [] },
    { key: 'SOC2', name: 'SOC 2 Trust Services Criteria (2017)', description: '', controls: [] },
  ],
}

afterEach(() => {
  vi.unstubAllGlobals()
})

describe('Compliance page', () => {
  it('lists past assessments and shows framework scores and failed controls with evidence', async () => {
    const user = userEvent.setup()
    const first = makeAssessment({ id: 2, created_at: '2026-12-24T11:00:00Z' })
    const second = makeAssessment({
      id: 1,
      created_at: '2026-12-23T09:00:00Z',
      checks_passed: 3,
      checks_failed: 27,
    })
    const detailById: Record<number, ComplianceAssessmentDetail> = {
      2: makeDetail(first),
      1: makeDetail(second, {
        checks: makeChecks().filter((check) => check.control_id === 'IR-4'),
      }),
    }
    const calls: string[] = []

    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input)
        calls.push(url)
        if (url.endsWith('/compliance/frameworks')) return jsonResponse(catalog)
        if (url.endsWith('/compliance/assessments/2')) return jsonResponse(detailById[2])
        if (url.endsWith('/compliance/assessments/1')) return jsonResponse(detailById[1])
        if (url.includes('/compliance/assessments')) {
          return jsonResponse({ items: [first, second], total: 2, limit: 50, offset: 0 })
        }
        throw new Error(`Unexpected fetch: ${url}`)
      }),
    )

    render(<Compliance />)

    const history = await screen.findByLabelText('Past assessments')
    expect(await within(history).findByText('Assessment #2')).toBeInTheDocument()
    expect(within(history).getByText('Assessment #1')).toBeInTheDocument()
    expect(screen.getByTestId('compliance-demo-banner')).toHaveTextContent('DEMO DATA')
    expect(
      await screen.findByText('Indicative mapping only. Not a certification.'),
    ).toBeInTheDocument()
    expect(
      await within(screen.getByLabelText('Assessment details')).findByText(
        'CIS AWS Foundations Benchmark v2.0',
      ),
    ).toBeInTheDocument()

    const scores = screen.getAllByTestId('framework-score')
    expect(scores).toHaveLength(3)
    expect(scores[0]).toHaveTextContent('0%')
    expect(scores[1]).toHaveTextContent('9.1%')
    expect(scores[2]).toHaveTextContent('12.5%')
    expect(screen.getByText('Failed controls (2)')).toBeInTheDocument()

    const details = screen.getByLabelText('Assessment details')
    expect(within(details).getByText('1.05')).toBeInTheDocument()
    expect(
      within(details).getByText("Ensure MFA is enabled for the 'root' user account"),
    ).toBeInTheDocument()
    expect(
      within(details).getByText(
        'arn:aws:iam::111122223333:root — Root account does not have MFA enabled (Critical)',
      ),
    ).toBeInTheDocument()
    expect(within(details).queryByText('IR-4')).not.toBeInTheDocument()
    expect(within(details).getByText(/21 failed of 22 checked/)).toBeInTheDocument()
    expect(within(details).getByText(/Alert #4/)).toBeInTheDocument()
    expect(calls.some((url) => url.includes('/compliance/assessments?limit=50'))).toBe(true)

    await user.click(within(history).getByText('Assessment #1'))
    await waitFor(() =>
      expect(calls.some((url) => url.endsWith('/compliance/assessments/1'))).toBe(true),
    )
    expect(await within(details).findByText('No failed controls in this assessment.')).toBeInTheDocument()
  })

  it('runs a new assessment and shows the new result', async () => {
    const user = userEvent.setup()
    const created = makeAssessment({ id: 5, created_at: '2026-12-24T12:00:00Z' })
    const createdDetail = makeDetail(created, {
      scope: 'posture',
      checks: makeChecks().filter((check) => check.framework === 'CIS'),
      summary: {
        ...summary,
        frameworks: ['CIS'],
        total: 11,
        passed: 0,
        failed: 11,
        pass_rate: 0,
        by_framework: [summary.by_framework[0]],
      },
    })
    let assessments: ComplianceAssessment[] = []
    const postBodies: unknown[] = []

    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input)
        if (url.endsWith('/compliance/frameworks')) return jsonResponse(catalog)
        if (url.endsWith('/compliance/assessments') && init?.method === 'POST') {
          postBodies.push(JSON.parse(String(init.body)))
          assessments = [created]
          return jsonResponse(createdDetail, true, 201)
        }
        if (url.endsWith('/compliance/assessments/5')) return jsonResponse(createdDetail)
        if (url.includes('/compliance/assessments')) {
          return jsonResponse({
            items: assessments,
            total: assessments.length,
            limit: 50,
            offset: 0,
          })
        }
        throw new Error(`Unexpected fetch: ${url}`)
      }),
    )

    render(<Compliance />)

    expect(
      await screen.findByText(/No assessments yet\. Use "Run assessment"/),
    ).toBeInTheDocument()

    await user.selectOptions(screen.getByLabelText('Assessment scope'), 'posture')
    await user.click(screen.getByLabelText('NIST'))
    await user.click(screen.getByLabelText('SOC 2'))
    await user.click(screen.getByRole('button', { name: 'Run assessment' }))

    await waitFor(() => expect(postBodies).toHaveLength(1))
    expect(postBodies[0]).toEqual({ scope: 'posture', frameworks: ['CIS'] })

    const history = await screen.findByLabelText('Past assessments')
    expect(await within(history).findByText('Assessment #5')).toBeInTheDocument()
    const details = screen.getByLabelText('Assessment details')
    expect(within(details).getByRole('heading', { name: 'Assessment #5' })).toBeInTheDocument()
    expect(await within(details).findByText('Failed controls (1)')).toBeInTheDocument()
    expect(within(details).getByText('CIS AWS Foundations Benchmark v2.0')).toBeInTheDocument()
    expect(within(details).queryByText('NIST SP 800-53 Rev. 5')).not.toBeInTheDocument()
  })

  it('shows an error state when past assessments cannot be loaded', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input)
        if (url.endsWith('/compliance/frameworks')) return jsonResponse(catalog)
        throw new TypeError('fetch failed')
      }),
    )
    render(<Compliance />)

    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent('Could not load assessments')
    expect(alert).toHaveTextContent('Cannot reach the CloudSentinel API.')
    expect(screen.getByRole('button', { name: /retry/i })).toBeInTheDocument()
  })
})
