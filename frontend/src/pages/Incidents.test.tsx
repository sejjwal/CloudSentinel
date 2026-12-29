import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { Incidents } from './Incidents'
import type {
  AlertItem,
  IncidentDetail,
  IncidentItem,
  IncidentNote,
  IncidentTimelineEntry,
} from '../types'

function makeIncident(overrides: Partial<IncidentItem> = {}): IncidentItem {
  return {
    id: 1,
    reference: 'INC-000001',
    title: 'Root account activity',
    description: 'Opened from alert #4: Root console login observed.',
    severity: 'Critical',
    status: 'Detection',
    owner_id: null,
    resolution_details: null,
    is_demo: true,
    alert_ids: [4],
    closed_at: null,
    created_at: '2026-12-24T09:00:00Z',
    updated_at: '2026-12-24T09:00:00Z',
    ...overrides,
  }
}

function makeAlert(overrides: Partial<AlertItem> = {}): AlertItem {
  return {
    id: 12,
    rule_id: 'RULE-010',
    title: 'IAM policy change',
    description: 'Suspicious IAM change requires investigation.',
    severity: 'High',
    risk_score: 88,
    confidence: 0.8,
    scoring_factors: null,
    status: 'New',
    affected_resource: 'role/demo-cross-account-role',
    detection_reason: 'AttachUserPolicy observed.',
    investigation_steps: [],
    cloud_event_id: 20,
    guardduty_finding_id: null,
    assigned_to: null,
    is_demo: true,
    resolution: null,
    acknowledged_at: null,
    resolved_at: null,
    created_at: '2026-12-24T08:50:00Z',
    updated_at: '2026-12-24T08:50:00Z',
    ...overrides,
  }
}

function makeDetail(
  incident: IncidentItem,
  overrides: Partial<IncidentDetail> = {},
): IncidentDetail {
  return {
    ...incident,
    alerts: [
      {
        id: 12,
        rule_id: 'RULE-010',
        title: 'IAM policy change',
        severity: 'High',
        risk_score: 88,
        status: 'New',
        affected_resource: 'role/demo-cross-account-role',
        is_demo: true,
        created_at: '2026-12-24T08:50:00Z',
      },
    ],
    timeline: [],
    notes: [],
    ...overrides,
  }
}

function jsonResponse(body: unknown, ok = true, status = 200) {
  return { ok, status, json: async () => body }
}

afterEach(() => {
  vi.unstubAllGlobals()
})

describe('Incidents page', () => {
  it('lists demo incidents, labels demo data, and applies filters and pagination', async () => {
    const user = userEvent.setup()
    const calls: string[] = []
    const listBody = {
      items: [
        makeIncident({
          id: 1,
          reference: 'INC-000001',
          title: 'Root key misuse',
          status: 'Triage',
          severity: 'Critical',
          alert_ids: [4],
        }),
        makeIncident({
          id: 2,
          reference: 'INC-000002',
          title: 'S3 bucket exposure',
          status: 'Investigation',
          severity: 'High',
          alert_ids: [5, 6],
        }),
      ],
      total: 12,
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

    render(<Incidents />)

    expect(await screen.findByText('Root key misuse')).toBeInTheDocument()
    expect(screen.getByText('S3 bucket exposure')).toBeInTheDocument()
    expect(screen.getByTestId('incident-demo-banner')).toHaveTextContent('DEMO DATA')
    expect(screen.getByText('Showing 1–2 of 12 incidents')).toBeInTheDocument()
    expect(screen.getByText('2 alerts')).toBeInTheDocument()
    expect(calls[0]).toContain('/incidents?limit=10&offset=0')

    await user.click(screen.getByRole('button', { name: /next/i }))
    await waitFor(() => expect(calls.some((url) => url.includes('offset=10'))).toBe(true))

    await user.selectOptions(
      screen.getByLabelText('Filter incidents by status'),
      'Investigation',
    )
    await waitFor(() =>
      expect(
        calls.some(
          (url) => url.includes('status=Investigation') && url.includes('offset=0'),
        ),
      ).toBe(true),
    )

    await user.selectOptions(screen.getByLabelText('Filter incidents by severity'), 'High')
    await waitFor(() =>
      expect(calls.some((url) => url.includes('severity=High'))).toBe(true),
    )

    await user.type(screen.getByLabelText('Search incidents'), 'INC-000012')
    await user.click(screen.getByRole('button', { name: /^search$/i }))
    await waitFor(() =>
      expect(calls.some((url) => url.includes('q=INC-000012'))).toBe(true),
    )

    await user.click(screen.getByRole('button', { name: /^clear$/i }))
    await waitFor(() =>
      expect(calls[calls.length - 1]).toContain('/incidents?limit=10&offset=0'),
    )
  })

  it('opens an incident, moves it to the next stage and adds a note', async () => {
    const user = userEvent.setup()
    const baseIncident = makeIncident({
      id: 7,
      reference: 'INC-000007',
      title: 'Suspicious IAM change',
      status: 'Triage',
      severity: 'High',
      alert_ids: [12],
    })
    const initialTimeline: IncidentTimelineEntry[] = [
      {
        id: 1,
        event_type: 'incident_created',
        description: 'Incident created from alert(s) #12.',
        actor_id: null,
        created_at: '2026-12-24T09:00:00Z',
      },
      {
        id: 2,
        event_type: 'status_changed',
        description: 'Status changed from Detection to Triage.',
        actor_id: null,
        created_at: '2026-12-24T09:05:00Z',
      },
    ]
    const initialNotes: IncidentNote[] = [
      {
        id: 1,
        incident_id: 7,
        author_id: null,
        content: 'Initial triage note.',
        created_at: '2026-12-24T09:06:00Z',
      },
    ]
    const investigatedIncident: IncidentItem = { ...baseIncident, status: 'Investigation' }
    const afterStage: IncidentDetail = makeDetail(investigatedIncident, {
      timeline: [
        ...initialTimeline,
        {
          id: 3,
          event_type: 'status_changed',
          description:
            'Status changed from Triage to Investigation. Note: Reviewing CloudTrail events.',
          actor_id: null,
          created_at: '2026-12-24T09:10:00Z',
        },
      ],
      notes: initialNotes,
    })
    const newNote: IncidentNote = {
      id: 2,
      incident_id: 7,
      author_id: null,
      content: 'Verified the access key owner.',
      created_at: '2026-12-24T09:15:00Z',
    }
    const afterNote: IncidentDetail = makeDetail(investigatedIncident, {
      timeline: [
        ...afterStage.timeline,
        {
          id: 4,
          event_type: 'note_added',
          description: 'Note added: Verified the access key owner.',
          actor_id: null,
          created_at: '2026-12-24T09:15:00Z',
        },
      ],
      notes: [...initialNotes, newNote],
    })
    let currentDetail: IncidentDetail = makeDetail(baseIncident, {
      timeline: initialTimeline,
      notes: initialNotes,
    })
    const stagePatches: Array<{ url: string; body: unknown }> = []
    const noteRequests: Array<{ url: string; body: unknown }> = []

    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input)
        if (url.endsWith('/incidents/7/status') && init?.method === 'PATCH') {
          stagePatches.push({ url, body: JSON.parse(String(init.body)) })
          currentDetail = afterStage
          return jsonResponse(afterStage)
        }
        if (url.endsWith('/incidents/7/notes') && init?.method === 'POST') {
          noteRequests.push({ url, body: JSON.parse(String(init.body)) })
          currentDetail = afterNote
          return jsonResponse(newNote, true, 201)
        }
        if (url.endsWith('/incidents/7')) {
          return jsonResponse(currentDetail)
        }
        if (url.includes('/incidents')) {
          return jsonResponse({
            items: [currentDetail],
            total: 1,
            limit: 10,
            offset: 0,
          })
        }
        throw new Error(`Unexpected fetch: ${url}`)
      }),
    )

    render(<Incidents />)

    await user.click(await screen.findByRole('button', { name: /Suspicious IAM change/i }))
    const panel = await screen.findByLabelText('Incident details')

    expect(
      await within(panel).findByText('Incident created from alert(s) #12.'),
    ).toBeInTheDocument()
    expect(within(panel).getByText('Initial triage note.')).toBeInTheDocument()
    expect(within(panel).getByText('Alert #12')).toBeInTheDocument()

    await user.type(
      within(panel).getByLabelText('Stage note'),
      'Reviewing CloudTrail events.',
    )
    await user.click(within(panel).getByRole('button', { name: 'Update stage' }))

    await waitFor(() => expect(stagePatches).toHaveLength(1))
    expect(stagePatches[0].body).toEqual({
      status: 'Investigation',
      note: 'Reviewing CloudTrail events.',
    })
    expect(
      await within(panel).findByText('Stage changed to Investigation.'),
    ).toBeInTheDocument()
    expect(
      within(panel).getByText(
        'Status changed from Triage to Investigation. Note: Reviewing CloudTrail events.',
      ),
    ).toBeInTheDocument()

    await user.type(
      within(panel).getByLabelText('Investigation note'),
      'Verified the access key owner.',
    )
    await user.click(within(panel).getByRole('button', { name: 'Add note' }))

    await waitFor(() => expect(noteRequests).toHaveLength(1))
    expect(noteRequests[0].body).toEqual({ content: 'Verified the access key owner.' })
    expect(await within(panel).findByText('Note added.')).toBeInTheDocument()
    expect(
      within(panel).getByText('Note added: Verified the access key owner.'),
    ).toBeInTheDocument()
    expect(within(panel).getByText('Verified the access key owner.')).toBeInTheDocument()
  })

  it('creates an incident from an alert and opens it', async () => {
    const user = userEvent.setup()
    const alerts = [
      makeAlert({ id: 11, title: 'Root console login' }),
      makeAlert({ id: 12, title: 'IAM policy change' }),
    ]
    const createdItem = makeIncident({
      id: 9,
      reference: 'INC-000009',
      title: 'Investigate exposed key',
      severity: 'High',
      status: 'Detection',
      alert_ids: [12],
    })
    const createdDetail = makeDetail(createdItem, {
      timeline: [
        {
          id: 1,
          event_type: 'incident_created',
          description: 'Incident created from alert(s) #12.',
          actor_id: null,
          created_at: '2026-12-24T10:00:00Z',
        },
      ],
    })
    let incidents: IncidentItem[] = []
    const createdBodies: unknown[] = []

    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input)
        if (url.endsWith('/alerts?limit=100')) {
          return jsonResponse({ items: alerts, total: 2, limit: 100, offset: 0 })
        }
        if (url.endsWith('/incidents') && init?.method === 'POST') {
          const body = JSON.parse(String(init.body))
          createdBodies.push(body)
          incidents = [createdItem]
          return jsonResponse(createdDetail, true, 201)
        }
        if (url.endsWith('/incidents/9')) {
          return jsonResponse(createdDetail)
        }
        if (url.includes('/incidents')) {
          return jsonResponse({
            items: incidents,
            total: incidents.length,
            limit: 10,
            offset: 0,
          })
        }
        throw new Error(`Unexpected fetch: ${url}`)
      }),
    )

    render(<Incidents />)

    expect(
      await screen.findByText(/No incidents yet\. Use "New incident"/),
    ).toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: /new incident/i }))
    await screen.findByRole('option', { name: /#12 — IAM policy change/ })
    await user.selectOptions(screen.getByLabelText('Choose alert'), '12')
    await user.type(screen.getByLabelText('Incident title'), 'Investigate exposed key')
    await user.click(screen.getByRole('button', { name: 'Create incident' }))

    await waitFor(() => expect(createdBodies).toHaveLength(1))
    expect(createdBodies[0]).toEqual({
      alert_ids: [12],
      title: 'Investigate exposed key',
    })

    const panel = await screen.findByLabelText('Incident details')
    expect(await within(panel).findByText('INC-000009')).toBeInTheDocument()
    expect(within(panel).getByText('Investigate exposed key')).toBeInTheDocument()
    expect(
      within(panel).getByText('Incident created from alert(s) #12.'),
    ).toBeInTheDocument()
    expect(within(panel).getByText('Alert #12')).toBeInTheDocument()
  })

  it('shows an error state when the incident list cannot be loaded', async () => {
    vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new TypeError('fetch failed')))
    render(<Incidents />)

    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent('Could not load incidents')
    expect(alert).toHaveTextContent('Cannot reach the CloudSentinel API.')
    expect(screen.getByRole('button', { name: /retry/i })).toBeInTheDocument()
  })
})
