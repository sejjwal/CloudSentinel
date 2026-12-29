import type {
  AlertDetail,
  ComplianceAssessmentCreate,
  ComplianceAssessmentDetail,
  ComplianceAssessment,
  ComplianceCatalog,
  ComplianceListParams,
  AlertItem,
  AlertListParams,
  AlertStatus,
  HealthStatus,
  IncidentCreateInput,
  IncidentDetail,
  IncidentItem,
  IncidentListParams,
  IncidentNote,
  IncidentStatus,
  Page,
  ReportCatalog,
  ReportDownload,
  ReportFormat,
  ReportType,
} from '../types'

const API_BASE = import.meta.env.VITE_API_BASE_URL ?? '/api'
const TOKEN_KEY = 'cloudsentinel.access_token'

export function getAccessToken(): string | null { return sessionStorage.getItem(TOKEN_KEY) }
export function setAccessToken(token: string | null): void {
  if (token) sessionStorage.setItem(TOKEN_KEY, token)
  else sessionStorage.removeItem(TOKEN_KEY)
}

export async function login(username: string, password: string): Promise<void> {
  const response = await fetch(`${API_BASE}/auth/login`, {
    method: 'POST', headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify({ username, password }),
  })
  const body = (await response.json()) as { access_token?: string; detail?: string }
  if (!response.ok || !body.access_token) throw new ApiError(body.detail ?? 'Sign in failed.', response.status)
  setAccessToken(body.access_token)
}

export class ApiError extends Error {
  status: number

  constructor(message: string, status: number) {
    super(message)
    this.name = 'ApiError'
    this.status = status
  }
}

export async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let response: Response
  try {
    response = await fetch(`${API_BASE}${path}`, {
      ...init,
      headers: { Accept: 'application/json', ...(getAccessToken() ? { Authorization: `Bearer ${getAccessToken()}` } : {}), ...(init?.headers ?? {}) },
    })
  } catch {
    throw new ApiError('Cannot reach the CloudSentinel API.', 0)
  }

  if (!response.ok) {
    if (response.status === 401) { setAccessToken(null); window.dispatchEvent(new Event('cloudsentinel:unauthorized')) }
    let detail = `Request failed with status ${response.status}`
    try {
      const body = (await response.json()) as { detail?: unknown }
      if (typeof body.detail === 'string') detail = body.detail
    } catch {
      // Non-JSON error body: keep the generic message.
    }
    throw new ApiError(detail, response.status)
  }

  return (await response.json()) as T
}

function toQueryString(params: Record<string, string | number | undefined | null>): string {
  const search = new URLSearchParams()
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== null && value !== '') {
      search.set(key, String(value))
    }
  }
  return search.toString()
}

export function getHealth(): Promise<HealthStatus> {
  return request<HealthStatus>('/health')
}

export function listAlerts(params: AlertListParams = {}): Promise<Page<AlertItem>> {
  const query = toQueryString({ ...params })
  return request<Page<AlertItem>>(query ? `/alerts?${query}` : '/alerts')
}

export function getAlert(id: number): Promise<AlertDetail> {
  return request<AlertDetail>(`/alerts/${id}`)
}

export function updateAlertStatus(
  id: number,
  status: AlertStatus,
  note?: string,
): Promise<AlertDetail> {
  const body: { status: AlertStatus; note?: string } = { status }
  const trimmed = note?.trim()
  if (trimmed) body.note = trimmed
  return request<AlertDetail>(`/alerts/${id}/status`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })
}

export function listIncidents(params: IncidentListParams = {}): Promise<Page<IncidentItem>> {
  const query = toQueryString({ ...params })
  return request<Page<IncidentItem>>(query ? `/incidents?${query}` : '/incidents')
}

export function getIncident(id: number): Promise<IncidentDetail> {
  return request<IncidentDetail>(`/incidents/${id}`)
}

export function createIncident(input: IncidentCreateInput): Promise<IncidentDetail> {
  return request<IncidentDetail>('/incidents', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(input),
  })
}

export function updateIncidentStatus(
  id: number,
  status: IncidentStatus,
  note?: string,
): Promise<IncidentDetail> {
  const body: { status: IncidentStatus; note?: string } = { status }
  const trimmed = note?.trim()
  if (trimmed) body.note = trimmed
  return request<IncidentDetail>(`/incidents/${id}/status`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })
}

export function addIncidentNote(id: number, content: string): Promise<IncidentNote> {
  return request<IncidentNote>(`/incidents/${id}/notes`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ content: content.trim() }),
  })
}

export function getComplianceCatalog(): Promise<ComplianceCatalog> {
  return request<ComplianceCatalog>('/compliance/frameworks')
}

export function runComplianceAssessment(
  input: ComplianceAssessmentCreate = {},
): Promise<ComplianceAssessmentDetail> {
  return request<ComplianceAssessmentDetail>('/compliance/assessments', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(input),
  })
}

export function listComplianceAssessments(
  params: ComplianceListParams = {},
): Promise<Page<ComplianceAssessment>> {
  const query = toQueryString({ ...params })
  return request<Page<ComplianceAssessment>>(
    query ? `/compliance/assessments?${query}` : '/compliance/assessments',
  )
}

export function getComplianceAssessment(id: number): Promise<ComplianceAssessmentDetail> {
  return request<ComplianceAssessmentDetail>(`/compliance/assessments/${id}`)
}

export function getReportCatalog(): Promise<ReportCatalog> {
  return request<ReportCatalog>('/reports')
}

export async function downloadReport(
  reportType: ReportType,
  format: ReportFormat,
  assessmentId?: number | null,
): Promise<ReportDownload> {
  const query = toQueryString({
    format,
    assessment_id: assessmentId ?? undefined,
  })
  let response: Response
  try {
    response = await fetch(`${API_BASE}/reports/${reportType}?${query}`, {
      headers: { Accept: '*/*', ...(getAccessToken() ? { Authorization: `Bearer ${getAccessToken()}` } : {}) },
    })
  } catch {
    throw new ApiError('Cannot reach the CloudSentinel API.', 0)
  }

  if (!response.ok) {
    if (response.status === 401) { setAccessToken(null); window.dispatchEvent(new Event('cloudsentinel:unauthorized')) }
    let detail = `Request failed with status ${response.status}`
    try {
      const body = (await response.json()) as { detail?: unknown }
      if (typeof body.detail === 'string') detail = body.detail
    } catch {
      // Non-JSON error body: keep the generic message.
    }
    throw new ApiError(detail, response.status)
  }

  const disposition = response.headers.get('content-disposition') ?? ''
  const match = /filename="?([^";]+)"?/i.exec(disposition)
  const filename = match?.[1] ?? `cloudsentinel-${reportType}.${format}`
  const blob = await response.blob()
  return { blob, filename }
}
