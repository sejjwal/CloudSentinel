export type AppMode = 'demo' | 'live'

export interface HealthStatus {
  status: 'ok' | 'degraded'
  service: string
  version: string
  mode: AppMode
  database: 'ok' | 'unavailable'
}

export type AlertSeverity = 'Critical' | 'High' | 'Medium' | 'Low' | 'Informational'

export type AlertStatus =
  | 'New'
  | 'Acknowledged'
  | 'Investigating'
  | 'Resolved'
  | 'False Positive'

export interface Page<T> {
  items: T[]
  total: number
  limit: number
  offset: number
}

export interface AlertItem {
  id: number
  rule_id: string
  title: string
  description: string
  severity: AlertSeverity
  risk_score: number
  confidence: number
  scoring_factors: Record<string, unknown> | null
  status: AlertStatus
  affected_resource: string | null
  detection_reason: string
  investigation_steps: string[] | null
  cloud_event_id: number | null
  guardduty_finding_id: number | null
  assigned_to: number | null
  is_demo: boolean
  resolution: string | null
  acknowledged_at: string | null
  resolved_at: string | null
  created_at: string
  updated_at: string
}

export interface AlertStatusHistory {
  id: number
  from_status: AlertStatus | null
  to_status: AlertStatus
  changed_by: number | null
  note: string | null
  changed_at: string
}

export interface AlertDetail extends AlertItem {
  status_history: AlertStatusHistory[]
}

export interface AlertListParams {
  limit?: number
  offset?: number
  status?: string
  severity?: string
  rule_id?: string
  q?: string
}

export type IncidentStatus =
  | 'Detection'
  | 'Triage'
  | 'Investigation'
  | 'Containment Recommendation'
  | 'Resolution'
  | 'Closure'

export interface IncidentItem {
  id: number
  reference: string
  title: string
  description: string
  severity: AlertSeverity
  status: IncidentStatus
  owner_id: number | null
  resolution_details: string | null
  is_demo: boolean
  alert_ids: number[]
  closed_at: string | null
  created_at: string
  updated_at: string
}

export interface IncidentAlert {
  id: number
  rule_id: string
  title: string
  severity: AlertSeverity
  risk_score: number
  status: AlertStatus
  affected_resource: string | null
  is_demo: boolean
  created_at: string
}

export interface IncidentTimelineEntry {
  id: number
  event_type: string
  description: string
  actor_id: number | null
  created_at: string
}

export interface IncidentNote {
  id: number
  incident_id: number | null
  author_id: number | null
  content: string
  created_at: string
}

export interface IncidentDetail extends IncidentItem {
  alerts: IncidentAlert[]
  timeline: IncidentTimelineEntry[]
  notes: IncidentNote[]
}

export interface IncidentListParams {
  limit?: number
  offset?: number
  status?: string
  severity?: string
  alert_id?: number
  q?: string
}

export interface IncidentCreateInput {
  alert_ids: number[]
  title?: string
  description?: string
  severity?: AlertSeverity
}

export type ComplianceScope = 'full' | 'posture' | 'operations'

export type ComplianceResult = 'Pass' | 'Fail' | 'Manual'

export interface ComplianceControlMapping {
  control_id: string
  description: string
  check_keys: string[]
  risk_level: string
  remediation: string
  source: 'posture' | 'operations'
  automated: boolean
}

export interface ComplianceFramework {
  key: string
  name: string
  description: string
  controls: ComplianceControlMapping[]
}

export interface ComplianceCatalog {
  disclaimer: string
  frameworks: ComplianceFramework[]
}

export interface ComplianceFrameworkRollup {
  key: string
  name: string
  total: number
  passed: number
  failed: number
  manual: number
  pass_rate: number
}

export interface ComplianceSummary {
  frameworks: string[]
  total: number
  passed: number
  failed: number
  manual: number
  pass_rate: number
  by_framework: ComplianceFrameworkRollup[]
  failed_by_risk_level: Record<string, number>
}

export interface ComplianceCheck {
  id: number
  framework: string
  control_id: string
  control_description: string
  check_key: string
  automated: boolean
  result: ComplianceResult
  risk_level: string
  evidence: Record<string, unknown> | null
  remediation: string | null
  evaluated_at: string
}

export interface ComplianceAssessment {
  id: number
  mode: string
  scope: string
  status: string
  summary: ComplianceSummary
  checks_total: number
  checks_passed: number
  checks_failed: number
  checks_manual: number
  created_by: number | null
  created_at: string
}

export interface ComplianceAssessmentDetail extends ComplianceAssessment {
  checks: ComplianceCheck[]
}

export interface ComplianceAssessmentCreate {
  scope?: ComplianceScope
  frameworks?: string[]
}

export interface ComplianceListParams {
  limit?: number
  offset?: number
}

export type ReportType = 'alerts' | 'incidents' | 'posture' | 'assessments'

export type ReportFormat = 'json' | 'csv'

export interface ReportCatalogItem {
  key: ReportType
  name: string
  description: string
}

export interface ReportCatalog {
  reports: ReportCatalogItem[]
  formats: ReportFormat[]
  notice: string
}

export interface ReportDownload {
  blob: Blob
  filename: string
}
