# CloudSentinel — Incident Workflow (Phase 6)

Phase 6 adds incident management from alerts: creation, the required workflow
stages, a timeline, investigation notes and audit entries.

## Safety rule

CloudSentinel never changes AWS resources and never performs containment. The
`Containment Recommendation` stage only records what an analyst recommends. A
human must approve and carry out any containment outside CloudSentinel. Creating
an incident also does not change the status of its source alerts.

## Workflow stages

Incidents start in `Detection` when they are created from one or more alerts.
Stages move in order:

```
Detection -> Triage -> Investigation -> Containment Recommendation -> Resolution -> Closure
```

| Current status | Allowed next statuses |
| --- | --- |
| Detection | Triage |
| Triage | Investigation |
| Investigation | Containment Recommendation |
| Containment Recommendation | Resolution |
| Resolution | Closure |
| Closure | Investigation (reopen) |

Rules:

- Stages cannot be skipped or moved backwards. Such changes return `409`.
- A change to the current status returns `409`.
- A note is **required** for `Containment Recommendation` and `Resolution`.
  A missing or blank note returns `422`.
- An unknown status value returns `422`.
- Reopening a closed incident moves it to `Investigation`, clears `closed_at` and
  clears `resolution_details`.
- An incident or alert outside the current operating mode returns `404`.

## Fields updated by a status change

- `status` and `updated_at`.
- `resolution_details`: set to the note when the status becomes `Resolution`;
  cleared when a closed incident is reopened.
- `closed_at`: set on `Closure`; cleared when a closed incident is reopened.

## Timeline

Every incident event writes one `IncidentTimeline` row in the same transaction.

| `event_type` | When | `description` |
| --- | --- | --- |
| `incident_created` | Incident created from alerts | Lists the linked alert IDs |
| `status_changed` | Status moves to the next stage | `Status changed from X to Y.` plus the note when present |
| `note_added` | Investigation note added | `Note added: <content>` |
| `alerts_linked` | More alerts linked | Lists the linked alert IDs |

The detail endpoint returns timeline rows in order.

## Investigation notes

- `POST /api/incidents/{id}/notes` with `{"content": "..."}` creates one
  `InvestigationNote` row and one `note_added` timeline row.
- Content is trimmed. Blank content returns `422`. Maximum length is 4000
  characters.
- Notes can be added at any stage. `author_id` records the authenticated user.

## Audit trail

Every incident action writes one `AuditLog` row with `entity_type = "incident"`
and `entity_id` set to the incident ID.

| `action` | `details` keys |
| --- | --- |
| `incident.created` | `incident_id`, `reference`, `alert_ids`, `severity`, `status` |
| `incident.status_changed` | `incident_id`, `reference`, `from_status`, `to_status`, `note` |
| `incident.note_added` | `incident_id`, `reference`, `note_id` |
| `incident.alerts_linked` | `incident_id`, `reference`, `alert_ids` |

`actor_id` and `actor_username` record the authenticated user.

## Alert links

- An incident can link one or more alerts. `alert_ids` contains unique positive
  integers.
- One alert can belong to only one incident at a time. Linking an alert that is
  already linked returns `409` with the existing incident reference. Reopen the
  existing incident instead.
- Alerts must exist in the current operating mode. A missing alert returns `404`.
- Linking an alert to an incident does not change the alert status.

## API

| Method | Path | Description |
| --- | --- | --- |
| GET | `/api/incidents` | Paginated list. Filters: `status`, `severity`, `alert_id`, `q`, `limit`, `offset` |
| POST | `/api/incidents` | Create an incident from alert IDs. Returns `201` |
| GET | `/api/incidents/{incident_id}` | Incident detail with alerts, timeline and notes |
| PATCH | `/api/incidents/{incident_id}/status` | Move to the next stage. Body: `{"status": "...", "note": "..."}` |
| POST | `/api/incidents/{incident_id}/notes` | Add an investigation note. Returns `201` with the note |
| POST | `/api/incidents/{incident_id}/alerts` | Link more alerts to the incident |

Creating an incident:

```json
{"alert_ids": [12], "title": "Optional title", "description": "Optional description", "severity": "High"}
```

`title`, `description` and `severity` are optional:

- Default title: the alert title for one alert, or
  `<first title> (+N more)` for several alerts.
- Default description: `Opened from alert #<id>: <detection_reason>` for one
  alert, or a list of the linked alerts for several.
- Default severity: the highest severity of the linked alerts
  (`Critical > High > Medium > Low > Informational`).
- Reference format: `INC-000001`, `INC-000002`, and so on. The number comes from
  the next incident ID.

Example:

```bash
curl -s -X POST "http://localhost:8000/api/incidents" \
  -H "Content-Type: application/json" \
  -d '{"alert_ids": [12]}'

curl -s -X PATCH "http://localhost:8000/api/incidents/1/status" \
  -H "Content-Type: application/json" \
  -d '{"status": "Triage"}'

curl -s -X PATCH "http://localhost:8000/api/incidents/1/status" \
  -H "Content-Type: application/json" \
  -d '{"status": "Investigation", "note": "Reviewing CloudTrail events."}'

curl -s -X POST "http://localhost:8000/api/incidents/1/notes" \
  -H "Content-Type: application/json" \
  -d '{"content": "Verified the access key owner."}'
```

## Demo data

Incidents are not seeded from fixtures. In demo mode, ingest demo telemetry, run
the detection engine, then create an incident from any demo alert.

## Dashboard

The Incidents page (`frontend/src/pages/Incidents.tsx`) is reachable from the
sidebar navigation.

- Lists incidents with status, severity and search filters and pagination
  (10 per page). Shows a DEMO DATA banner for demo incidents.
- `New incident` opens a form to choose an alert and optionally set a title.
  On success the new incident opens in the detail panel.
- The detail panel shows description, linked alerts, resolution details, the
timeline and investigation notes.
- `Move stage` offers only the allowed next stage and requires a note for
  `Containment Recommendation` and `Resolution`. Server errors are shown in the
  panel.
- `Add note` saves an investigation note and refreshes the timeline.
- The allowed-stage table exists on the server and in
  `IncidentDetailPanel.tsx`. Keep both in sync when the workflow changes.

## Limitations and next phases

- Incident owners and note authors record authenticated user IDs.
- There is no incident delete endpoint. Incidents are closed, not deleted.
- An incident can only link alerts that exist when it is created or linked.
  Linking alerts from another mode is blocked.

## Tests

`backend/tests/test_incidents_api.py` covers:

- Creation from one alert and several alerts, default and custom fields,
  sequential references, validation and duplicate-link conflict.
- List filters (`status`, `severity`, `alert_id`, `q`) and pagination.
- The full ordered workflow, skipped-stage rejection, required notes, closure,
  reopening and timeline/audit rows.
- Investigation notes, linking extra alerts and conflict rules.
- Mode isolation: live incidents and live alerts are not visible in demo mode.

`frontend/src/pages/Incidents.test.tsx` covers the list, filters, pagination,
demo banner, detail panel, stage updates, notes, creation from an alert and the
error state. `frontend/src/App.test.tsx` covers navigation to the page.
