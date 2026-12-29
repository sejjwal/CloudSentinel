# CloudSentinel — Alert Workflow (Phase 5)

Phase 5 adds the alert triage workflow and the Alerts page in the dashboard.

## Statuses

Alerts use five statuses: `New`, `Acknowledged`, `Investigating`, `Resolved`,
`False Positive`.

`New` is set by the detection engine. Status changes go through the workflow table
below. The server rejects invalid changes.

| Current status | Allowed next statuses |
| --- | --- |
| New | Acknowledged, Investigating, False Positive |
| Acknowledged | Investigating, Resolved, False Positive |
| Investigating | Acknowledged, Resolved, False Positive |
| Resolved | Investigating (reopen) |
| False Positive | Investigating (reopen) |

Rules:

- `Resolved` and `False Positive` require a **note**. A blank note is rejected.
- A change to the current status is rejected with `409`.
- A status outside the table is rejected with `409`.
- An unknown status value is rejected with `422` by request validation.
- An alert that does not exist, or belongs to the other operating mode, returns `404`.

## Side effects of a status change

- `alert.status` is updated and `updated_at` is set.
- `acknowledged_at` is set the first time the alert moves to `Acknowledged` or
  `Investigating`.
- `resolved_at` is set on `Resolved`. It is cleared when the alert is reopened.
- `resolution` stores the note for `Resolved` and `False Positive`. It is cleared
  when the alert is reopened.
- One `AlertStatusHistory` row records `from_status`, `to_status`, `note`,
  `changed_by` and `changed_at`.
- One `AuditLog` row is written in the same transaction:
  - `action`: `alert.status_changed`
  - `entity_type`: `alert`
  - `entity_id`: alert ID as text
  - `details`: `alert_id`, `rule_id`, `dedup_key`, `from_status`, `to_status`, `note`
  - `occurred_at`, `actor_id`, `actor_username`, `source_ip`

No AWS action happens in this workflow. Containment is always a human decision.

## API

| Method | Path | Description |
| --- | --- | --- |
| GET | `/api/alerts` | Paginated alert list. Filters: `status`, `severity`, `rule_id`, `q`, `limit`, `offset` |
| GET | `/api/alerts/{alert_id}` | Alert detail with ordered `status_history` |
| PATCH | `/api/alerts/{alert_id}/status` | Change status. Body: `{"status": "...", "note": "..."}` |

List and detail responses include `resolution`, `acknowledged_at` and `resolved_at`.
The detail response also includes `status_history`.

Example:

```bash
curl -s "http://localhost:8000/api/alerts?status=New&limit=5"
curl -s "http://localhost:8000/api/alerts/1"
curl -s -X PATCH "http://localhost:8000/api/alerts/1/status" \
  -H "Content-Type: application/json" \
  -d '{"status": "Acknowledged", "note": "Taking ownership."}'
```

Error responses:

- `404`: alert not found in the current mode.
- `409`: invalid transition or unchanged status.
- `422`: unknown status, missing note for `Resolved` or `False Positive`.

## Dashboard

The Alerts page (`frontend/src/pages/Alerts.tsx`) is reachable from the sidebar
navigation.

- Shows a DEMO DATA banner when alerts come from demo fixtures.
- Filters by status, severity and search text. Supports pagination (10 per page).
- Opens an alert detail panel with description, detection reason, investigation
  steps, resolution note and status history.
- Status update form offers only allowed next statuses and requires a note for
  `Resolved` and `False Positive`. Server errors are shown in the panel.
- The allowed-transition table exists on the server and in
  `AlertDetailPanel.tsx`. Keep both in sync when the workflow changes.

## Limitations and next phases

- Alert status history and audit rows record the authenticated actor identity.
- The audit log has no read endpoint yet. Entries are stored in `audit_logs`.
- Incident creation from alerts is delivered in a later phase.

## Tests

- `backend/tests/test_alerts_api.py`: list filters and pagination, detail history,
  allowed and rejected transitions, required notes, audit rows, mode isolation.
- `frontend/src/pages/Alerts.test.tsx`: list, demo banner, filters, pagination,
  detail panel, status update request and error state.
- `frontend/src/App.test.tsx`: Overview to Alerts navigation.
