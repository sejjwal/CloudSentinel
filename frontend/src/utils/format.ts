/** Format an API timestamp for display. Naive timestamps are treated as UTC. */
export function formatTimestamp(value: string | null | undefined): string {
  if (!value) return '—'
  const hasZone = /([zZ]|[+-]\d{2}:\d{2})$/.test(value)
  const date = new Date(hasZone ? value : `${value}Z`)
  if (Number.isNaN(date.getTime())) return value
  return date.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' })
}
