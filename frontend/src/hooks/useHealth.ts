import { useCallback, useEffect, useState } from 'react'
import { getHealth } from '../services/api'
import type { HealthStatus } from '../types'

export interface HealthState {
  data: HealthStatus | null
  error: string | null
  loading: boolean
  refresh: () => void
}

export function useHealth(): HealthState {
  const [data, setData] = useState<HealthStatus | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [loading, setLoading] = useState(true)

  const load = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      setData(await getHealth())
    } catch (err) {
      setData(null)
      setError(err instanceof Error ? err.message : 'Unknown error')
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    void load()
  }, [load])

  return { data, error, loading, refresh: () => void load() }
}
