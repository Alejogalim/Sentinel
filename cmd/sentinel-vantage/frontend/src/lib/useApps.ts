import { useCallback, useEffect, useMemo, useState } from 'react'
import { api, type App } from './api'
import type { CoreStatus } from './useCore'

const KEY = 'vantage.apps'

function readLocal(): App[] {
  try {
    const raw = localStorage.getItem(KEY)
    return raw ? (JSON.parse(raw) as App[]) : []
  } catch {
    return []
  }
}

function writeLocal(apps: App[]) {
  localStorage.setItem(KEY, JSON.stringify(apps))
}

/**
 * Apps come from the Go core (internal/store) when it is up. Until the core's
 * /api/apps lands, the shell keeps the list in localStorage so Add app works and
 * the UI never invents servers it cannot reach.
 */
export function useApps(status: CoreStatus) {
  const [apps, setApps] = useState<App[]>(() => readLocal())
  const [error, setError] = useState<string | null>(null)
  const [loading, setLoading] = useState(false)

  const reload = useCallback(async () => {
    if (status !== 'online') {
      setApps(readLocal())
      return
    }
    setLoading(true)
    try {
      const remote = await api.listApps()
      setApps(remote)
      setError(null)
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setLoading(false)
    }
  }, [status])

  useEffect(() => {
    void reload()
  }, [reload])

  const addApp = useCallback(
    async (input: { name: string; kind: 'url' | 'folder'; target: string }) => {
      const optimistic: App = {
        id: `local-${Date.now().toString(36)}`,
        addedAt: new Date().toISOString(),
        protections: [],
        ...input,
      }
      if (status === 'online') {
        try {
          const created = await api.addApp(input)
          setApps((a) => [...a, created])
          return created
        } catch (e) {
          setError((e as Error).message)
        }
      }
      setApps((a) => {
        const next = [...a, optimistic]
        writeLocal(next)
        return next
      })
      return optimistic
    },
    [status],
  )

  const removeApp = useCallback(async (id: string) => {
    setApps((a) => {
      const next = a.filter((x) => x.id !== id)
      writeLocal(next)
      return next
    })
    try {
      await api.removeApp(id)
    } catch {
      /* offline: local removal already happened */
    }
  }, [])

  const sorted = useMemo(
    () => [...apps].sort((a, b) => a.addedAt.localeCompare(b.addedAt)),
    [apps],
  )

  return { apps: sorted, addApp, removeApp, error, loading }
}
