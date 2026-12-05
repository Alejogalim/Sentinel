import { useCallback, useEffect, useMemo, useState } from 'react'
import { api, type CoreApp } from './api'
import type { CoreStatus } from './useCore'

/** What the Apps screen renders, derived from the core's stored app. */
export type AppView = {
  id: number
  name: string
  kindLabel: 'live URL' | 'source folder'
  target: string
  isURL: boolean
  created: string
}

function toView(a: CoreApp): AppView {
  return {
    id: a.id,
    name: a.name,
    kindLabel: a.kind === 'web' ? 'live URL' : 'source folder',
    target: a.url || a.root || '',
    isURL: a.kind === 'web',
    created: a.created,
  }
}

/** The list lives in the core's SQLite store. No core, no list — by design. */
export function useApps(status: CoreStatus) {
  const [apps, setApps] = useState<AppView[]>([])
  const [error, setError] = useState<string | null>(null)
  const [loading, setLoading] = useState(false)

  const reload = useCallback(async () => {
    if (status !== 'online') return
    setLoading(true)
    try {
      const remote = await api.listApps()
      setApps(remote.map(toView))
      setError(null)
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setLoading(false)
    }
  }, [status])

  useEffect(() => {
    void reload()
    // The store is owned by the core: keep the list fresh when another screen or
    // a `sentinel-vantage` command adds an app. SQLite on loopback, so this is cheap.
    if (status !== 'online') return
    const id = window.setInterval(() => void reload(), 5000)
    return () => window.clearInterval(id)
  }, [reload, status])

  const addApp = useCallback(
    async (input: { name: string; kind: 'url' | 'folder'; target: string }) => {
      const created = await api.addApp({
        name: input.name,
        kind: input.kind === 'url' ? 'web' : 'desktop',
        url: input.kind === 'url' ? input.target : undefined,
        root: input.kind === 'folder' ? input.target : undefined,
      })
      setApps((a) => [...a.filter((x) => x.id !== created.id), toView(created)])
      return created
    },
    [],
  )

  const removeApp = useCallback(async (id: number) => {
    try {
      await api.removeApp(id)
      setApps((a) => a.filter((x) => x.id !== id))
    } catch (e) {
      // The core has no DELETE route yet; say so instead of hiding the card.
      setError((e as Error).message)
    }
  }, [])

  const sorted = useMemo(
    () => [...apps].sort((a, b) => a.created.localeCompare(b.created)),
    [apps],
  )

  return { apps: sorted, addApp, removeApp, error, loading }
}
