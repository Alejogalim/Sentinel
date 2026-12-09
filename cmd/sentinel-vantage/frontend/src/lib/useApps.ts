import { useCallback, useEffect, useMemo, useState } from 'react'
import { api, type CoreApp } from './api'
import type { CoreStatus } from './useCore'

/** What the Apps screen renders, derived from the core's stored app. */
export type AppView = {
  id: number
  name: string
  /** What the app actually has: a live address, a folder, or both. */
  kindLabel: 'live URL' | 'source folder' | 'live URL + folder'
  target: string
  isURL: boolean
  /** "link", "folder" or "link + folder": what the chip and aria labels say. */
  sideLabel: 'link' | 'folder' | 'link + folder'
  /** True when there are files a patch can touch. */
  hasFolder: boolean
  /** The live address, when the app has one (a web app may also have a root). */
  url?: string
  /** The source folder, when the app has one: the only apps Vantage can patch. */
  root?: string
  /** What the honest files tell agents: the terms of use, and who to ask. */
  license?: string
  contact?: string
  /** The URL the app's gateway serves, when one is connected. */
  protectedUrl?: string
  /** Whether a gateway is in front of this app: connected, pending or none. */
  perimeter: 'connected' | 'pending' | 'none'
  created: string
}

/** What adding an app takes: a name, and an address, a folder, or both. */
export type AddAppInput = { name: string; kind: 'url' | 'folder' | 'both'; target: string; root?: string }

/** What the shell hands a screen: the list, the two mutations, the last error. */
export type AppsState = {
  apps: AppView[]
  addApp: (input: AddAppInput) => Promise<CoreApp>
  removeApp: (id: number) => Promise<void>
  error: string | null
  loading: boolean
}

function toView(a: CoreApp): AppView {
  return {
    id: a.id,
    name: a.name,
    kindLabel: a.url && a.root ? 'live URL + folder' : a.url ? 'live URL' : 'source folder',
    target: a.url || a.root || '',
    isURL: a.kind === 'web',
    sideLabel: a.url && a.root ? 'link + folder' : a.url ? 'link' : 'folder',
    hasFolder: Boolean(a.root),
    url: a.url,
    root: a.root,
    license: a.license,
    contact: a.contact,
    protectedUrl: a.protectedUrl,
    perimeter: a.perimeter ?? 'none',
    created: a.created,
  }
}

/** The list lives in the core's SQLite store. No core, no list — by design. */
export function useApps(status: CoreStatus): AppsState {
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
    async (input: {
      name: string
      kind: 'url' | 'folder' | 'both'
      target: string
      root?: string
      license?: string
      contact?: string
    }) => {
      // Both sides may be sent: the core derives "web" from a URL and keeps the
      // folder, which is what makes one run able to prove and patch.
      const url = input.kind === 'url' || input.kind === 'both' ? input.target : undefined
      // A folder-only app carries its path in target; a both-app carries the
      // folder in root. Reading the wrong field created an app with no target.
      const root =
        input.kind === 'folder'
          ? input.root || input.target
          : input.kind === 'both'
            ? input.root
            : undefined
      const created = await api.addApp({
        name: input.name,
        kind: url ? 'web' : 'desktop',
        url,
        root,
        license: input.license,
        contact: input.contact,
      })
      setApps((a) => [...a.filter((x) => x.id !== created.id), toView(created)])
      return created
    },
    [],
  )

  // Remove the card only once the core confirms the row is gone: a 404 means
  // it was already deleted (or never existed), which is the same end state.
  const removeApp = useCallback(async (id: number) => {
    try {
      await api.removeApp(id)
      setApps((a) => a.filter((x) => x.id !== id))
      setError(null)
    } catch (e) {
      const status = (e as { status?: number }).status
      if (status === 404) {
        setApps((a) => a.filter((x) => x.id !== id))
        setError(null)
        return
      }
      setError((e as Error).message)
    }
  }, [])

  const sorted = useMemo(
    () => [...apps].sort((a, b) => a.created.localeCompare(b.created)),
    [apps],
  )

  return { apps: sorted, addApp, removeApp, error, loading }
}
