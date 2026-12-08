import { useEffect, useState } from 'react'
import { api } from './api'

export type CoreStatus = 'connecting' | 'online' | 'offline'

/** Health of the Go core, and the last reason it could not answer. */
export type CoreState = {
  status: CoreStatus
  version?: string
  lastError: string | null
}

/** Health of the Go core. The shell renders honestly when it is not up yet. */
export function useCore(): CoreState {
  const [status, setStatus] = useState<CoreStatus>('connecting')
  const [version, setVersion] = useState<string | undefined>()
  const [lastError, setLastError] = useState<string | null>(null)

  useEffect(() => {
    let alive = true
    let timer: number | undefined

    async function ping() {
      try {
        const h = await api.health()
        if (!alive) return
        setStatus(h.ok ? 'online' : 'offline')
        setVersion(h.version)
        setLastError(null)
      } catch (e) {
        if (!alive) return
        setStatus('offline')
        setLastError((e as Error).message)
      } finally {
        if (alive) timer = window.setTimeout(ping, 4000)
      }
    }

    ping()
    return () => {
      alive = false
      if (timer) window.clearTimeout(timer)
    }
  }, [])

  return { status, version, lastError }
}
