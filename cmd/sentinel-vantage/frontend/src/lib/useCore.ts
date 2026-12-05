import { useEffect, useState } from 'react'
import { api, CoreError } from './api'

export type CoreStatus = 'connecting' | 'online' | 'offline'

/** Health of the Go core. The shell renders honestly when it is not up yet. */
export function useCore() {
  const [status, setStatus] = useState<CoreStatus>('connecting')
  const [version, setVersion] = useState<string | undefined>()

  useEffect(() => {
    let alive = true
    let timer: number | undefined

    async function ping() {
      try {
        const h = await api.health()
        if (!alive) return
        setStatus(h.ok ? 'online' : 'offline')
        setVersion(h.version)
      } catch (e) {
        if (!alive) return
        setStatus(e instanceof CoreError && e.status === 404 ? 'offline' : 'offline')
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

  return { status, version }
}
