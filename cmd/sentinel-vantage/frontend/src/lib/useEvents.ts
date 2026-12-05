import { useEffect, useState } from 'react'
import { eventsURL, type CoreEvent } from './api'
import type { CoreStatus } from './useCore'

export type EventsStatus = 'idle' | 'connecting' | 'live' | 'error'

/**
 * Subscribes to the core's SSE stream. The shell has nothing to plot yet, but
 * this is the channel every feature writes to, so it is wired and visible from
 * day one rather than bolted on later.
 */
export function useEvents(status: CoreStatus) {
  const [state, setState] = useState<EventsStatus>('idle')
  const [count, setCount] = useState(0)
  const [last, setLast] = useState<CoreEvent | null>(null)

  useEffect(() => {
    if (status !== 'online') {
      setState('idle')
      return
    }
    const es = new EventSource(eventsURL())
    setState('connecting')
    es.onopen = () => setState('live')
    es.onmessage = (m) => {
      setCount((c) => c + 1)
      try {
        setLast(JSON.parse(m.data) as CoreEvent)
      } catch {
        /* keep-alive or a comment frame */
      }
    }
    es.onerror = () => setState('error')
    return () => es.close()
  }, [status])

  return { state, count, last }
}
