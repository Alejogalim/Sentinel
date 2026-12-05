import { useEffect, useRef, useState } from 'react'
import { eventsURL, type CoreEvent } from './api'
import type { CoreStatus } from './useCore'

export type EventsStatus = 'idle' | 'connecting' | 'live' | 'error'

const RECONNECT_MS = 3000

/**
 * Subscribes to an SSE stream. The shell has nothing to plot yet, but this is
 * the channel every feature writes to, so it is wired and visible from day one
 * rather than bolted on later.
 *
 * The stream is rebuilt when it closes rather than left to EventSource: a
 * non-200 on the first connection (a proxy answering 502 while Perimeter is
 * offline) puts it in CLOSED, where it would never retry on its own.
 *
 * `last` is render state, so a burst of events in one frame collapses into one
 * value. A caller that needs every event passes `onEvent`: it is invoked inside
 * onmessage, from a ref, so a new callback does not reopen the stream.
 */
export function useEvents(
  status: CoreStatus,
  path = '/api/events',
  onEvent?: (event: CoreEvent) => void,
) {
  const [state, setState] = useState<EventsStatus>('idle')
  const [count, setCount] = useState(0)
  const [last, setLast] = useState<CoreEvent | null>(null)
  const handler = useRef(onEvent)
  handler.current = onEvent

  useEffect(() => {
    if (status !== 'online') {
      setState('idle')
      return
    }
    let closed = false
    let src: EventSource | null = null
    let timer: number | null = null

    const connect = () => {
      if (closed) return
      const es = new EventSource(eventsURL(path))
      src = es
      setState('connecting')
      es.onopen = () => setState('live')
      es.onmessage = (m) => {
        setCount((c) => c + 1)
        let event: CoreEvent
        try {
          event = JSON.parse(m.data) as CoreEvent
        } catch {
          return /* keep-alive or a comment frame */
        }
        setLast(event)
        handler.current?.(event)
      }
      es.onerror = () => {
        if (closed) return
        setState('error')
        if (es.readyState !== EventSource.CLOSED) return
        es.close()
        if (src === es) src = null
        if (timer === null) {
          timer = window.setTimeout(() => {
            timer = null
            connect()
          }, RECONNECT_MS)
        }
      }
    }

    connect()
    return () => {
      closed = true
      if (timer !== null) window.clearTimeout(timer)
      src?.close()
    }
  }, [status, path])

  return { state, count, last }
}
