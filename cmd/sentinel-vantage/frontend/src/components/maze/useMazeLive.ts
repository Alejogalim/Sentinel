import { useCallback, useEffect, useRef, useState } from 'react'
import {
  api,
  CoreError,
  type MazeStatus,
  type PerimeterOverview,
} from '../../lib/api'
import type { CoreStatus } from '../../lib/useCore'

export type MazeProblem = {
  message: string
  hint: string
  detail?: string
  /** The core build has no Maze routes yet: a normal state while the Go side lands. */
  unavailable: boolean
}

/** The core's answer as one plain sentence plus the raw words for the disclosure. */
export function readMazeProblem(e: unknown): MazeProblem {
  if (e instanceof CoreError) {
    if (e.status === 404 || e.status === 501) {
      return {
        message: 'Maze’s check is not in this core build yet.',
        hint: 'The screen is ready; it fills in as soon as the core ships this route. Nothing was changed.',
        unavailable: true,
      }
    }
    return {
      message: 'Sentinel could not check what Perimeter serves for this app.',
      hint: 'Nothing was written to your app. Try again in a moment.',
      detail: e.message.trim() || `The core answered ${e.status}.`,
      unavailable: false,
    }
  }
  const said = e instanceof Error ? e.message.trim() : ''
  return {
    message: 'Sentinel could not check what Perimeter serves for this app.',
    hint: 'The core on :7710 did not answer. Start it with make dev, then come back.',
    detail: said || undefined,
    unavailable: false,
  }
}

/**
 * One read for the whole screen, refreshed every 10 seconds while the tab is
 * visible and on demand after a publish. The last good answer stays on screen
 * when a refresh fails, so the page never flickers back to "checking".
 */
export function useMazeLive(appId: number | null, status: CoreStatus) {
  const [live, setLive] = useState<MazeStatus | null>(null)
  const [overview, setOverview] = useState<PerimeterOverview | null>(null)
  const [loaded, setLoaded] = useState(false)
  const [problem, setProblem] = useState<MazeProblem | null>(null)
  /** A refresh failed after a good answer: shown small, never as the whole screen. */
  const [refreshProblem, setRefreshProblem] = useState<MazeProblem | null>(null)
  const [refreshing, setRefreshing] = useState(false)

  const seq = useRef(0)
  const inFlight = useRef(false)
  const have = useRef(false)
  const appRef = useRef(appId)
  appRef.current = appId
  const onlineRef = useRef(status === 'online')
  onlineRef.current = status === 'online'

  const load = useCallback(async (quiet = false) => {
    const id = appRef.current
    if (id === null || !onlineRef.current || inFlight.current) return
    inFlight.current = true
    const mine = ++seq.current
    if (!quiet) setRefreshing(true)
    try {
      const [next, nextOverview] = await Promise.all([
        api.mazeStatus(id),
        api.perimeterOverview(id).catch(() => null),
      ])
      if (mine !== seq.current) return
      have.current = true
      setLive(next)
      setOverview(nextOverview)
      setProblem(null)
      setRefreshProblem(null)
    } catch (e) {
      if (mine !== seq.current) return
      const nextProblem = readMazeProblem(e)
      if (have.current) setRefreshProblem(nextProblem)
      else setProblem(nextProblem)
    } finally {
      if (mine === seq.current) {
        inFlight.current = false
        setRefreshing(false)
        setLoaded(true)
      }
    }
  }, [])

  // A different app is a different answer: clear it before the new read lands.
  useEffect(() => {
    seq.current++
    inFlight.current = false
    have.current = false
    setLive(null)
    setOverview(null)
    setProblem(null)
    setRefreshProblem(null)
    setRefreshing(false)
    setLoaded(false)
    if (appId === null || status !== 'online') {
      setLoaded(true)
      return
    }
    void load()
  }, [appId, status, load])

  useEffect(() => {
    if (appId === null || status !== 'online') return
    const tick = () => {
      if (document.visibilityState === 'visible') void load(true)
    }
    const timer = window.setInterval(tick, 10_000)
    const onVisible = () => {
      if (document.visibilityState === 'visible') void load(true)
    }
    document.addEventListener('visibilitychange', onVisible)
    return () => {
      window.clearInterval(timer)
      document.removeEventListener('visibilitychange', onVisible)
    }
  }, [appId, status, load])

  return {
    live,
    overview,
    loaded,
    problem,
    refreshProblem,
    refreshing,
    refresh: load,
  }
}
