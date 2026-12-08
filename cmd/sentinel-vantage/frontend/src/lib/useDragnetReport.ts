import { useCallback, useEffect, useRef, useState } from 'react'
import { api, type Finding, type ScanPoint, type ScanReport } from './api'
import { findingKey } from './findings'
import type { CoreStatus } from './useCore'

/** How often the stored report is read while an agent works. */
const WATCH_EVERY_MS = 2500
/** After this long the watch stops; "Check now" still works. */
const WATCH_LIMIT_MS = 30 * 60 * 1000
/** Findings shown as fixed stay this long unless the report changes first. */
const FIXED_FOR_MS = 20_000

/** An agent hand-off the user started and has not been told finished. */
export type Working = {
  /** Epoch ms of the launch. */
  since: number
  /** Exposure at launch, for the "was X, now Y" line. Null when it was not measured. */
  from: number | null
}

// v2: entries before the exposure model stored copyability and must not be read as exposure.
const workingKey = (appId: number) => `sentinel.dragnetWorking.v2.${appId}`

/** The working state of one app, kept across a reload of the window. */
export function readWorking(appId: number | null): Working | null {
  if (appId === null) return null
  try {
    const v = JSON.parse(sessionStorage.getItem(workingKey(appId)) ?? 'null') as Partial<Working> | null
    if (typeof v?.since === 'number' && (typeof v.from === 'number' || v.from === null)) {
      return { since: v.since, from: v.from }
    }
  } catch {
    /* unreadable value: not working */
  }
  return null
}

export function writeWorking(appId: number, working: Working | null) {
  try {
    if (working) sessionStorage.setItem(workingKey(appId), JSON.stringify(working))
    else sessionStorage.removeItem(workingKey(appId))
  } catch {
    /* storage unavailable: the state lasts as long as this screen */
  }
}

/**
 * The stored Dragnet report and its history for one app. Each report change
 * records the findings that went away, so the list can show them as fixed for
 * a moment. While `watchSince` is set, the stored report is read every 2.5 s
 * (paused while the window is hidden) until the watch expires.
 */
export function useDragnetReport(
  appId: number | null,
  status: CoreStatus,
  watchSince: number | null,
  onWatchExpired: () => void,
) {
  /** The report and the app it was read for; a report never shows under another app. */
  const [slot, setSlot] = useState<{ appId: number; report: ScanReport } | null>(null)
  const [history, setHistory] = useState<ScanPoint[]>([])
  const [fixed, setFixed] = useState<Finding[]>([])
  /** The app this hook serves; results for any other app are dropped. */
  const appRef = useRef(appId)
  /** The report on screen, to diff the next one against. */
  const current = useRef<ScanReport | null>(null)
  const expiredRef = useRef(onWatchExpired)

  useEffect(() => {
    appRef.current = appId
    expiredRef.current = onWatchExpired
  })

  useEffect(() => {
    current.current = null
    setSlot(null)
    setHistory([])
    setFixed([])
  }, [appId])

  const loadHistory = useCallback((id: number) => {
    api.dragnetHistory(id).then(
      (h) => {
        if (appRef.current === id) setHistory(h)
      },
      () => {
        if (appRef.current === id) setHistory([])
      },
    )
  }, [])

  const applyReport = useCallback(
    (next: ScanReport) => {
      const id = appRef.current
      if (id === null) return
      const prev = current.current
      current.current = next
      setSlot({ appId: id, report: next })
      if (prev) {
        const still = new Set(next.findings.map(findingKey))
        setFixed(prev.findings.filter((f) => !still.has(findingKey(f))))
      }
      loadHistory(id)
    },
    [loadHistory],
  )

  useEffect(() => {
    if (appId === null || status !== 'online') return
    let alive = true
    api.report(appId).then(
      (r) => {
        if (alive) applyReport(r)
      },
      () => {
        /* no stored report yet: the screen shows the never state */
      },
    )
    return () => {
      alive = false
    }
  }, [appId, status, applyReport])

  useEffect(() => {
    if (fixed.length === 0) return
    const t = window.setTimeout(() => setFixed([]), FIXED_FOR_MS)
    return () => window.clearTimeout(t)
  }, [fixed])

  useEffect(() => {
    if (appId === null || watchSince === null) return
    const id = appId
    let inFlight = false
    let timer = 0
    const tick = async () => {
      if (document.hidden || inFlight) return
      if (Date.now() - watchSince >= WATCH_LIMIT_MS) {
        window.clearInterval(timer)
        expiredRef.current()
        return
      }
      inFlight = true
      try {
        const next = await api.report(id)
        if (appRef.current === id && next.scannedAt !== current.current?.scannedAt) applyReport(next)
      } catch {
        /* the next tick reads again */
      } finally {
        inFlight = false
      }
    }
    const onVisible = () => {
      if (!document.hidden) void tick()
    }
    timer = window.setInterval(tick, WATCH_EVERY_MS)
    document.addEventListener('visibilitychange', onVisible)
    return () => {
      window.clearInterval(timer)
      document.removeEventListener('visibilitychange', onVisible)
    }
  }, [appId, watchSince, applyReport])

  /** Re-reads the stored report and history. Rejects if the report cannot be read. */
  const refresh = useCallback(async () => {
    const id = appRef.current
    if (id === null) return null
    const r = await api.report(id)
    if (appRef.current === id) applyReport(r)
    return r
  }, [applyReport])

  const report = slot && slot.appId === appId ? slot.report : null
  return { report, history, fixed, applyReport, refresh }
}

/**
 * The agent hand-off for one app: set when a terminal opens, finished when the
 * report comes back clean. Each app keeps its own, restored on switch.
 */
export function useDragnetWork(appId: number | null, pushToast: (text: string) => void) {
  const [working, setWorkingState] = useState<Working | null>(null)
  const workingRef = useRef<Working | null>(null)

  const set = useCallback((id: number, w: Working | null) => {
    workingRef.current = w
    writeWorking(id, w)
    setWorkingState(w)
  }, [])

  useEffect(() => {
    const w = readWorking(appId)
    workingRef.current = w
    setWorkingState(w)
  }, [appId])

  const finish = useCallback(
    (id: number, to: number | null) => {
      const w = workingRef.current
      if (!w) return
      set(id, null)
      pushToast(`Done. Exposure ${w.from ?? 'not measured'} → ${to ?? 'not measured'}`)
    },
    [set, pushToast],
  )

  return { working, set, finish }
}

/** A note is about AI triage if the core names it; the core owns the wording. */
function isTriageNote(n: string) {
  return /\b(ai|triage|llm|chunks?)\b/i.test(n)
}

/** Drop the leading "AI triage:" the screen already says, keep the facts. */
function tidyTriageNote(n: string) {
  const stripped = n.replace(/^\s*(?:(?:ai|llm)[\s-]*)?triage(?:d)?\s*[:\-–—]?\s*/i, '').trim()
  return stripped || n.trim()
}

/** The AI-triage notes as one line; every other note as it is. */
export function splitNotes(notes: string[]) {
  const triage = notes.filter(isTriageNote).map(tidyTriageNote).filter(Boolean).join(' · ')
  return { triage, other: notes.filter((n) => !isTriageNote(n)) }
}
