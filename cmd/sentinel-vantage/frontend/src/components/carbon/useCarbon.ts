import { useCallback, useEffect, useRef, useState } from 'react'
import {
  api,
  CoreError,
  type CarbonJob,
  type CarbonJobKind,
  type CarbonMeasurement,
  type CarbonPlan,
  type CarbonVerifyResult,
} from '../../lib/api'
import type { CoreStatus } from '../../lib/useCore'

/**
 * What the screen says when something is refused or fails: a plain sentence,
 * a next step, and — when the core gave one — the raw cause, shown only inside
 * a "Technical details" disclosure. A raw error never becomes the headline.
 */
export type CarbonProblem = {
  message: string
  hint: string
  unavailable: boolean
  detail?: string
}

const isMissingRoute = (status: number) => status === 404 || status === 501

/**
 * The core answers {"error": "..."}; lib/api turns that into a CoreError. A
 * core built before the Carbon v2 routes is a normal state while the Go side
 * lands, so a missing route becomes a sentence, not an error page.
 */
export function readCarbonProblem(e: unknown): CarbonProblem {
  if (e instanceof CoreError) {
    const said = e.message.trim()
    if (isMissingRoute(e.status) && !/app not found|no plan|no job/i.test(said)) {
      return {
        message: 'This build of the core has no Carbon v2 routes yet.',
        hint: 'Rebuild the core after the Go side ships its routes; the screen starts working then.',
        unavailable: true,
      }
    }
    if (/folder/i.test(said)) {
      return {
        message: 'Carbon needs the app’s source folder.',
        hint: 'Add the folder where the code lives on the Apps screen, then scan again.',
        unavailable: false,
      }
    }
    if (/already running/i.test(said)) {
      return {
        message: 'A run is already in progress for this app.',
        hint: 'Only one scan, measure or check runs at a time. The steps below track the live one.',
        unavailable: false,
      }
    }
    if (/no plan|scan first/i.test(said)) {
      return {
        message: 'There is no plan to check yet.',
        hint: 'Scan the app first, then hand the plan to your agent.',
        unavailable: false,
      }
    }
    if (/app not found/i.test(said)) {
      return {
        message: 'That app no longer exists.',
        hint: 'Pick another app, or add this one again on the Apps screen.',
        unavailable: false,
      }
    }
    if (/no ai provider|no model/i.test(said)) {
      return {
        message: 'No AI provider is configured.',
        hint: 'Carbon falls back to its built-in checklist. Add a model in Settings for a plan tailored by the model.',
        unavailable: false,
      }
    }
    return {
      message: 'The core could not do that.',
      hint: 'Nothing was changed in your app. Try again; if it keeps failing, the core log on :7710 has the reason.',
      unavailable: false,
      detail: said || `The core answered ${e.status}.`,
    }
  }
  const said = e instanceof Error ? e.message.trim() : ''
  return {
    message: 'The core did not answer.',
    hint: 'Carbon works through the core on :7710. Start it with make dev and try again.',
    unavailable: false,
    ...(said ? { detail: said } : {}),
  }
}

type Snapshot = {
  plan: CarbonPlan | null
  measurements: CarbonMeasurement[]
  verify: CarbonVerifyResult | null
  job: CarbonJob | null
  /** The first load finished (or failed); the screen can stop saying "looking". */
  loaded: boolean
  unavailable: boolean
  problem: CarbonProblem | null
}

const emptySnapshot: Snapshot = {
  plan: null,
  measurements: [],
  verify: null,
  job: null,
  loaded: false,
  unavailable: false,
  problem: null,
}

/**
 * Everything Carbon knows about one app, plus the job that is running it.
 * Long work is one job per app: the hook polls its step list every second and
 * re-reads the plan, measurements and last verify when it ends.
 */
export function useCarbon(appId: number | null, status: CoreStatus) {
  const [snap, setSnap] = useState<Snapshot>(emptySnapshot)
  const [starting, setStarting] = useState<CarbonJobKind | null>(null)
  /** A refused start or launch, kept next to the action that failed. */
  const [actionError, setActionError] = useState<CarbonProblem | null>(null)
  const seq = useRef(0)
  const appRef = useRef(appId)
  appRef.current = appId

  const refresh = useCallback(async (id: number, quiet = false) => {
    const token = ++seq.current
    if (!quiet) setSnap((s) => ({ ...s, loaded: false, problem: null }))

    const [planR, measurementsR, verifyR, jobR] = await Promise.allSettled([
      api.carbonPlan(id),
      api.carbonMeasurements(id),
      api.carbonVerifyResult(id),
      api.carbonJob(id),
    ])
    if (token !== seq.current || appRef.current !== id) return

    // The measurements route is the one that always succeeds on a core with
    // Carbon v2. Its 404 means the routes are not built yet, not "no plan".
    if (measurementsR.status === 'rejected') {
      const reason = measurementsR.reason
      if (reason instanceof CoreError && isMissingRoute(reason.status)) {
        setSnap({ ...emptySnapshot, loaded: true, unavailable: true })
        return
      }
      setSnap({ ...emptySnapshot, loaded: true, problem: readCarbonProblem(reason) })
      return
    }

    const problems: CarbonProblem[] = []
    let plan: CarbonPlan | null = null
    if (planR.status === 'fulfilled') plan = planR.value
    else if (!(planR.reason instanceof CoreError && planR.reason.status === 404)) {
      problems.push(readCarbonProblem(planR.reason))
    }

    let verify: CarbonVerifyResult | null = null
    if (verifyR.status === 'fulfilled') verify = verifyR.value
    else if (!(verifyR.reason instanceof CoreError && verifyR.reason.status === 404)) {
      problems.push(readCarbonProblem(verifyR.reason))
    }

    const measurements = Array.isArray(measurementsR.value) ? measurementsR.value : []
    setSnap((prev) => ({
      plan,
      measurements,
      verify,
      job:
        jobR.status === 'fulfilled'
          ? jobR.value
          : jobR.reason instanceof CoreError && jobR.reason.status === 404
            ? null
            : prev.job,
      loaded: true,
      unavailable: false,
      problem: problems[0] ?? null,
    }))
  }, [])

  useEffect(() => {
    if (status !== 'online' || appId === null) {
      seq.current++
      setSnap(emptySnapshot)
      setActionError(null)
      return
    }
    void refresh(appId)
  }, [appId, status, refresh])

  const running = snap.job?.state === 'running'

  useEffect(() => {
    if (status !== 'online' || appId === null || !running) return
    let alive = true
    const timer = window.setInterval(() => {
      api.carbonJob(appId).then(
        (job) => {
          if (!alive || appRef.current !== appId) return
          setSnap((s) => ({ ...s, job }))
          if (job.state !== 'running') void refresh(appId, true)
        },
        (e) => {
          // A blip retries on the next tick. A 404 means the register is gone
          // (the core restarted mid-job): re-read the stored data and stop
          // pretending a job is still running.
          if (!alive || appRef.current !== appId) return
          if (e instanceof CoreError && e.status === 404) void refresh(appId, true)
        },
      )
    }, 1000)
    return () => {
      alive = false
      window.clearInterval(timer)
    }
  }, [appId, status, running, refresh])

  const start = useCallback(
    async (kind: CarbonJobKind, opts?: { consent?: boolean; ids?: string[] }) => {
      const id = appRef.current
      if (id === null || starting !== null) return
      setStarting(kind)
      setActionError(null)
      try {
        const job =
          kind === 'scan'
            ? await api.carbonScan(id, opts?.consent)
            : kind === 'measure'
              ? await api.carbonMeasure(id)
              : await api.carbonVerify(id, opts?.ids)
        if (appRef.current !== id) return
        setSnap((s) => ({ ...s, job, loaded: true, unavailable: false, problem: null }))
      } catch (e) {
        // A second start while one runs is a 409 that carries the live job:
        // adopt it instead of calling it an error.
        if (e instanceof CoreError && e.status === 409) {
          const body = e.body as { job?: CarbonJob } | null
          if (body?.job && appRef.current === id) {
            setSnap((s) => ({ ...s, job: body.job!, loaded: true, problem: null }))
            return
          }
        }
        if (appRef.current === id) setActionError(readCarbonProblem(e))
      } finally {
        setStarting(null)
      }
    },
    [starting],
  )

  return {
    ...snap,
    starting,
    actionError,
    start,
    refresh: () => (appId === null ? Promise.resolve() : refresh(appId)),
    clearActionError: () => setActionError(null),
  }
}
