import { useCallback, useEffect, useRef, useState } from 'react'
import {
  api,
  type LineupCase,
  type NightscopeHit,
} from '../lib/api'
import { useAppSelection } from '../lib/appSelection'
import type { AppView } from '../lib/useApps'
import type { CoreStatus } from '../lib/useCore'
import { Button } from '../components/ui/button'
import { Callout } from '../components/screen/Callout'
import { EmptyState } from '../components/screen/EmptyState'
import { Screen } from '../components/screen/Panel'
import { Step } from '../components/screen/Step'
import { CasesList, CompareForm } from '../components/lineup/CompareForm'
import { CaseView } from '../components/lineup/CaseView'
import { clearLineupPrefill, peekLineupPrefill } from '../components/lineup/prefill'
import { readProblem, type LineupProblem } from '../components/lineup/format'
import { navigateTo } from '../components/perimeter/nav'

/**
 * Copies → Lineup: found a copy? The desk takes a suspect, the case view shows
 * what proves it and drafts the notice for whoever hosts it. One app for the
 * whole shell, one form, and every block says what it is doing.
 */
export function Lineup({ apps, status }: { apps: AppView[]; status: CoreStatus }) {
  const { selectedId, setSelectedId } = useAppSelection()
  const app = apps.find((a) => a.id === selectedId)
  const [prefill, setPrefill] = useState(() => peekLineupPrefill())
  const [caseId, setCaseId] = useState<number | null>(prefill?.caseId ?? null)
  // The hand-off's auto-run applies to its own case, once.
  const [autoRun, setAutoRun] = useState(prefill?.autoRun === true)
  const [cases, setCases] = useState<LineupCase[]>([])
  const [casesLoading, setCasesLoading] = useState(false)
  const [casesProblem, setCasesProblem] = useState<LineupProblem | null>(null)
  const [filter, setFilter] = useState<'open' | 'all'>('open')
  const [newHits, setNewHits] = useState(0)
  const casesSeq = useRef(0)

  // The hand-off is consumed once this mount has it; the box is module state.
  useEffect(() => {
    clearLineupPrefill()
  }, [])

  // A hand-off follows its app, so the shell selector and the screen agree.
  useEffect(() => {
    if (prefill?.appId !== undefined && prefill.appId !== selectedId) setSelectedId(prefill.appId)
  }, [prefill, selectedId, setSelectedId])

  const loadCases = useCallback(
    async (appId: number): Promise<LineupCase[]> => {
      const mine = ++casesSeq.current
      setCasesLoading(true)
      try {
        const list = await api.lineupCases(appId)
        if (mine !== casesSeq.current) return []
        setCases(Array.isArray(list) ? list : [])
        setCasesProblem(null)
        return list
      } catch (e) {
        if (mine !== casesSeq.current) return []
        setCases([])
        setCasesProblem(readProblem(e))
        return []
      } finally {
        if (mine === casesSeq.current) setCasesLoading(false)
      }
    },
    [],
  )

  useEffect(() => {
    setCases([])
    setCasesProblem(null)
    setNewHits(0)
    if (selectedId === null || status !== 'online') return
    let alive = true
    void (async () => {
      const list = await loadCases(selectedId)
      if (!alive) return
      try {
        const hits: NightscopeHit[] = await api.nightscopeHits(selectedId, 50)
        if (!alive) return
        // The core files a Nightscope case with the hit's URL as its reference.
        const handled = new Set(
          list
            .filter((c) => c.source === 'nightscope' && c.sourceRef)
            .map((c) => c.sourceRef as string),
        )
        setNewHits(hits.filter((h) => !handled.has(h.url) && !handled.has(String(h.id))).length)
      } catch {
        /* Nightscope may be locked or absent; the desk does not need it. */
      }
    })()
    return () => {
      alive = false
    }
  }, [selectedId, status, loadCases])

  const blurb = 'Found a copy? Lineup gathers the proof and drafts the notice for whoever hosts it.'

  if (status !== 'online') {
    return (
      <EmptyState title="The Vantage core is not running">
        <p>{blurb}</p>
        <p className="mt-2">
          Lineup reads comparisons and cases from the local core on :7710. Start Sentinel and this screen fills in.
        </p>
      </EmptyState>
    )
  }

  if (!app) {
    return (
      <EmptyState
        title={apps.length === 0 ? 'No app to compare yet' : 'No app selected'}
        action={
          apps.length === 0 ? (
            <Button variant="secondary" onClick={() => navigateTo('apps')}>
              Open Apps
            </Button>
          ) : undefined
        }
      >
        <p>{blurb}</p>
        <p className="mt-2">
          {apps.length === 0
            ? 'Add the app you want to protect, then compare a copy against it.'
            : 'Pick an app in the bar above; Lineup compares that app.'}
        </p>
      </EmptyState>
    )
  }

  if (caseId !== null) {
    return (
      <Screen label="Lineup">
        <CaseView
          app={app}
          caseId={caseId}
          status={status}
          autoRun={autoRun}
          onBack={() => {
            setAutoRun(false)
            setCaseId(null)
            void loadCases(app.id)
          }}
          onDeleted={() => {
            setAutoRun(false)
            setCaseId(null)
            void loadCases(app.id)
          }}
        />
      </Screen>
    )
  }

  return (
    <Screen label="Lineup">
      <Step id="lineup-compare" step={1} title="Compare a suspect" description={blurb}>
        {prefill?.origin && (
          <Callout>
            From {prefill.origin.source === 'perimeter' ? 'a Perimeter session' : prefill.origin.source}
            {prefill.origin.sourceRef ? (
              <>
                : <span className="font-mono text-ivory">{prefill.origin.sourceRef}</span>
              </>
            ) : null}
            . Enter where their copy is; the case keeps this link.
          </Callout>
        )}

        <CompareForm
          app={app}
          initialSuspect={prefill?.suspect}
          origin={prefill?.origin}
          onRan={(_report, ranCase) => {
            // The hand-off has been used: the case now carries its origin.
            setPrefill(null)
            if (ranCase !== null) {
              setCaseId(ranCase)
              void loadCases(app.id)
              return
            }
            void loadCases(app.id).then((list) => {
              if (list.length > 0) setCaseId(list[0].id)
            })
          }}
        />
      </Step>

      <CasesList
        cases={cases}
        loading={casesLoading}
        problem={casesProblem}
        filter={filter}
        onFilter={setFilter}
        onOpen={(id) => {
          setAutoRun(false)
          setCaseId(id)
        }}
        onRefresh={() => void loadCases(app.id)}
        nightscope={
          newHits > 0
            ? { count: newHits, onReview: () => navigateTo('copies', 'nightscope') }
            : null
        }
      />
    </Screen>
  )
}
