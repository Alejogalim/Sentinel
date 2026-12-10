import { useCallback, useEffect, useRef, useState } from 'react'
import {
  api,
  type CoreEvent,
  type PerimeterActivity,
  type PerimeterClient,
  type PerimeterNeedsYou,
  type PerimeterOverview,
  type PerimeterSelfTest,
} from '../lib/api'
import { useAppSelection } from '../lib/appSelection'
import { useApps } from '../lib/useApps'
import { useCore } from '../lib/useCore'
import { useEvents } from '../lib/useEvents'
import { openExternal } from '../lib/openExternal'
import { Button } from '../components/ui/button'
import { Callout } from '../components/screen/Callout'
import { EmptyState } from '../components/screen/EmptyState'
import { Screen } from '../components/screen/Panel'
import { Step } from '../components/screen/Step'
import { ClientDrawer } from '../components/perimeter/ClientDrawer'
import { ClientsPanel, type PerimeterWindow } from '../components/perimeter/ClientsPanel'
import { NeedsYou } from '../components/perimeter/NeedsYou'
import { OUTCOME_KINDS, Outcomes, type ActivityWindow } from '../components/perimeter/Outcomes'
import { OutcomeToast } from '../components/perimeter/OutcomeToast'
import { PerimeterSetup } from '../components/perimeter/PerimeterSetup'
import { PolicyPanel } from '../components/perimeter/PolicyPanel'
import { ProtectionStrip } from '../components/perimeter/ProtectionStrip'
import { SelfTestResult } from '../components/perimeter/SelfTestResult'
import { num, problemOf, shortId } from '../components/perimeter/format'
import { navigateTo } from '../components/perimeter/nav'

function describeOutcome(event: CoreEvent, who: string): string {
  switch (event.kind) {
    case 'stopped':
      return `${who} was stopped: it crossed the records budget.`
    case 'canary_served':
      return `${who} received a record carrying a mark.`
    case 'attack':
      return `${who} sent an attack; the gateway refused it.`
    case 'allowed':
      return `${who} was allowed through for seven days.`
    case 'forgotten':
      return `${who} was forgotten: its counters and marks state were cleared.`
    case 'upstream_down':
      return 'Your app stopped answering the gateway.'
    case 'upstream_up':
      return 'Your app is answering the gateway again.'
    case 'tarpit':
      return `${who} was slowed down by the tarpit.`
    case 'decoy_hit':
      return `${who} asked for a decoy route.`
    default:
      return `${who}: ${event.kind}`
  }
}

/**
 * Live → Perimeter: one app's gateway, in the order a person acts on it — what is
 * protecting it, what needs them, who it is serving, what happened, and the policy
 * behind it. Every number is the gateway's; every block says when it is loading,
 * empty, or failed.
 */
export function Monitor() {
  const core = useCore()
  const { selectedId } = useAppSelection()
  const { apps } = useApps(core.status)
  const app = apps.find((a) => a.id === selectedId)

  const [overview, setOverview] = useState<PerimeterOverview | null>(null)
  const [overviewLoading, setOverviewLoading] = useState(false)
  const [overviewError, setOverviewError] = useState<string | null>(null)

  const [clientsWindow, setClientsWindow] = useState<PerimeterWindow>('15m')
  const [clients, setClients] = useState<PerimeterClient[]>([])
  const [clientsLoading, setClientsLoading] = useState(false)
  const [clientsError, setClientsError] = useState<string | null>(null)

  const [activityWindow, setActivityWindow] = useState<ActivityWindow>('24h')
  const [activity, setActivity] = useState<PerimeterActivity | null>(null)
  const [activityLoading, setActivityLoading] = useState(false)
  const [activityError, setActivityError] = useState<string | null>(null)
  const [quiet24, setQuiet24] = useState<{ stopped: number; marks: number; attacks: number } | null>(null)

  const [outcomeEvents, setOutcomeEvents] = useState<CoreEvent[]>([])
  const [toast, setToast] = useState<{ text: string; client?: string } | null>(null)
  const [drawerClient, setDrawerClient] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)

  const [selfTest, setSelfTest] = useState<PerimeterSelfTest | null>(null)
  const [selfTestError, setSelfTestError] = useState<string | null>(null)
  const [selfTestBusy, setSelfTestBusy] = useState(false)
  const [needsBusy, setNeedsBusy] = useState(false)

  const overviewSeq = useRef(0)
  const clientsSeq = useRef(0)
  const activitySeq = useRef(0)
  const clientsRef = useRef<PerimeterClient[]>([])
  const setupRef = useRef<HTMLDivElement | null>(null)
  const refreshTimer = useRef<number | undefined>(undefined)
  clientsRef.current = clients

  const connected = Boolean(overview?.connected)

  const loadOverview = useCallback(async () => {
    if (selectedId === null || core.status !== 'online') {
      setOverview(null)
      setOverviewLoading(false)
      return
    }
    const mine = ++overviewSeq.current
    setOverviewLoading(true)
    try {
      const next = await api.perimeterOverview(selectedId)
      if (mine !== overviewSeq.current) return
      setOverview(next)
      setOverviewError(null)
    } catch (e) {
      if (mine !== overviewSeq.current) return
      setOverview(null)
      setOverviewError(problemOf(e))
    } finally {
      if (mine === overviewSeq.current) setOverviewLoading(false)
    }
  }, [selectedId, core.status])

  const loadClients = useCallback(async () => {
    if (selectedId === null) return
    const mine = ++clientsSeq.current
    setClientsLoading(true)
    try {
      const next = await api.perimeterClients(selectedId, clientsWindow)
      if (mine !== clientsSeq.current) return
      setClients(next.clients ?? [])
      setClientsError(null)
    } catch (e) {
      if (mine !== clientsSeq.current) return
      setClients([])
      setClientsError(problemOf(e))
    } finally {
      if (mine === clientsSeq.current) setClientsLoading(false)
    }
  }, [selectedId, clientsWindow])

  const loadActivity = useCallback(async () => {
    if (selectedId === null) return
    const mine = ++activitySeq.current
    setActivityLoading(true)
    try {
      const next = await api.perimeterActivity(selectedId, activityWindow)
      if (mine !== activitySeq.current) return
      setActivity(next)
      setActivityError(null)
    } catch (e) {
      if (mine !== activitySeq.current) return
      setActivity(null)
      setActivityError(problemOf(e))
    } finally {
      if (mine === activitySeq.current) setActivityLoading(false)
    }
  }, [selectedId, activityWindow])

  // A different app is a different gateway: nothing from the last one survives.
  useEffect(() => {
    setOverview(null)
    setOverviewError(null)
    setClients([])
    setClientsError(null)
    setActivity(null)
    setActivityError(null)
    setQuiet24(null)
    setOutcomeEvents([])
    setToast(null)
    setDrawerClient(null)
    setNotice(null)
    setSelfTest(null)
    setSelfTestError(null)
  }, [selectedId])

  useEffect(() => {
    if (selectedId === null || core.status !== 'online') {
      setOverview(null)
      return
    }
    void loadOverview()
    const id = window.setInterval(() => void loadOverview(), 10000)
    return () => {
      window.clearInterval(id)
      overviewSeq.current++
    }
  }, [loadOverview, selectedId, core.status])

  useEffect(() => {
    if (selectedId === null || !connected) {
      setClients([])
      return
    }
    void loadClients()
    const id = window.setInterval(() => void loadClients(), 5000)
    return () => {
      window.clearInterval(id)
      clientsSeq.current++
    }
  }, [loadClients, selectedId, connected])

  useEffect(() => {
    if (selectedId === null || !connected) {
      setActivity(null)
      setQuiet24(null)
      return
    }
    void loadActivity()
    const id = window.setInterval(() => void loadActivity(), 15000)
    return () => {
      window.clearInterval(id)
      activitySeq.current++
    }
  }, [loadActivity, selectedId, connected])

  // The quiet sentence is about 24 h. When the chart is already on 24 h its buckets
  // are that answer; otherwise ask for one more window rather than guess.
  useEffect(() => {
    if (!connected || selectedId === null) {
      setQuiet24(null)
      return
    }
    if (activityWindow === '24h') {
      if (activity?.window !== '24h') return
      const buckets = activity.buckets ?? []
      setQuiet24({
        stopped: buckets.reduce((n, b) => n + (b.stopped ?? 0), 0),
        marks: buckets.reduce((n, b) => n + (b.marks ?? 0), 0),
        attacks: buckets.reduce((n, b) => n + (b.attacks ?? 0), 0),
      })
      return
    }
    let alive = true
    api
      .perimeterActivity(selectedId, '24h')
      .then((next) => {
        if (!alive) return
        const buckets = next.buckets ?? []
        setQuiet24({
          stopped: buckets.reduce((n, b) => n + (b.stopped ?? 0), 0),
          marks: buckets.reduce((n, b) => n + (b.marks ?? 0), 0),
          attacks: buckets.reduce((n, b) => n + (b.attacks ?? 0), 0),
        })
      })
      .catch(() => {
        if (alive) setQuiet24(null)
      })
    return () => {
      alive = false
    }
  }, [activity, activityWindow, connected, selectedId])

  const connectedRef = useRef(false)
  connectedRef.current = connected

  const refreshAfterOutcome = useCallback(() => {
    if (refreshTimer.current) window.clearTimeout(refreshTimer.current)
    refreshTimer.current = window.setTimeout(() => {
      void loadOverview()
      void loadClients()
      void loadActivity()
    }, 500)
  }, [loadOverview, loadClients, loadActivity])

  useEffect(
    () => () => {
      if (refreshTimer.current) window.clearTimeout(refreshTimer.current)
    },
    [],
  )

  useEvents(
    connected ? core.status : 'connecting',
    connected && selectedId !== null ? `/api/perimeter/stream?app=${selectedId}` : '/api/perimeter/stream',
    (event) => {
      if (!connectedRef.current || selectedId === null || !OUTCOME_KINDS[event.kind]) return
      setOutcomeEvents((prev) => [event, ...prev].slice(0, 50))
      const hit = event.client ? clientsRef.current.find((c) => c.id === event.client) : null
      const who = hit?.uaLabel || (event.client ? shortId(event.client) : 'A client')
      setToast({ text: describeOutcome(event, who), client: event.client })
      refreshAfterOutcome()
    },
  )

  const runSelfTest = useCallback(async () => {
    if (selectedId === null || selfTestBusy) return
    setSelfTestBusy(true)
    setSelfTestError(null)
    try {
      const res = await api.perimeterSelftest(selectedId)
      setSelfTest(res)
      void loadOverview()
    } catch (e) {
      setSelfTest(null)
      setSelfTestError(problemOf(e))
    } finally {
      setSelfTestBusy(false)
    }
  }, [selectedId, selfTestBusy, loadOverview])

  const allowToolingClient = useCallback(
    async (clientId: string, label: string) => {
      if (selectedId === null) return
      if (!clientId.trim()) {
        setNotice('The core did not name a client to allow. Open Clients and pick the one to allow.')
        return
      }
      const who = label || clientId
      if (
        !window.confirm(
          `Allow ${who} for 7 days? It will skip Perimeter's records budgets until then.`,
        )
      ) {
        return
      }
      setNeedsBusy(true)
      setNotice(null)
      try {
        await api.perimeterAllow(selectedId, clientId, 168)
        setNotice(`Allowed ${who} for 7 days.`)
        void loadOverview()
        void loadClients()
      } catch (e) {
        setNotice(problemOf(e))
      } finally {
        setNeedsBusy(false)
      }
    },
    [selectedId, loadOverview, loadClients],
  )

  function runNeeds(item: PerimeterNeedsYou) {
    switch (item.action.trim().toLowerCase()) {
      case 'selftest':
        void runSelfTest()
        return
      case 'resign':
        navigateTo('live', 'maze')
        return
      case 'allow':
        void allowToolingClient(item.clientId ?? '', item.label ?? '')
        return
      case 'retry':
      case 'check':
        setNotice(null)
        void loadOverview()
        return
      default:
        setupRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' })
    }
  }

  function afterChange(message: string) {
    setToast(null)
    setNotice(message)
    void loadOverview()
    void loadClients()
    void loadActivity()
  }

  const publicUrl = overview?.status?.publicUrl || overview?.target?.publicUrl || ''
  const appName = app?.name || overview?.status?.app || 'this app'
  const noServer = overview !== null && !overview.hasServer
  const needs = overview?.hasServer ? (overview.needsYou ?? []) : []
  // "Needs you" is numbered only when it has something to show, so the later steps move with it.
  const needsStep = needs.length > 0 ? 2 : null
  const clientsStep = needsStep === null ? 2 : 3
  const outcomesStep = clientsStep + 1

  return (
    <Screen label="Perimeter">
      {core.status !== 'online' ? (
        <EmptyState title="The Vantage core is not running">
          Perimeter is read through the local core on :7710. Start Sentinel and this screen fills in from the
          gateway.
        </EmptyState>
      ) : selectedId === null ? (
        <EmptyState
          title={apps.length === 0 ? 'No app to protect yet' : 'No app selected'}
          action={
            apps.length === 0 ? (
              <Button variant="secondary" onClick={() => navigateTo('apps')}>
                Open Apps
              </Button>
            ) : undefined
          }
        >
          {apps.length === 0
            ? 'Add the app whose server you want a gateway in front of. Perimeter reads it from the core.'
            : 'Pick an app in the bar above; Perimeter follows the app the whole shell has selected.'}
        </EmptyState>
      ) : overviewError ? (
        <EmptyState
          title="Perimeter is not available from this core"
          action={
            <Button variant="secondary" onClick={() => void loadOverview()}>
              Try again
            </Button>
          }
        >
          <p role="alert" className="text-ember">
            {overviewError}
          </p>
        </EmptyState>
      ) : (
        <>
          <Step
            id="perimeter-step"
            step={1}
            title="Put Perimeter in front"
            description="If your app has a server, Perimeter sits in front of it: it stops whoever takes your data in bulk, marks what they took, and tells you."
            action={
              <>
                <Button
                  type="button"
                  variant="secondary"
                  size="sm"
                  disabled={!publicUrl}
                  title={publicUrl || 'Set the public URL in the setup card'}
                  onClick={() => publicUrl && openExternal(publicUrl)}
                >
                  Open protected app
                </Button>
                <Button
                  type="button"
                  variant="primary"
                  size="sm"
                  loading={selfTestBusy}
                  disabled={!connected || selfTestBusy}
                  onClick={() => void runSelfTest()}
                >
                  Run self-test
                </Button>
              </>
            }
          >
            <ProtectionStrip overview={overview} loading={overviewLoading} />

            {selfTestError && (
              <Callout tone="ember" role="alert" className="mt-4">
                {selfTestError}
              </Callout>
            )}
            {selfTest && <SelfTestResult result={selfTest} />}

            {notice && (
              <Callout role="status" className="mt-4 text-[12px]">
                {notice}
              </Callout>
            )}

            {noServer && (
              <div className="mt-5">
                <h3 className="text-[13px] font-medium text-ivory">No traffic to protect</h3>
                <p className="mt-1 max-w-[64ch] text-[13px] leading-[1.55] text-ash">
                  This app has no server URL — protect its files with Fortify.
                </p>
                <Button
                  className="mt-3"
                  variant="secondary"
                  onClick={() => navigateTo('fortify', 'dragnet')}
                >
                  Open Fortify
                </Button>
              </div>
            )}

            {overview && overview.hasServer && !connected &&
              (overview.target?.kind === 'local' ? (
                <div className="mt-5">
                  <h3 className="text-[13px] font-medium text-ivory">The local gateway is not answering</h3>
                  <p className="mt-1 max-w-[64ch] text-[13px] leading-[1.55] text-ash">
                    Perimeter runs next to your app. Start it on{' '}
                    <span className="font-mono text-ivory">{overview.target.adminUrl || 'the local admin port'}</span>{' '}
                    and this screen fills in.
                  </p>
                  {overview.target.lastError && (
                    <p role="alert" className="mt-2 text-[12px] text-ember">
                      {overview.target.lastError}
                    </p>
                  )}
                  <Button
                    className="mt-3"
                    variant="secondary"
                    size="sm"
                    onClick={() => void loadOverview()}
                  >
                    Retry
                  </Button>
                </div>
              ) : (
                <div ref={setupRef} className="mt-5">
                  <PerimeterSetup
                    key={selectedId ?? 'none'}
                    appId={selectedId ?? 0}
                    appName={appName}
                    appUrl={app?.url}
                    hasFolder={Boolean(app?.hasFolder)}
                    overview={overview}
                    onChanged={() => void loadOverview()}
                    onSelfTest={() => void runSelfTest()}
                    selfTestBusy={selfTestBusy}
                    selfTestDone={selfTest !== null}
                  />
                </div>
              ))}
          </Step>

          {needsStep !== null && (
            <Step
              id="perimeter-step"
              step={needsStep}
              title="Needs you"
              description={`${num(needs.length)} to do.`}
            >
              <NeedsYou items={needs} busy={needsBusy || selfTestBusy} onAction={runNeeds} />
            </Step>
          )}

          {connected && (
            <>
              <Step
                id="perimeter-step"
                step={clientsStep}
                title="Clients"
                description={
                  clientsLoading && clients.length === 0
                    ? 'Reading clients…'
                    : `${num(clients.length)} in the last ${clientsWindow}.`
                }
              >
                <ClientsPanel
                  clients={clients}
                  window={clientsWindow}
                  onWindowChange={setClientsWindow}
                  loading={clientsLoading}
                  error={clientsError}
                  onRetry={() => void loadClients()}
                  onOpen={setDrawerClient}
                  selectedId={drawerClient}
                />
              </Step>

              <Step
                id="perimeter-step"
                step={outcomesStep}
                title="What happened"
                description="Outcomes only."
              >
                <Outcomes
                  activity={activity}
                  window={activityWindow}
                  onWindowChange={setActivityWindow}
                  loading={activityLoading}
                  error={activityError}
                  onRetry={() => void loadActivity()}
                  events={outcomeEvents}
                  clients={clients}
                  quiet24={quiet24}
                  onOpenClient={setDrawerClient}
                />
              </Step>

              {selectedId !== null && <PolicyPanel key={selectedId} appId={selectedId} step={outcomesStep + 1} />}
            </>
          )}
        </>
      )}

      <ClientDrawer
        appId={selectedId ?? 0}
        clientId={drawerClient}
        onClose={() => setDrawerClient(null)}
        onChanged={afterChange}
      />

      {toast && (
        <OutcomeToast
          text={toast.text}
          onOpen={() => {
            if (toast.client) setDrawerClient(toast.client)
            setToast(null)
          }}
          onDismiss={() => setToast(null)}
        />
      )}
    </Screen>
  )
}
