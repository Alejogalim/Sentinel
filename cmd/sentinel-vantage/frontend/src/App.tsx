import { AnimatePresence, motion, useReducedMotion } from 'motion/react'
import { useMemo, useState } from 'react'
import { AddAppDialog } from './components/AddAppDialog'
import { Badge } from './components/ui/badge'
import { Button } from './components/ui/button'
import { Apps } from './screens/Apps'
import { Carbon } from './screens/Carbon'
import { FeatureScreen } from './screens/features'
import { Dragnet } from './screens/Dragnet'
import { Lineup } from './screens/Lineup'
import { Maze } from './screens/Maze'
import { Nightscope } from './screens/Nightscope'
import { Overclock } from './screens/Overclock'
import { Tripwire } from './screens/Tripwire'
import { Vantage } from './screens/Vantage'
import { Witness } from './screens/Witness'
import Monitor from './screens/Monitor'
import { Settings } from './screens/Settings'
import {
  Wizard,
  markWizardCompleted,
  resetWizard,
  wizardCompleted,
} from './screens/Wizard'
import { useApps } from './lib/useApps'
import { useCore, type CoreStatus } from './lib/useCore'
import { useEvents } from './lib/useEvents'
import { cn } from './lib/utils'

type Mode = 'simple' | 'advanced'
type Screen =
  | { id: 'apps' }
  | { id: 'vantage' }
  | { id: 'dragnet' }
  | { id: 'perimeter' }
  | { id: 'tripwire' }
  | { id: 'maze' }
  | { id: 'witness' }
  | { id: 'lineup' }
  | { id: 'nightscope' }
  | { id: 'carbon' }
  | { id: 'overclock' }
  | { id: 'settings' }

const nav: {
  id: Screen['id']
  label: string
  section: 'overview' | 'vantage' | 'sentinel' | 'account'
}[] = [
  { id: 'apps', label: 'Apps', section: 'overview' },
  // Two features, two groups: Vantage attacks the app, Sentinel defends it.
  { id: 'vantage', label: 'Attack simulation', section: 'vantage' },
  { id: 'dragnet', label: 'Dragnet', section: 'sentinel' },
  { id: 'perimeter', label: 'Perimeter', section: 'sentinel' },
  { id: 'tripwire', label: 'Tripwire', section: 'sentinel' },
  { id: 'maze', label: 'Maze', section: 'sentinel' },
  { id: 'witness', label: 'Witness', section: 'sentinel' },
  { id: 'lineup', label: 'Lineup', section: 'sentinel' },
  { id: 'nightscope', label: 'Nightscope', section: 'sentinel' },
  { id: 'carbon', label: 'Carbon', section: 'sentinel' },
  { id: 'overclock', label: 'Overclock', section: 'account' },
]

const simpleScreens: Screen['id'][] = [
  'apps',
  'vantage',
  'dragnet',
  'perimeter',
  'overclock',
  'settings',
]

export default function App() {
  const [mode, setMode] = useState<Mode>(() => {
    // Remember the mode: a reload used to drop an Advanced user back into setup.
    try {
      return localStorage.getItem('sentinel.mode.v1') === 'advanced' ? 'advanced' : 'simple'
    } catch {
      return 'simple'
    }
  })

  function changeMode(next: Mode) {
    setMode(next)
    try {
      localStorage.setItem('sentinel.mode.v1', next)
    } catch {
      /* storage disabled: the session keeps the mode in memory */
    }
    if (next === 'advanced') {
      // Choosing Advanced is leaving setup on purpose, however you got there.
      markWizardCompleted()
      setWizardDone(true)
    }
  }
  const [screen, setScreen] = useState<Screen['id']>('apps')
  const [addOpen, setAddOpen] = useState(false)
  /** Simple mode opens on the three-step setup until it has been finished or skipped. */
  const [wizardDone, setWizardDone] = useState(wizardCompleted)

  const core = useCore()
  const events = useEvents(core.status)
  const { apps, addApp, removeApp, error } = useApps(core.status)

  const visible = useMemo(
    () => nav.filter((n) => mode === 'advanced' || simpleScreens.includes(n.id)),
    [mode],
  )

  /** Setup replaces the Apps screen only in Simple mode, and only once. */
  const inSetup = mode === 'simple' && !wizardDone && screen === 'apps'
  const reduceMotion = useReducedMotion()

  function finishSetup() {
    markWizardCompleted()
    setWizardDone(true)
    setScreen('apps')
  }

  function switchToAdvanced() {
    // Leaving setup on purpose counts as done: coming back must not trap anyone.
    markWizardCompleted()
    setWizardDone(true)
    setMode('advanced')
  }

  function restartSetup() {
    resetWizard()
    setWizardDone(false)
    setMode('simple')
    setScreen('apps')
  }

  return (
    <div className="flex h-full min-h-screen bg-void text-ivory">
      <aside className="flex w-60 shrink-0 flex-col border-r border-seam bg-basalt/40">
        <div className="flex items-center gap-3 px-5 py-5">
          <span
            aria-hidden
            className="gold-metal flex size-9 items-center justify-center rounded-lg text-sm font-bold text-black"
          >
            S
          </span>
          <div className="leading-tight">
            <div className="font-display text-sm tracking-wide">Sentinel</div>
            <div className="text-[11px] text-ash">Vantage</div>
          </div>
        </div>

        <nav className="flex-1 space-y-6 px-3 py-2">
          {(['overview', 'vantage', 'sentinel', 'account'] as const).map((section) => {
            const items = visible.filter((n) => n.section === section)
            if (items.length === 0) return null
            return (
              <div key={section}>
                <div className="px-2 pb-1.5 text-[10px] font-semibold uppercase tracking-widest text-ash">
                  {section === 'overview'
                    ? 'Overview'
                    : section === 'vantage'
                      ? 'Vantage'
                      : section === 'sentinel'
                        ? 'Sentinel'
                        : 'Account'}
                </div>
                <div className="space-y-0.5">
                  {items.map((item) => (
                    <button
                      key={item.id}
                      onClick={() => setScreen(item.id)}
                      aria-current={screen === item.id ? 'page' : undefined}
                      className={cn(
                        'w-full rounded-md px-2.5 py-2 text-left text-sm transition-colors',
                        screen === item.id
                          ? 'bg-raised text-ivory'
                          : 'text-ash hover:bg-raised/60 hover:text-ivory',
                      )}
                    >
                      {item.label}
                    </button>
                  ))}
                </div>
              </div>
            )
          })}
        </nav>

        <div className="border-t border-seam px-3 py-3">
          <button
            onClick={() => setScreen('settings')}
            className={cn(
              'w-full rounded-md px-2.5 py-2 text-left text-sm',
              screen === 'settings' ? 'bg-raised text-ivory' : 'text-ash hover:text-ivory',
            )}
          >
            Settings
          </button>
          <div className="mt-2 flex items-center gap-2 px-2.5 py-1">
            <span
              aria-hidden
              className={cn(
                'size-1.5 rounded-full',
                core.status === 'online' ? 'bg-gold' : 'bg-ash/40',
              )}
            />
            <span className="text-[11px] text-ash">
              {core.status === 'online' ? 'core online' : core.status === 'connecting' ? 'connecting' : 'core offline'}
            </span>
          </div>
        </div>
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex items-center justify-between gap-4 border-b border-seam px-8 py-3">
          <div className="text-xs text-ash">
            {inSetup
              ? apps.length === 0
                ? 'No app added yet'
                : `${apps.length} app${apps.length === 1 ? '' : 's'} added`
              : apps.length === 0
                ? 'Nothing protected yet'
                : `${apps.length} app${apps.length === 1 ? '' : 's'} protected`}
          </div>
          <div className="flex items-center gap-3">
            <ModeToggle mode={mode} onChange={changeMode} />
            {!inSetup && (
              <Button variant="primary" size="sm" onClick={() => setAddOpen(true)}>
                Add app
              </Button>
            )}
          </div>
        </header>

        <main className="scroll-thin flex-1 overflow-y-auto px-8 py-7">
          <AnimatePresence mode="wait">
            <motion.div
              key={screen + mode + (inSetup ? '-setup' : '')}
              initial={reduceMotion ? false : { opacity: 0, y: 6 }}
              animate={{ opacity: 1, y: 0 }}
              exit={reduceMotion ? { opacity: 1 } : { opacity: 0, y: -4 }}
              transition={reduceMotion ? { duration: 0 } : { duration: 0.16, ease: 'easeOut' }}
              className="max-w-5xl"
            >
              {inSetup && (
                <Wizard
                  apps={apps}
                  status={core.status}
                  onAdd={addApp}
                  onFinish={finishSetup}
                  onOpenReport={() => {
                    finishSetup()
                    setScreen('dragnet')
                  }}
                  onSwitchToAdvanced={switchToAdvanced}
                />
              )}
              {screen === 'apps' && !inSetup && (
                <Apps
                  apps={apps}
                  status={core.status}
                  error={error}
                  coreError={core.lastError}
                  onAdd={() => setAddOpen(true)}
                  onRemove={removeApp}
                />
              )}
              {screen === 'vantage' && <Vantage apps={apps} status={core.status} />}
              {screen === 'dragnet' && <Dragnet apps={apps} status={core.status} />}
              {screen === 'maze' && <Maze apps={apps} status={core.status} />}
              {screen === 'witness' && <Witness apps={apps} status={core.status} />}
              {screen === 'tripwire' && <Tripwire apps={apps} status={core.status} />}
              {screen === 'lineup' && <Lineup apps={apps} status={core.status} />}
              {screen === 'nightscope' && (
                <Nightscope
                  apps={apps}
                  status={core.status}
                  onOpenLineup={() => setScreen('lineup')}
                />
              )}
              {screen === 'carbon' && <Carbon status={core.status} />}
              {screen === 'perimeter' && <Monitor status={core.status} />}
              {screen === 'overclock' && <Overclock status={core.status} />}
              {screen === 'settings' && (
                <Settings
                  status={core.status}
                  version={core.version}
                  events={events.state}
                  eventCount={events.count}
                  mode={mode}
                  onRestartSetup={mode === 'simple' ? restartSetup : undefined}
                />
              )}
              {screen !== 'apps' &&
                screen !== 'settings' &&
                screen !== 'dragnet' &&
                screen !== 'maze' &&
                screen !== 'witness' &&
                screen !== 'tripwire' &&
                screen !== 'lineup' &&
                screen !== 'nightscope' &&
                screen !== 'carbon' &&
                screen !== 'perimeter' &&
                screen !== 'overclock' && <FeatureScreen screenKey={screen} />}
            </motion.div>
          </AnimatePresence>
        </main>
      </div>

      <AddAppDialog open={addOpen} onOpenChange={setAddOpen} onAdd={addApp} />
    </div>
  )
}

function ModeToggle({ mode, onChange }: { mode: Mode; onChange: (m: Mode) => void }) {
  return (
    <div className="flex rounded-md border border-seam p-0.5" role="tablist" aria-label="Mode">
      {(['simple', 'advanced'] as Mode[]).map((m) => (
        <button
          key={m}
          role="tab"
          aria-selected={mode === m}
          onClick={() => onChange(m)}
          className={cn(
            'rounded px-2.5 py-1 text-xs capitalize',
            mode === m ? 'bg-raised text-ivory' : 'text-ash hover:text-ivory',
          )}
        >
          {m}
        </button>
      ))}
    </div>
  )
}

export function CoreStatusBadge({ status }: { status: CoreStatus }) {
  return <Badge tone={status === 'online' ? 'gold' : 'ash'}>{status}</Badge>
}
