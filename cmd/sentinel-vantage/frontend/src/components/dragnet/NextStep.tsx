import { useEffect, useRef, useState, type ReactNode } from 'react'
import { AnimatePresence, motion, useReducedMotion } from 'motion/react'
import { Check, ChevronDown } from 'lucide-react'
import type { AgentInfo, AgentsResponse } from '../../lib/api'
import type { FindingCounts } from '../../lib/findings'
import { Button } from '../ui/button'
import { AgentPicker } from './AgentPicker'

export type AgentChoice = { agent: AgentInfo['id']; model: string }

/** A key cap hint. The screen binds the keys; this only shows them. */
function Kbd({ children }: { children: string }) {
  return (
    <kbd
      aria-hidden
      className="ml-1 rounded border border-current/40 px-1 font-mono text-[10px] leading-4 opacity-70"
    >
      {children}
    </kbd>
  )
}

/**
 * Fix-with-agent as a split button: the main part launches with the remembered
 * choice (or opens the picker on first use), the chevron opens the picker.
 */
function AgentSplit({
  label,
  variant,
  primaryKey,
  agents,
  choice,
  onLaunch,
  onSave,
}: {
  label: string
  variant: 'primary' | 'secondary'
  primaryKey: boolean
  agents: AgentsResponse | null
  choice: AgentChoice | null
  onLaunch: (c: AgentChoice) => void
  onSave: (c: AgentChoice) => void
}) {
  const [open, setOpen] = useState(false)
  const reduce = useReducedMotion()
  const wrapRef = useRef<HTMLDivElement>(null)
  const chevronRef = useRef<HTMLButtonElement>(null)

  useEffect(() => {
    if (!open) return
    function outside(e: MouseEvent) {
      if (!wrapRef.current?.contains(e.target as Node)) setOpen(false)
    }
    document.addEventListener('mousedown', outside)
    return () => document.removeEventListener('mousedown', outside)
  }, [open])

  if (!agents) {
    return (
      <Button variant={variant} disabled>
        Agent launcher not available: restart Sentinel
      </Button>
    )
  }

  const noTerminal = !agents.terminal.found
  const launchOff = noTerminal
  const agentName = choice ? (agents.agents.find((a) => a.id === choice.agent)?.name ?? choice.agent) : ''
  const chosenText = choice ? (choice.model ? `${agentName} · ${choice.model}` : agentName) : 'choose agent'

  function launch() {
    if (!choice) {
      setOpen(true)
      return
    }
    onLaunch(choice)
  }

  function close(focus: boolean) {
    setOpen(false)
    if (focus) chevronRef.current?.focus()
  }

  return (
    <div className="flex flex-col items-start gap-2">
      <div ref={wrapRef} className="relative inline-flex">
        <Button variant={variant} disabled={launchOff} onClick={launch} className="gap-2">
          <span>{label}</span>
          <span className="font-mono text-[11px] font-normal opacity-70">{chosenText}</span>
          {primaryKey && <Kbd>F</Kbd>}
        </Button>
        <Button
          ref={chevronRef}
          variant={variant}
          className="w-9 border-l-0 px-0"
          aria-label="Change agent and model"
          aria-haspopup="dialog"
          aria-expanded={open}
          onClick={() => setOpen((o) => !o)}
        >
          <ChevronDown className="size-4" strokeWidth={1.5} aria-hidden />
        </Button>
        <AnimatePresence>
          {open && (
            <motion.div
              key="picker"
              initial={reduce ? { opacity: 0 } : { opacity: 0, y: -4, scale: 0.98 }}
              animate={reduce ? { opacity: 1 } : { opacity: 1, y: 0, scale: 1 }}
              exit={reduce ? { opacity: 0 } : { opacity: 0, y: -4, scale: 0.98 }}
              transition={{ duration: reduce ? 0 : 0.14, ease: 'easeOut' }}
              className="absolute left-0 top-full z-40 mt-2"
            >
              <AgentPicker
                agents={agents}
                choice={choice}
                canLaunch={!launchOff}
                onUse={(c) => {
                  close(false)
                  onLaunch(c)
                }}
                onSave={(c) => {
                  close(true)
                  onSave(c)
                }}
                onEscape={() => close(true)}
              />
            </motion.div>
          )}
        </AnimatePresence>
      </div>
      {noTerminal && (
        <p className="text-[12px] text-ash">No terminal found. Set SENTINEL_TERMINAL or use Copy fix</p>
      )}
    </div>
  )
}

function Working({ onCheckNow }: { onCheckNow: () => void }) {
  return (
    <div role="status" className="flex flex-wrap items-center gap-3">
      <span aria-hidden className="size-2 shrink-0 animate-pulse rounded-full bg-gold motion-reduce:animate-none" />
      <p className="text-sm text-ivory">
        An agent is fixing this in your terminal. This screen updates by itself.
      </p>
      <div className="ml-auto flex gap-2">
        <Button variant="secondary" size="sm" onClick={onCheckNow}>
          Check now
        </Button>
      </div>
    </div>
  )
}

/**
 * The one thing to do next. The primary button depends on the state; the
 * Fix-with-agent split button is shared by every state that hands work to an agent.
 */
export function NextStep({
  state,
  hasFolder,
  counts,
  autofixable,
  agents,
  choice,
  error,
  onScan,
  onFixAuto,
  onFixWithAgent,
  onChangeChoice,
  onCheckNow,
}: {
  state: 'never' | 'scanning' | 'ready' | 'working' | 'clean'
  hasFolder: boolean
  counts: FindingCounts
  autofixable: number
  agents: AgentsResponse | null
  choice: AgentChoice | null
  error?: string | null
  onScan: () => void
  onFixAuto: () => void
  onFixWithAgent: (c: AgentChoice) => void
  onChangeChoice: (c: AgentChoice) => void
  onCheckNow: () => void
}) {
  const manual = counts.total - autofixable
  const agentProps = {
    agents,
    choice,
    onLaunch: onFixWithAgent,
    onSave: onChangeChoice,
  }

  let actions: ReactNode
  if (state === 'never') {
    actions = (
      <Button variant="primary" size="lg" onClick={onScan}>
        Scan now
        <Kbd>S</Kbd>
      </Button>
    )
  } else if (state === 'scanning') {
    actions = (
      <Button variant="secondary" loading>
        Scanning…
      </Button>
    )
  } else if (state === 'working') {
    actions = <Working onCheckNow={onCheckNow} />
  } else if (state === 'clean' || counts.total === 0) {
    actions = (
      <div className="flex flex-wrap items-center gap-3">
        <p className="flex items-center gap-2 text-sm text-verdigris">
          <Check className="size-4" strokeWidth={1.5} aria-hidden />
          Nothing left to fix
        </p>
      </div>
    )
  } else if (!hasFolder) {
    actions = (
      <div className="flex flex-wrap items-center gap-3">
        <p className="text-sm text-ash">Add the project folder to fix automatically</p>
      </div>
    )
  } else if (autofixable > 0) {
    actions = (
      <div className="flex flex-wrap items-start gap-3">
        <div className="flex flex-col items-start gap-2">
          <Button variant="primary" onClick={onFixAuto}>
            Fix {autofixable} automatically
            <Kbd>F</Kbd>
          </Button>
          <p className="text-[12px] text-ash">Fixed patches, no AI. You confirm before anything is written.</p>
        </div>
        {manual > 0 && (
          <AgentSplit
            {...agentProps}
            label={`Fix the other ${manual} with agent`}
            variant="secondary"
            primaryKey={false}
          />
        )}
      </div>
    )
  } else {
    actions = (
      <AgentSplit
        {...agentProps}
        label={`Fix ${counts.total} with agent`}
        variant="primary"
        primaryKey
      />
    )
  }

  return (
    <div className="flex flex-col gap-3">
      {actions}
      {error && (
        <p role="alert" className="text-[13px] text-ember">
          {error}
        </p>
      )}
    </div>
  )
}
