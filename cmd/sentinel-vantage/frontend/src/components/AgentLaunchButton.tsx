import { useEffect, useRef, useState } from 'react'
import { ChevronDown } from 'lucide-react'
import type { AgentsResponse } from '../lib/api'
import { AgentPicker } from './dragnet/AgentPicker'
import type { AgentChoice } from './dragnet/NextStep'
import { Button } from './ui/button'

/**
 * The one split button that hands work to the user's own coding agent: the
 * remembered agent and model launch on a plain press, and the chevron opens the
 * picker. Fortify's protections and Tripwire both use it, so the control, its
 * keyboard handling and its states are the same on both screens.
 *
 * The parent owns the launch: `onLaunch` runs the request and decides whether to
 * keep the choice; `onChoice` is called when the user saves a choice instead.
 */
export function AgentLaunchButton({
  agents,
  choice,
  disabled,
  onChoice,
  onLaunch,
  label = 'Hand to agent',
  pickerLabel = 'Change the agent and model',
  unavailableLabel = 'Agent launcher not available: restart Sentinel',
  variant = 'secondary',
}: {
  /** The core's agent list; null when it did not answer. */
  agents: AgentsResponse | null
  /** The remembered choice; null before the first one. */
  choice: AgentChoice | null
  /** The parent has nothing to hand over yet. */
  disabled: boolean
  onChoice: (c: AgentChoice) => void
  onLaunch: (c: AgentChoice) => void
  /** The primary button's words. */
  label?: string
  /** The chevron's accessible name. */
  pickerLabel?: string
  unavailableLabel?: string
  /** The split button's fill: `secondary` in Fortify, `primary` where injecting is the main action. */
  variant?: 'primary' | 'secondary'
}) {
  const [open, setOpen] = useState(false)
  const wrap = useRef<HTMLDivElement>(null)
  const chevron = useRef<HTMLButtonElement>(null)

  // An outside press closes the picker, as the split button in NextStep does.
  useEffect(() => {
    if (!open) return
    function outside(e: MouseEvent) {
      if (!wrap.current?.contains(e.target as Node)) setOpen(false)
    }
    document.addEventListener('mousedown', outside)
    return () => document.removeEventListener('mousedown', outside)
  }, [open])

  if (!agents) {
    return (
      <Button type="button" variant="secondary" disabled>
        {unavailableLabel}
      </Button>
    )
  }

  const noTerminal = !agents.terminal.found
  const agentName = choice
    ? (agents.agents.find((a) => a.id === choice.agent)?.name ?? choice.agent)
    : ''
  const chosenText = choice ? (choice.model ? `${agentName} · ${choice.model}` : agentName) : 'choose agent'

  /** Escape and "Just save" put focus back on the chevron that opened the panel. */
  function close(refocus: boolean) {
    setOpen(false)
    if (refocus) window.requestAnimationFrame(() => chevron.current?.focus())
  }

  return (
    <div className="flex flex-col items-end gap-1">
      <div ref={wrap} className="relative inline-flex">
        <Button
          type="button"
          variant={variant}
          disabled={disabled || noTerminal}
          onClick={() => (choice ? onLaunch(choice) : setOpen((o) => !o))}
        >
          {label}
          <span className="font-mono text-[11px] font-normal opacity-70">{chosenText}</span>
        </Button>
        <Button
          ref={chevron}
          type="button"
          variant={variant}
          className="w-9 border-l-0 px-0"
          aria-label={pickerLabel}
          aria-haspopup="dialog"
          aria-expanded={open}
          disabled={noTerminal}
          onClick={() => setOpen((o) => !o)}
        >
          <ChevronDown className="size-4" strokeWidth={1.5} aria-hidden />
        </Button>
        {open && (
          <div className="absolute right-0 top-full z-40 mt-2">
            <AgentPicker
              agents={agents}
              choice={choice}
              canLaunch={!noTerminal}
              onUse={(c) => {
                close(false)
                onLaunch(c)
              }}
              onSave={(c) => {
                onChoice(c)
                close(true)
              }}
              onEscape={() => close(true)}
            />
          </div>
        )}
      </div>
      {noTerminal && (
        <p className="text-[11px] text-ash">No terminal found. Set SENTINEL_TERMINAL, then try again.</p>
      )}
    </div>
  )
}
