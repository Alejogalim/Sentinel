import { useEffect, useRef, useState } from 'react'
import { ChevronDown } from 'lucide-react'
import type { AgentsResponse } from '../../lib/api'
import { AgentPicker } from '../dragnet/AgentPicker'
import type { AgentChoice } from '../dragnet/NextStep'
import { Button } from '../ui/button'
import { cn } from '../../lib/utils'

/**
 * The agent split button: the shared picker in a popover, plus the remembered
 * agent and model from useAgentChoice so the choice is the same one Dragnet and
 * Tripwire use. Carbon shows it in three places — the empty state ("Analyze
 * with my agent"), the plan's action bar ("Harden with my agent") and beside
 * Rescan ("Re-analyze with my agent") — so the label, weight and the side the
 * panel opens on are props, and the first two keep the action-bar defaults.
 */
export function AgentLaunch({
  agents,
  choice,
  disabled,
  busy,
  onChoice,
  onLaunch,
  label = 'Harden with my agent',
  variant = 'primary',
  placement = 'up',
  align = 'end',
  dense = false,
  wide = false,
  size = 'md',
}: {
  agents: AgentsResponse | null
  choice: AgentChoice | null
  disabled: boolean
  busy: boolean
  onChoice: (c: AgentChoice) => void
  onLaunch: (c: AgentChoice) => void
  /** The action on the button; the picker's chevron sits beside it. */
  label?: string
  variant?: 'primary' | 'secondary'
  /** "up" keeps the panel inside the viewport above the sticky action bar. */
  placement?: 'up' | 'down'
  align?: 'start' | 'end' | 'center'
  /** A narrow column: show the agent's name only, and nothing until one is chosen. */
  dense?: boolean
  /** Fill the width its column gives it (the empty state's two options line up). */
  wide?: boolean
  size?: 'sm' | 'md' | 'lg'
}) {
  const [open, setOpen] = useState(false)
  const wrap = useRef<HTMLDivElement>(null)
  const chevron = useRef<HTMLButtonElement>(null)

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
      <Button
        variant={variant}
        size={size}
        className={cn('whitespace-nowrap', wide && 'min-w-[15rem]')}
        disabled
        title="Restart Sentinel to find the agents on this machine"
      >
        {label} — agents not available
      </Button>
    )
  }

  const noTerminal = !agents.terminal.found
  const agentName = choice
    ? (agents.agents.find((a) => a.id === choice.agent)?.name ?? choice.agent)
    : ''
  const chosenText = choice
    ? dense
      ? agentName
      : choice.model
        ? `${agentName} · ${choice.model}`
        : `${agentName} · default model`
    : dense
      ? ''
      : 'choose agent'

  function close(refocus: boolean) {
    setOpen(false)
    if (refocus) window.requestAnimationFrame(() => chevron.current?.focus())
  }

  return (
    <div
      className={cn(
        'flex flex-col gap-1',
        align === 'center' ? 'items-center' : align === 'start' ? 'items-start' : 'items-end',
      )}
    >
      <div ref={wrap} className="relative inline-flex">
        <Button
          type="button"
          variant={variant}
          size={size}
          className={cn('whitespace-nowrap', wide && 'min-w-[calc(15rem-2.25rem)]')}
          title={choice ? undefined : 'Choose the agent and model'}
          disabled={disabled || noTerminal || busy}
          loading={busy}
          onClick={() => (choice ? onLaunch(choice) : setOpen((o) => !o))}
        >
          {label}
          {chosenText && (
            <span className="whitespace-nowrap font-mono text-[11px] font-normal opacity-70">
              {chosenText}
            </span>
          )}
        </Button>
        <Button
          ref={chevron}
          type="button"
          variant={variant}
          size={size}
          className="w-9 border-l-0 px-0 whitespace-nowrap"
          aria-label={`Choose the agent and model for ${label}`}
          aria-haspopup="dialog"
          aria-expanded={open}
          disabled={noTerminal || busy}
          onClick={() => setOpen((o) => !o)}
        >
          <ChevronDown className="size-4" strokeWidth={1.5} aria-hidden />
        </Button>
        {open && (
          <div
            className={cn(
              'absolute z-40 text-left',
              placement === 'up' ? 'bottom-full mb-2' : 'top-full mt-2',
              align === 'center' ? 'left-1/2 -translate-x-1/2' : align === 'start' ? 'left-0' : 'right-0',
            )}
          >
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
        <p
          className={cn(
            'max-w-[36ch] text-[11px] leading-relaxed text-ash',
            align === 'center' && 'text-center',
          )}
        >
          No terminal found on this machine, so your agent cannot start. Set SENTINEL_TERMINAL, then
          try again.
        </p>
      )}
    </div>
  )
}
