import { useEffect, useRef, useState } from 'react'
import { ChevronDown } from 'lucide-react'
import type { AgentsResponse } from '../../lib/api'
import { AgentPicker } from '../dragnet/AgentPicker'
import type { AgentChoice } from '../dragnet/NextStep'
import { Button } from '../ui/button'

/**
 * The Carbon split button. It is the shared picker in a popover that opens
 * upward: the only place Carbon uses it is the sticky action bar at the bottom
 * of the screen, where a downward panel would fall off the viewport. The
 * remembered agent and model live in localStorage via useAgentChoice, so the
 * choice is the same one Dragnet and Tripwire use.
 */
export function AgentLaunch({
  agents,
  choice,
  disabled,
  busy,
  onChoice,
  onLaunch,
}: {
  agents: AgentsResponse | null
  choice: AgentChoice | null
  disabled: boolean
  busy: boolean
  onChoice: (c: AgentChoice) => void
  onLaunch: (c: AgentChoice) => void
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
      <Button variant="primary" disabled>
        Agent launcher not available: restart Sentinel
      </Button>
    )
  }

  const noTerminal = !agents.terminal.found
  const agentName = choice
    ? (agents.agents.find((a) => a.id === choice.agent)?.name ?? choice.agent)
    : ''
  const chosenText = choice
    ? choice.model
      ? `${agentName} · ${choice.model}`
      : agentName
    : 'choose agent'

  function close(refocus: boolean) {
    setOpen(false)
    if (refocus) window.requestAnimationFrame(() => chevron.current?.focus())
  }

  return (
    <div className="flex flex-col items-end gap-1">
      <div ref={wrap} className="relative inline-flex">
        <Button
          type="button"
          variant="primary"
          disabled={disabled || noTerminal || busy}
          loading={busy}
          onClick={() => (choice ? onLaunch(choice) : setOpen((o) => !o))}
        >
          Harden with my agent
          <span className="font-mono text-[11px] font-normal opacity-70">{chosenText}</span>
        </Button>
        <Button
          ref={chevron}
          type="button"
          variant="primary"
          className="w-9 border-l-0 px-0"
          aria-label="Choose the agent and model"
          aria-haspopup="dialog"
          aria-expanded={open}
          disabled={noTerminal || busy}
          onClick={() => setOpen((o) => !o)}
        >
          <ChevronDown className="size-4" strokeWidth={1.5} aria-hidden />
        </Button>
        {open && (
          <div className="absolute bottom-full right-0 z-40 mb-2">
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
