import { useEffect, useId, useRef, useState } from 'react'
import type { KeyboardEvent } from 'react'
import { AnimatePresence, motion, useReducedMotion } from 'motion/react'
import { ChevronDown, CircleCheck, EllipsisVertical } from 'lucide-react'
import type { Finding } from '../../lib/api'
import { confidenceLabel, effortOf, gainLine, plainTitle, shortLocation } from '../../lib/findings'
import { cn } from '../../lib/utils'
import { Badge } from '../ui/badge'
import { Collapse } from '../ui/collapse'

type RowActions = {
  hasFolder: boolean
  onFixWithAgent: (f: Finding) => void
  onFixAuto: (f: Finding) => void
  onCopyFix: (f: Finding) => void
  onDismiss: (f: Finding) => void
  /** A structural finding: listed, not scored, and only copyable. */
  structural?: boolean
}

/** Ember only for critical, gold for high, ash for the rest. */
const pipTone: Record<Finding['severity'], string> = {
  critical: 'bg-ember',
  high: 'bg-gold',
  medium: 'bg-ash',
  low: 'bg-ash',
}

const severityWord: Record<Finding['severity'], string> = {
  critical: 'Critical',
  high: 'High',
  medium: 'Medium',
  low: 'Low',
}

const noteTone = {
  amber: { text: 'text-amber' },
  verdigris: { text: 'text-verdigris' },
} as const

/** An open finding: a disclosure row with one actions menu. */
export function FindingRow({ finding: f, ...actions }: RowActions & { finding: Finding }) {
  const [open, setOpen] = useState(false)
  const panelId = useId()
  const title = plainTitle[f.category]
  const auto = effortOf(f) === 'auto'
  const structural = actions.structural === true

  return (
    <li>
      <div className="flex items-stretch">
        <button
          type="button"
          aria-expanded={open}
          aria-controls={open ? panelId : undefined}
          onClick={() => setOpen((o) => !o)}
          className="flex min-w-0 flex-1 flex-col gap-2 py-3 pl-1 pr-1 text-left transition-colors hover:bg-ivory/[0.03] focus-visible:-outline-offset-2 focus-visible:outline-2 focus-visible:outline-gold sm:flex-row sm:items-center sm:gap-3 sm:pl-3"
        >
          <span className="flex min-w-0 flex-1 items-start gap-3 sm:items-center">
            <span aria-hidden className={cn('mt-1.5 size-2 shrink-0 rounded-full sm:mt-0', pipTone[f.severity])} />
            <span className="sr-only">{severityWord[f.severity]} severity: </span>
            <span className="min-w-0 flex-1">
              <span className={cn('block text-[13px] sm:truncate', structural ? 'text-ash' : 'text-ivory')}>{title}</span>
              <span className="block text-[12px] text-ash sm:truncate">{gainLine[f.category]}</span>
              <span className="block break-all font-mono text-[11px] text-ash-dim sm:truncate">{shortLocation(f)}</span>
            </span>
          </span>
          <span className="flex shrink-0 items-center gap-1.5 pl-5 sm:pl-0">
            {f.confidence && (
              <Badge
                tone="ash"
                className={cn('px-1.5 py-0.5 text-[10px]', f.confidence === 'possible' && 'opacity-60')}
                title={confidenceLabel[f.confidence].hint}
              >
                {confidenceLabel[f.confidence].label}
              </Badge>
            )}
            {f.accepted && (
              <Badge tone="ash" className="px-1.5 py-0.5 text-[10px]" title="You accepted this risk. It still counts in Exposure.">
                Accepted
              </Badge>
            )}
            {!structural && (
              <Badge
                tone={auto ? 'gold' : 'ash'}
                className="px-1.5 py-0.5 text-[10px]"
                title={auto ? 'Dragnet can apply this fix itself' : 'A coding agent makes this fix'}
              >
                {auto ? 'Automatic' : 'Agent'}
              </Badge>
            )}
          </span>
          <ChevronDown
            aria-hidden
            strokeWidth={1.5}
            className={cn('size-4 shrink-0 text-ash transition-transform', open && 'rotate-180')}
          />
        </button>
        <div className="relative flex shrink-0 items-start pt-1 sm:items-center sm:pt-0">
          <ActionsMenu finding={f} {...actions} />
        </div>
      </div>
      <Collapse open={open} id={panelId}>
        <div className="border-t border-seam/60 py-4 pl-1 sm:pl-3">
          <p className="scroll-thin max-h-40 overflow-auto whitespace-pre-wrap break-all py-1 font-mono text-[11px] text-ivory/90">
            {f.evidence}
          </p>
          <div className="mt-3 grid gap-4 md:grid-cols-2">
            <Note label="Why it matters" tone="amber">
              {f.why}
            </Note>
            <Note label="Fix" tone="verdigris">
              {f.fix}
            </Note>
          </div>
        </div>
      </Collapse>
    </li>
  )
}

function Note({
  label,
  tone,
  children,
}: {
  label: string
  tone: keyof typeof noteTone
  children: string
}) {
  const t = noteTone[tone]
  return (
    <div>
      <div className={cn('text-[12px] font-medium', t.text)}>{label}</div>
      <p className="mt-1 text-[13px] leading-[1.55] text-ivory">{children}</p>
    </div>
  )
}

type MenuItem = { key: string; label: string; disabled?: boolean; hint?: string; run: () => void }

/**
 * One quiet "⋯" button and a small menu. Closes on Escape, Tab, outside press
 * and after a choice; focus returns to the button so a dialog it opens has a
 * place to go back to.
 */
function ActionsMenu({ finding: f, ...actions }: RowActions & { finding: Finding }) {
  const [open, setOpen] = useState(false)
  const reduce = useReducedMotion()
  const trigger = useRef<HTMLButtonElement>(null)
  const menu = useRef<HTMLDivElement>(null)
  const title = plainTitle[f.category]
  const { hasFolder } = actions

  const items: MenuItem[] = actions.structural
    ? [{ key: 'copy', label: 'Copy fix', run: () => actions.onCopyFix(f) }]
    : [
        {
          key: 'agent',
          label: 'Fix with agent',
          disabled: !hasFolder,
          hint: hasFolder ? undefined : 'Needs a source folder',
          run: () => actions.onFixWithAgent(f),
        },
        ...(effortOf(f) === 'auto' && hasFolder
          ? [{ key: 'auto', label: 'Fix…', run: () => actions.onFixAuto(f) }]
          : []),
        { key: 'copy', label: 'Copy fix', run: () => actions.onCopyFix(f) },
        { key: 'dismiss', label: 'Not an issue', run: () => actions.onDismiss(f) },
      ]

  useEffect(() => {
    if (!open) return
    menu.current?.querySelector<HTMLElement>('[role="menuitem"]')?.focus()
    function onPointerDown(e: PointerEvent) {
      const t = e.target as Node
      if (menu.current?.contains(t) || trigger.current?.contains(t)) return
      setOpen(false)
    }
    document.addEventListener('pointerdown', onPointerDown)
    return () => document.removeEventListener('pointerdown', onPointerDown)
  }, [open])

  function close(returnFocus: boolean) {
    setOpen(false)
    if (returnFocus) trigger.current?.focus()
  }

  function choose(item: MenuItem) {
    if (item.disabled) return
    // Focus moves first so the button, not the item about to unmount, is what a dialog returns to.
    trigger.current?.focus()
    setOpen(false)
    item.run()
  }

  function onMenuKeyDown(e: KeyboardEvent<HTMLDivElement>) {
    const els = Array.from(menu.current?.querySelectorAll<HTMLElement>('[role="menuitem"]') ?? [])
    const i = els.indexOf(document.activeElement as HTMLElement)
    const last = els.length - 1
    switch (e.key) {
      case 'Escape':
      case 'Tab':
        close(true)
        break
      case 'ArrowDown':
        els[i >= last ? 0 : i + 1]?.focus()
        break
      case 'ArrowUp':
        els[i <= 0 ? last : i - 1]?.focus()
        break
      case 'Home':
        els[0]?.focus()
        break
      case 'End':
        els[last]?.focus()
        break
      default:
        return
    }
    e.preventDefault()
    e.stopPropagation()
  }

  return (
    <>
      <button
        ref={trigger}
        type="button"
        aria-label={`Actions for ${title}`}
        aria-haspopup="menu"
        aria-expanded={open}
        onClick={() => setOpen((o) => !o)}
        onKeyDown={(e) => {
          if (e.key !== 'ArrowDown') return
          e.preventDefault()
          setOpen(true)
        }}
        className="flex size-10 items-center justify-center text-ash transition-colors hover:text-ivory focus-visible:-outline-offset-2 focus-visible:outline-2 focus-visible:outline-gold md:size-9"
      >
        <EllipsisVertical aria-hidden strokeWidth={1.5} className="size-4" />
      </button>
      <AnimatePresence>
        {open && (
          <motion.div
            key="menu"
            ref={menu}
            role="menu"
            aria-label={`Actions for ${title}`}
            onKeyDown={onMenuKeyDown}
            initial={reduce ? { opacity: 0 } : { opacity: 0, y: 2, scale: 0.98 }}
            animate={reduce ? { opacity: 1 } : { opacity: 1, y: 0, scale: 1 }}
            exit={reduce ? { opacity: 0 } : { opacity: 0, y: 2, scale: 0.98 }}
            transition={{ duration: reduce ? 0 : 0.12, ease: 'easeOut' }}
            className="absolute right-0 top-full z-20 mt-1 w-56 max-w-[calc(100vw-3rem)] border border-seam bg-panel py-1 shadow-[0_12px_32px_rgba(0,0,0,0.6)]"
          >
          {items.map((item) => (
            <button
              key={item.key}
              type="button"
              role="menuitem"
              aria-disabled={item.disabled || undefined}
              title={item.hint}
              onClick={() => choose(item)}
              className="flex min-h-10 w-full flex-col items-start justify-center px-3 py-2 text-left text-[13px] text-ivory transition-colors hover:bg-raised focus-visible:bg-raised focus-visible:-outline-offset-2 focus-visible:outline-2 focus-visible:outline-gold aria-disabled:cursor-not-allowed aria-disabled:text-ash-dim"
            >
              {item.label}
              {item.disabled && item.hint && <span className="text-[11px] text-ash-dim">{item.hint}</span>}
            </button>
          ))}
          </motion.div>
        )}
      </AnimatePresence>
    </>
  )
}

/** A finding closed since the previous report: a check, struck through, no actions. */
export function FixedRow({ finding: f }: { finding: Finding }) {
  return (
    <div className="flex items-center gap-3 py-3 pl-1 sm:pl-3">
      <CircleCheck aria-hidden strokeWidth={1.5} className="size-4 shrink-0 text-verdigris" />
      <span className="sr-only">Fixed: </span>
      <span className="min-w-0 flex-1">
        <span className="block truncate text-[13px] text-ash line-through decoration-ash-dim">
          {plainTitle[f.category]}
        </span>
        <span className="block truncate font-mono text-[11px] text-ash-dim">{shortLocation(f)}</span>
      </span>
    </div>
  )
}
