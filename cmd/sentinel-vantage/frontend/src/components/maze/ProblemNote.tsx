import { useId, useState, type ReactNode } from 'react'
import { ChevronDown } from 'lucide-react'
import { cn } from '../../lib/utils'
import { Collapse } from '../ui/collapse'

/** The core's raw words, never the headline: one disclosure, no stack in the page. */
export function TechnicalDetails({
  label = 'Technical details',
  children,
}: {
  label?: string
  children: ReactNode
}) {
  const [open, setOpen] = useState(false)
  const contentId = useId()
  return (
    <div className="mt-1.5">
      <button
        type="button"
        aria-expanded={open}
        aria-controls={contentId}
        onClick={() => setOpen((v) => !v)}
        className="flex w-fit cursor-pointer items-center gap-1 text-[11px] text-ash transition-colors hover:text-ivory focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-gold"
      >
        <ChevronDown
          className={cn('size-3 transition-transform duration-200', open && 'rotate-180')}
          strokeWidth={1.5}
          aria-hidden
        />
        {label}
      </button>
      <Collapse open={open} id={contentId}>
        <div className="mt-1.5 break-words font-mono text-[11px] leading-relaxed text-ash/90">
          {children}
        </div>
      </Collapse>
    </div>
  )
}

/**
 * A failure as one plain sentence, with the core's words behind the disclosure.
 * `tone` is ember only for a real attack or leak; a blocked publish is gold.
 */
export function ProblemNote({
  message,
  hint,
  detail,
  tone = 'gold',
  className,
  children,
}: {
  message: string
  hint?: string
  detail?: string
  tone?: 'gold' | 'ember' | 'seam'
  className?: string
  children?: React.ReactNode
}) {
  return (
    <div
      role="alert"
      className={cn(
        'border px-4 py-3',
        tone === 'ember' ? 'border-ember/40' : tone === 'gold' ? 'border-gold/40' : 'border-seam',
        className,
      )}
    >
      <p className={cn('text-sm', tone === 'ember' ? 'text-ember' : 'text-ivory')}>{message}</p>
      {hint && <p className="mt-1 text-[12px] leading-relaxed text-ash">{hint}</p>}
      {children}
      {detail && <TechnicalDetails>{detail}</TechnicalDetails>}
    </div>
  )
}
