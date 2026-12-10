import { Check } from 'lucide-react'
import * as React from 'react'
import { cn } from '../../lib/utils'

/**
 * A selection box that belongs to a hairline UI. The native control is kept
 * (Space, Tab, focus and form submission stay native) but painted here:
 * WebKit draws its own grey rounded square and clamps the gold accent, which
 * is why accent-color looked foreign. The tick is a sibling so `peer-checked`
 * can fade it without a second input.
 */
export const Checkbox = React.forwardRef<
  HTMLInputElement,
  Omit<React.ComponentPropsWithoutRef<'input'>, 'type'>
>(({ className, ...props }, ref) => (
  <span className={cn('relative inline-flex size-4 shrink-0 align-middle', className)}>
    <input
      ref={ref}
      type="checkbox"
      className={cn(
        'peer size-4 cursor-pointer appearance-none rounded-[2px] border border-[var(--color-seam-lit)] bg-transparent transition-colors duration-100',
        'checked:border-gold checked:bg-gold/10',
        '[&:hover:not(:checked)]:border-ash-dim',
        'focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-gold',
        'disabled:cursor-not-allowed disabled:opacity-40',
      )}
      {...props}
    />
    <Check
      aria-hidden
      strokeWidth={3}
      className="pointer-events-none absolute inset-0 m-auto size-2.5 text-gold opacity-0 transition-opacity duration-100 peer-checked:opacity-100 peer-disabled:text-gold/40"
    />
  </span>
))
Checkbox.displayName = 'Checkbox'
