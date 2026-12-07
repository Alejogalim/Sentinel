import { ChevronDown } from 'lucide-react'
import type { SelectHTMLAttributes } from 'react'
import { cn } from '../../lib/utils'

/**
 * A native select with the platform chrome removed.
 *
 * macOS paints a `<select>` itself: a grey gradient bezel with an up/down
 * stepper, and no CSS background or border is honoured. In the Wails webview
 * that reads as a foreign control dropped into the bar, so the closed control
 * is drawn here — background, border, radius, padding and one chevron — while
 * the element stays a real `<select>`, which keeps keyboard, screen-reader and
 * type-ahead behaviour for free. The open menu is still the platform's, which
 * is what users expect.
 */
export function Select({
  className,
  wrapperClassName,
  children,
  ...rest
}: SelectHTMLAttributes<HTMLSelectElement> & {
  /** Layout for the wrapper, e.g. `w-full`. */
  wrapperClassName?: string
}) {
  return (
    <span className={cn('relative inline-flex items-center', wrapperClassName)}>
      <select
        {...rest}
        className={cn(
          'w-full appearance-none [-webkit-appearance:none] rounded-md border border-seam/60 bg-panel',
          'text-[12px] text-ivory disabled:opacity-60',
          'focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-gold',
          className,
        )}
      >
        {children}
      </select>
      <ChevronDown
        aria-hidden
        strokeWidth={1.5}
        className="pointer-events-none absolute right-2 top-1/2 size-3.5 -translate-y-1/2 text-ash"
      />
    </span>
  )
}
