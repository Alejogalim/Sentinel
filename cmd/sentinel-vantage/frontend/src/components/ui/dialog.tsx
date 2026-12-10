import * as DialogPrimitive from '@radix-ui/react-dialog'
import { X } from 'lucide-react'
import * as React from 'react'
import { cn } from '../../lib/utils'

export const DialogTrigger = DialogPrimitive.Trigger
export const DialogClose = DialogPrimitive.Close

/** Tracks the exit animation so Content and Overlay can fade out before Radix
    unmounts them. Without this a dialog snaps shut after opening smoothly. */
const ClosingContext = React.createContext(false)

export function Dialog({
  open,
  onOpenChange,
  onExitComplete,
  children,
}: React.ComponentProps<typeof DialogPrimitive.Root> & {
  /** Called once the exit animation has finished and the dialog has unmounted. */
  onExitComplete?: () => void
}) {
  const [mounted, setMounted] = React.useState(Boolean(open))
  const [closing, setClosing] = React.useState(false)
  // Keep the latest callback without making it an effect dependency, so a new
  // inline function on every render cannot restart the close timer.
  const exitComplete = React.useRef(onExitComplete)
  React.useEffect(() => {
    exitComplete.current = onExitComplete
  })

  // Controlled close: the parent flips `open` to false, we play the exit first,
  // then let Radix unmount. Without this the panel vanishes mid-transition.
  React.useEffect(() => {
    if (open) {
      setMounted(true)
      setClosing(false)
      return
    }
    if (!mounted) return
    setClosing(true)
    const timer = window.setTimeout(() => {
      setMounted(false)
      setClosing(false)
      exitComplete.current?.()
    }, 280)
    return () => window.clearTimeout(timer)
  }, [open, mounted])

  return (
    <DialogPrimitive.Root open={mounted} onOpenChange={onOpenChange}>
      <ClosingContext.Provider value={closing}>{children}</ClosingContext.Provider>
    </DialogPrimitive.Root>
  )
}

export function DialogContent({
  className,
  children,
  ...props
}: React.ComponentPropsWithoutRef<typeof DialogPrimitive.Content>) {
  const closing = React.useContext(ClosingContext)

  return (
    <DialogPrimitive.Portal>
      <DialogPrimitive.Overlay
        data-dialog-motion
        className={cn(
          'fixed inset-0 z-40 bg-void/80 [animation:dialog-overlay-in_180ms_ease-out]',
          'transition-opacity duration-[180ms] ease-out',
          closing && 'pointer-events-none opacity-0',
        )}
      />
      <DialogPrimitive.Content
        data-dialog-motion
        className={cn(
          'fixed left-1/2 top-1/2 z-50 w-[min(560px,calc(100vw-2rem))] -translate-x-1/2 -translate-y-1/2',
          'rounded-[10px] bg-basalt p-6 shadow-[0_24px_80px_rgba(0,0,0,0.55)]',
          '[animation:dialog-panel-in_240ms_cubic-bezier(0.22,1,0.36,1)]',
          'transition-[opacity,scale,transform] duration-[240ms] ease-[cubic-bezier(0.22,1,0.36,1)]',
          closing && 'pointer-events-none scale-[0.96] opacity-0 [transform:translateY(6px)] [animation:none]',
          className,
        )}
        {...props}
      >
        {children}
        <DialogPrimitive.Close
          className="absolute right-4 top-4 rounded p-1 text-ash transition-colors hover:text-ivory focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-gold"
          aria-label="Close"
        >
          <X className="size-4" strokeWidth={1.5} aria-hidden />
        </DialogPrimitive.Close>
      </DialogPrimitive.Content>
    </DialogPrimitive.Portal>
  )
}

export function DialogTitle({
  className,
  ...props
}: React.ComponentPropsWithoutRef<typeof DialogPrimitive.Title>) {
  return (
    <DialogPrimitive.Title
      className={cn('pr-8 text-[15px] font-medium text-ivory', className)}
      {...props}
    />
  )
}

export function DialogDescription({
  className,
  ...props
}: React.ComponentPropsWithoutRef<typeof DialogPrimitive.Description>) {
  return (
    <DialogPrimitive.Description
      className={cn('mt-1 text-[13px] leading-[1.55] text-ash', className)}
      {...props}
    />
  )
}
