import { cva, type VariantProps } from 'class-variance-authority'
import * as React from 'react'
import { cn } from '../../lib/utils'

const buttonVariants = cva(
  'inline-flex items-center justify-center gap-2 rounded-md text-sm font-medium disabled:pointer-events-none disabled:opacity-50 [&_svg]:size-4 [&_svg]:shrink-0',
  {
    variants: {
      variant: {
        // The light-up fill lives in styles.css (.btn-fill): a pseudo-element and
        // split colour timing that utilities cannot express.
        primary:
          'btn-fill [--btn-fill:var(--color-gold)] border border-gold/70 bg-void/70 text-gold hover:border-gold',
        secondary: 'btn-fill [--btn-fill:var(--color-gold)] border border-seam bg-raised text-ivory',
        ghost:
          'btn-fill [--btn-fill:color-mix(in_oklab,var(--color-gold)_14%,transparent)] [--btn-hover-color:var(--color-gold-bright)] text-ash',
        danger:
          'btn-fill [--btn-fill:var(--color-ember)] border border-ember/60 text-ember hover:border-ember',
      },
      size: {
        sm: 'h-8 px-3',
        md: 'h-9 px-4',
        lg: 'h-10 px-5',
        icon: 'size-9',
      },
    },
    defaultVariants: { variant: 'secondary', size: 'md' },
  },
)

export type ButtonProps = React.ButtonHTMLAttributes<HTMLButtonElement> &
  VariantProps<typeof buttonVariants> & {
    /** Shows a spinner, marks the control busy, and blocks repeats. */
    loading?: boolean
  }

export const Button = React.forwardRef<HTMLButtonElement, ButtonProps>(
  ({ className, variant, size, loading, disabled, children, ...props }, ref) => (
    <button
      ref={ref}
      className={cn(buttonVariants({ variant, size }), className)}
      disabled={disabled || loading}
      aria-busy={loading || undefined}
      {...props}
    >
      {loading && (
        <span
          aria-hidden
          className="size-3 shrink-0 animate-spin rounded-full border-2 border-current border-t-transparent"
        />
      )}
      {children}
    </button>
  ),
)
Button.displayName = 'Button'
