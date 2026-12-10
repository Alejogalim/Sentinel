import { AnimatePresence, motion, useReducedMotion } from 'motion/react'
import { Check, ChevronDown } from 'lucide-react'
import {
  useCallback,
  useEffect,
  useId,
  useLayoutEffect,
  useRef,
  useState,
  type CSSProperties,
  type KeyboardEvent,
  type MouseEvent,
  type PointerEvent,
  type ReactNode,
} from 'react'
import { createPortal } from 'react-dom'
import { cn } from '../../lib/utils'

export type SelectOption<T extends string | number> = {
  value: T
  label: string
  hint?: string
  icon?: ReactNode
  disabled?: boolean
}

export type SelectProps<T extends string | number> = {
  value: T | null
  onChange: (value: T) => void
  options: SelectOption<T>[]
  'aria-label'?: string
  id?: string
  placeholder?: string
  disabled?: boolean
  className?: string
  size?: 'sm' | 'md'
  /** Which edge of the trigger the menu lines up with. */
  align?: 'left' | 'right'
  minMenuWidth?: number
  autoFocus?: boolean
}

const MENU_MAX_HEIGHT = 320
const MENU_GAP = 6
const EDGE = 8
const TYPE_AHEAD_MS = 600

const sizes = {
  sm: 'h-8 px-2.5 text-[12px]',
  md: 'h-9 px-3 text-[13px]',
}

/**
 * A dark listbox that replaces the native select, which WebKitGTK paints as a white box
 * with unreadable text. Focus stays on the trigger (combobox pattern); the menu is a
 * portal with fixed positioning, so dialogs and overflow clipping cannot cut it off.
 */
export function Select<T extends string | number>({
  value,
  onChange,
  options,
  'aria-label': ariaLabel,
  id,
  placeholder,
  disabled = false,
  className,
  size = 'md',
  align = 'left',
  minMenuWidth,
  autoFocus,
}: SelectProps<T>) {
  const [open, setOpen] = useState(false)
  const [active, setActive] = useState(-1)
  const [placement, setPlacement] = useState<CSSProperties | null>(null)
  const triggerRef = useRef<HTMLButtonElement>(null)
  const menuRef = useRef<HTMLDivElement>(null)
  const typed = useRef({ text: '', at: 0 })
  const reduceMotion = useReducedMotion()
  const listboxId = useId()
  const optionId = (i: number) => `${listboxId}-${i}`

  const selectedIndex = options.findIndex((o) => o.value === value)
  const selected = selectedIndex >= 0 ? options[selectedIndex] : undefined

  // First enabled option at or after `from` in direction `dir`, wrapping; -1 when none is enabled.
  function nextEnabled(from: number, dir: 1 | -1): number {
    const n = options.length
    let i = from < 0 ? (dir === 1 ? -1 : n) : from
    for (let k = 0; k < n; k++) {
      i = (i + dir + n) % n
      if (!options[i].disabled) return i
    }
    return -1
  }

  function defaultActive(): number {
    return selectedIndex >= 0 && !options[selectedIndex].disabled ? selectedIndex : nextEnabled(-1, 1)
  }

  function openMenu(at: number = defaultActive()) {
    setActive(at)
    setOpen(true)
  }

  function close(refocus: boolean) {
    setOpen(false)
    if (refocus) triggerRef.current?.focus()
  }

  function choose(i: number) {
    const o = options[i]
    if (!o || o.disabled) return
    close(true)
    if (o.value !== value) onChange(o.value)
  }

  // Letters typed within TYPE_AHEAD_MS build a prefix; a single letter moves past the current row.
  function typeAhead(key: string, from: number): number {
    const now = Date.now()
    const t = typed.current
    if (now - t.at > TYPE_AHEAD_MS) t.text = ''
    t.text += key.toLowerCase()
    t.at = now
    const n = options.length
    const start = t.text.length === 1 ? from + 1 : Math.max(from, 0)
    for (let k = 0; k < n; k++) {
      const i = (((start + k) % n) + n) % n
      const o = options[i]
      if (!o.disabled && o.label.toLowerCase().startsWith(t.text)) return i
    }
    return -1
  }

  function onKeyDown(e: KeyboardEvent<HTMLButtonElement>) {
    const printable = e.key.length === 1 && e.key !== ' ' && !e.ctrlKey && !e.metaKey && !e.altKey
    if (!open) {
      if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
        e.preventDefault()
        openMenu()
      } else if (printable) {
        e.preventDefault()
        const hit = typeAhead(e.key, selectedIndex)
        openMenu(hit >= 0 ? hit : defaultActive())
      }
      return
    }
    switch (e.key) {
      case 'ArrowDown':
      case 'ArrowUp': {
        e.preventDefault()
        const i = nextEnabled(active, e.key === 'ArrowDown' ? 1 : -1)
        if (i >= 0) setActive(i)
        return
      }
      case 'Home':
      case 'End': {
        e.preventDefault()
        const i = e.key === 'Home' ? nextEnabled(-1, 1) : nextEnabled(options.length, -1)
        if (i >= 0) setActive(i)
        return
      }
      case 'Enter':
      case ' ':
        // Preventing the keydown also stops the button's click, so the choice does not reopen the list.
        e.preventDefault()
        if (active >= 0) choose(active)
        else close(true)
        return
      case 'Tab':
        close(false)
        return
    }
    if (printable) {
      e.preventDefault()
      const hit = typeAhead(e.key, active)
      if (hit >= 0) setActive(hit)
    }
  }

  useEffect(() => {
    if (disabled) setOpen(false)
  }, [disabled])

  // Escape and outside presses. Escape is taken on window capture, which runs before Radix
  // dialogs listen on document, so it closes this list without closing the dialog around it.
  useEffect(() => {
    if (!open) return
    function escape(e: globalThis.KeyboardEvent) {
      if (e.key !== 'Escape') return
      e.preventDefault()
      e.stopPropagation()
      close(true)
    }
    function outside(e: globalThis.PointerEvent) {
      const target = e.target as Node
      if (triggerRef.current?.contains(target) || menuRef.current?.contains(target)) return
      setOpen(false)
    }
    window.addEventListener('keydown', escape, true)
    document.addEventListener('pointerdown', outside)
    return () => {
      window.removeEventListener('keydown', escape, true)
      document.removeEventListener('pointerdown', outside)
    }
  }, [open])

  const measure = useCallback(() => {
    const t = triggerRef.current
    if (!t) return
    const r = t.getBoundingClientRect()
    const vw = window.innerWidth
    const vh = window.innerHeight
    const content = Math.min(MENU_MAX_HEIGHT, menuRef.current?.scrollHeight ?? MENU_MAX_HEIGHT)
    const below = vh - r.bottom - MENU_GAP - EDGE
    const above = r.top - MENU_GAP - EDGE
    const flip = below < content && above > below
    const space = Math.min(MENU_MAX_HEIGHT, flip ? above : below)
    setPlacement({
      minWidth: Math.max(r.width, minMenuWidth ?? 0),
      maxWidth: vw - EDGE * 2,
      maxHeight: Math.max(0, space),
      ...(flip ? { bottom: vh - r.top + MENU_GAP } : { top: r.bottom + MENU_GAP }),
      ...(align === 'right' ? { right: vw - r.right } : { left: r.left }),
    })
  }, [align, minMenuWidth])

  // Position before paint, and follow the trigger while anything scrolls or the window resizes.
  useLayoutEffect(() => {
    if (!open) return
    measure()
    window.addEventListener('resize', measure)
    window.addEventListener('scroll', measure, true)
    return () => {
      window.removeEventListener('resize', measure)
      window.removeEventListener('scroll', measure, true)
    }
  }, [open, measure])

  useEffect(() => {
    if (open && active >= 0) document.getElementById(optionId(active))?.scrollIntoView({ block: 'nearest' })
    // optionId is derived from listboxId, which is stable for the component's lifetime.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, active])

  // Presses inside the menu must not look like outside presses to the dialog (Radix) or to
  // an enclosing picker (AgentSplit), and must not steal focus from the trigger.
  const keepPress = (e: PointerEvent | MouseEvent) => e.stopPropagation()
  const keepFocus = (e: MouseEvent) => {
    e.preventDefault()
    e.stopPropagation()
  }

  const items = options.map((o, i) => {
    const isSelected = i === selectedIndex
    const isActive = i === active && !o.disabled
    return (
      <div
        key={i}
        id={optionId(i)}
        role="option"
        aria-selected={isSelected}
        aria-disabled={o.disabled || undefined}
        onClick={() => choose(i)}
        onMouseMove={() => {
          if (!o.disabled && i !== active) setActive(i)
        }}
        className={cn(
          'flex items-center gap-2.5 rounded-[6px] px-2.5 py-2 text-[13px]',
          o.disabled ? 'cursor-not-allowed text-ash-dim opacity-50' : 'cursor-pointer text-ivory',
          isActive && 'bg-gold/10',
        )}
      >
        {o.icon && <span aria-hidden className="flex shrink-0 text-ash [&>svg]:size-4">{o.icon}</span>}
        <span className="min-w-0 flex-1">
          <span className="block truncate leading-5">{o.label}</span>
          {o.hint && <span className="block truncate font-mono text-[11px] leading-4 text-ash">{o.hint}</span>}
        </span>
        <Check
          aria-hidden
          className={cn('size-4 shrink-0 text-gold', !isSelected && 'invisible')}
          strokeWidth={1.75}
        />
      </div>
    )
  })

  const frame = {
    ref: menuRef,
    id: listboxId,
    role: 'listbox',
    'aria-label': ariaLabel,
    onPointerDown: keepPress,
    onMouseDown: keepFocus,
    style: placement ?? { visibility: 'hidden' as const },
    className:
      'scroll-thin pointer-events-auto fixed z-[70] overflow-y-auto overscroll-contain rounded-[10px] border border-seam bg-panel p-1 shadow-[0_12px_32px_rgba(0,0,0,0.6)]',
  }

  return (
    <div className="relative min-w-0">
      <button
        ref={triggerRef}
        type="button"
        id={id}
        role="combobox"
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-controls={open ? listboxId : undefined}
        aria-activedescendant={open && active >= 0 ? optionId(active) : undefined}
        aria-label={ariaLabel}
        disabled={disabled}
        autoFocus={autoFocus}
        onClick={() => (open ? close(true) : openMenu())}
        onKeyDown={onKeyDown}
        className={cn(
          'flex w-full min-w-0 items-center gap-2 rounded-md border border-seam bg-panel text-left text-ivory transition-colors',
          'hover:border-gold/50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-gold',
          'disabled:cursor-not-allowed disabled:opacity-60',
          sizes[size],
          className,
        )}
      >
        <span className="flex min-w-0 flex-1 items-center gap-2">
          {selected?.icon && <span className="flex shrink-0 text-ash [&>svg]:size-4">{selected.icon}</span>}
          {selected ? (
            <span className="truncate">{selected.label}</span>
          ) : (
            placeholder && <span className="truncate text-ash">{placeholder}</span>
          )}
          {selected?.hint && <span className="truncate font-mono text-[11px] text-ash">· {selected.hint}</span>}
        </span>
        <ChevronDown
          aria-hidden
          strokeWidth={1.5}
          className={cn('size-4 shrink-0 text-ash transition-transform duration-150', open && 'rotate-180')}
        />
      </button>
      {createPortal(
        <AnimatePresence>
          {open &&
            (reduceMotion ? (
              <div key="menu" {...frame}>
                {items}
              </div>
            ) : (
              <motion.div
                key="menu"
                {...frame}
                initial={{ opacity: 0, scale: 0.98 }}
                animate={{ opacity: 1, scale: 1 }}
                exit={{ opacity: 0, scale: 0.98 }}
                transition={{ duration: 0.12, ease: 'easeOut' }}
              >
                {items}
              </motion.div>
            ))}
        </AnimatePresence>,
        document.body,
      )}
    </div>
  )
}
