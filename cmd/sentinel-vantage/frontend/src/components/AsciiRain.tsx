import { useEffect, useRef } from 'react'

/* A slow drift of ASCII glyphs behind the app, in the gold palette.
   Decorative only: the layer is aria-hidden, ignores the pointer, and reads
   --color-gold so it cannot drift from the theme. Motion is skipped under
   prefers-reduced-motion; the hover lift still works. */

const GLYPHS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789<>/\\|[]{}=+-*#$%&'

const CELL_W = 18 // px between columns
const CELL_H = 16 // px between glyphs in a trail
const FONT_SIZE = 13
const TRAIL_MIN = 9
const TRAIL_MAX = 15
const SPEED_MIN = 20 // px per second
const SPEED_MAX = 48
const BASE_ALPHA = 0.18
const HOVER_LIFT = 1.6 // whole-field gain while the pointer is over the app
const MAX_ALPHA = 0.5 // ceiling: no glyph is ever brighter than this
const BOTTOM_FADE = 0.45 // how much alpha is lost by the bottom edge

type Column = {
  x: number
  y: number
  speed: number
  glyphs: string[]
}

function randomGlyph(): string {
  return GLYPHS[Math.floor(Math.random() * GLYPHS.length)]
}

function makeGlyphs(): string[] {
  const length = TRAIL_MIN + Math.floor(Math.random() * (TRAIL_MAX - TRAIL_MIN + 1))
  return Array.from({ length }, randomGlyph)
}

function makeColumn(x: number, height: number): Column {
  const trailHeight = TRAIL_MAX * CELL_H
  return {
    x,
    // Start anywhere from just above the top edge to the bottom, so the field
    // is already scattered across the viewport on first paint.
    y: Math.random() * (height + trailHeight) - trailHeight,
    speed: SPEED_MIN + Math.random() * (SPEED_MAX - SPEED_MIN),
    glyphs: makeGlyphs(),
  }
}

function readGold(): string {
  const raw = getComputedStyle(document.documentElement).getPropertyValue('--color-gold').trim()
  const match = /^#?([0-9a-f]{6})$/i.exec(raw)
  if (!match) return '212,169,60'
  const n = Number.parseInt(match[1], 16)
  return `${(n >> 16) & 255},${(n >> 8) & 255},${n & 255}`
}

export function AsciiRain() {
  const canvasRef = useRef<HTMLCanvasElement>(null)

  useEffect(() => {
    const canvas = canvasRef.current
    if (!canvas) return
    const ctx = canvas.getContext('2d')
    if (!ctx) return

    const reduceMotion = window.matchMedia('(prefers-reduced-motion: reduce)')
    let pointerActive = false
    let gold = readGold()
    let hover = 0
    let colorAge = 0
    let width = 0
    let height = 0
    let columns: Column[] = []
    let raf = 0
    let last = performance.now()

    const resize = () => {
      const dpr = Math.min(window.devicePixelRatio || 1, 2)
      width = canvas.clientWidth
      height = canvas.clientHeight
      canvas.width = Math.round(width * dpr)
      canvas.height = Math.round(height * dpr)
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0)
      const count = Math.max(1, Math.ceil(width / CELL_W))
      columns = Array.from({ length: count }, (_, i) =>
        makeColumn(i * CELL_W + CELL_W / 2 + (Math.random() - 0.5) * 4, height),
      )
    }

    const paint = (dt: number) => {
      ctx.clearRect(0, 0, width, height)
      ctx.font = `${FONT_SIZE}px "Geist Mono", ui-monospace, monospace`
      ctx.textAlign = 'center'
      ctx.textBaseline = 'middle'

      hover += ((pointerActive ? 1 : 0) - hover) * Math.min(1, dt * 5)
      const lift = 1 + hover * HOVER_LIFT

      for (const column of columns) {
        if (!reduceMotion.matches) {
          column.y += column.speed * dt
          if (column.y - column.glyphs.length * CELL_H > height) {
            column.y = -column.glyphs.length * CELL_H - Math.random() * 160
            column.speed = SPEED_MIN + Math.random() * (SPEED_MAX - SPEED_MIN)
            column.glyphs = makeGlyphs()
          }
        }

        for (let i = 0; i < column.glyphs.length; i++) {
          const y = column.y - i * CELL_H
          if (y < -CELL_H || y > height + CELL_H) continue
          const trail = 1 - i / column.glyphs.length
          const fadeDown = 1 - (Math.max(0, y) / height) * BOTTOM_FADE
          const alpha = Math.min(MAX_ALPHA, BASE_ALPHA * trail ** 1.4 * fadeDown * lift)
          if (alpha < 0.004) continue
          ctx.fillStyle = `rgba(${gold},${alpha.toFixed(3)})`
          ctx.fillText(column.glyphs[i], column.x, y)
        }
      }
    }

    const frame = (now: number) => {
      const dt = Math.min((now - last) / 1000, 0.05)
      last = now
      colorAge += dt
      if (colorAge >= 1) {
        colorAge = 0
        gold = readGold()
      }
      paint(dt)
      raf = requestAnimationFrame(frame)
    }

    const start = () => {
      if (raf) return
      last = performance.now()
      raf = requestAnimationFrame(frame)
    }
    const stop = () => {
      if (!raf) return
      cancelAnimationFrame(raf)
      raf = 0
    }

    const onPointerEnter = () => {
      pointerActive = true
    }
    const onPointerLeave = () => {
      pointerActive = false
    }
    const onVisibility = () => (document.hidden ? stop() : start())

    const observer = new ResizeObserver(resize)
    observer.observe(canvas)
    resize()

    window.addEventListener('pointermove', onPointerEnter, { passive: true })
    window.addEventListener('blur', onPointerLeave)
    document.addEventListener('pointerleave', onPointerLeave)
    document.addEventListener('visibilitychange', onVisibility)

    start()

    return () => {
      stop()
      observer.disconnect()
      window.removeEventListener('pointermove', onPointerEnter)
      window.removeEventListener('blur', onPointerLeave)
      document.removeEventListener('pointerleave', onPointerLeave)
      document.removeEventListener('visibilitychange', onVisibility)
    }
  }, [])

  return (
    <canvas
      ref={canvasRef}
      aria-hidden="true"
      className="pointer-events-none fixed inset-0 z-0 h-full w-full"
    />
  )
}
