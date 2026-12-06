import { useEffect, useRef } from 'react'

/* Decorative drift of ASCII glyphs, kept at the frame of the window so it never
   competes with body copy. It is aria-hidden, ignores the pointer, and reads
   --color-gold so it cannot drift from the theme. Frozen under
   prefers-reduced-motion. */

const GLYPHS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789<>/\\|[]{}=+-*#$%&'

const CELL_W = 22 // px between columns
const CELL_H = 17 // px between glyphs in a trail
const FONT_SIZE = 11
const TRAIL_MIN = 8
const TRAIL_MAX = 14
const SPEED_MIN = 14 // px per second
const SPEED_MAX = 34
const BASE_ALPHA = 0.06 // texture, not decoration
const MAX_ALPHA = 0.16
const BOTTOM_FADE = 0.45
const MAX_DPR = 1.5
const FRAME_MS = 1000 / 30 // 30fps is plenty for a slow drift

// The star field is static and built once per resize into an offscreen canvas:
// the frame loop costs one drawImage, no matter how many stars there are. The
// only moving thing is an occasional shooting star.
const STAR_DENSITY = 2600 // one star per this many CSS px²
const STAR_MIN = 120
const STAR_MAX = 900
const BAND_SHARE = 0.42 // of the stars sit in the diagonal "milky way" band
const IVORY = '239,232,216'
const WHITE = '255,255,255'

type Column = {
  x: number
  y: number
  speed: number
  glyphs: string[]
}

type ShootingStar = {
  x: number
  y: number
  vx: number
  vy: number
  age: number
  ttl: number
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
    // Scattered across the viewport on first paint, not raining in from above.
    y: Math.random() * (height + trailHeight) - trailHeight,
    speed: SPEED_MIN + Math.random() * (SPEED_MAX - SPEED_MIN),
    glyphs: makeGlyphs(),
  }
}

/** Bell-ish spread without Math.random twice in a loop: cheap and good enough. */
function spread(): number {
  return (Math.random() + Math.random() + Math.random()) / 1.5 - 1
}

/** Paints the whole galaxy once; every frame copies this canvas. */
function buildStarLayer(width: number, height: number, dpr: number, gold: string): HTMLCanvasElement {
  const layer = document.createElement('canvas')
  layer.width = Math.max(1, Math.round(width * dpr))
  layer.height = Math.max(1, Math.round(height * dpr))
  const ctx = layer.getContext('2d')
  if (!ctx) return layer
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0)

  // Two wide, very low-alpha washes give the field depth a flat dot map lacks.
  const wash = (cx: number, cy: number, r: number, rgb: string, alpha: number) => {
    const g = ctx.createRadialGradient(cx, cy, 0, cx, cy, r)
    g.addColorStop(0, `rgba(${rgb},${alpha})`)
    g.addColorStop(1, `rgba(${rgb},0)`)
    ctx.fillStyle = g
    ctx.fillRect(0, 0, width, height)
  }
  wash(width * 0.66, height * 0.28, Math.max(width, height) * 0.55, gold, 0.05)
  wash(width * 0.28, height * 0.82, Math.max(width, height) * 0.5, IVORY, 0.03)

  const count = Math.min(
    STAR_MAX,
    Math.max(STAR_MIN, Math.round((width * height) / STAR_DENSITY)),
  )
  for (let i = 0; i < count; i++) {
    let x = Math.random() * width
    let y = Math.random() * height
    if (Math.random() < BAND_SHARE) {
      // The band runs top-left to bottom-right, thicker than a line.
      x = Math.random() * width
      y = height * 0.22 + x * 0.34 + spread() * height * 0.12
      if (y < 0 || y > height) y = Math.random() * height
    }

    const roll = Math.random()
    const size = roll < 0.06 ? 3 : roll < 0.3 ? 2 : 1
    const alpha = 0.2 + Math.random() * 0.55
    const tint = Math.random() < 0.24 ? gold : Math.random() < 0.75 ? IVORY : WHITE
    ctx.fillStyle = `rgba(${tint},${alpha.toFixed(2)})`
    ctx.fillRect(x, y, size, size)

    // A handful of the bright ones get a tiny cross flare, painted once.
    if (size === 3 && Math.random() < 0.16) {
      ctx.fillStyle = `rgba(${tint},0.1)`
      ctx.fillRect(x - 4, y + 0.5, 9, 1)
      ctx.fillRect(x + 0.5, y - 4, 1, 9)
    }
  }
  return layer
}

function readGold(): string {
  const raw = getComputedStyle(document.documentElement).getPropertyValue('--color-gold').trim()
  const match = /^#?([0-9a-f]{6})$/i.exec(raw)
  if (!match) return '212,169,60'
  const n = Number.parseInt(match[1], 16)
  return `${(n >> 16) & 255},${(n >> 8) & 255},${n & 255}`
}

/** Keeps the field at the edges of the window and out of the reading column. */
const EDGE_MASK = 'radial-gradient(120% 90% at 50% 45%, transparent 4%, #000 45%)'

export function AsciiRain() {
  const canvasRef = useRef<HTMLCanvasElement>(null)

  useEffect(() => {
    const canvas = canvasRef.current
    if (!canvas) return
    const ctx = canvas.getContext('2d')
    if (!ctx) return

    const reduceMotion = window.matchMedia('(prefers-reduced-motion: reduce)')
    let gold = readGold()
    let colorAge = 0
    let width = 0
    let height = 0
    let columns: Column[] = []
    let starLayer: HTMLCanvasElement | null = null
    let shoot: ShootingStar | null = null
    let nextShot = performance.now() / 1000 + 5 + Math.random() * 7
    let raf = 0
    let last = performance.now()
    let acc = 0

    const resize = () => {
      const dpr = Math.min(window.devicePixelRatio || 1, MAX_DPR)
      width = canvas.clientWidth
      height = canvas.clientHeight
      canvas.width = Math.round(width * dpr)
      canvas.height = Math.round(height * dpr)
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0)
      const count = Math.max(1, Math.ceil(width / CELL_W))
      columns = Array.from({ length: count }, (_, i) =>
        makeColumn(i * CELL_W + CELL_W / 2 + (Math.random() - 0.5) * 4, height),
      )
      starLayer = buildStarLayer(width, height, dpr, gold)
      if (reduceMotion.matches) paint(0)
    }

    const paint = (dt: number) => {
      ctx.clearRect(0, 0, width, height)

      // One call per frame: the galaxy never moves.
      if (starLayer) ctx.drawImage(starLayer, 0, 0, width, height)

      if (shoot) {
        shoot.age += dt
        shoot.x += shoot.vx * dt
        shoot.y += shoot.vy * dt
        const fade = 1 - shoot.age / shoot.ttl
        if (fade <= 0) {
          shoot = null
          nextShot = performance.now() / 1000 + 7 + Math.random() * 10
        } else {
          const tailX = shoot.x - shoot.vx * 0.09
          const tailY = shoot.y - shoot.vy * 0.09
          const streak = ctx.createLinearGradient(shoot.x, shoot.y, tailX, tailY)
          streak.addColorStop(0, `rgba(${IVORY},${(0.85 * fade).toFixed(3)})`)
          streak.addColorStop(1, `rgba(${gold},0)`)
          ctx.strokeStyle = streak
          ctx.lineWidth = 1.4
          ctx.beginPath()
          ctx.moveTo(shoot.x, shoot.y)
          ctx.lineTo(tailX, tailY)
          ctx.stroke()
        }
      } else if (!reduceMotion.matches && performance.now() / 1000 >= nextShot) {
        const fromLeft = Math.random() < 0.75
        shoot = {
          x: fromLeft ? -20 + Math.random() * width * 0.4 : width + 20,
          y: height * 0.05 + Math.random() * height * 0.35,
          vx: (fromLeft ? 1 : -1) * (520 + Math.random() * 260),
          vy: 240 + Math.random() * 160,
          age: 0,
          ttl: 0.55 + Math.random() * 0.3,
        }
      }

      ctx.font = `${FONT_SIZE}px "Geist Mono", ui-monospace, monospace`
      ctx.textAlign = 'center'
      ctx.textBaseline = 'middle'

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
          const alpha = Math.min(MAX_ALPHA, BASE_ALPHA * trail ** 1.4 * fadeDown)
          if (alpha < 0.004) continue
          ctx.fillStyle = `rgba(${gold},${alpha.toFixed(3)})`
          ctx.fillText(column.glyphs[i], column.x, y)
        }
      }
    }

    const frame = (now: number) => {
      const dt = Math.min((now - last) / 1000, 0.1)
      last = now
      acc += dt * 1000
      if (acc >= FRAME_MS) {
        acc = 0
        colorAge += 1 / 30
        if (colorAge >= 1) {
          colorAge = 0
          gold = readGold()
        }
        paint(dt)
      }
      raf = requestAnimationFrame(frame)
    }

    const start = () => {
      if (raf || reduceMotion.matches) return
      last = performance.now()
      raf = requestAnimationFrame(frame)
    }
    const stop = () => {
      if (!raf) return
      cancelAnimationFrame(raf)
      raf = 0
    }
    const onVisibility = () => (document.hidden ? stop() : start())
    // Sentinel gold and Vantage red: the static layer is painted once, so a
    // brand switch has to repaint it.
    const onBrand = () => {
      gold = readGold()
      starLayer = buildStarLayer(width, height, Math.min(window.devicePixelRatio || 1, MAX_DPR), gold)
    }

    const observer = new ResizeObserver(resize)
    observer.observe(canvas)
    resize()

    document.addEventListener('visibilitychange', onVisibility)
    window.addEventListener('sentinel:brand', onBrand)
    start()

    return () => {
      stop()
      observer.disconnect()
      document.removeEventListener('visibilitychange', onVisibility)
      window.removeEventListener('sentinel:brand', onBrand)
    }
  }, [])

  return (
    <canvas
      ref={canvasRef}
      aria-hidden="true"
      className="pointer-events-none fixed inset-0 z-0 h-full w-full"
      style={{ maskImage: EDGE_MASK, WebkitMaskImage: EDGE_MASK }}
    />
  )
}
