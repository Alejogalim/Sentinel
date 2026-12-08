import { useId } from 'react'
import { cn } from '../../lib/utils'

/** Room inside the box so the end dot and its halo are not clipped. */
const PAD = 5

/**
 * A trend line for a short series: a stroke and a soft fill in `currentColor`,
 * a dot on the last value, no axes. Values are scaled to their own range, so
 * the shape shows movement; a flat series sits on the middle line.
 */
export function Sparkline({
  values,
  width = 200,
  height = 48,
  className,
}: {
  values: number[]
  width?: number
  height?: number
  className?: string
}) {
  const gradientId = `sparkline-${useId().replace(/:/g, '')}`
  if (values.length === 0) return null

  const max = Math.max(...values)
  const min = Math.min(...values)
  const flat = max === min
  const span = flat ? 1 : max - min
  const innerH = height - PAD * 2
  const points = values.map((v, i) => ({
    x: values.length === 1 ? width / 2 : PAD + (i * (width - PAD * 2)) / (values.length - 1),
    y: flat ? height / 2 : PAD + ((max - v) / span) * innerH,
  }))
  const end = points[points.length - 1]
  const line = points
    .map((p, i) => `${i === 0 ? 'M' : 'L'}${p.x.toFixed(2)} ${p.y.toFixed(2)}`)
    .join('')
  const area = `${line}L${end.x.toFixed(2)} ${height}L${points[0].x.toFixed(2)} ${height}Z`

  return (
    <svg
      viewBox={`0 0 ${width} ${height}`}
      width={width}
      height={height}
      className={cn('overflow-visible', className)}
      aria-hidden="true"
      focusable="false"
    >
      {points.length > 1 && (
        <>
          <defs>
            <linearGradient id={gradientId} x1="0" x2="0" y1="0" y2="1">
              <stop offset="0" stopColor="currentColor" stopOpacity={0.28} />
              <stop offset="1" stopColor="currentColor" stopOpacity={0} />
            </linearGradient>
          </defs>
          <path d={area} fill={`url(#${gradientId})`} />
          <path
            d={line}
            fill="none"
            stroke="currentColor"
            strokeWidth={1.5}
            strokeLinejoin="round"
            strokeLinecap="round"
          />
        </>
      )}
      <circle cx={end.x} cy={end.y} r={5} fill="currentColor" opacity={0.18} />
      <circle cx={end.x} cy={end.y} r={2.5} fill="currentColor" />
    </svg>
  )
}
