/**
 * The Sentinel mark: a shield with three prongs. Drawn as geometry rather than
 * a raster so the tip is genuinely solid — there is no hole to fill in.
 * The metallic gradient is the one the design doc reserves for this mark.
 */
export function SentinelMark({ className }: { className?: string }) {
  return (
    <svg
      viewBox="0 0 167 200"
      className={className}
      aria-hidden="true"
      focusable="false"
    >
      <defs>
        <linearGradient id="sentinel-metal" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0" stopColor="#f2d894" />
          <stop offset="0.45" stopColor="#dcc06d" />
          <stop offset="1" stopColor="#c19d47" />
        </linearGradient>
      </defs>
      <path
        fill="url(#sentinel-metal)"
        d="M85 0
           L102 26
           L94 50
           L94 118
           L114 136
           L135 118
           L135 50
           L154 28
           L165 40
           L165 136
           L85 199
           L2 136
           L2 40
           L14 28
           L35 50
           L35 118
           L55 136
           L75 118
           L75 50
           L68 26
           Z"
      />
    </svg>
  )
}
