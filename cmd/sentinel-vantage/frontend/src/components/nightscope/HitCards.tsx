import { ExternalLink } from 'lucide-react'
import type { NightscopeHit } from '../../lib/api'
import { Badge } from '../ui/badge'
import { Button } from '../ui/button'

const SOURCE_LABELS: Record<string, string> = {
  github: 'GitHub code',
  'github-repos': 'GitHub repositories',
  itunes: 'App Store',
  web: 'Web pages',
}

function stamp(iso?: string) {
  if (!iso) return 'never'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  return d.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' })
}

function relative(iso?: string) {
  if (!iso) return ''
  const d = new Date(iso).getTime()
  if (Number.isNaN(d)) return ''
  const mins = Math.round((Date.now() - d) / 60000)
  if (mins < 1) return 'just now'
  if (mins < 60) return `${mins} min ago`
  const hours = Math.round(mins / 60)
  if (hours < 48) return `${hours} h ago`
  return `${Math.round(hours / 24)} d ago`
}

function hostOf(url: string): string {
  try {
    return new URL(url).hostname.replace(/^www\./, '')
  } catch {
    return url.replace(/^https?:\/\//, '').split('/')[0] || url
  }
}

function percent(score?: number): string {
  if (typeof score !== 'number' || !Number.isFinite(score) || score <= 0) return ''
  return `${Math.round(score * 100)}%`
}

function byline(hit: NightscopeHit): string {
  const detail = (hit.snippet ?? '').trim()
  if (hit.source !== 'itunes') return detail

  const seller = (hit.repo ?? '').trim()
  if (!seller) return detail ? `by ${detail}` : ''
  const rest = detail.startsWith(seller)
    ? detail.slice(seller.length).replace(/^\s*·\s*/, '').trim()
    : ''
  return rest ? `by ${seller} · ${rest}` : `by ${seller}`
}

function Seen({ hit }: { hit: NightscopeHit }) {
  return (
    <p className="text-[11px] leading-relaxed text-ash-dim">
      First seen {stamp(hit.firstSeen)}
      {hit.lastSeen !== hit.firstSeen && ` · last seen ${relative(hit.lastSeen)}`}
    </p>
  )
}

function OpenLink({ hit }: { hit: NightscopeHit }) {
  const label = hit.title || hit.repo || hostOf(hit.url)
  const action = hit.source === 'itunes' ? 'View on App Store' : 'Open'
  return (
    <a
      href={hit.url}
      target="_blank"
      rel="noreferrer noopener"
      aria-label={`${action}: ${label} (opens in a new tab)`}
      className="inline-flex h-9 items-center gap-1.5 border border-seam px-3 text-[12px] text-ash transition-colors hover:border-gold/50 hover:text-ivory"
    >
      {action}
      <ExternalLink aria-hidden className="size-3.5" strokeWidth={1.75} />
    </a>
  )
}

function LineupButton({
  hit,
  opening,
  onOpen,
}: {
  hit: NightscopeHit
  opening: boolean
  onOpen: (hit: NightscopeHit) => void
}) {
  const label = hit.title || hit.repo || hostOf(hit.url)
  return (
    <Button
      size="sm"
      variant="secondary"
      onClick={() => onOpen(hit)}
      disabled={opening}
      aria-label={`Open ${label} in Lineup`}
    >
      {opening ? 'Preparing…' : 'Open in Lineup'}
    </Button>
  )
}

/** A verbatim Tripwire mark found in public code: evidence, not a guess. */
export function CanaryCard({
  hit,
  opening,
  onOpen,
}: {
  hit: NightscopeHit
  opening: boolean
  onOpen: (hit: NightscopeHit) => void
}) {
  const title = hit.title || hit.repo || hostOf(hit.url)
  const place = [hit.title === hit.repo && hit.path ? '' : hit.repo, hit.path]
    .filter(Boolean)
    .join(' · ')

  return (
    <li>
      <article className="border border-ember/40 bg-basalt/40 p-5">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <Badge tone="ember">Mark found</Badge>
              <span className="text-[10px] uppercase tracking-[0.08em] text-ash">
                {SOURCE_LABELS[hit.source] ?? hit.source}
              </span>
            </div>
            <h3 className="mt-2 text-[15px] font-medium leading-snug text-ivory">{title}</h3>
            {place && (
              <p className="mt-1 break-all font-mono text-[11px] text-ash" title={hit.url}>
                {place}
              </p>
            )}
            {hit.canary && (
              <code className="mt-3 inline-block border border-ember/30 px-2 py-1 font-mono text-[11px] text-ember">
                {hit.canary}
              </code>
            )}
            {hit.snippet && (
              <p className="mt-2 line-clamp-3 max-w-[80ch] whitespace-pre-wrap break-words font-mono text-[11px] leading-relaxed text-ash">
                {hit.snippet}
              </p>
            )}
          </div>
          <div className="flex shrink-0 flex-wrap items-center gap-2">
            <LineupButton hit={hit} opening={opening} onOpen={onOpen} />
            <OpenLink hit={hit} />
          </div>
        </div>
        <div className="mt-3">
          <Seen hit={hit} />
        </div>
      </article>
    </li>
  )
}

/** An App Store listing with a similar name: a lead, not proof of copying. */
export function LookalikeCard({
  hit,
  appName,
  opening,
  onOpen,
}: {
  hit: NightscopeHit
  appName: string
  opening: boolean
  onOpen: (hit: NightscopeHit) => void
}) {
  const title = hit.title || hit.repo || hostOf(hit.url)
  const score = percent(hit.score)
  const meta = byline(hit)

  return (
    <li className="min-w-0">
      <article className="flex h-full flex-col border border-seam p-5 transition-colors hover:border-gold/40">
        <div className="flex items-center justify-between gap-3">
          <span className="text-[10px] uppercase tracking-[0.08em] text-ash">
            {SOURCE_LABELS[hit.source] ?? hit.source}
          </span>
        </div>

        <h3 className="mt-2 line-clamp-2 text-[15px] font-medium leading-snug text-ivory">
          <a
            href={hit.url}
            target="_blank"
            rel="noreferrer noopener"
            className="transition-colors hover:text-gold-bright"
          >
            {title}
          </a>
        </h3>
        <p className="mt-1 truncate font-mono text-[11px] text-ash" title={hit.url}>
          {hostOf(hit.url)}
        </p>
        {meta && <p className="mt-1 text-[12px] leading-relaxed text-ash">{meta}</p>}

        {score && (
          <div className="mt-4" title={`How closely this listing name matches ${appName}.`}>
            <div className="flex items-baseline justify-between gap-2 text-[10px] uppercase tracking-[0.08em] text-ash-dim">
              <span>Name match</span>
              <span className="font-mono text-[11px] normal-case tracking-normal text-ash">
                {score}
              </span>
            </div>
            <span aria-hidden className="mt-1.5 block h-1 bg-seam/70">
              <span
                className="block h-full bg-gold"
                style={{ width: `${Math.min(100, Math.round((hit.score ?? 0) * 100))}%` }}
              />
            </span>
          </div>
        )}

        <div className="mt-auto flex flex-wrap items-end justify-between gap-3 pt-4">
          <Seen hit={hit} />
          <div className="flex flex-wrap items-center gap-2">
            <LineupButton hit={hit} opening={opening} onOpen={onOpen} />
            <OpenLink hit={hit} />
          </div>
        </div>
      </article>
    </li>
  )
}
