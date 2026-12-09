import { useEffect, useState } from 'react'
import { Check, Copy } from 'lucide-react'
import {
  api,
  CoreError,
  type MazeBundle,
  type MazeDecoy,
  type MazeProblem,
} from '../../lib/api'
import type { AppView } from '../../lib/useApps'
import { Button } from '../ui/button'
import { cn } from '../../lib/utils'
import { CodeView, CopyButton } from './FileViewer'
import { ProblemNote, TechnicalDetails } from './ProblemNote'
import { count, fileBlurb, problemSentence, signatureShort, trapKind } from './format'

/** The standard notice files, in the order Sentinel writes them. */
const FILE_ORDER = ['AGENTS.md', 'llms.txt', 'robots.txt']

type Selection = { kind: 'file'; name: string } | { kind: 'trap'; index: number }

function filesOf(bundle: MazeBundle | null): [string, string][] {
  if (!bundle || !bundle.files || typeof bundle.files !== 'object') return []
  return Object.entries(bundle.files)
    .filter((entry): entry is [string, string] => typeof entry[1] === 'string')
    .sort(([a], [b]) => {
      const ia = FILE_ORDER.indexOf(a)
      const ib = FILE_ORDER.indexOf(b)
      if (ia !== -1 || ib !== -1) return (ia === -1 ? 99 : ia) - (ib === -1 ? 99 : ib)
      return a.localeCompare(b)
    })
}

function trapsOf(bundle: MazeBundle | null): MazeDecoy[] {
  return bundle && Array.isArray(bundle.decoys)
    ? bundle.decoys.filter((d): d is MazeDecoy => Boolean(d && typeof d === 'object'))
    : []
}

function GroupTitle({ title, note, tone }: { title: string; note: string; tone: 'honest' | 'trap' }) {
  return (
    <div className="flex flex-wrap items-baseline justify-between gap-2 border-b border-seam px-4 py-2.5">
      <h3 className="text-[13px] font-medium text-ivory">{title}</h3>
      <span className="flex items-center gap-2 text-[11px] text-ash">
        <span
          aria-hidden
          className={cn('size-1.5 rounded-full', tone === 'honest' ? 'bg-verdigris' : 'bg-gold')}
        />
        {note}
      </span>
    </div>
  )
}

function FileRow({
  name,
  active,
  onSelect,
}: {
  name: string
  active: boolean
  onSelect?: () => void
}) {
  const body = (
    <>
      <span aria-hidden className="size-1.5 shrink-0 rounded-full bg-verdigris" />
      <span className="min-w-0 flex-1">
        <span className="block break-all font-mono text-[12px] text-ivory">{name}</span>
        <span className="mt-0.5 block text-[11px] leading-snug text-ash">{fileBlurb(name)}</span>
      </span>
    </>
  )
  const className = cn(
    'flex w-full items-start gap-2.5 px-4 py-2.5 text-left transition-colors',
    onSelect && (active ? 'bg-raised/70' : 'hover:bg-raised/40'),
  )
  if (!onSelect) return <div className={className}>{body}</div>
  return (
    <button type="button" onClick={onSelect} aria-current={active ? 'true' : undefined} className={className}>
      {body}
    </button>
  )
}

function TrapRow({
  decoy,
  active,
  onSelect,
}: {
  decoy: MazeDecoy
  active: boolean
  onSelect?: () => void
}) {
  const body = (
    <>
      <span aria-hidden className="mt-1.5 size-1.5 shrink-0 rounded-full bg-gold" />
      <span className="min-w-0 flex-1">
        <span className="block break-all font-mono text-[12px] leading-snug text-ivory">
          {decoy.route || 'route not named'}
        </span>
        <span className="mt-0.5 block text-[11px] leading-snug text-ash">
          {trapKind(decoy.kind)} · flagged sessions only
        </span>
      </span>
    </>
  )
  const className = cn(
    'flex w-full items-start gap-2.5 px-4 py-2.5 text-left transition-colors',
    onSelect && (active ? 'bg-raised/70' : 'hover:bg-raised/40'),
  )
  if (!onSelect) return <div className={className}>{body}</div>
  return (
    <button type="button" onClick={onSelect} aria-current={active ? 'true' : undefined} className={className}>
      {body}
    </button>
  )
}

/** Terms that go into the notice files. Saved inline; a re-publish carries them. */
function TermsEditor({ app, onSaved }: { app: AppView; onSaved: (message: string) => void }) {
  const [license, setLicense] = useState(app.license ?? '')
  const [contact, setContact] = useState(app.contact ?? '')
  const [baseline, setBaseline] = useState({ license: app.license ?? '', contact: app.contact ?? '' })
  const [busy, setBusy] = useState(false)
  const [problem, setProblem] = useState<{ message?: string; detail: string } | null>(null)
  const [saved, setSaved] = useState(false)

  useEffect(() => {
    const nextLicense = app.license ?? ''
    const nextContact = app.contact ?? ''
    setLicense(nextLicense)
    setContact(nextContact)
    setBaseline({ license: nextLicense, contact: nextContact })
    setSaved(false)
    setProblem(null)
  }, [app.id])

  const dirty =
    license.trim() !== baseline.license.trim() || contact.trim() !== baseline.contact.trim()

  async function save() {
    setBusy(true)
    setProblem(null)
    setSaved(false)
    try {
      const nextLicense = license.trim()
      const nextContact = contact.trim()
      const stored = await api.updateApp(app.id, { license: nextLicense, contact: nextContact })
      // The core normalises the text (© to (c), smart quotes to ASCII); show what it kept.
      const keptLicense = stored?.license ?? nextLicense
      const keptContact = stored?.contact ?? nextContact
      setLicense(keptLicense)
      setContact(keptContact)
      setBaseline({ license: keptLicense, contact: keptContact })
      setSaved(true)
      onSaved('Terms saved. Publish again so the files carry them.')
    } catch (e) {
      const said = e instanceof Error ? e.message.trim() : ''
      // A 422 carries a sentence written for the person, so it is the headline;
      // anything else stays behind the disclosure.
      const plain = e instanceof CoreError && e.status === 422 ? said : ''
      setProblem({ message: plain || undefined, detail: said })
    } finally {
      setBusy(false)
    }
  }

  const inputClass =
    'h-9 w-full border border-ash/40 bg-void px-3 text-[13px] text-ivory placeholder:text-ash disabled:opacity-60'

  return (
    <div className="mt-4 border border-seam px-4 py-4">
      <h3 className="text-[13px] font-medium text-ivory">Your terms</h3>
      <p className="mt-1.5 max-w-[76ch] text-[12px] leading-relaxed text-ash">
        These two lines go into the files every agent reads: your terms of use, and a real address to
        ask for permission. Left empty, the files say so plainly instead of inventing an owner.
      </p>
      <div className="mt-3 grid gap-4 sm:grid-cols-2">
        <div>
          <label htmlFor="maze-license" className="mb-1.5 block text-[12px] font-medium text-ash">
            Licence line
          </label>
          <input
            id="maze-license"
            className={inputClass}
            value={license}
            onChange={(e) => setLicense(e.target.value)}
            placeholder="For example: All rights reserved."
            disabled={busy}
          />
          <p className="mt-1 text-[11px] leading-snug text-ash">
            {license.trim()
              ? 'This line goes into the files every agent reads.'
              : 'Not set. The files will say so plainly.'}
          </p>
        </div>
        <div>
          <label htmlFor="maze-contact" className="mb-1.5 block text-[12px] font-medium text-ash">
            Permission address
          </label>
          <input
            id="maze-contact"
            className={inputClass}
            value={contact}
            onChange={(e) => setContact(e.target.value)}
            placeholder="For example: owner@yourdomain.example"
            disabled={busy}
          />
          <p className="mt-1 text-[11px] leading-snug text-ash">
            {contact.trim()
              ? 'This address goes into the files every agent reads.'
              : 'Not set. Agents will have no address to ask.'}
          </p>
        </div>
      </div>
      <div className="mt-3 flex flex-wrap items-center gap-3">
        <Button variant="secondary" size="sm" onClick={() => void save()} loading={busy} disabled={busy || !dirty}>
          Save terms
        </Button>
        {saved && !dirty && (
          <span className="flex items-center gap-1.5 text-[12px] text-verdigris">
            <Check className="size-3.5" strokeWidth={2} aria-hidden /> Saved
          </span>
        )}
        {dirty && !saved && <span className="text-[11px] text-ash">Unsaved changes — save before publishing.</span>}
        {problem && (
          <div className="w-full">
            <ProblemNote
              message={problem.message || 'Sentinel could not save the terms.'}
              hint="Nothing was published. The old terms are still in place."
              detail={problem.message ? undefined : problem.detail}
            />
          </div>
        )}
      </div>
    </div>
  )
}

/**
 * Step 2: the terms and the one list of what will be served — every honest file
 * and every trap with its full route, both readable in place. The raw linter
 * rules and the signature live in one disclosure, never in the headline.
 */
export function PlanPanel({
  app,
  bundle,
  problems,
  checksRan,
  published,
  onSaved,
}: {
  app: AppView
  bundle: MazeBundle | null
  problems: MazeProblem[]
  /** True only after Sentinel ran the checks on this app in this session. */
  checksRan: boolean
  /** The core says a version is published, even if its files could not be read here. */
  published: boolean
  onSaved: (message: string) => void
}) {
  const files = filesOf(bundle)
  const traps = trapsOf(bundle)
  const warns = problems.filter((p) => p.severity !== 'block')
  const [selection, setSelection] = useState<Selection | null>(null)

  // A new bundle is a new list; a selection from the old one may not exist.
  useEffect(() => {
    setSelection(null)
  }, [bundle])

  const selectedFile =
    selection?.kind === 'file' ? files.find(([name]) => name === selection.name) ?? null : null
  const selectedTrap = selection?.kind === 'trap' ? traps[selection.index] ?? null : null
  const showingTrap = Boolean(selectedTrap)
  const signed = Boolean(bundle?.signature?.trim())

  const shownFiles: { name: string; onSelect?: () => void }[] = bundle
    ? files.map(([name]) => ({ name, onSelect: () => setSelection({ kind: 'file', name }) }))
    : FILE_ORDER.map((name) => ({ name }))

  return (
    <section aria-labelledby="maze-plan-title">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h2 id="maze-plan-title" className="text-[17px] font-medium tracking-[-0.01em] text-ivory">
          The plan
        </h2>
        <p className="text-[12px] text-ash">
          {bundle
            ? `${count(files.length, 'file', 'files')} · ${count(traps.length, 'trap', 'traps')}`
            : published
              ? 'Published — files could not be read here'
              : 'Written when you publish'}
        </p>
      </div>
      <p className="mt-2 max-w-[76ch] text-[12px] leading-relaxed text-ash">
        Two kinds of content, one list. Every agent gets the truth; only a flagged session is offered
        a trap.
      </p>
      {bundle && !signed && (
        <p className="mt-2 max-w-[76ch] text-[12px] leading-relaxed text-gold">
          Not published yet. The list below shows what would be served.
        </p>
      )}

      <TermsEditor app={app} onSaved={onSaved} />

      <div className="mt-4 border border-seam">
        <GroupTitle
          title="What agents read"
          note={
            bundle
              ? count(files.length, 'notice file', 'notice files')
              : published
                ? 'published'
                : 'three notice files'
          }
          tone="honest"
        />
        <div className="divide-y divide-seam/60">
          {shownFiles.length === 0 ? (
            <p className="px-4 py-3 text-[12px] text-ash">No notice files found in this publish.</p>
          ) : published && !bundle ? (
            <p className="px-4 py-3 text-[12px] leading-relaxed text-ash">
              Sentinel cannot list the published files from here right now. The counts and checks
              below come from the core and Perimeter.
            </p>
          ) : (
            shownFiles.map(({ name, onSelect }) => (
              <FileRow
                key={name}
                name={name}
                active={selection?.kind === 'file' && selection.name === name}
                onSelect={onSelect}
              />
            ))
          )}
        </div>

        <GroupTitle
          title="Traps for flagged sessions"
          note={bundle ? count(traps.length, 'trap', 'traps') : 'written on publish'}
          tone="trap"
        />
        <p className="px-4 pb-2 pt-2.5 text-[11px] leading-relaxed text-ash">
          Only sessions Perimeter flagged — by what they did, or by an address that misbehaved
          before — are offered these. Everyone else never sees them.
        </p>
        <div className="divide-y divide-seam/60 border-t border-seam/60">
          {!bundle ? (
            <p className="px-4 py-3 text-[12px] leading-relaxed text-ash">
              {published
                ? 'The published version is signed, but its trap list could not be read here just now.'
                : `Traps are written from routes ${app.name} already answers when you publish. They are never put in your app.`}
            </p>
          ) : traps.length === 0 ? (
            <p className="px-4 py-3 text-[12px] leading-relaxed text-ash">
              None in this publish. Every session gets the notice files only.
            </p>
          ) : (
            traps.map((decoy, index) => (
              <TrapRow
                key={`${decoy.route}-${index}`}
                decoy={decoy}
                active={selection?.kind === 'trap' && selection.index === index}
                onSelect={() => setSelection({ kind: 'trap', index })}
              />
            ))
          )}
        </div>
      </div>

      {warns.length > 0 && (
        <div className="mt-3 border border-gold/30 px-4 py-3">
          <p className="text-[12px] font-medium text-ivory">Worth reading</p>
          <ul className="mt-1.5 list-disc space-y-1 pl-5 text-[12px] leading-relaxed text-ash">
            {warns.map((p, i) => (
              <li key={`${p.field}-${p.rule}-${i}`}>{problemSentence(p)}</li>
            ))}
          </ul>
          <p className="mt-1.5 text-[11px] leading-relaxed text-ash">
            These do not stop a publish. Read them before an agent reads this.
          </p>
        </div>
      )}

      {bundle && !selection && (
        <p className="mt-3 text-[11px] text-ash">Choose a file or a trap above to read it here.</p>
      )}

      {bundle && selection && (showingTrap && selectedTrap ? (
        <div className="mt-4 border border-seam">
          <div className="flex flex-wrap items-start justify-between gap-2 border-b border-seam px-4 py-2.5">
            <div className="min-w-0">
              <p className="break-all font-mono text-[12px] leading-snug text-ivory">
                {selectedTrap.route || 'route not named'}
              </p>
              <p className="mt-0.5 text-[11px] text-ash">
                {trapKind(selectedTrap.kind)} · flagged sessions only
              </p>
            </div>
            <CopyButton
              text={selectedTrap.body || ''}
              label="Copy body"
              srLabel={` body of ${selectedTrap.route || 'this trap'}`}
            />
          </div>
          <CodeView
            name={selectedTrap.route || 'trap'}
            text={selectedTrap.body || 'No body returned for this trap.'}
          />
          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-seam px-4 py-2">
            <span className="min-w-0">
              <span className="block text-[10px] uppercase tracking-wide text-ash-dim">
                Traces a copy back to the session that took it
              </span>
              <code className="mt-0.5 block break-all font-mono text-[11px] text-ivory">
                {selectedTrap.canary || 'no marker recorded'}
              </code>
            </span>
            {selectedTrap.canary && (
              <CopyButton
                text={selectedTrap.canary}
                label="Copy marker"
                srLabel={` marker for ${selectedTrap.route || 'this trap'}`}
              />
            )}
          </div>
        </div>
      ) : selectedFile ? (
        <div className="mt-4 border border-seam">
          <div className="flex flex-wrap items-start justify-between gap-2 border-b border-seam px-4 py-2.5">
            <div className="min-w-0">
              <p className="break-all font-mono text-[12px] leading-snug text-ivory">{selectedFile[0]}</p>
              <p className="mt-0.5 text-[11px] text-ash">
                {fileBlurb(selectedFile[0])} · every agent
              </p>
            </div>
            <CopyButton
              text={selectedFile[1]}
              label="Copy file"
              srLabel={` contents of ${selectedFile[0]}`}
            />
          </div>
          <CodeView name={selectedFile[0]} text={selectedFile[1]} />
        </div>
      ) : null)}

      <TechnicalDetails label="Technical details: signature, key and checks">
        <dl className="space-y-1.5">
          <div className="flex flex-wrap gap-2">
            <dt className="text-ash/70">Signature</dt>
            <dd className="break-all text-ivory">
              {signed && bundle
                ? signatureShort(bundle.signature)
                : published
                  ? 'published, but not readable from here'
                  : 'not signed yet'}
            </dd>
          </div>
          {signed && bundle && (
            <div className="flex flex-wrap gap-2">
              <dt className="text-ash/70">Published date</dt>
              <dd className="text-ivory">
                {bundle.rotation || 'not set'} · format {bundle.v ?? 1}
              </dd>
            </div>
          )}
          <div className="flex flex-wrap gap-2">
            <dt className="text-ash/70">Key</dt>
            <dd className="max-w-[76ch] text-ash">
              The signing key stays on this machine. Perimeter checks every file against it before
              serving; only Sentinel signs.
            </dd>
          </div>
          <div className="flex flex-wrap gap-2">
            <dt className="text-ash/70">Checks</dt>
            <dd className="min-w-0 flex-1">
              {problems.length === 0 ? (
                <p>
                  {checksRan
                    ? 'The last check found no problems.'
                    : 'The checks last ran when this version was published. Reading a stored version does not run them again.'}
                </p>
              ) : (
                <ul className="space-y-1.5">
                  {problems.map((p, i) => (
                    <li key={`${p.field}-${p.rule}-${i}`}>
                      <p className="text-ash">{problemSentence(p)}</p>
                      <p className="break-all text-ash/70">
                        {[p.field, p.rule].filter(Boolean).join(' · ') || 'check'}
                        {p.detail ? ` — ${p.detail}` : ''}
                      </p>
                      {p.raw && <p className="break-all text-ash/60">raw: {p.raw}</p>}
                    </li>
                  ))}
                </ul>
              )}
            </dd>
          </div>
        </dl>
      </TechnicalDetails>

      {!bundle && !published && (
        <p className="mt-3 flex items-center gap-1.5 text-[11px] text-ash">
          <Copy className="size-3" strokeWidth={1.5} aria-hidden />
          Publish to fill this list with the real files and trap routes.
        </p>
      )}
    </section>
  )
}
