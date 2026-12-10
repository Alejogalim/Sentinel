import { useCallback, useEffect, useRef, useState } from 'react'
import { Download, FileCheck2, ShieldCheck } from 'lucide-react'
import { api, type EvidenceCreated, type EvidenceSummary, type EvidenceVerify, type WitnessView } from '../lib/api'
import { cn } from '../lib/utils'
import { Button } from './ui/button'
import { Card, CardBody, CardTitle } from './ui/card'
import { Select } from './ui/select'

const inputClass =
  'h-9 w-full rounded-md border border-ash/40 bg-void px-3 text-[13px] text-ivory placeholder:text-ash disabled:opacity-60'

type Kind = 'folder' | 'url' | 'text'

/** A short, readable stamp without pulling in a date library. */
function when(iso: string): string {
  const t = Date.parse(iso)
  if (Number.isNaN(t)) return iso
  return new Date(t).toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  })
}

/** A digest cut down for a one-line summary. */
function short(value: string): string {
  return value.length > 18 ? `${value.slice(0, 10)}…${value.slice(-6)}` : value
}

/** One half of the proof, shown as a word rather than a colour. */
function Mark({ ok, label }: { ok: boolean; label: string }) {
  return (
    <span
      className={cn(
        'rounded border px-1.5 py-0.5 text-[11px]',
        ok ? 'border-verdigris/40 text-verdigris' : 'border-amber/40 text-amber',
      )}
    >
      {label} {ok ? 'ok' : 'failed'}
    </span>
  )
}

/**
 * The Evidence pack: the one artifact that answers "who copied us".
 *
 * It is deliberately separate from the snapshot timeline above it. A snapshot
 * proves the app existed at a time; a pack proves a *client* received marked
 * bytes, and names it. Nothing here is inferred: if a session cannot be tied to
 * a mark, the pack says so instead of guessing.
 */
/** The app this panel acts on: the fields the pack builder needs, nothing else. */
export type EvidenceApp = { id: number; name: string; root?: string; url?: string }

export function EvidencePanel({
  app,
  status,
  onToast,
  proofs,
}: {
  app: EvidenceApp
  status: 'online' | 'offline' | 'connecting'
  onToast: (message: string, kind: 'ok' | 'error') => void
  proofs?: WitnessView[]
}) {
  const [packs, setPacks] = useState<EvidenceSummary[]>([])
  const [loading, setLoading] = useState(false)
  const [listProblem, setListProblem] = useState<string | null>(null)
  const [kind, setKind] = useState<Kind>(app.root ? 'folder' : 'url')
  const [target, setTarget] = useState('')
  const [proofId, setProofId] = useState(0)
  const radioRefs = useRef<(HTMLButtonElement | null)[]>([])
  const [busy, setBusy] = useState(false)
  const [created, setCreated] = useState<EvidenceCreated | null>(null)
  const [problem, setProblem] = useState<string | null>(null)
  const [verifying, setVerifying] = useState<string | null>(null)
  const [results, setResults] = useState<Record<string, EvidenceVerify>>({})
  const appRef = useRef(app.id)

  useEffect(() => {
    appRef.current = app.id
    setPacks([])
    setResults({})
    setCreated(null)
    setProblem(null)
    setListProblem(null)
    setKind(app.root ? 'folder' : 'url')
    setProofId(0)
    setTarget('')
  }, [app.id, app.root, app.url])

  const load = useCallback(async (id: number) => {
    setLoading(true)
    setListProblem(null)
    try {
      const list = await api.witnessEvidenceList(id)
      if (appRef.current !== id) return
      setPacks(Array.isArray(list) ? list : [])
    } catch (e) {
      if (appRef.current === id) {
        setPacks([])
        setListProblem((e as Error).message)
      }
    } finally {
      if (appRef.current === id) setLoading(false)
    }
  }, [])

  useEffect(() => {
    if (status === 'online') void load(app.id)
  }, [app.id, status, load])

  async function build() {
    const value = target.trim()
    if (!value) {
      setProblem(kind === 'folder' ? 'Give the copy’s folder to examine.' : kind === 'url' ? 'Give the copy’s address to examine.' : 'Paste the copy’s text to examine.')
      return
    }
    if (kind === 'folder' && value === app.root) {
      setProblem('That is this app’s own folder. Point the decoder at the suspected copy instead.')
      return
    }
    if (kind === 'url' && value === app.url) {
      setProblem('That is this app’s own address. Point the decoder at the suspected copy instead.')
      return
    }
    setBusy(true)
    setProblem(null)
    setCreated(null)
    try {
      const suspect =
        kind === 'folder' ? { root: value } : kind === 'url' ? { url: value } : { text: value }
      const res = await api.witnessEvidenceCreate({
        appId: app.id,
        bundleId: proofId || undefined,
        suspect,
      })
      if (appRef.current !== app.id) return
      setCreated(res)
      for (const w of res.warnings ?? []) {
        // A warning means the pack exists but is weaker than it looks; say why.
        onToast(w, 'error')
      }
      if (!res.verify.ok) {
        onToast(
          res.verify.witness === false
            ? 'Pack built, but it cites no verified witness proof — it cannot show the marks came first.'
            : 'Pack built, but its verification reported problems. Read the summary.',
          'error',
        )
      } else if (res.manifest.sessions.length === 0) {
        onToast('Pack built. No session could be attributed — read the summary.', 'error')
      } else {
        onToast('Evidence pack built and verified.', 'ok')
      }
      await load(app.id)
    } catch (e) {
      setProblem((e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  async function download(id: string) {
    try {
      const blob = await api.witnessEvidenceBlob(id)
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = `${id}.zip`
      document.body.appendChild(a)
      a.click()
      a.remove()
      window.setTimeout(() => URL.revokeObjectURL(url), 1000)
    } catch (e) {
      onToast((e as Error).message, 'error')
    }
  }

  async function verify(id: string) {
    setVerifying(id)
    try {
      const res = await api.witnessEvidenceVerify(id)
      setResults((r) => ({ ...r, [id]: res }))
      onToast(
        res.ok
          ? 'Pack verifies, including its witness proof.'
          : res.witness
            ? 'Pack is internally consistent, but another part did not check out.'
            : 'Pack is internally consistent, but it proves no precedence: its witness proof is missing or invalid.',
        res.ok ? 'ok' : 'error',
      )
    } catch (e) {
      onToast((e as Error).message, 'error')
    } finally {
      setVerifying(null)
    }
  }

  return (
    <Card>
      <CardTitle className="flex items-center gap-2">
        <ShieldCheck className="size-4" strokeWidth={1.5} aria-hidden />
        Evidence pack
      </CardTitle>
      <CardBody className="mt-2 max-w-3xl space-y-3">
        <p>
          A pack answers a different question from a snapshot: not <em>did this version exist</em>,
          but <em>who received the marked bytes</em>. It joins Tripwire&rsquo;s watermarks, the
          Perimeter session that was served them, and the witness bundle that proves the marks came
          first — then signs the lot. Anyone can check it with{' '}
          <code className="font-mono text-ivory">sentinel-vantage witness pack file.zip</code>.
        </p>
        <p className="text-[12px]">
          An address is a network, not a person. The pack proves which client received what, and
          when; naming the person behind it needs a subpoena or a takedown.
        </p>

        <div
          role="radiogroup"
          aria-label="What to examine"
          className="flex gap-1 rounded-md border border-seam p-1"
          onKeyDown={(e) => {
            if (e.key !== 'ArrowLeft' && e.key !== 'ArrowRight') return
            e.preventDefault()
            const order: Kind[] = ['folder', 'url', 'text']
            const i = order.indexOf(kind)
            const next = order[(i + (e.key === 'ArrowRight' ? 1 : -1) + order.length) % order.length]
            setKind(next)
            radioRefs.current[order.indexOf(next)]?.focus()
          }}
        >
          {(['folder', 'url', 'text'] as Kind[]).map((k, index) => (
            <button
              key={k}
              ref={(el) => {
                radioRefs.current[index] = el
              }}
              type="button"
              role="radio"
              aria-checked={kind === k}
              tabIndex={kind === k ? 0 : -1}
              onClick={() => setKind(k)}
              className={cn(
                'flex-1 px-3 py-2 text-[13px]',
                kind === k ? 'bg-raised text-ivory' : 'text-ash hover:text-ivory',
              )}
            >
              {k === 'folder' ? 'A copy on disk' : k === 'url' ? 'A live copy' : 'Pasted sample'}
            </button>
          ))}
        </div>

        {proofs && proofs.length > 0 && (
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-[11px] uppercase tracking-widest text-ash">Cite proof</span>
            <Select
              value={proofId}
              onChange={setProofId}
              aria-label="Proof the pack cites"
              size="sm"
              className="w-full sm:w-72"
              options={[
                { value: 0, label: 'Newest record', hint: 'the default' },
                ...proofs.map((p) => ({
                  value: p.id,
                  label: when(p.created),
                  hint: p.tsa && p.rekor ? short(p.digest) : 'incomplete',
                })),
              ]}
            />
          </div>
        )}

        {kind === 'text' ? (
          <textarea
            className={cn(inputClass, 'h-24 py-2')}
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            placeholder="Paste the suspect content that may contain your watermarks"
            aria-label="Pasted sample"
          />
        ) : (
          <input
            className={inputClass}
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            placeholder={kind === 'folder' ? '/Users/you/clone' : 'http://localhost:5173'}
            aria-label={kind === 'folder' ? 'Suspect folder' : 'Suspect URL'}
          />
        )}

        <div className="flex flex-wrap items-center gap-3">
          <Button variant="primary" onClick={() => void build()} disabled={busy || status !== 'online'} loading={busy}>
            Build evidence pack
          </Button>
          <span className="text-[12px]">
            {kind === 'folder'
              ? 'The decoder reads the folder; nothing is uploaded.'
              : kind === 'url'
                ? 'The decoder reads the page; nothing is uploaded.'
                : 'Only the pasted text is examined.'}
          </span>
        </div>

        {problem && (
          <p role="alert" className="text-[13px] text-ember">
            {problem}
          </p>
        )}

        {created && (
          <div className="rounded-md border border-seam bg-basalt px-4 py-3">
            <p className="flex flex-wrap items-center gap-2 text-sm text-ivory">
              <FileCheck2 className="size-4" strokeWidth={1.5} aria-hidden />
              {created.id}
            </p>
            <p className="mt-1 text-[12px]">
              {created.manifest.sessions.length}{' '}
              {created.manifest.sessions.length === 1 ? 'session' : 'sessions'} named ·{' '}
              {created.manifest.decoded.hits.length}{' '}
              {created.manifest.decoded.hits.length === 1 ? 'canary hit' : 'canary hits'} ·{' '}
              {created.manifest.chain.ok ? 'ledger chain recorded ok' : 'ledger chain recorded broken'}
            </p>
            <p className="mt-1 text-[12px] text-ash">
              {created.manifest.witness
                ? `Cites proof ${short(created.manifest.witness.digest)}${created.manifest.witness.attestedTime ? ` · signed ${when(created.manifest.witness.attestedTime)}` : ''}`
                : 'Cites no witness proof.'}
            </p>
            <div className="mt-2 flex flex-wrap gap-2">
              <Mark ok={created.verify.sig} label="signature" />
              <Mark ok={created.verify.items} label="files" />
              <Mark ok={created.verify.chain} label="chain" />
              <Mark ok={created.verify.witness} label="witness" />
            </div>
            {!created.verify.ok && (
              <div role="alert" className="mt-2 text-[12px] text-amber">
                <p className="font-medium">This pack is not a complete precedence proof.</p>
                <ul className="mt-1 list-disc space-y-0.5 pl-4">
                  {(created.verify.problems ?? []).slice(0, 6).map((p) => (
                    <li key={p}>{p}</li>
                  ))}
                </ul>
              </div>
            )}
            <div className="mt-3 flex flex-wrap gap-2">
              <Button variant="secondary" size="sm" onClick={() => void download(created.id)}>
                <Download className="mr-2 size-4" strokeWidth={1.5} aria-hidden />
                Download pack
              </Button>
            </div>
            <pre className="mt-3 max-h-56 overflow-auto whitespace-pre-wrap font-mono text-[11px] leading-relaxed text-ash">
              {created.manifest.summary}
            </pre>
          </div>
        )}

        <div className="mt-2">
          <p className="text-[12px] font-medium text-ivory">Packs for this app</p>
          {loading && <p role="status" className="mt-1 text-[12px]">Reading packs…</p>}
          {listProblem && (
            <p role="alert" className="mt-1 text-[12px] text-ember">
              Could not read the pack list: {listProblem}
            </p>
          )}
          {!loading && !listProblem && packs.length === 0 && (
            <p className="mt-1 text-[12px]">
              {status === 'online'
                ? 'No packs yet. Build one to document a copy.'
                : 'Packs can’t be read while the core is offline.'}
            </p>
          )}
          <ul className="mt-2 divide-y divide-seam/60">
            {packs.map((p) => {
              const res = results[p.id]
              return (
                <li key={p.id} className="flex flex-wrap items-center gap-3 py-2">
                  <span className="min-w-0 flex-1">
                    <span className="block truncate text-[13px] text-ivory">{when(p.created)}</span>
                    <span className="block text-[11px]">
                      {p.sessions} {p.sessions === 1 ? 'session' : 'sessions'} · {p.hits}{' '}
                      {p.hits === 1 ? 'hit' : 'hits'} · {p.signed ? 'signature present' : 'no signature'} ·{' '}
                      {p.chainOk ? 'chain recorded ok' : 'chain recorded broken'}
                    </span>
                  </span>
                  <Button variant="ghost" size="sm" onClick={() => void download(p.id)}>
                    Download
                  </Button>
                  <Button
                    variant="secondary"
                    size="sm"
                    onClick={() => void verify(p.id)}
                    loading={verifying === p.id}
                  >
                    Verify
                    <span className="sr-only"> pack from {when(p.created)}</span>
                  </Button>
                  {res && (
                    <>
                      <Mark ok={res.witness} label="witness" />
                      <Mark ok={res.ok} label="pack" />
                    </>
                  )}
                  {res && !res.ok && (res.problems?.length ?? 0) > 0 && (
                    <div role="alert" className="basis-full text-[11px] text-amber">
                      <ul className="list-disc space-y-0.5 pl-4">
                        {res.problems!.slice(0, 6).map((p) => (
                          <li key={p}>{p}</li>
                        ))}
                      </ul>
                    </div>
                  )}
                </li>
              )
            })}
          </ul>
        </div>
      </CardBody>
    </Card>
  )
}
