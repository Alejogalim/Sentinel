import { useEffect, useRef, useState } from 'react'
import { Button } from './ui/button'
import { Dialog, DialogClose, DialogContent, DialogDescription, DialogTitle } from './ui/dialog'
import { hasNativePicker, pickFolder } from '../lib/pickFolder'
import { cn } from '../lib/utils'

/**
 * What the dialog collects. One app may carry a live address, a source folder,
 * or both: the address is what an attack can reach, the folder is what a patch
 * can change. "both" is the pairing that lets one run prove and fix.
 */
type Kind = 'url' | 'folder' | 'both'

type AddInput = {
  name: string
  kind: Kind
  target: string
  root?: string
  /** What AGENTS.md and llms.txt tell agents: the terms, and who to ask. */
  license?: string
  contact?: string
}

export function AddAppDialog({
  open,
  onOpenChange,
  onAdd,
}: {
  open: boolean
  onOpenChange: (v: boolean) => void
  onAdd: (input: AddInput) => Promise<unknown>
}) {
  const [kind, setKind] = useState<Kind>('url')
  // One address field and one folder field, so "both" needs no second form.
  const [target, setTarget] = useState('')
  const [root, setRoot] = useState('')
  const [name, setName] = useState('')
  const [license, setLicense] = useState('')
  const [contact, setContact] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  // The dialog is controlled and has no DialogTrigger, so Radix has nothing to
  // restore focus to: closing used to dump a keyboard user on <body>.
  const opener = useRef<HTMLElement | null>(null)
  useEffect(() => {
    if (open) opener.current = document.activeElement as HTMLElement | null
  }, [open])

  const wantsURL = kind === 'url' || kind === 'both'
  const wantsFolder = kind === 'folder' || kind === 'both'
  const valid =
    (wantsURL ? target.trim().length > 0 : true) && (wantsFolder ? root.trim().length > 0 : true)

  async function submit(e: React.FormEvent) {
    e.preventDefault()
    if (!valid) return
    setBusy(true)
    setError(null)
    try {
      const nameOr = name.trim() || deriveName(target.trim() || root.trim(), kind)
      await onAdd({
        kind,
        target: wantsURL ? target.trim() : '',
        root: wantsFolder ? root.trim() : undefined,
        name: nameOr,
        license: license.trim() || undefined,
        contact: contact.trim() || undefined,
      })
      setTarget('')
      setRoot('')
      setName('')
      setLicense('')
      setContact('')
      onOpenChange(false)
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent
        aria-describedby="add-app-desc"
        onCloseAutoFocus={(event) => {
          event.preventDefault()
          opener.current?.focus?.()
        }}
      >
        <DialogTitle>Add an app</DialogTitle>
        <DialogDescription id="add-app-desc">
          Point Sentinel at a live URL, a source folder, or both. Nothing is uploaded: scans read from
          this machine unless you turn on cloud features.
        </DialogDescription>

        <form onSubmit={submit} className="mt-5 space-y-4">
          <div role="radiogroup" aria-label="App source" className="flex gap-1 rounded-md border border-seam p-1">
            {(['url', 'folder', 'both'] as Kind[]).map((k) => (
              <button
                key={k}
                type="button"
                role="radio"
                aria-checked={kind === k}
                onClick={() => setKind(k)}
                className={cn(
                  'flex-1 px-3 py-2 text-[13px]',
                  kind === k ? 'bg-raised text-ivory' : 'text-ash hover:text-ivory',
                )}
              >
                {k === 'url' ? 'Paste a URL' : k === 'folder' ? 'Choose a folder' : 'Both'}
              </button>
            ))}
          </div>

          {wantsURL && (
            <div>
              <label htmlFor="target" className="mb-1.5 block text-[12px] font-medium text-ash">
                App URL
              </label>
              <input
                id="target"
                autoFocus
                value={target}
                onChange={(e) => setTarget(e.target.value)}
                placeholder="http://localhost:8000"
                className="h-9 w-full rounded-md border border-ash/40 bg-void px-3 text-[13px] text-ivory placeholder:text-ash"
              />
            </div>
          )}

          {wantsFolder && (
            <div>
              <label htmlFor="root" className="mb-1.5 block text-[12px] font-medium text-ash">
                Source folder
                {kind === 'both' && <span className="text-ash"> (what the fixes patch)</span>}
              </label>
              <div className="flex gap-2">
                <input
                  id="root"
                  autoFocus={!wantsURL}
                  value={root}
                  onChange={(e) => setRoot(e.target.value)}
                  placeholder="/Users/you/code/my-app"
                  className="h-9 min-w-0 flex-1 rounded-md border border-ash/40 bg-void px-3 text-[13px] text-ivory placeholder:text-ash"
                />
                {hasNativePicker() && (
                  <Button
                    type="button"
                    variant="secondary"
                    onClick={async () => {
                      const dir = await pickFolder()
                      if (dir) {
                        setRoot(dir)
                        if (!name.trim()) setName(deriveName(dir, 'folder'))
                      }
                    }}
                  >
                    Browse…
                  </Button>
                )}
              </div>
              {!hasNativePicker() && (
                <p className="mt-1.5 text-[11px] text-ash">
                  Paste the full path. The native picker is in the desktop window.
                </p>
              )}
            </div>
          )}

          {kind === 'both' && (
            <p className="text-[11px] leading-snug text-ash">
              The URL is what Vantage attacks and what Dragnet scans live; the folder is what a fix
              patches. One run can then prove a weakness and close it.
            </p>
          )}

          <div>
            <label htmlFor="name" className="mb-1.5 block text-[12px] font-medium text-ash">
              Name <span className="text-ash">(optional)</span>
            </label>
            <input
              id="name"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder={deriveName(target || root, kind)}
              className="h-9 w-full rounded-md border border-ash/40 bg-void px-3 text-[13px] text-ivory placeholder:text-ash"
            />
          </div>

          <div className="grid gap-4 sm:grid-cols-2">
            <div>
              <label htmlFor="license" className="mb-1.5 block text-[12px] font-medium text-ash">
                Licence <span className="text-ash">(optional)</span>
              </label>
              <input
                id="license"
                value={license}
                onChange={(e) => setLicense(e.target.value)}
                placeholder="All rights reserved."
                className="h-9 w-full rounded-md border border-ash/40 bg-void px-3 text-[13px] text-ivory placeholder:text-ash"
              />
            </div>
            <div>
              <label htmlFor="contact" className="mb-1.5 block text-[12px] font-medium text-ash">
                Permission contact <span className="text-ash">(optional)</span>
              </label>
              <input
                id="contact"
                value={contact}
                onChange={(e) => setContact(e.target.value)}
                placeholder="owner@yourdomain.example"
                className="h-9 w-full rounded-md border border-ash/40 bg-void px-3 text-[13px] text-ivory placeholder:text-ash"
              />
            </div>
          </div>
          <p className="text-[11px] leading-snug text-ash">
            These go into the AGENTS.md and llms.txt files Maze serves to agents: your terms and a
            real address to ask. Left empty, the files use a clearly marked placeholder.
          </p>

          {error && <p className="text-[13px] text-ember">{error}</p>}

          <div className="flex justify-end gap-2 pt-1">
            <DialogClose asChild>
              <Button type="button" variant="ghost">
                Cancel
              </Button>
            </DialogClose>
            <Button type="submit" variant="primary" disabled={!valid || busy}>
              {busy ? 'Adding…' : 'Add app'}
            </Button>
          </div>
        </form>
      </DialogContent>
    </Dialog>
  )
}

function deriveName(target: string, kind: Kind) {
  if (!target) return 'my-app'
  const looksLikeURL = /^[a-z][a-z0-9+.-]*:\/\//i.test(target) || /^[\w.-]+:\d+$/.test(target)
  if (kind === 'url' || (kind === 'both' && looksLikeURL)) {
    try {
      return new URL(target).hostname.replace(/^www\./, '')
    } catch {
      return 'my-app'
    }
  }
  const parts = target.split('/').filter(Boolean)
  return parts[parts.length - 1] ?? 'my-app'
}
