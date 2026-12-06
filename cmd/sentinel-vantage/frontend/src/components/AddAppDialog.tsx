import { useEffect, useRef, useState } from 'react'
import { Button } from './ui/button'
import { Dialog, DialogClose, DialogContent, DialogDescription, DialogTitle } from './ui/dialog'
import { hasNativePicker, pickFolder } from '../lib/pickFolder'
import { cn } from '../lib/utils'

type Kind = 'url' | 'folder'

export function AddAppDialog({
  open,
  onOpenChange,
  onAdd,
}: {
  open: boolean
  onOpenChange: (v: boolean) => void
  onAdd: (input: { name: string; kind: Kind; target: string }) => Promise<unknown>
}) {
  const [kind, setKind] = useState<Kind>('url')
  const [target, setTarget] = useState('')
  const [name, setName] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  // The dialog is controlled and has no DialogTrigger, so Radix has nothing to
  // restore focus to: closing used to dump a keyboard user on <body>.
  const opener = useRef<HTMLElement | null>(null)
  useEffect(() => {
    if (open) opener.current = document.activeElement as HTMLElement | null
  }, [open])

  const valid = target.trim().length > 0

  async function submit(e: React.FormEvent) {
    e.preventDefault()
    if (!valid) return
    setBusy(true)
    setError(null)
    try {
      await onAdd({
        kind,
        target: target.trim(),
        name: name.trim() || deriveName(target.trim(), kind),
      })
      setTarget('')
      setName('')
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
          Point Sentinel at a live URL or a source folder. Nothing is uploaded: scans read from this
          machine unless you turn on cloud features.
        </DialogDescription>

        <form onSubmit={submit} className="mt-5 space-y-4">
          <div role="tablist" aria-label="App source" className="flex gap-1 rounded-md border border-seam p-1">
            {(['url', 'folder'] as Kind[]).map((k) => (
              <button
                key={k}
                type="button"
                role="tab"
                aria-selected={kind === k}
                onClick={() => setKind(k)}
                className={cn(
                  'flex-1 rounded px-3 py-1.5 text-sm',
                  kind === k ? 'bg-raised text-ivory' : 'text-ash hover:text-ivory',
                )}
              >
                {k === 'url' ? 'Paste a URL' : 'Choose a folder'}
              </button>
            ))}
          </div>

          <div>
            <label htmlFor="target" className="mb-1.5 block text-xs font-medium text-ash">
              {kind === 'url' ? 'App URL' : 'Folder path'}
            </label>
            <div className="flex gap-2">
              <input
                id="target"
                autoFocus
                value={target}
                onChange={(e) => setTarget(e.target.value)}
                placeholder={kind === 'url' ? 'http://localhost:8000' : '/Users/you/code/my-app'}
                className="h-9 min-w-0 flex-1 rounded-md border border-seam bg-void px-3 text-sm text-ivory placeholder:text-ash/60"
              />
              {kind === 'folder' && hasNativePicker() && (
                <Button
                  type="button"
                  variant="secondary"
                  onClick={async () => {
                    const dir = await pickFolder()
                    if (dir) {
                      setTarget(dir)
                      if (!name.trim()) setName(deriveName(dir, 'folder'))
                    }
                  }}
                >
                  Browse…
                </Button>
              )}
            </div>
            {kind === 'folder' && !hasNativePicker() && (
              <p className="mt-1.5 text-[11px] text-ash/70">
                Paste the full path. The native picker is in the desktop window.
              </p>
            )}
          </div>

          <div>
            <label htmlFor="name" className="mb-1.5 block text-xs font-medium text-ash">
              Name <span className="text-ash">(optional)</span>
            </label>
            <input
              id="name"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder={deriveName(target, kind)}
              className="h-9 w-full rounded-md border border-seam bg-void px-3 text-sm text-ivory placeholder:text-ash"
            />
          </div>

          {error && <p className="text-sm text-ember">{error}</p>}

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
  if (!target) return kind === 'url' ? 'my-app' : 'my-app'
  if (kind === 'url') {
    try {
      return new URL(target).hostname.replace(/^www\./, '')
    } catch {
      return 'my-app'
    }
  }
  const parts = target.split('/').filter(Boolean)
  return parts[parts.length - 1] ?? 'my-app'
}
