import { Button } from '../ui/button'
import {
  Dialog,
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogTitle,
} from '../ui/dialog'

/**
 * The cloud gate for a scan. A scan has no fixed preview — the model chooses
 * what to read — so the dialog states the bounds instead: one folder, a byte
 * cap, masked secrets, and a record of every file that left the machine.
 */
export function ScanConsentDialog({
  open,
  onOpenChange,
  appName,
  provider,
  model,
  onAccept,
  busy,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  appName: string
  provider: string
  model: string
  onAccept: () => void
  busy: boolean
}) {
  return (
    <Dialog open={open} onOpenChange={(next) => !busy && onOpenChange(next)}>
      <DialogContent aria-describedby="carbon-consent-desc" className="w-[min(560px,calc(100vw-2rem))]">
        <DialogTitle>Let the model read {appName}?</DialogTitle>
        <DialogDescription id="carbon-consent-desc">
          Carbon sends a little of your code to the model so the plan fits this project. It works
          inside the folder only, reads at most 200 KB across 12 looks, and replaces secrets with
          placeholders before anything leaves this machine.
        </DialogDescription>

        <ul className="mt-4 space-y-2 text-[13px] text-ivory">
          <li>File names and the parts of your code it opens.</li>
          <li>Build and test commands read from your manifests.</li>
          <li>Nothing else, and nothing runs on your machine.</li>
        </ul>

        <p className="mt-4 text-[11px] leading-relaxed text-ash">
          Model <span className="font-mono text-ivory">{model || 'the configured cloud model'}</span> via{' '}
          {provider}. Every file it reads is listed on the plan afterwards.
        </p>

        <div className="mt-5 flex flex-wrap justify-end gap-2">
          <DialogClose asChild>
            <Button type="button" variant="ghost" disabled={busy}>
              Not now
            </Button>
          </DialogClose>
          <Button type="button" variant="primary" onClick={onAccept} disabled={busy}>
            {busy ? 'Starting…' : 'Allow and scan'}
          </Button>
        </div>
      </DialogContent>
    </Dialog>
  )
}
