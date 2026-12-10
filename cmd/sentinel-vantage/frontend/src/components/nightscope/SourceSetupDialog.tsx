import { useEffect, useState } from 'react'
import { ExternalLink } from 'lucide-react'
import { api, type NightscopeSettings } from '../../lib/api'
import { cn } from '../../lib/utils'
import { Button } from '../ui/button'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogTitle,
} from '../ui/dialog'

type Kind = 'github' | 'brave' | null

/**
 * The one place a source credential is entered. The value is write-only: the
 * core stores it in a 0600 file shared with the scheduler and never returns it,
 * so the dialog can say "stored" but never echo what was stored.
 */
export function SourceSetupDialog({
  kind,
  open,
  settings,
  onClose,
  onClosed,
  onSaved,
}: {
  kind: Kind
  open: boolean
  settings: NightscopeSettings | null
  onClose: () => void
  /** Runs after the exit animation, so the caller can drop the kind and unmount. */
  onClosed?: () => void
  onSaved: (next: NightscopeSettings) => void
}) {
  const [token, setToken] = useState('')
  const [watch, setWatch] = useState('')
  const [clear, setClear] = useState(false)
  const [busy, setBusy] = useState(false)
  const [problem, setProblem] = useState<string | null>(null)

  // Each open starts clean; a half-typed token must not survive a close.
  useEffect(() => {
    setToken('')
    setClear(false)
    setProblem(null)
    setWatch((settings?.watchRepos ?? []).join(', '))
  }, [kind, settings?.watchRepos])

  if (!kind) return null
  const github = kind === 'github'
  const stored = github ? settings?.hasGitHubToken : settings?.hasBraveKey
  const fromEnv = github ? settings?.githubTokenFromEnv : settings?.braveKeyFromEnv

  async function save() {
    if (busy) return
    setBusy(true)
    setProblem(null)
    try {
      const patch = github
        ? {
            ...(token.trim() ? { githubToken: token.trim() } : {}),
            ...(clear ? { clearGitHubToken: true } : {}),
            watchRepos: watch
              .split(/[,\n]/)
              .map((s) => s.trim())
              .filter(Boolean),
          }
        : {
            ...(token.trim() ? { braveKey: token.trim() } : {}),
            ...(clear ? { clearBraveKey: true } : {}),
          }
      const next = await api.nightscopeSave(patch)
      onSaved(next)
      onClose()
    } catch (e) {
      setProblem(e instanceof Error ? e.message : 'The settings could not be saved.')
    } finally {
      setBusy(false)
    }
  }

  return (
    <Dialog open={open} onOpenChange={(next) => !next && onClose()} onExitComplete={onClosed}>
      <DialogContent>
        <DialogTitle>{github ? 'GitHub access' : 'Brave Search access'}</DialogTitle>
        <DialogDescription>
          {github
            ? 'Nightscope uses a read-only token to search public code and repository snapshots for your Tripwire marks.'
            : 'Nightscope uses Brave to search public web pages for your Tripwire marks. This source is optional.'}
        </DialogDescription>

        <div className="mt-5 space-y-4">
          <div>
            <label
              htmlFor="source-token"
              className="mb-1.5 block text-[10px] uppercase tracking-widest text-ash"
            >
              {github ? 'GitHub token' : 'Brave Search API key'}
            </label>
            <input
              id="source-token"
              type="password"
              value={token}
              onChange={(e) => {
                setToken(e.target.value)
                setClear(false)
              }}
              placeholder={
                clear
                  ? 'The stored value will be removed'
                  : stored
                    ? 'Stored — type a new value to replace it'
                    : github
                      ? 'github_pat_… or ghp_…'
                      : 'Paste the API key'
              }
              spellCheck={false}
              autoComplete="off"
              disabled={clear}
              className="h-9 w-full border border-seam bg-void px-3 text-sm text-ivory placeholder:text-ash/60"
            />
            <div className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-2 text-[11px] leading-snug text-ash/80">
              <a
                href={
                  github
                    ? 'https://github.com/settings/personal-access-tokens/new'
                    : 'https://api-dashboard.search.brave.com/register'
                }
                target="_blank"
                rel="noreferrer noopener"
                className="inline-flex items-center gap-1 text-gold hover:text-gold-bright"
              >
                {github ? 'Create a GitHub token' : 'Get a Brave API key'}
                <ExternalLink className="size-3" aria-hidden />
              </a>
              <span>
                {github
                  ? 'Public repositories (read-only); leave permissions empty. Private repos need Contents: read.'
                  : 'Brave requires a card even for the monthly credit; a sweep uses one query per mark.'}
              </span>
            </div>
            {fromEnv && (
              <p className="mt-2 text-[11px] text-ash/70">
                An environment value is also set. A value saved here wins.
              </p>
            )}
            {stored && (
              <button
                type="button"
                onClick={() => {
                  setClear(!clear)
                  setToken('')
                }}
                className={cn(
                  'mt-2 text-[11px] underline-offset-2 hover:underline',
                  clear ? 'text-gold' : 'text-ash hover:text-ivory',
                )}
              >
                {clear ? 'Keep the stored token instead' : 'Remove the stored token'}
              </button>
            )}
          </div>

          {github && (
            <div>
              <label
                htmlFor="source-watch"
                className="mb-1.5 block text-[10px] uppercase tracking-widest text-ash"
              >
                Forks to watch (optional)
              </label>
              <input
                id="source-watch"
                value={watch}
                onChange={(e) => setWatch(e.target.value)}
                placeholder="owner/repo, owner/other"
                spellCheck={false}
                className="h-9 w-full border border-seam bg-void px-3 text-sm text-ivory placeholder:text-ash/60"
              />
              <p className="mt-1.5 text-[11px] leading-snug text-ash/70">
                The radar scans these repositories’ forks as well as repositories named like your
                app. Comma-separated.
              </p>
            </div>
          )}

          {problem && (
            <p role="alert" className="text-xs text-amber">
              {problem}
            </p>
          )}
        </div>

        <div className="mt-6 flex items-center justify-end gap-2">
          <Button variant="ghost" onClick={onClose} disabled={busy}>
            Cancel
          </Button>
          <Button variant="primary" onClick={() => void save()} loading={busy}>
            Save
          </Button>
        </div>
      </DialogContent>
    </Dialog>
  )
}
