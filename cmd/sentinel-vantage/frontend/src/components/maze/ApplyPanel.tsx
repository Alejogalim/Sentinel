import { Check } from 'lucide-react'
import type { MazeProblem, MazeStatus } from '../../lib/api'
import { cn } from '../../lib/utils'
import { AgentLaunch } from '../agent/AgentLaunch'
import { Button } from '../ui/button'
import { Step } from '../screen/Step'
import { ProblemNote, TechnicalDetails } from './ProblemNote'
import { count, problemSentence, publishedLine } from './format'

export type PublishStep = 'draft' | 'sign'

function StepRow({
  state,
  title,
  body,
}: {
  state: 'done' | 'current' | 'pending'
  title: string
  body: string
}) {
  return (
    <li className="flex gap-3 py-2">
      <span
        aria-hidden
        className={cn(
          'mt-0.5 flex size-4 shrink-0 items-center justify-center border',
          state === 'done'
            ? 'border-verdigris/60 text-verdigris'
            : state === 'current'
              ? 'border-gold/60'
              : 'border-seam',
        )}
      >
        {state === 'done' ? (
          <Check className="size-3" strokeWidth={2.5} />
        ) : state === 'current' ? (
          <span className="size-1.5 animate-pulse rounded-full bg-gold motion-reduce:animate-none" />
        ) : (
          <span className="size-1 rounded-full bg-ash/40" />
        )}
      </span>
      <span className="min-w-0">
        <span className={cn('block text-[13px]', state === 'pending' ? 'text-ash' : 'text-ivory')}>
          {title}
        </span>
        <span className="mt-0.5 block text-[11px] leading-relaxed text-ash">{body}</span>
      </span>
    </li>
  )
}

/** Step 3: the two ways to apply, and the real progress of one publish. */
export function ApplyPanel({
  appId,
  appName,
  hasFolder,
  published,
  step,
  blocks,
  onPublish,
  onLaunched,
  done,
}: {
  appId: number
  appName: string
  hasFolder: boolean
  published: MazeStatus['published']
  /** Null when nothing is publishing. */
  step: PublishStep | null
  /** Blocking checks from the last draft; warnings never stop a publish. */
  blocks: MazeProblem[]
  onPublish: () => void
  onLaunched: NonNullable<Parameters<typeof AgentLaunch>[0]['onLaunched']>
  done: boolean
}) {
  const publishing = step !== null
  return (
    <Step
      id="maze-step"
      step={3}
      title="Apply"
      description={`Two ways, and they do not replace each other: your agent writes the files and the trap code into ${appName}; Sentinel keeps the signing keys, writes the trap text and publishes the version Perimeter serves. Sentinel never edits your app.`}
      action={
        <>
          <AgentLaunch
            appId={appId}
            items={['M-honest', 'M-trap']}
            label="Add to my app with my agent"
            disabled={!hasFolder || publishing}
            onLaunched={onLaunched}
          />
          <Button
            variant={hasFolder ? 'secondary' : 'primary'}
            onClick={onPublish}
            loading={publishing}
            disabled={publishing}
          >
            Publish to Perimeter
          </Button>
        </>
      }
      done={done}
    >
      <p className="text-[13px] text-ivory">
        {publishedLine(published)}
        {published && (
          <span className="text-ash">
            {' '}
            · {count(published.honest, 'file', 'files')} · {count(published.traps, 'trap', 'traps')}
          </span>
        )}
      </p>

      <div className="mt-5 grid gap-6 border-t border-seam/60 pt-5 md:grid-cols-2 md:gap-10">
        <div>
          <h3 className="text-[13px] font-medium text-ivory">Into your app, with your agent</h3>
          <p className="mt-1.5 text-[12px] leading-relaxed text-ash">
            Your agent adds the notice files and the trap middleware on a branch, commits one change
            at a time, and runs the checks after each. It never writes trap text or markers — that
            stays with Sentinel.
          </p>
          <p className={cn('mt-2 text-[12px] leading-relaxed', hasFolder ? 'text-ash' : 'text-gold')}>
            {hasFolder
              ? 'Uses the source folder you added for this app.'
              : `Needs the source folder for ${appName}. Add it on the Apps screen, then come back.`}
          </p>
        </div>
        <div>
          <h3 className="text-[13px] font-medium text-ivory">Through Perimeter, with Sentinel</h3>
          <p className="mt-1.5 text-[12px] leading-relaxed text-ash">
            One action writes the notice files and traps, checks them, signs the version and hands
            it to Perimeter. Nothing is written into your app folder.
          </p>
          <p className="mt-2 text-[12px] leading-relaxed text-ash">
            The publish action is in this step’s header.
          </p>
        </div>
      </div>

      {step && (
        <div role="status" aria-live="polite" className="mt-5 border-t border-seam/60 pt-4">
          <p className="text-[13px] font-medium text-ivory">Publishing to Perimeter</p>
          <ol className="mt-2 divide-y divide-seam/60">
            <StepRow
              state={step === 'sign' ? 'done' : 'current'}
              title="Write the notice files and traps"
              body="Sentinel writes them to its own store. Your app folder is not touched."
            />
            <StepRow
              state={step === 'sign' ? 'done' : 'pending'}
              title="Check them"
              body="The checks look for dangerous text, hidden characters, real secrets and route clashes."
            />
            <StepRow
              state={step === 'sign' ? 'current' : 'pending'}
              title="Sign and publish"
              body="The version is signed with your key and stored for Perimeter. It loads without a restart."
            />
          </ol>
        </div>
      )}

      {blocks.length > 0 && (
        <ProblemNote
          className="mt-5"
          message="One of the checks stopped the publish. Nothing was published."
          hint="Fix the line below, then publish again. Perimeter keeps serving the previous version."
          detail={blocks
            .map((p) => [p.field, p.rule, p.detail, p.raw ? `raw: ${p.raw}` : ''].filter(Boolean).join(' · '))
            .join('\n')}
        >
          <ul className="mt-2 list-disc space-y-1 pl-5 text-[12px] leading-relaxed text-ash">
            {blocks.map((p, i) => (
              <li key={`${p.field}-${p.rule}-${i}`}>{problemSentence(p)}</li>
            ))}
          </ul>
        </ProblemNote>
      )}

      {!blocks.length && step === null && (
        <TechnicalDetails label="What publishing changes">
          <p>
            A publish is a draft, a check and a signature in one action. It replaces the version
            Perimeter serves within a few seconds, without restarting the gateway. Your app, its
            folder and its keys are untouched.
          </p>
        </TechnicalDetails>
      )}
    </Step>
  )
}
