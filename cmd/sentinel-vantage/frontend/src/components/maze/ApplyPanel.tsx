import { Check } from 'lucide-react'
import type { MazeProblem } from '../../lib/api'
import { cn } from '../../lib/utils'
import { ProblemNote, TechnicalDetails } from './ProblemNote'
import { problemSentence } from './format'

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
  appName,
  hasFolder,
  step,
  blocks,
}: {
  appName: string
  hasFolder: boolean
  /** Null when nothing is publishing. */
  step: PublishStep | null
  /** Blocking checks from the last draft; warnings never stop a publish. */
  blocks: MazeProblem[]
}) {
  return (
    <section aria-labelledby="maze-apply-title">
      <h2 id="maze-apply-title" className="text-[17px] font-medium tracking-[-0.01em] text-ivory">
        Apply
      </h2>
      <p className="mt-2 max-w-[76ch] text-[12px] leading-relaxed text-ash">
        Two ways, and they do not replace each other: your agent writes the files and the trap code
        into {appName}; Sentinel keeps the signing keys, writes the trap text and publishes the
        version Perimeter serves. Sentinel never edits your app.
      </p>

      <div className="mt-3 grid gap-3 min-[720px]:grid-cols-2">
        <div className="border border-seam px-4 py-3">
          <h3 className="text-[13px] font-medium text-ivory">Into your app, with your agent</h3>
          <p className="mt-1.5 text-[12px] leading-relaxed text-ash">
            Your agent adds the notice files and the trap middleware on a branch, commits one change
            at a time, and runs the checks after each. It never writes trap text or markers — that
            stays with Sentinel.
          </p>
          <p className={cn('mt-2 text-[11px] leading-relaxed', hasFolder ? 'text-ash' : 'text-gold')}>
            {hasFolder
              ? 'Uses the source folder you added for this app.'
              : `Needs the source folder for ${appName}. Add it on the Apps screen, then come back.`}
          </p>
        </div>
        <div className="border border-seam px-4 py-3">
          <h3 className="text-[13px] font-medium text-ivory">Through Perimeter, with Sentinel</h3>
          <p className="mt-1.5 text-[12px] leading-relaxed text-ash">
            One action writes the notice files and traps, checks them, signs the version and hands
            it to Perimeter. Nothing is written into your app folder.
          </p>
          <p className="mt-2 text-[11px] leading-relaxed text-ash">
            The publish action is in the bar at the bottom of this screen.
          </p>
        </div>
      </div>

      {step && (
        <div role="status" aria-live="polite" className="mt-4 border border-gold/30 px-4 py-4">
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
    </section>
  )
}
