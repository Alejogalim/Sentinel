import { motion, useReducedMotion } from 'motion/react'
import { Check, ChevronDown, X } from 'lucide-react'
import type { CarbonJob } from '../../lib/api'
import { cn } from '../../lib/utils'
import { jobProblem } from './format'
import { Button } from '../ui/button'

/** Plain labels for the steps the core reports. */
const LABELS: Record<string, string> = {
  detect: 'Reading your stack',
  read: 'Reading your code',
  plan: 'Writing your plan',
  build: 'Building your app on a copy',
  measure: 'Measuring what ships',
  tests: 'Running your tests',
  smoke: 'Opening every screen',
}

const KIND_STEPS: Record<CarbonJob['kind'], string[]> = {
  scan: ['detect', 'read', 'plan', 'build', 'measure'],
  measure: ['build', 'measure'],
  verify: ['build', 'tests', 'smoke', 'measure'],
}

const TITLES: Record<CarbonJob['kind'], string> = {
  scan: 'Reading your app',
  measure: 'Measuring your app',
  verify: 'Checking your app',
}

const EXPLANATIONS: Record<CarbonJob['kind'], string> = {
  scan: 'Sentinel is reading the folder, building a copy, and measuring what a copier can read from what ships.',
  measure: 'Sentinel builds a throwaway copy and measures what it exposes. Your folder is not changed.',
  verify: 'Sentinel runs your build, tests, and screens against the hardened copy, then measures it again.',
}

function StepDot({
  done,
  current,
  failed,
  running,
}: {
  done: boolean
  current: boolean
  failed: boolean
  running: boolean
}) {
  const still = useReducedMotion()
  return (
    <span
      aria-hidden
      className={cn(
        'relative z-10 mt-0.5 flex size-4 shrink-0 items-center justify-center rounded-full border',
        failed
          ? 'border-ember/60 bg-ember/15 text-ember'
          : done
            ? 'border-gold/50 bg-gold/15 text-gold'
            : current
              ? 'border-gold text-gold'
              : 'border-seam text-transparent',
      )}
    >
      {failed ? (
        <X className="size-2.5" strokeWidth={2} />
      ) : done ? (
        <Check className="size-2.5" strokeWidth={2.5} />
      ) : current && running ? (
        <motion.span
          className="size-1.5 rounded-full bg-gold"
          animate={still ? undefined : { opacity: [0.35, 1, 0.35], scale: [0.85, 1, 0.85] }}
          transition={{ duration: 1.8, repeat: Infinity, ease: 'easeInOut' }}
        />
      ) : null}
    </span>
  )
}

/**
 * The live run: the real steps, in order, with the core's own detail line under
 * each. No invented percentage. The current step breathes once every 1.8s, and
 * stays still when the system asks for reduced motion.
 */
export function JobStepper({
  job,
  onRetry,
  retrying,
}: {
  job: CarbonJob
  onRetry: () => void
  retrying: boolean
}) {
  const reported = new Map<string, string>()
  for (const step of job.steps) reported.set(step.step, step.detail)

  const expected = KIND_STEPS[job.kind] ?? []
  const extras: string[] = []
  for (const step of job.steps) {
    if (!expected.includes(step.step) && !extras.includes(step.step)) extras.push(step.step)
  }
  const order = [...expected, ...extras]

  const lastStep = job.steps[job.steps.length - 1]?.step
  const currentIndex =
    job.state === 'done'
      ? order.length
      : lastStep && order.includes(lastStep)
        ? order.indexOf(lastStep)
        : 0
  const running = job.state === 'running'
  const failed = job.state === 'error'
  const currentLabel = order[currentIndex] ? LABELS[order[currentIndex]] ?? order[currentIndex] : ''
  const problem = failed ? jobProblem(job.error ?? '') : null

  return (
    <section aria-labelledby="carbon-job-title" className="mx-auto max-w-[560px] py-8 min-[720px]:py-12">
      <div
        className={cn(
          'flex items-center gap-2 text-[13px]',
          failed ? 'text-ember' : running ? 'text-gold' : 'text-verdigris',
        )}
      >
        <span
          aria-hidden
          className={cn(
            'size-1.5 rounded-full',
            failed
              ? 'bg-ember'
              : running
                ? 'animate-pulse bg-gold motion-reduce:animate-none'
                : 'bg-verdigris',
          )}
        />
        {failed
          ? 'Stopped'
          : running
            ? job.kind === 'verify'
              ? 'Checking'
              : job.kind === 'scan'
                ? 'Scanning'
                : 'Measuring'
            : 'Done'}
      </div>
      <h2 id="carbon-job-title" className="mt-3 text-[22px] font-medium tracking-[-0.01em] text-ivory">
        {TITLES[job.kind]}
      </h2>
      <p className="mt-2 max-w-[52ch] text-[13px] leading-relaxed text-ash">{EXPLANATIONS[job.kind]}</p>

      <p role="status" aria-live="polite" className="sr-only">
        {failed ? 'The run stopped.' : running ? currentLabel : 'The run finished.'}
      </p>

      <ol aria-label="Steps" className="mt-8">
        {order.map((step, i) => {
          const label = LABELS[step] ?? step
          const detail = reported.get(step)
          // A step is done only when the core actually reported it. An expected
          // step that never ran must not borrow a checkmark from its position.
          const done = reported.has(step) && (i < currentIndex || job.state === 'done')
          const isCurrent = i === currentIndex && running
          const isFailed = i === currentIndex && failed
          return (
            <li
              key={step}
              aria-current={isCurrent ? 'step' : undefined}
              className="relative flex gap-4 pb-7 last:pb-0"
            >
              {i < order.length - 1 && (
                <span
                  aria-hidden
                  className="absolute left-[7px] top-4 h-[calc(100%-0.75rem)] w-px bg-seam"
                />
              )}
              <StepDot done={done} current={isCurrent} failed={isFailed} running={running} />
              <div className="-mt-0.5 min-w-0">
                <p
                  className={cn(
                    'text-[14px] leading-5',
                    isFailed
                      ? 'text-ember'
                      : done
                        ? 'text-ash'
                        : isCurrent
                          ? 'font-medium text-ivory'
                          : 'text-ash-dim',
                  )}
                >
                  {label}
                </p>
                {detail && (
                  <p
                    className={cn(
                      'mt-0.5 text-[12px] leading-relaxed',
                      done ? 'text-ash/80' : 'text-ash',
                    )}
                  >
                    {detail}
                  </p>
                )}
              </div>
            </li>
          )
        })}
      </ol>

      {failed && problem && (
        <div role="alert" className="mt-6 border border-ember/40 bg-basalt px-4 py-3">
          <p className="text-sm text-ivory">{problem.message}</p>
          {problem.detail && (
            <details className="group mt-1.5">
              <summary className="flex w-fit cursor-pointer list-none items-center gap-1 text-[11px] text-ash hover:text-ivory [&::-webkit-details-marker]:hidden">
                <ChevronDown
                  className="size-3 transition-transform group-open:rotate-180"
                  strokeWidth={1.5}
                  aria-hidden
                />
                Technical detail
              </summary>
              <p className="mt-1 break-words font-mono text-[11px] leading-relaxed text-ash/90">
                {problem.detail}
              </p>
            </details>
          )}
          <Button variant="primary" className="mt-4" onClick={onRetry} loading={retrying}>
            Try again
          </Button>
        </div>
      )}
    </section>
  )
}
