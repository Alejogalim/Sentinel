import { ChevronDown } from 'lucide-react'
import type { CarbonPlan } from '../../lib/api'
import { agentName, detectedParts } from './format'

/** One sentence naming who wrote the plan: a model, the user's agent, or the checklist. */
export function OriginSentence({ plan }: { plan: CarbonPlan }) {
  if (plan.origin === 'agent') {
    const model = plan.model?.trim() || 'its default model'
    return (
      <>
        Written by your agent ({agentName(plan.agent)} · {model}).
      </>
    )
  }
  if (plan.origin === 'ai') {
    const model = plan.model?.trim() || 'the configured model'
    const sent =
      plan.sentBytes > 0 ? ` · ${Math.max(1, Math.round(plan.sentBytes / 1024))} KB sent` : ''
    return (
      <>
        Written by {model}
        {sent}.
      </>
    )
  }
  // A template plan always explains itself in one plain sentence from the core;
  // a plan written before that field existed still gets a sentence of its own.
  return (
    <>
      {plan.aiError?.trim() || 'Written from Sentinel’s built-in checklist, not a model.'}
    </>
  )
}

function readLabel(plan: CarbonPlan): string {
  const n = plan.read.length
  const files = `${n} ${n === 1 ? 'file' : 'files'}`
  if (plan.origin === 'agent') return `Your agent cited these ${files}`
  if (plan.origin === 'ai') return `The model read these ${files}`
  return `Sentinel read these ${files}`
}

/**
 * Who wrote this plan and what the core detected, in one quiet box. Template
 * plans say why in a plain sentence; the raw cause lives behind "Technical
 * details", never in the headline.
 */
export function OriginNote({ plan }: { plan: CarbonPlan }) {
  const detected = detectedParts(plan.profile)
  const detail = plan.aiDetail?.trim()
  return (
    <div className="mt-4 border border-seam/70 px-4 py-3 text-[11px] leading-relaxed text-ash">
      <p>
        <OriginSentence plan={plan} />
      </p>
      {detected.length > 0 && (
        <p className="mt-1 text-ash/80">Detected: {detected.join(' · ')}.</p>
      )}
      {detail && (
        <details className="group mt-1.5">
          <summary className="flex w-fit cursor-pointer list-none items-center gap-1 text-[11px] text-ash hover:text-ivory [&::-webkit-details-marker]:hidden">
            <ChevronDown
              className="size-3 transition-transform group-open:rotate-180"
              strokeWidth={1.5}
              aria-hidden
            />
            Technical details
          </summary>
          <p className="mt-1 break-words font-mono text-[11px] leading-relaxed text-ash/90">
            {detail}
          </p>
        </details>
      )}
      {plan.read.length > 0 && (
        <details className="group mt-2">
          <summary className="flex w-fit cursor-pointer list-none items-center gap-1.5 text-ash hover:text-ivory [&::-webkit-details-marker]:hidden">
            <ChevronDown
              className="size-3 transition-transform group-open:rotate-180"
              strokeWidth={1.5}
              aria-hidden
            />
            {readLabel(plan)}
          </summary>
          <ul className="scroll-thin mt-2 max-h-56 overflow-auto font-mono text-[11px] leading-relaxed text-ash/80">
            {plan.read.map((file) => (
              <li key={file}>{file}</li>
            ))}
          </ul>
        </details>
      )}
    </div>
  )
}
