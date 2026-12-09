import type { PerimeterSelfTest } from '../../lib/api'
import { Badge } from '../ui/badge'
import { duration } from './format'

/**
 * The whole self-test answer, not a green tick: whether every request went through
 * the gateway, whether the app was reachable around it, and what happened first.
 */
export function SelfTestResult({ result }: { result: PerimeterSelfTest }) {
  const steps = result.steps ?? []
  return (
    <section
      aria-label="Self-test result"
      className={
        result.pass
          ? 'border border-verdigris/50 bg-basalt px-4 py-3'
          : 'border border-ember/50 bg-basalt px-4 py-3'
      }
    >
      <div className="flex flex-wrap items-center gap-3">
        <Badge tone={result.pass ? 'verdigris' : 'ember'}>
          {result.pass ? 'Passed' : 'Did not pass'}
        </Badge>
        <span className="text-[13px] text-ivory">
          {result.throughGateway ? 'Every request went through the gateway' : 'A request bypassed the gateway'}
          {' · '}
          <span className={result.bypass ? 'text-ember' : 'text-ash'}>
            {result.bypass ? 'the app is reachable around it' : 'no route around it found'}
          </span>
        </span>
        <span className="ml-auto font-mono text-[11px] text-ash-dim">{duration(result.durationMs)}</span>
      </div>

      <dl className="mt-3 grid grid-cols-3 gap-3">
        {[
          ['First action', result.firstAction || '—'],
          ['Records at stop', String(result.recordsAtStop)],
          ['Marks served', String(result.marksServed)],
        ].map(([label, value]) => (
          <div key={label} className="min-w-0">
            <dt className="text-[10px] uppercase tracking-[0.08em] text-ash-dim">{label}</dt>
            <dd className="mt-0.5 truncate font-mono text-[12px] text-ivory" title={value}>
              {value}
            </dd>
          </div>
        ))}
      </dl>

      <ol className="mt-3 space-y-1.5" aria-label="Self-test steps">
        {steps.map((step, i) => (
          <li key={`${step.what}-${i}`} className="flex gap-2 text-[12px]">
            <span
              aria-hidden
              className={step.ok ? 'font-mono text-verdigris' : 'font-mono text-ember'}
            >
              {step.ok ? '✓' : '✕'}
            </span>
            <span className="min-w-0">
              <span className="text-ivory">{step.what}</span>
              <span className="text-ash"> — {step.result}</span>
            </span>
          </li>
        ))}
        {steps.length === 0 && (
          <li className="text-[12px] text-ash">The core did not report any steps.</li>
        )}
      </ol>
    </section>
  )
}
