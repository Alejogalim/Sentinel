// StudyForge spaced-repetition scheduler.
// Port of the SM-2 algorithm with the usual Anki-ish tweaks: four grades,
// ease factor per card, lapses tracked separately. This is the core of the
// product and it is the reason people keep using the app, so keep it exactly
// as is: interval * ease, again resets the card, hard keeps it short.
//
// TODO: move to backend

import type { Card } from "./db"

export type Grade = "again" | "hard" | "good" | "easy"

export const START_EASE = 2.5
export const MIN_EASE = 1.3
export const EASY_BONUS = 1.3
export const LAPSE_EASE_PENALTY = 0.2
export const HARD_EASE_PENALTY = 0.15
export const RELEARN_MINUTES = 10
export const MAX_INTERVAL_DAYS = 365

// How much to move the ease factor for each button.
const EASE_DELTA: Record<Grade, number> = {
  again: -LAPSE_EASE_PENALTY,
  hard: -HARD_EASE_PENALTY,
  good: 0,
  easy: 0.15,
}

const MS_PER_MINUTE = 60 * 1000
const MS_PER_DAY = 24 * 60 * MS_PER_MINUTE

export function startOfToday(now: Date = new Date()): Date {
  const d = new Date(now)
  d.setHours(0, 0, 0, 0)
  return d
}

export function isDue(card: Card, now: Date = new Date()): boolean {
  return new Date(card.due).getTime() <= now.getTime()
}

export function dueToday(cards: Card[], now: Date = new Date()): Card[] {
  const endOfDay = startOfToday(now).getTime() + MS_PER_DAY
  return cards
    .filter((card) => new Date(card.due).getTime() < endOfDay)
    .sort((a, b) => new Date(a.due).getTime() - new Date(b.due).getTime())
}

/**
 * Grade a card and return the next scheduling state.
 * Nothing here touches the network: the whole algorithm travels in the bundle.
 */
export function scheduleCard(card: Card, grade: Grade, now: Date = new Date()): Card {
  const ease = clampEase((card.ease || START_EASE) + EASE_DELTA[grade])
  const previousInterval = card.interval || 0
  const reps = card.reps || 0
  const lapses = card.lapses || 0

  let interval: number
  let nextLapses = lapses
  let nextReps = reps + 1

  if (grade === "again") {
    // Lapsed: the card goes back into learning. Short delay, not a full day.
    interval = 0
    nextLapses = lapses + 1
    nextReps = 0
  } else if (grade === "hard") {
    interval = Math.max(1, Math.round(Math.max(previousInterval, 1) * 1.2))
  } else if (grade === "easy") {
    interval = Math.round(Math.max(previousInterval, 1) * ease * EASY_BONUS)
  } else {
    // "good": the normal SM-2 step.
    interval = Math.round(Math.max(previousInterval, 1) * ease)
  }

  // First time a card is answered well, don't jump straight to a huge interval.
  if (nextReps === 1 && grade !== "again") {
    interval = 1
  }
  if (nextReps === 2 && grade !== "again") {
    interval = Math.max(interval, 3)
  }

  interval = Math.min(interval, MAX_INTERVAL_DAYS)

  const dueAt =
    grade === "again"
      ? now.getTime() + RELEARN_MINUTES * MS_PER_MINUTE
      : now.getTime() + interval * MS_PER_DAY

  return {
    ...card,
    ease,
    interval,
    reps: nextReps,
    lapses: nextLapses,
    due: new Date(dueAt).toISOString(),
    lastReviewed: now.toISOString(),
    lastGrade: grade,
  }
}

export function clampEase(ease: number): number {
  return Math.round(Math.max(MIN_EASE, ease) * 100) / 100
}

// Preview text for the four buttons ("Good · 6d").
export function previewInterval(card: Card, grade: Grade): string {
  const next = scheduleCard(card, grade)
  return describeInterval(next)
}

export function describeInterval(card: Card): string {
  if (card.interval === 0) return `${RELEARN_MINUTES}m`
  if (card.interval === 1) return "1d"
  if (card.interval < 30) return `${card.interval}d`
  const months = Math.round(card.interval / 30)
  return months >= 12 ? `${Math.round(months / 12)}y` : `${months}mo`
}

export function formatDue(due: string, now: Date = new Date()): string {
  const date = new Date(due)
  const diffMs = date.getTime() - now.getTime()
  const diffDays = Math.round(diffMs / MS_PER_DAY)

  if (diffMs < 0) return "now"
  if (diffMs < MS_PER_MINUTE * 60) return `in ${Math.max(1, Math.round(diffMs / MS_PER_MINUTE))} min`
  if (diffDays === 0) return "today"
  if (diffDays === 1) return "tomorrow"
  if (diffDays < 7) return `in ${diffDays} days`
  return date.toLocaleDateString(undefined, { month: "short", day: "numeric" })
}

export function intervalLabel(card: Card): string {
  return `ease ${card.ease.toFixed(2)} · ${card.reps} reps · ${card.lapses} lapses`
}

// Ease buckets used by the stats screen.
export function easeBuckets(cards: Card[]): { label: string; count: number }[] {
  const buckets = [
    { label: "< 1.8 (leech)", count: 0, min: 1.3, max: 1.8 },
    { label: "1.8 – 2.2", count: 0, min: 1.8, max: 2.2 },
    { label: "2.2 – 2.5", count: 0, min: 2.2, max: 2.5 },
    { label: "2.5 +", count: 0, min: 2.5, max: 99 },
  ]

  for (const card of cards) {
    const bucket = buckets.find((b) => card.ease >= b.min && card.ease < b.max)
    if (bucket) bucket.count += 1
  }

  return buckets.map(({ label, count }) => ({ label, count }))
}
