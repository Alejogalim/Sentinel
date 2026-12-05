// StudyForge "database".
// localStorage is our DB for now, which is honestly fine for a study app.
// TODO: move to backend

export type Note = {
  id: string
  title: string
  body: string
  createdAt: string
}

export type Card = {
  id: string
  noteId: string
  question: string
  answer: string
  interval: number
  ease: number
  reps: number
  lapses: number
  due: string
  createdAt: string
  lastReviewed?: string | null
  lastGrade?: string | null
}

export type ReviewEntry = {
  id: string
  cardId: string
  grade: "again" | "hard" | "good" | "easy"
  at: string
}

const NOTES_KEY = "studyforge.notes.v1"
const CARDS_KEY = "studyforge.cards.v1"
const REVIEWS_KEY = "studyforge.reviews.v1"

const HOUR = 60 * 60 * 1000
const DAY = 24 * HOUR

function read<T>(key: string): T | null {
  try {
    const raw = localStorage.getItem(key)
    if (!raw) return null
    return JSON.parse(raw) as T
  } catch (err) {
    console.warn("db: could not read", key, err)
    return null
  }
}

function write(key: string, value: unknown): void {
  try {
    localStorage.setItem(key, JSON.stringify(value))
  } catch (err) {
    console.warn("db: could not write", key, err)
  }
}

export function loadNotes(): Note[] {
  return read<Note[]>(NOTES_KEY) ?? []
}

export function loadCards(): Card[] {
  return read<Card[]>(CARDS_KEY) ?? []
}

export function loadReviews(): ReviewEntry[] {
  return read<ReviewEntry[]>(REVIEWS_KEY) ?? []
}

export function saveNotes(notes: Note[]): void {
  write(NOTES_KEY, notes)
}

export function saveCards(cards: Card[]): void {
  write(CARDS_KEY, cards)
}

export function saveReviews(reviews: ReviewEntry[]): void {
  write(REVIEWS_KEY, reviews)
}

export function newId(prefix: string): string {
  return `${prefix}_${Math.random().toString(36).slice(2, 8)}${Date.now().toString(36).slice(-4)}`
}

// First run: drop in a few notes, a deck and some history so the screens aren't empty.
export function seedIfEmpty(): void {
  const notes = loadNotes()
  if (notes.length > 0) {
    console.log("db: loaded", notes.length, "notes for", notes.map((n) => n.title))
    return
  }

  const now = Date.now()

  const seededNotes: Note[] = [
    {
      id: "note_krebs",
      title: "Krebs cycle — exam 2",
      body: `The Krebs cycle takes place in the mitochondrial matrix. Each turn produces three NADH, one FADH2 and one ATP (or GTP). Acetyl-CoA is the fuel that enters the cycle and combines with oxaloacetate. The cycle turns twice per glucose molecule because glycolysis splits glucose into two pyruvate. Regulation happens mainly at citrate synthase and isocitrate dehydrogenase through ATP and NADH feedback.`,
      createdAt: new Date(now - 9 * DAY).toISOString(),
    },
    {
      id: "note_postgres",
      title: "Postgres index types",
      body: `A B-tree index keeps keys sorted so equality and range lookups stay logarithmic. GIN indexes are built for composite values such as arrays and jsonb documents. Partial indexes only cover rows that match a WHERE clause, which keeps them small and cheap to update. An index is not used when the planner estimates a sequential scan is cheaper.`,
      createdAt: new Date(now - 5 * DAY).toISOString(),
    },
    {
      id: "note_spanish",
      title: "Spanish: verbs that take de",
      body: `Verbs like depender, tratarse and acordarse always take de before the object. Acordarse de means to remember something and it is reflexive. Olvidarse de means to forget and follows the same pattern. Depender de is used for conditions that rely on something else.`,
      createdAt: new Date(now - 2 * DAY).toISOString(),
    },
  ]

  const seededCards: Card[] = [
    {
      id: "card_krebs_1",
      noteId: "note_krebs",
      question: "Where does the Krebs cycle take place?",
      answer: "In the mitochondrial matrix.",
      interval: 3,
      ease: 2.36,
      reps: 4,
      lapses: 1,
      due: new Date(now - 1 * DAY).toISOString(),
      createdAt: new Date(now - 9 * DAY).toISOString(),
      lastReviewed: new Date(now - 3 * DAY).toISOString(),
      lastGrade: "good",
    },
    {
      id: "card_krebs_2",
      noteId: "note_krebs",
      question: "How many NADH does one turn of the Krebs cycle produce?",
      answer: "Three NADH, plus one FADH2 and one ATP (or GTP).",
      interval: 1,
      ease: 2.18,
      reps: 2,
      lapses: 2,
      due: new Date(now - 2 * HOUR).toISOString(),
      createdAt: new Date(now - 9 * DAY).toISOString(),
      lastReviewed: new Date(now - 1 * DAY).toISOString(),
      lastGrade: "hard",
    },
    {
      id: "card_krebs_3",
      noteId: "note_krebs",
      question: "Why does the cycle turn twice per glucose molecule?",
      answer: "Because glycolysis splits glucose into two pyruvate.",
      interval: 6,
      ease: 2.5,
      reps: 3,
      lapses: 0,
      due: new Date(now - 4 * HOUR).toISOString(),
      createdAt: new Date(now - 9 * DAY).toISOString(),
      lastReviewed: new Date(now - 4 * DAY).toISOString(),
      lastGrade: "good",
    },
    {
      id: "card_postgres_1",
      noteId: "note_postgres",
      question: "When is a GIN index the right choice?",
      answer: "For composite values such as arrays and jsonb documents.",
      interval: 2,
      ease: 2.65,
      reps: 1,
      lapses: 0,
      due: new Date(now - 30 * 60 * 1000).toISOString(),
      createdAt: new Date(now - 5 * DAY).toISOString(),
      lastReviewed: new Date(now - 1 * DAY).toISOString(),
      lastGrade: "easy",
    },
    {
      id: "card_postgres_2",
      noteId: "note_postgres",
      question: "What does a partial index cover?",
      answer: "Only the rows that match its WHERE clause.",
      interval: 4,
      ease: 2.5,
      reps: 1,
      lapses: 0,
      due: new Date(now + 1 * DAY).toISOString(),
      createdAt: new Date(now - 5 * DAY).toISOString(),
      lastReviewed: new Date(now - 1 * DAY).toISOString(),
      lastGrade: "good",
    },
    {
      id: "card_spanish_1",
      noteId: "note_spanish",
      question: "What does acordarse de mean?",
      answer: "To remember something. It is reflexive.",
      interval: 3,
      ease: 2.5,
      reps: 1,
      lapses: 0,
      due: new Date(now + 4 * DAY).toISOString(),
      createdAt: new Date(now - 2 * DAY).toISOString(),
      lastReviewed: new Date(now - 2 * DAY).toISOString(),
      lastGrade: "good",
    },
    {
      id: "card_spanish_2",
      noteId: "note_spanish",
      question: "Which preposition follows depender?",
      answer: "De — depender de, for conditions that rely on something else.",
      interval: 9,
      ease: 2.8,
      reps: 1,
      lapses: 0,
      due: new Date(now + 9 * DAY).toISOString(),
      createdAt: new Date(now - 2 * DAY).toISOString(),
      lastReviewed: new Date(now - 2 * DAY).toISOString(),
      lastGrade: "easy",
    },
  ]

  const seededReviews: ReviewEntry[] = []
  const dayPlan: { grade: ReviewEntry["grade"]; count: number }[][] = [
    [
      { grade: "good", count: 3 },
      { grade: "hard", count: 2 },
      { grade: "again", count: 1 },
    ],
    [
      { grade: "good", count: 8 },
      { grade: "hard", count: 1 },
      { grade: "again", count: 2 },
    ],
    [
      { grade: "good", count: 7 },
      { grade: "hard", count: 2 },
    ],
    [
      { grade: "good", count: 8 },
      { grade: "hard", count: 2 },
      { grade: "again", count: 2 },
    ],
  ]

  dayPlan.forEach((plan, dayIndex) => {
    let slot = 0
    plan.forEach(({ grade, count }) => {
      for (let i = 0; i < count; i++) {
        slot += 1
        const at = new Date(now - dayIndex * DAY - slot * 37 * 60 * 1000)
        seededReviews.push({
          id: `rev_seed_${dayIndex}_${slot}`,
          cardId: seededCards[slot % seededCards.length].id,
          grade,
          at: at.toISOString(),
        })
      }
    })
  })

  saveNotes(seededNotes)
  saveCards(seededCards)
  saveReviews(seededReviews)

  console.log("db: seeded", seededNotes.length, "notes and", seededCards.length, "cards")
}

export function resetEverything(): void {
  localStorage.removeItem(NOTES_KEY)
  localStorage.removeItem(CARDS_KEY)
  localStorage.removeItem(REVIEWS_KEY)
}
