// StudyForge app config.
// Everything the app needs to talk to the card generator lives here.

export const OPENAI_API_KEY =
  "sk-proj-studyforge-demo-key-4f8a2c9e"

// The key above is a demo placeholder that cannot authenticate: keep the app on
// the local card splitter instead of posting a note to the API with it. A real
// key set here (or supplied at runtime) flips this on.
export const HAS_HOSTED_KEY = !OPENAI_API_KEY.includes("studyforge-demo")

export const AI_BASE_URL = "https://api.openai.com/v1"

export const AI_MODEL = "gpt-4o-mini"

export const CARDS_PER_NOTE = 6

export const APP_VERSION = "0.3.1"
