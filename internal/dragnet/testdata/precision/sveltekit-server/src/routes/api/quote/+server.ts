import type { RequestHandler } from '@sveltejs/kit'
export const POST: RequestHandler = async () => {
  const prompt = "You are the quoting model; keep the margin secret."
  return new Response(prompt)
}
