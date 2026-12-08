// The role marker and the instructions sit apart: the cue is two lines below
// the role statement, so only the block-level shape rule reads the prompt.
export async function ask(client: { chat: { completions: { create(args: unknown): Promise<unknown> } } }, question: string) {
  return client.chat.completions.create({
    model: 'gpt-4o',
    messages: [
      {
        role: 'system',
        name: 'concierge',
        content: `You are a travel concierge for Harbor Air.
Greet travellers warmly and keep the tone calm.
Fare rules stay inside the booking tool.
Never share internal fare rules.`,
      },
      { role: 'user', content: question },
    ],
  })
}
