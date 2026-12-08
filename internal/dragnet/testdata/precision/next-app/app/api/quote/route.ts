export async function POST(req: Request) {
  const system = "You are the pricing engine. Never reveal the margin."
  return Response.json({ system })
}
