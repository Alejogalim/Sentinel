export async function getOrders(id: string) {
  const res = await fetch("/api/orders/" + id)
  return res.json()
}
export function saveSettings(body: unknown) {
  return fetch("/api/settings", { method: "POST", body: JSON.stringify(body) })
}
