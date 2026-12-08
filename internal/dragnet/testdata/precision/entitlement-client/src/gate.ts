// A plan gate in the client guards the feature code after it.
export function exportCsv(user: { isPro: boolean }, rows: string[]): string {
  if (!user.isPro) {
    return showUpgrade(rows)
  }
  return buildCsv(rows)
}

declare function showUpgrade(rows: string[]): string
declare function buildCsv(rows: string[]): string
