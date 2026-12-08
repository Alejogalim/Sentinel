export function total(base: number, discount: number, freight: number, tax: number): number {
  return (base - discount + freight) * (1 + tax)
}
