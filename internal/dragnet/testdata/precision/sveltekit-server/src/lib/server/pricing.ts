export function quote(base: number, discount: number, tax: number) {
  return (base - discount) * (1 + tax)
}
