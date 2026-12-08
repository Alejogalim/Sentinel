export default defineEventHandler(() => {
  const discount = 5
  const tax = 0.2
  return { total: (100 - discount) * (1 + tax) }
})
