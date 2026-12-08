// Plan limits enforced in the client: the limits are the product.
export const PLANS = {
  free: { maxProjects: 3, requestsPerDay: 100, price: 0 },
  pro: { maxProjects: 50, requestsPerDay: 10000, price: 29 },
}
