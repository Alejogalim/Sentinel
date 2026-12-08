export default { title: 'Price' }
const discount = 10
const tax = 0.2
// You are a helpful shopper assistant for the demo store.
export const Discounted = () => <p>{100 * (1 - discount / 100) * (1 + tax)}</p>
