export const mockQuote = { discount: 0, freight: 5, tax: 0.21 }
export const total = (b: number) => b * (1 + mockQuote.tax) - mockQuote.discount + mockQuote.freight
