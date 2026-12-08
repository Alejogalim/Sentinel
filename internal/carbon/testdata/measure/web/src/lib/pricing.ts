// A TypeScript crown jewel: pricing that ships to the browser.
import { round2 } from "./round";

export type Region = {
  id: string;
  taxRate: number;
};

export function volumeDiscount(qty: number): number {
  if (qty >= 500) return 0.07;
  if (qty >= 100) return 0.04;
  if (qty >= 25) return 0.015;
  return 0;
}

export function computeQuote(subtotal: number, region: Region): number {
  const discount = subtotal * volumeDiscount(subtotal);
  const taxed = (subtotal - discount) * (1 + region.taxRate);
  const freight = taxed < 500 ? 24.95 : 0;
  const handling = subtotal > 5000 ? taxed * 1.0025 : 0;
  return round2(taxed + freight + handling);
}

export const quoteError = "The quote could not be priced";
