package dragnet

import (
	"strings"
	"testing"
)

// The logic signals match whole words. A substring match read a Shell.tsx
// with a setInterval call, "Try again." and the word "release" as a
// spaced-repetition scheduler, and reported no line for it.

// logicOnly keeps only the logic_in_client findings.
func logicOnly(fs []Finding) []Finding {
	var out []Finding
	for _, f := range fs {
		if f.Category == CatLogic {
			out = append(out, f)
		}
	}
	return out
}

func TestLogicIgnoresSubstringsInsideOtherWords(t *testing.T) {
	const shell = `import { useEffect, useState } from "react";

export function Shell() {
  const [status, setStatus] = useState("idle");
  useEffect(() => {
    const id = window.setInterval(poll, 5000);
    return () => window.clearInterval(id);
  }, []);
  // Try again.
  const label = status === "error" ? "Try again." : "Release notes";
  // discard the draft if the hardware sync fails
  // the syntax of the query is checked on the server
  return <button onClick={() => setStatus("release")}>{label}</button>;
}
`
	if got := logicOnly(analyzeCode(shell, KindCode)); len(got) != 0 {
		t.Fatalf("UI shell with no scheduling logic got logic findings: %+v", got)
	}
}

// sm2Module is a realistic scheduler. The first grade word is on line 4; the
// other grades and the interval/ease fields follow it.
const sm2Module = `// SM-2 style scheduler.
const intervalDays = (card: Card) => card.intervalDays ?? 0;
const easeFactor = (card: Card) => card.easeFactor ?? 2.5;
export type Grade = "again" | "hard" | "good" | "easy";

export function scheduleCard(card: Card, grade: Grade): Card {
  const ease = easeFactor(card);
  const interval = intervalDays(card);
  if (grade === "again") return { ...card, interval: 0 };
  if (grade === "hard") return { ...card, interval: Math.max(1, interval * 1.2) };
  if (grade === "easy") return { ...card, interval: Math.round(interval * ease * 1.3) };
  return { ...card, interval: Math.round(interval * ease) };
}
`

func TestLogicSpacedRepetitionReportsFirstGradeLine(t *testing.T) {
	got := logicOnly(analyzeCode(sm2Module, KindCode))
	if len(got) != 1 {
		t.Fatalf("want one spaced-repetition finding, got %d: %+v", len(got), got)
	}
	f := got[0]
	if f.Evidence != "spaced-repetition scheduling" {
		t.Errorf("evidence = %q, want the signal name", f.Evidence)
	}
	if f.Location.Line != 4 {
		t.Errorf("line = %d, want 4 (the first grade word)", f.Location.Line)
	}
	if f.Location.File != "app.js" {
		t.Errorf("file = %q, want app.js", f.Location.File)
	}
}

func TestLogicSpacedRepetitionNeedsThreeGrades(t *testing.T) {
	const twoGrades = `const easeFactor = 2.5;
const intervalDays = 3;
const next = grade === "good" ? intervalDays * easeFactor : grade === "hard" ? 1 : 0;
`
	if got := logicOnly(analyzeCode(twoGrades, KindCode)); len(got) != 0 {
		t.Fatalf("two grade words are not a scheduler: %+v", got)
	}
}

func TestLogicPricingIsWordBased(t *testing.T) {
	const quote = `export function total(line: Line) {
  const freight = line.freight;
  return line.price * (1 - discount) + freight;
}
`
	got := logicOnly(analyzeCode(quote, KindCode))
	if len(got) != 1 || got[0].Evidence != "pricing engine" {
		t.Fatalf("discount + freight should be one pricing finding, got %+v", got)
	}
	if got[0].Location.Line != 3 {
		t.Errorf("line = %d, want 3 (the discount line)", got[0].Location.Line)
	}

	const syntaxOnly = `// the syntax of the discount code is validated here
const code = parse(input);
`
	if got := logicOnly(analyzeCode(syntaxOnly, KindCode)); len(got) != 0 {
		t.Fatalf("syntax is not tax: got %+v", got)
	}
}

func TestWordIndexSplitsIdentifiers(t *testing.T) {
	cases := map[string][]string{
		"const easeFactor = intervalDays": {"const", "ease", "factor", "interval", "days"},
		"window.setInterval(poll)":        {"window", "set", "interval", "poll"},
		"HTMLParser and XMLHttpRequest":   {"html", "parser", "and", "xml", "http", "request"},
		"next_review-date v2 release":     {"next", "review", "date", "v", "release"},
		"syntax tax taxRate":              {"syntax", "tax", "rate"},
	}
	for text, want := range cases {
		idx := wordIndex(text)
		for _, w := range want {
			if _, ok := idx[w]; !ok {
				t.Errorf("wordIndex(%q) lacks %q; got %v", text, w, idx)
			}
		}
	}
	if _, ok := wordIndex("syntax")["tax"]; ok {
		t.Errorf("syntax must not yield the word tax")
	}
	if _, ok := wordIndex("release")["ease"]; ok {
		t.Errorf("release must not yield the word ease")
	}
}

func TestWordIndexRecordsFirstByteOffset(t *testing.T) {
	const text = "ease easeFactor ease"
	idx := wordIndex(text)
	if got := idx["ease"]; got != 0 {
		t.Errorf("first offset of ease = %d, want 0", got)
	}
	if got := idx["factor"]; got != strings.Index(text, "Factor") {
		t.Errorf("offset of factor = %d, want %d", got, strings.Index(text, "Factor"))
	}
}

func TestLogicCamelCaseTokensCount(t *testing.T) {
	// No literal "ease" or "interval" appears; only camelCase identifiers do.
	const camel = `const again = 1, hard = 2, good = 3;
type Grade = "easy";
export const nextCard = (c: Card, g: Grade) => ({
  ...c,
  intervalDays: Math.round(c.intervalDays * c.easeFactor),
  easeFactor: c.easeFactor,
});
`
	got := logicOnly(analyzeCode(camel, KindCode))
	if len(got) != 1 || got[0].Evidence != "spaced-repetition scheduling" {
		t.Fatalf("camelCase intervalDays and easeFactor should count, got %+v", got)
	}
	if got[0].Location.Line != 1 {
		t.Errorf("line = %d, want 1 (the first grade word)", got[0].Location.Line)
	}
}

func TestLogicTypeFieldsAreNotPricing(t *testing.T) {
	// Names pricing fields in a type and fetches a quote: declarations, no rule.
	const api = `export type Quote = {
  id: string;
  subtotal: number;
  discount: number;
  freight: number;
  tax: number;
  total: number;
};

export function getQuote(id: string) {
  return fetch("/api/quotes/" + id).then((r) => r.json()) as Promise<Quote>;
}
`
	if got := logicOnly(analyzeCode(api, KindCode)); len(got) != 0 {
		t.Fatalf("type fields that name pricing words are declarations, got %+v", got)
	}
}

func TestLogicPricingMathCounts(t *testing.T) {
	const calc = `export function price(subtotal: number, rate: number) {
  const discount = subtotal * rate;
  const tax = (subtotal + freight) * 0.0825;
  return { discount, tax };
}
`
	got := logicOnly(analyzeCode(calc, KindCode))
	if len(got) != 1 || got[0].Evidence != "pricing engine" {
		t.Fatalf("pricing arithmetic should count, got %+v", got)
	}
	if got[0].Location.Line != 2 {
		t.Errorf("line = %d, want 2 (the first discount word)", got[0].Location.Line)
	}
}

func TestLogicMarkupLabelsAreNotPricing(t *testing.T) {
	// Labels and closing tags name the words; nothing in the markup computes.
	const view = `export function Totals({ quote }: { quote: Quote }) {
  return (
    <div className="totals">
      <p>discount</p>
      <div><span>freight</span><span>{quote.freight}</span></div>
      <div><span>tax</span></div>
    </div>
  );
}
`
	if got := logicOnly(analyzeCode(view, KindCode)); len(got) != 0 {
		t.Fatalf("JSX labels are prose, got %+v", got)
	}
}

func TestLogicCommentsAreNotPricing(t *testing.T) {
	const notes = `// discount 25+ units gets 1.5% off, freight waived
// tax is charged on the freight too
export const label = "volume discount";
`
	if got := logicOnly(analyzeCode(notes, KindCode)); len(got) != 0 {
		t.Fatalf("comments and strings are prose, got %+v", got)
	}
}

func TestLogicSpacedRepetitionDeclarationsAreNotScheduling(t *testing.T) {
	const types = `export enum Grade { Again = "again", Hard = "hard", Good = "good", Easy = "easy" }
export type Card = { ease: number; interval: number; due: Date };
`
	if got := logicOnly(analyzeCode(types, KindCode)); len(got) != 0 {
		t.Fatalf("grade enum and card type are declarations, got %+v", got)
	}
	const logic = types + `export function review(card: Card) {
  const interval = card.interval * card.ease;
}
`
	got := logicOnly(analyzeCode(logic, KindCode))
	if len(got) != 1 || got[0].Evidence != "spaced-repetition scheduling" {
		t.Fatalf("interval arithmetic should count, got %+v", got)
	}
}

func TestLogicTemplateHoleIsCode(t *testing.T) {
	// The word sits in literal text, but the hole computes with another signal word.
	const view = "const hint = `discount applies to ${freight * 2} units`;\n"
	got := logicOnly(analyzeCode(view, KindCode))
	if len(got) != 1 || got[0].Evidence != "pricing engine" {
		t.Fatalf("arithmetic inside a template hole should count, got %+v", got)
	}
}

// A word read off an object is a value another party computed or fetched: a
// server total shown in a label, or a rate read from a table. It is not a rule
// written here, so it does not count, even on a line of arithmetic.
func TestLogicWordReadOffObjectDoesNotCount(t *testing.T) {
	cases := []struct{ name, src string }{
		// The NewQuote.tsx shape: the server's discount shown as a tag, labels,
		// and arithmetic on fields that were fetched.
		{"server totals shown in a label", `export function NewQuote({ line, totals, quote }: Props) {
  const empty = { subtotal: 0, discount: 0, freight: 0, tax: 0, total: 0 };
  return (
    <tr>
      <td><span className="tag">{Math.round(line.discount * 100)}% volume</span></td>
      <td>{money(totals.freight)}</td>
      <td>{totals.tax * 2}</td>
      <td>{quote?.freight / 3}</td>
      <td>{line. discount * 100}</td>
    </tr>
  );
}
`},
		// A calculator that reads its rates from a table computes with property
		// reads only, and is not flagged: that line has the same shape as a client
		// showing a server total, and the two cannot be told apart. The cost is
		// that a pricing rule written only as rates.discount * subtotal is missed.
		{"rates read from a table", `export const total = (rates: Rates, subtotal: number) => rates.discount * subtotal + rates.tax;
`},
		{"camelCase field read", `export const sum = (quote: Quote) => quote.volumeDiscount * quote.price + quote.freight;
`},
	}
	for _, c := range cases {
		if got := logicOnly(analyzeCode(c.src, KindCode)); len(got) != 0 {
			t.Errorf("%s: property reads are not rules, got %+v", c.name, got)
		}
	}
}

// A word the code declares or computes with, on a line of arithmetic, is a
// rule: a local discount, a camelCase call ending in discount, or a spread.
func TestLogicComputedWordCounts(t *testing.T) {
	cases := []struct{ name, src string }{
		{"const discount = subtotal * rate", "const discount = subtotal * rate;\nconst freight = 0;\n"},
		{"camelCase call result", "export const lineTotal = (qty: number, price: number) => volumeDiscount(qty) * price;\nexport const freight = 12;\n"},
		{"spread of a discount list", "const best = Math.max(...discount) * 2;\nconst freight = 0;\n"},
	}
	for _, c := range cases {
		got := logicOnly(analyzeCode(c.src, KindCode))
		if len(got) != 1 || got[0].Evidence != "pricing engine" || got[0].Location.Line != 1 {
			t.Errorf("%s: want one pricing finding on line 1, got %+v", c.name, got)
		}
	}
}
