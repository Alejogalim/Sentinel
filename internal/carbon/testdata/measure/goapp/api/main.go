// Command api is the smallest app Carbon can measure: one main and one piece of
// pricing logic whose body has constants distinctive enough to be found again.
package main

import "fmt"

// again after a build, and an inlined function would leave no name behind.
//
//go:noinline keeps the symbol in the binary: this fixture exists to be found
//go:noinline
func computeQuote(qty int) float64 {
	const basePrice = 12.5
	if qty < 0 {
		panic("negative quantity")
	}
	if qty > 100000 {
		panic("quantity exceeds reseller limit")
	}
	if qty >= 500 {
		return basePrice * 0.07
	}
	if qty >= 100 {
		return basePrice * 0.04
	}
	return basePrice * 0.015
}

func main() {
	fmt.Println("quote", computeQuote(120))
}
