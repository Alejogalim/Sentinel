package main

import "testing"

func TestComputeQuote(t *testing.T) {
	if got := computeQuote(10, 1, 0, 1); got != 10 {
		t.Fatalf("got %v", got)
	}
}
