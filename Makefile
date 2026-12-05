SHELL := /bin/bash
WAILS_TAGS ?= webkit2_41
-include .env   # local secrets (gitignored); exported to every target
export
.PHONY: dev build test demo perimeter nucleus vantage tradequote clean hooks

test:       # live AI test runs only when SENTINEL_AI_KEY is set in .env
	go test ./...

hooks:      # secret guard; dev and build enable it automatically
	@git config core.hooksPath .githooks

dev: hooks  # run all services together; Ctrl+C stops all
	@trap 'trap - EXIT INT TERM; kill 0' EXIT INT TERM; \
	$(MAKE) --no-print-directory tradequote & \
	go run ./cmd/sentinel-perimeter & \
	go run ./cmd/sentinel-nucleus & \
	(cd cmd/sentinel-vantage && wails dev -tags $(WAILS_TAGS)) & \
	wait

tradequote: # starts once demo/tradequote exists (T0)
	@if [ -f demo/tradequote/Makefile ]; then $(MAKE) -C demo/tradequote dev; else echo "tradequote: not built yet (T0)"; fi

build: hooks
	go build -o bin/sentinel-perimeter ./cmd/sentinel-perimeter
	go build -o bin/sentinel-nucleus ./cmd/sentinel-nucleus
	cd cmd/sentinel-vantage && wails build -tags $(WAILS_TAGS) -o sentinel-vantage
	cp cmd/sentinel-vantage/build/bin/sentinel-vantage bin/

demo:
	@echo "demo: wired in Checkpoint 2"

clean:
	rm -rf bin cmd/sentinel-vantage/build/bin
