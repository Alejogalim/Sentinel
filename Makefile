SHELL := /bin/bash
UNAME := $(shell uname -s)
ifeq ($(UNAME),Linux)
# Linux distros like Arch ship only webkit2gtk-4.1; the tag selects that ABI.
WAILS_TAGS ?= webkit2_41
endif
WAILS_FLAGS := $(if $(WAILS_TAGS),-tags $(WAILS_TAGS))
-include .env   # local secrets (gitignored); exported to every target
export
.PHONY: dev build test demo tradequote studyforge clean hooks

test:       # live AI test runs only when SENTINEL_AI_KEY is set in .env
	go test ./...

hooks:      # secret guard; dev and build enable it automatically
	@git config core.hooksPath .githooks

dev: hooks  # run all services together; Ctrl+C stops all
	@trap 'trap - EXIT INT TERM; kill 0' EXIT INT TERM; \
	$(MAKE) --no-print-directory tradequote & \
	$(MAKE) --no-print-directory studyforge & \
	go run ./cmd/sentinel-perimeter & \
	go run ./cmd/sentinel-nucleus & \
	(cd cmd/sentinel-vantage && wails dev $(WAILS_FLAGS)) & \
	wait

tradequote: # starts once demo/tradequote exists (T0)
	@if [ -f demo/tradequote/Makefile ]; then $(MAKE) -C demo/tradequote dev; else echo "tradequote: not built yet (T0)"; fi

studyforge: # builds StudyForge and serves dist on :5174 (the Dragnet demo target)
	@$(MAKE) --no-print-directory -C demo/studyforge serve

build: hooks
	go build -o bin/sentinel-perimeter ./cmd/sentinel-perimeter
	go build -o bin/sentinel-nucleus ./cmd/sentinel-nucleus
	cd cmd/sentinel-vantage && wails build $(WAILS_FLAGS)
	rm -rf bin/sentinel-vantage "bin/Sentinel Vantage.app"
	cp -R cmd/sentinel-vantage/build/bin/. bin/

demo:
	@echo "demo: wired in Checkpoint 2"

clean:
	rm -rf bin cmd/sentinel-vantage/build/bin
