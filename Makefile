SHELL := /bin/bash
UNAME := $(shell uname -s)
ifeq ($(UNAME),Linux)
# Linux distros like Arch ship only webkit2gtk-4.1; the tag selects that ABI.
WAILS_TAGS ?= webkit2_41
endif
WAILS_FLAGS := $(if $(WAILS_TAGS),-tags $(WAILS_TAGS))
-include .env   # local secrets (gitignored); exported to every target
export
.PHONY: dev build test demo tradequote studyforge vantage-lab clean hooks release-carbon

comma := ,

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

vantage-lab:  # deliberately vulnerable local target for the Vantage demo (:8090)
	go run ./demo/vantage-lab

build: hooks
	go build -o bin/sentinel-perimeter ./cmd/sentinel-perimeter
	go build -o bin/sentinel-nucleus ./cmd/sentinel-nucleus
	cd cmd/sentinel-vantage && wails build $(WAILS_FLAGS)
	rm -rf bin/sentinel-vantage "bin/Sentinel Vantage.app"
	cp -R cmd/sentinel-vantage/build/bin/. bin/

demo:
	@echo "demo: wired in Checkpoint 2"

# release-carbon: the hardened release Carbon measures. Garble obfuscates
# Perimeter and Nucleus (literals + size-tuned metadata); Wails obfuscates
# Vantage's bound methods with garble underneath. This is a cost for a reverse
# engineer, not a guarantee.
release-carbon: hooks
	@command -v garble >/dev/null 2>&1 || { echo "release-carbon: garble not on PATH (go install mvdan.cc/garble@latest)"; exit 1; }
	mkdir -p bin
	garble -literals -tiny build -trimpath -o bin/sentinel-perimeter ./cmd/sentinel-perimeter
	garble -literals -tiny build -trimpath -o bin/sentinel-nucleus ./cmd/sentinel-nucleus
	@# Wails runs the app once to generate obfuscated bindings, so give it a core
	@# port other than the dev core (:7710); omitting -seed keeps builds reproducible.
	@if command -v wails >/dev/null 2>&1 && \
		(cd cmd/sentinel-vantage && SENTINEL_CORE_ADDR=127.0.0.1:17710 \
			wails build $(WAILS_FLAGS) -obfuscated -garbleargs "-literals -tiny"); then \
		rm -rf bin/sentinel-vantage "bin/Sentinel Vantage.app"; \
		cp -R cmd/sentinel-vantage/build/bin/. bin/; \
	else \
		echo "release-carbon: wails obfuscated build unavailable; using garble directly on Vantage"; \
		cd cmd/sentinel-vantage/frontend && npm run build && cd .. && \
		garble -literals -tiny build -trimpath \
			-tags "desktop,production$(if $(WAILS_TAGS),$(comma)$(WAILS_TAGS))" \
			-o ../../bin/sentinel-vantage .; \
	fi

clean:
	rm -rf bin cmd/sentinel-vantage/build/bin
