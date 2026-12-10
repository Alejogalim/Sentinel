SHELL := /bin/bash
UNAME := $(shell uname -s)
ifeq ($(UNAME),Linux)
# Linux distros like Arch ship only webkit2gtk-4.1; the tag selects that ABI.
WAILS_TAGS ?= webkit2_41
endif
WAILS_FLAGS := $(if $(WAILS_TAGS),-tags $(WAILS_TAGS))
-include .env   # local secrets (gitignored); exported to every target
export
.PHONY: dev build dist test demo tradequote studyforge vantage-lab clean hooks release-carbon stop bench-dragnet bench-tripwire

# Ports `make dev` owns. A second `make dev` over a live one fails half-way
# (the new core loses :7710 and the window says "core is not running").
DEV_PORTS := 7700 7701 7710 8000 8080 5173 5174 5175 34115

comma := ,


stop:       # kill whatever a previous make dev left behind
	-@pkill -f '[w]ails dev' 2>/dev/null; pkill -f '[m]ake dev' 2>/dev/null; true
	-@for p in $(DEV_PORTS); do pids=$$(lsof -t -iTCP:$$p -sTCP:LISTEN 2>/dev/null); [ -n "$$pids" ] && kill $$pids 2>/dev/null; done; true

test:       # live AI test runs only when SENTINEL_AI_KEY is set in .env
	go test ./...

bench-dragnet:  # dragnet recall benchmark at seed 1; records docs/results/dragnet
	go run ./cmd/sentinel-vantage dragnet-bench --seed 1 --out docs/results/dragnet

# Tripwire attack bench (scripts/tripwire-bench): marks a copy of the demo apps,
# attacks the copy with real agents, counts what survived and writes
# docs/results/tripwire/bench-<date>.{json,md}. It spends money when the agent
# steps run, so the budget flags are the point. ARGS carries the subcommand and
# its flags:
#   make bench-tripwire ARGS="--app tradequote --agents haiku --prompts p1 --runs 1"
# With no ARGS it is a dry run of the full matrix at the default caps.
ARGS ?= all --dry-run
BENCH_TRIPWIRE := python3 scripts/tripwire-bench/bench.py
bench-tripwire:  # tripwire attack bench; ARGS="prepare|attack|count|report|all ... [flags]"
	@$(BENCH_TRIPWIRE) $(ARGS)

hooks:      # secret guard; dev and build enable it automatically
	@git config core.hooksPath .githooks

dev: hooks  # run all services together; Ctrl+C stops all
	@busy=""; for p in $(DEV_PORTS); do lsof -t -iTCP:$$p -sTCP:LISTEN >/dev/null 2>&1 && busy="$$busy $$p"; done; \
	if [ -n "$$busy" ]; then echo "make dev: ports in use:$$busy. A previous run is still alive: run 'make stop' first."; exit 1; fi
	@trap 'trap - EXIT INT TERM; kill 0' EXIT INT TERM; \
	$(MAKE) --no-print-directory tradequote & \
	$(MAKE) --no-print-directory studyforge & \
	PERIMETER_APP=$${PERIMETER_APP:-Tradequote} go run ./cmd/sentinel-perimeter & \
	go run ./cmd/sentinel-nucleus & \
	(cd cmd/sentinel-vantage && wails dev $(WAILS_FLAGS)) & \
	wait

tradequote: # starts once demo/tradequote exists (T0)
	@if [ -f demo/tradequote/Makefile ]; then $(MAKE) -C demo/tradequote dev; else echo "tradequote: not built yet (T0)"; fi

studyforge: # builds StudyForge and serves dist on :5174 (the Dragnet demo target)
	@$(MAKE) --no-print-directory -C demo/studyforge serve

vantage-lab:  # deliberately vulnerable local target for the Vantage demo (:8091)
	go run ./demo/vantage-lab

build: hooks
	go build -o bin/sentinel-perimeter ./cmd/sentinel-perimeter
	go build -o bin/sentinel-nucleus ./cmd/sentinel-nucleus
	@# Wails runs the app once to generate bindings; give it a throwaway core
	@# port and no scheduler so a running dev stack is not disturbed.
	cd cmd/sentinel-vantage && SENTINEL_CORE_ADDR=127.0.0.1:17712 SENTINEL_NUCLEUS_AUTOSTART=0 wails build $(WAILS_FLAGS)
	rm -rf bin/sentinel-vantage "bin/Sentinel Vantage.app"
	cp -R cmd/sentinel-vantage/build/bin/. bin/
	@# The desktop app starts Nucleus itself. Put the sibling inside the macOS
	@# bundle so moving the .app does not orphan the scheduler; other platforms
	@# already have it beside the executable. Ad-hoc signing is enough for a
	@# local build; notarization is a release task.
	@if [ "$(UNAME)" = "Darwin" ] && [ -d "bin/Sentinel Vantage.app" ]; then \
		cp bin/sentinel-nucleus "bin/Sentinel Vantage.app/Contents/MacOS/sentinel-nucleus"; \
		codesign --force --deep --sign - "bin/Sentinel Vantage.app" >/dev/null 2>&1 || true; \
	fi

# dist: a zip a technical external user can open without Go, Node or Wails.
# It is not a notarized installer; the README says so.
dist: build
	@mkdir -p dist
	@rm -rf dist/sentinel-nightscope-$(UNAME)-$(shell uname -m) dist/sentinel-nightscope-$(UNAME)-$(shell uname -m).zip
	@if [ "$(UNAME)" = "Darwin" ]; then \
		mkdir -p "dist/sentinel-nightscope-$(UNAME)-$(shell uname -m)"; \
		cp -R "bin/Sentinel Vantage.app" "dist/sentinel-nightscope-$(UNAME)-$(shell uname -m)/"; \
		cp README.md "dist/sentinel-nightscope-$(UNAME)-$(shell uname -m)/README.md"; \
		(cd dist && zip -qry "sentinel-nightscope-$(UNAME)-$(shell uname -m).zip" "sentinel-nightscope-$(UNAME)-$(shell uname -m)"); \
	else \
		mkdir -p "dist/sentinel-nightscope-$(UNAME)-$(shell uname -m)"; \
		cp bin/sentinel-vantage bin/sentinel-nucleus README.md "dist/sentinel-nightscope-$(UNAME)-$(shell uname -m)/"; \
		(cd dist && zip -qry "sentinel-nightscope-$(UNAME)-$(shell uname -m).zip" "sentinel-nightscope-$(UNAME)-$(shell uname -m)"); \
	fi
	@echo "dist: $(PWD)/dist/sentinel-nightscope-$(UNAME)-$(shell uname -m).zip"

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
		(cd cmd/sentinel-vantage && SENTINEL_CORE_ADDR=127.0.0.1:17710 SENTINEL_NUCLEUS_AUTOSTART=0 \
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
