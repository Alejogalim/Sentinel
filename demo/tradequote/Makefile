# Tradequote demo app: Go API on 127.0.0.1:8080, Vite UI on :5175 (proxying /api to it).
# The API binds loopback only; Perimeter's :8000 is the only way in.
# The root Makefile calls `make -C demo/tradequote dev`.

.PHONY: dev build api web deps clean

dev: deps  # API + Vite with live reload
	@trap 'kill 0' EXIT INT TERM; \
	TRADEQUOTE_VOUCH_INVITES=$${TRADEQUOTE_VOUCH_INVITES:-demo} go run ./api & \
	npm --prefix web run dev & \
	wait

api: build  # build the UI, then serve everything from :8080 (this is what Perimeter proxies)
	TRADEQUOTE_VOUCH_INVITES=$${TRADEQUOTE_VOUCH_INVITES:-demo} go run ./api

build: deps
	npm --prefix web run build

web: deps
	npm --prefix web run dev

deps:
	@test -d web/node_modules || npm --prefix web install --no-audit --no-fund

clean:
	rm -rf web/dist
