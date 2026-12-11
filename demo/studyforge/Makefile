# StudyForge demo app. Serves the built dist on :5174 (docs/archive/WORKFLOW.md ports).
# `serve` is what the demo and Vantage's "folder" app expect; `dev` is live reload.

.PHONY: dev build serve deps clean

dev: deps  # Vite with live reload on :5174
	npm run dev

serve: build  # build, then serve dist on :5174
	npm run preview

build: deps
	npm run build

deps:
	@test -d node_modules || npm install --no-audit --no-fund

clean:
	rm -rf dist *.tsbuildinfo
