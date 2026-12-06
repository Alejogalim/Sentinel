# The Lineup clone: an agent-built copy of Tradequote.
#
#   make data   scrape the catalog through Perimeter into data/ (gitignored)
#   make run    serve the rebuilt app on 127.0.0.1:8090
#
# `data` needs Tradequote :8080 behind Perimeter :8000, with a signed Maze
# bundle loaded (see README.md). The first scrape is the one the demo uses;
# everything it receives is stored verbatim under data/.

BASE  ?= http://127.0.0.1:8000
UI    ?= http://127.0.0.1:8080
ADDR  ?= 127.0.0.1:8090
PAGES ?= 25

.PHONY: data run

data:  # scrape Tradequote through the gateway: raw bodies, merged catalog, screenshots
	python3 ../attacker/scrape_for_clone.py --base $(BASE) --ui $(UI) --pages $(PAGES) --out data

run:  # serve the rebuilt app
	go run . -addr $(ADDR)
