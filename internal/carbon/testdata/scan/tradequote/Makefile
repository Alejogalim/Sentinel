.PHONY: dev build api web deps clean

dev: deps
	go run ./api & wait

api: build
	go run ./api

build: deps
	npm --prefix web run build
