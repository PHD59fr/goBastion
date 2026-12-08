.PHONY: build test lint generate tidy docker clean

BINARY   := goBastion
PKG      := ./...
DOCKER_TAG ?= gobastion:latest
VERSION    ?= $(shell git describe --tags --always 2>/dev/null || echo dev)
UPX_MODE   ?= all

## build: compile the binary
build:
	CGO_ENABLED=0 go build -ldflags "-s -w -X goBastion/version.Version=$(VERSION)" -o $(BINARY) ./cmd/goBastion/

## test: run all tests with race detector and coverage
test:
	go test -race -cover -count=1 $(PKG)

## test-coverage: produce HTML coverage report
test-coverage:
	go test -race -coverprofile=coverage.out $(PKG)
	go tool cover -html=coverage.out -o coverage.html
	@echo "Coverage report: coverage.html"

## lint: run golangci-lint
lint:
	golangci-lint run $(PKG)

## generate: run go generate (mockery etc.)
generate:
	go generate $(PKG)

## tidy: tidy and verify modules
tidy:
	go mod tidy
	go mod verify

## docker: build the Docker image (UPX_MODE=all by default; off|cold|all|light)
docker:
	docker build --build-arg VERSION=$(VERSION) --build-arg UPX_MODE=$(UPX_MODE) -t $(DOCKER_TAG) .

## docker-light: build the smallest image (UPX LZMA, slower startup)
docker-light:
	docker build --build-arg VERSION=$(VERSION) --build-arg UPX_MODE=light -t $(DOCKER_TAG)-light .

## clean: remove build artefacts
clean:
	rm -f $(BINARY) coverage.out coverage.html

## help: list available targets
help:
	@sed -n 's/^## //p' $(MAKEFILE_LIST) | column -t -s ':' | sort
