BIN     := bin/portscope
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: build test lint lab serve docker clean

build:
	go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN) ./cmd/portscope

test:
	go test -race ./...

lint:
	golangci-lint run ./...

lab: build
	$(BIN) lab

serve: build
	$(BIN) serve -demo

docker:
	docker build --build-arg VERSION=$(VERSION) -t portscope:$(VERSION) .

clean:
	rm -rf bin dist
