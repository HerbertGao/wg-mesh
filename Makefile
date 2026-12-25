BINARY := wg-mesh
LDFLAGS := -s -w

.PHONY: build build-all test clean

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BINARY) ./cmd/wg-mesh

build-all:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64   go build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BINARY)-linux-amd64   ./cmd/wg-mesh
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64   go build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BINARY)-linux-arm64   ./cmd/wg-mesh
	CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=7 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BINARY)-linux-armv7 ./cmd/wg-mesh
	CGO_ENABLED=0 GOOS=linux GOARCH=riscv64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BINARY)-linux-riscv64 ./cmd/wg-mesh
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BINARY)-windows-amd64.exe ./cmd/wg-mesh
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64  go build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BINARY)-darwin-arm64   ./cmd/wg-mesh
	CGO_ENABLED=0 GOOS=darwin GOARCH=amd64  go build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BINARY)-darwin-amd64   ./cmd/wg-mesh

test:
	go test -race -v ./...

clean:
	rm -rf $(BINARY) $(BINARY)-* dist/
