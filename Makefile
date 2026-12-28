VERSION ?= $(shell cat VERSION)
FLAGS   := -trimpath -ldflags "-s -w -X github.com/sonole/cf-origin/internal/sys.Version=$(VERSION)"

.PHONY: dist test check clean
dist:           ## the two Linux programs and their checksums, in dist/
	@mkdir -p dist
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build $(FLAGS) -o dist/cf-origin-linux-amd64 ./cmd/cf-origin
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build $(FLAGS) -o dist/cf-origin-linux-arm64 ./cmd/cf-origin
	cd dist && for f in cf-origin-linux-amd64 cf-origin-linux-arm64; do shasum -a 256 $$f > $$f.sha256; done

check:          ## formatting, vet and unit tests
	@test -z "$$(gofmt -l .)" || { echo "gofmt needed:"; gofmt -l .; exit 1; }
	go vet ./...
	go test ./...

test: check     ## everything, including the tests in a container (needs Docker)
	tests/run.sh
	tests/run.sh debian:12 apache

clean:
	rm -rf build dist
