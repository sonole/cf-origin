#!/bin/bash
# Builds the program for the container's architecture and runs the tests in a throwaway container. Needs Go and Docker.
# Usage: tests/run.sh [image] [apache]   (default ubuntu:22.04; "apache": the stage with Apache and no nginx)
set -euo pipefail
cd "$(dirname "$0")/.."
arch=$(docker info --format '{{.Architecture}}'); case "$arch" in aarch64) arch=arm64 ;; x86_64) arch=amd64 ;; esac
rm -rf build && mkdir -p build
CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -ldflags "-s -w -X github.com/sonole/cf-origin/internal/sys.Version=0.1.0" -o build/cf-origin ./cmd/cf-origin
CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -ldflags "-s -w -X github.com/sonole/cf-origin/internal/sys.Version=9.9.9" -o build/cf-origin-newer ./cmd/cf-origin
exec docker run --rm -v "$PWD/build":/build:ro -v "$PWD/tests":/src/tests:ro "${1:-ubuntu:22.04}" bash "/src/tests/in-container${2:+-$2}.sh"
