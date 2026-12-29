#!/bin/sh
# Installer of cf-origin: fetches the program for this machine, checks it against its published checksum, and
# starts `cf-origin install` with the options given here.
#   curl -fsSL https://raw.githubusercontent.com/sonole/cf-origin/master/install.sh | sudo sh -s -- --yes --email ops@example.org
#   sudo ./install.sh              from a checkout or next to a downloaded cf-origin-linux-ARCH: uses that file
# With a terminal it asks its questions; without one give --yes and the options.
#   ... | sudo sh -s -- --look     installs nothing: fetches and checks the program, then shows what `install` would
#                                  do on this server (`plan`) and where the server stands (`guide`)
set -eu
[ "$(id -u)" = 0 ] || { echo "STOP: run as root" >&2; exit 1; }
case "$(uname -m)" in
  x86_64|amd64) arch=amd64 ;;
  aarch64|arm64) arch=arm64 ;;
  *) echo "STOP: no build for $(uname -m)" >&2; exit 1 ;;
esac
base=${CF_ORIGIN_RELEASE:-https://github.com/sonole/cf-origin/releases/latest/download}
file=cf-origin-linux-$arch
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
here=$(cd "$(dirname "$0")" 2>/dev/null && pwd || echo .)
if [ -f "$here/dist/$file" ]; then cp "$here/dist/$file" "$tmp/cf-origin"
elif [ -f "$here/$file" ]; then cp "$here/$file" "$tmp/cf-origin"
else
  fetch() { if command -v curl >/dev/null 2>&1; then curl -fsSL --max-time 120 -o "$2" "$1"; else wget -q -O "$2" "$1"; fi; }
  fetch "$base/$file" "$tmp/cf-origin"
  fetch "$base/$file.sha256" "$tmp/sum"
  want=$(cut -d' ' -f1 "$tmp/sum"); got=$(sha256sum "$tmp/cf-origin" | cut -d' ' -f1)
  [ -n "$want" ] && [ "$want" = "$got" ] || { echo "STOP: the download does not match its checksum" >&2; exit 1; }
fi
chmod 755 "$tmp/cf-origin"
"$tmp/cf-origin" version >/dev/null || { echo "STOP: the program does not run on this machine" >&2; exit 1; }
if [ "${1:-}" = "--look" ]; then
  "$tmp/cf-origin" version
  "$tmp/cf-origin" plan
  echo; "$tmp/cf-origin" guide
  echo; echo "Nothing was installed or changed. To install: run the same line without --look."
  exit 0
fi
"$tmp/cf-origin" install "$@"
