#!/usr/bin/env bash
set -euo pipefail
core=${1:?path to honk-core}
test -x "$core"
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$(dirname "$core")"
test "$(basename "$core")" = honk-core
tar -czf honk-core-linux-x86_64.tar.gz honk-core -C "$root" LICENSE
tar -xOzf honk-core-linux-x86_64.tar.gz honk-core | cmp - honk-core
if command -v sha256sum >/dev/null; then
    sha256sum honk-core honk-core-linux-x86_64.tar.gz > SHA256SUMS
else
    shasum -a 256 honk-core honk-core-linux-x86_64.tar.gz > SHA256SUMS
fi
