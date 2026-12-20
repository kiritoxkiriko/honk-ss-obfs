#!/usr/bin/env bash
set -euo pipefail
arch=${1:?expected x86_64 or aarch64}
case "$arch" in
  x86_64) machine='Advanced Micro Devices X86-64' ;;
  aarch64) machine=AArch64 ;;
  *) exit 2 ;;
esac
export LC_ALL=C
core="target/$arch-unknown-linux-musl/release/honk-core"
test "$(uname -m)" = "$arch"
readelf -h "$core" | grep -F "$machine"
if readelf -l "$core" | grep INTERP || readelf -d "$core" | grep NEEDED; then
  echo 'Expected a static binary' >&2
  exit 1
fi
"$core" --version
if "$core" config validate --help >/dev/null 2>&1; then
  echo "config validate command available"
else
  echo "config validate command is not present in this upstream base"
fi
grep -aFq 'invalid simple-obfs HTTP upgrade' "$core"
mkdir -p dist
asset=honk-core-linux-$arch
install -m 755 "$core" "dist/$asset"
tar -czf "dist/$asset.tar.gz" LICENSE -C "$(dirname "$core")" honk-core
tar -xOzf "dist/$asset.tar.gz" honk-core | cmp - "dist/$asset"
cd dist
sha256sum "$asset" "$asset.tar.gz" > "$asset.sha256"
wc -c "$asset" "$asset.tar.gz"
