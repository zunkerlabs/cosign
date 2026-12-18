#!/usr/bin/env bash
# Builds the pinned components into <dir>/bin.
#
#   scripts/build-deps.sh [--regtest] [dir]     (default dir: deps)
#
# Without --regtest, only zcash-devtool. With it, also zebrad, lightwalletd and
# Post's zunker-cli (the Mailbox Server), and devtool with regtest support.
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/pins.sh
regtest=
if [ "${1:-}" = --regtest ]; then regtest=1; shift; fi
mkdir -p "${1:-deps}/bin"
deps=$(cd "${1:-deps}" && pwd)

# checkout <name> <repo> <rev>: a detached checkout of exactly this commit.
checkout() {
  [ -d "$deps/$1/.git" ] || git init -q "$deps/$1"
  if ! git -C "$deps/$1" cat-file -e "$3^{commit}" 2>/dev/null; then
    git -C "$deps/$1" fetch -q --depth 1 "$2" "$3"
  fi
  git -C "$deps/$1" checkout -q --detach "$3"
  [ "$(git -C "$deps/$1" rev-parse HEAD)" = "$3" ]
}

checkout zcash-devtool "$DEVTOOL_REPO" "$DEVTOOL_REV"
# The released librustzcash crates only: no git source may replace them.
if grep -q 'git+https://github.com/zcash/librustzcash' "$deps/zcash-devtool/Cargo.lock"; then
  echo "zcash-devtool $DEVTOOL_REV builds against a librustzcash git revision, not the released crates" >&2
  exit 1
fi
(cd "$deps/zcash-devtool" && cargo build --locked ${regtest:+--features regtest_support})
cp "$deps/zcash-devtool/target/debug/zcash-devtool" "$deps/bin/"
# The pin file that `zunker-cosign init` and `join` check: the commit, and the
# binary's SHA-256, which Cosign then checks before every run of devtool.
if ! grep -q "DEVTOOL_COMMIT: &str = \"$DEVTOOL_REV\"" src/multisig.rs; then
  echo "src/multisig.rs pins another devtool commit than scripts/pins.sh" >&2
  exit 1
fi
sha256() { if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1; }
printf 'commit %s\nsha256 %s\n' "$DEVTOOL_REV" "$(sha256 "$deps/bin/zcash-devtool")" \
  > "$deps/bin/zcash-devtool.pin"

if [ -n "$regtest" ]; then
  checkout post "$POST_REPO" "$POST_REV"
  (cd "$deps/post" && cargo build --locked -p zunker-cli)
  cp "$deps/post/target/debug/zunker-cli" "$deps/bin/"
  checkout lightwalletd "$LIGHTWALLETD_REPO" "$LIGHTWALLETD_REV"
  (cd "$deps/lightwalletd" && go build -o "$deps/bin/lightwalletd" .)
  checkout zebra "$ZEBRA_REPO" "$ZEBRA_REV"
  (cd "$deps/zebra" && cargo build --release --locked --bin zebrad)
  cp "$deps/zebra/target/release/zebrad" "$deps/bin/"
fi
ls -l "$deps/bin"
