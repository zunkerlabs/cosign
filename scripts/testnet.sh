#!/usr/bin/env bash
# Sets up a 2-of-3 wallet on the public Testnet: three cosigners on this machine,
# each with its own home, devtool wallet and Tor client, over a public Post server.
# devtool reaches lightwalletd over Tor too.
#
#   scripts/testnet.sh <dir> <post-servers.json> [deps-dir]
#
# It ends by printing the address to fund and the commands that spend. Run it again
# with the same <dir> to continue an interrupted setup. TESTNET ONLY.
set -euo pipefail
cd "$(dirname "$0")/.."
root=$PWD
mkdir -p "$1"; dir=$(cd "$1" && pwd)
servers=$(cd "$(dirname "$2")" && pwd)/$(basename "$2")
deps=$(cd "${3:-deps}" && pwd)
server=${LIGHTWALLETD:-testnet.zec.rocks:443}
wallet=Testnet
export ZUNKER_POST_SERVERS=$servers ZCASH_DEVTOOL=$deps/bin/zcash-devtool
chmod 700 "$dir"

cosign() { local who=$1; shift; "$root/target/debug/zunker-cosign" --home "$dir/$who.home" "$@"; }
peer() { echo "$dir/$1.card=$(cosign "$1" identity | sed -n 's/^Fingerprint: //p')"; }
setup() {
  local who=$1 other; shift
  local args=(--wallet "$wallet" --threshold 2-of-3 --keys 2 --network test --server "$server"
    --devtool-wallet "$dir/$who.wallet" --devtool-identity "$dir/$who.identity" --no-wait)
  for other in Bob Carol; do
    [ "$who" = "$other" ] || args+=(--cosigner "$(peer "$other")")
  done
  echo "== $who"
  cosign "$who" "$@" "${args[@]}"
}

for who in Alice Bob Carol; do
  [ -e "$dir/$who.wallet" ] || "$ZCASH_DEVTOOL" wallet -w "$dir/$who.wallet" init --name "$who" \
    -i "$dir/$who.identity" -n test -s "$server" --connection tor </dev/null
  [ -e "$dir/$who.home/identity.json" ] || cosign "$who" identity --name "$who" --card "$dir/$who.card"
done
[ -e "$dir/code" ] || setup Alice init | tee /dev/stderr | sed -n 's/^Join code: //p' >"$dir/code"
for who in Bob Carol; do
  [ -e "$dir/$who.home/wallets/$wallet/session.json" ] ||
    setup "$who" join --coordinator "$(peer Alice)" --code "$(cat "$dir/code")"
done

# The three finish at the same time, as they would on three machines.
pids=()
for who in Alice Bob Carol; do
  cosign "$who" status --wallet "$wallet" --wait-ready --timeout 1800 >"$dir/$who.log" 2>&1 &
  pids+=($!)
done
for pid in "${pids[@]}"; do wait "$pid" || { tail -n 20 "$dir"/*.log; exit 1; }; done
for who in Alice Bob Carol; do
  echo "$who: $(cosign "$who" address --wallet "$wallet" --policy-backed-up | tail -1)"
done
cat <<END
Fund that address with testnet coins, wait for a block, then:
  export ZUNKER_POST_SERVERS=$servers
  target/debug/zunker-cosign --home $dir/Bob.home propose --wallet $wallet --to <transparent address>
  target/debug/zunker-cosign --home $dir/Alice.home sign --wallet $wallet
  target/debug/zunker-cosign --home $dir/Carol.home sign --wallet $wallet
  target/debug/zunker-cosign --home $dir/Bob.home finalize --wallet $wallet
END
