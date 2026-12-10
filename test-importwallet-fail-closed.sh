#!/bin/bash
# Functional proof for the importwallet fail-closed fix (WALLET-IMPORT-FAIL-OPEN).
# Two isolated regtest datadirs, no network (only localhost between them via -connect=0),
# no mining. Proves:
#   1. a bare-WIF file (one token per line) now FAILS instead of returning null;
#   2. a proper dump line still imports and the key becomes spendable-visible (ismine);
#   3. re-importing the same dump is a successful no-op (nAlready path).
set -u
BIN=${1:?path to innovad}
W=/tmp/scratch
PORT_A=18991; PORT_B=18992
rm -rf "$W"; mkdir -p "$W/a" "$W/b"
rpc() { # port user pass method params
    local p=$1 u=$2 w=$3 m=$4 d=${5:-[]}
    curl -s --max-time 30 -u "$u:$w" --data-binary "{\"jsonrpc\":\"1.0\",\"id\":\"t\",\"method\":\"$m\",\"params\":$d}" http://127.0.0.1:$p/
}
start_node() { # dir port
    local d=$1 p=$2
    mkdir -p "$d/regtest/walletdumps"
    $BIN -regtest -datadir="$d" -rpcport=$p -rpcuser=u -rpcpassword=p -connect=0 -gen=0 -listen=0 -server -daemon >/dev/null 2>&1
    for i in $(seq 1 40); do rpc $p u p getblockcount >/dev/null 2>&1 && return 0; sleep 0.5; done
    return 1
}
stop_node() { rpc $1 u p stop >/dev/null 2>&1; sleep 2; }

echo "== start nodes"
start_node "$W/a" $PORT_A || { echo "A failed to start"; exit 1; }
start_node "$W/b" $PORT_B || { echo "B failed to start"; exit 1; }

ADDR=$(rpc $PORT_A u p getnewaddress '["proof"]' | python3 -c 'import json,sys;print(json.load(sys.stdin)["result"])')
WIF=$(rpc $PORT_A u p dumpprivkey "[\"$ADDR\"]" | python3 -c 'import json,sys;print(json.load(sys.stdin)["result"])')
echo "addr=$ADDR wif_len=${#WIF}"

echo "== TEST 1: bare WIF per line must FAIL (was: silent null)"
printf '%s\n' "$WIF" > "$W/b/regtest/walletdumps/bare.txt"
R1=$(rpc $PORT_B u p importwallet '["bare.txt"]')
echo "resp=$R1"
echo "$R1" | grep -q '"error":null' && { echo "TEST1 FAIL: still returns success"; RC1=1; } || { echo "TEST1 PASS: rejected"; RC1=0; }

echo "== TEST 2: proper dump line imports"
printf '%s 2026-12-10T00:00:00Z label=proof\n' "$WIF" > "$W/b/regtest/walletdumps/good.txt"
R2=$(rpc $PORT_B u p importwallet '["good.txt"]')
echo "resp=$R2"
echo "$R2" | grep -q '"error":null' && RC2=0 || { echo "TEST2 FAIL"; RC2=1; }
V=$(rpc $PORT_B u p validateaddress "[\"$ADDR\"]" | python3 -c 'import json,sys;d=json.load(sys.stdin).get("result") or {};print(d.get("ismine"))')
echo "ismine=$V"; [ "$V" = "True" ] || RC2=1

echo "== TEST 3: re-import of the same dump is a successful no-op"
R3=$(rpc $PORT_B u p importwallet '["good.txt"]')
echo "$R3" | grep -q '"error":null' && { echo "TEST3 PASS"; RC3=0; } || { echo "TEST3 FAIL: $R3"; RC3=1; }

stop_node $PORT_A; stop_node $PORT_B
echo "RESULT RC1=$RC1 RC2=$RC2 RC3=$RC3"
[ $RC1 -eq 0 ] && [ $RC2 -eq 0 ] && [ $RC3 -eq 0 ] && echo ALL_PASS || echo SOME_FAILED
