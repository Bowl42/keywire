#!/usr/bin/env bash
# Runs the chat examples against each other: a Go host behind a relay, a Go
# device that joins it directly, and a Go and a TypeScript device that can
# only join through the relay. Needs the TypeScript package built: cd ts && pnpm build.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
dir=$(mktemp -d)
pids=()
cleanup() {
	for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done
	wait 2>/dev/null || true
	exec 3>&- 4>&- 5>&- 6>&- || true
	rm -rf "$dir"
}
trap cleanup EXIT

# wait_for waits up to ten seconds for pattern in file.
wait_for() {
	for _ in $(seq 100); do
		grep -q -- "$2" "$1" 2>/dev/null && return 0
		sleep 0.1
	done
	echo "timed out waiting for '$2' in $1:" >&2
	cat "$1" >&2
	exit 1
}

free_port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }

(cd "$root/go" && go build -o "$dir/relay" ./cmd/keywire-relay && go build -o "$dir/chat" ./examples/chat)
# The examples run as one user's devices on one host, sharing the loopback
# secret keywire keeps under the user's cache directory: a home of the
# test's own keeps it out of the real one. (Built above, they need no
# Go cache.)
mkdir -p "$dir/home"
export HOME="$dir/home"
unset XDG_CACHE_HOME
relay_port=$(free_port)
host_port=$(free_port)

"$dir/relay" -listen "127.0.0.1:$relay_port" -stun "" >"$dir/relay.out" 2>&1 &
pids+=($!)

mkfifo "$dir/host.in" "$dir/go.in" "$dir/ts.in" "$dir/far.in"
"$dir/chat" host -listen "127.0.0.1:$host_port" -url "ws://127.0.0.1:$host_port/" -dir "$dir/host" \
	-relay "ws://127.0.0.1:$relay_port/" <"$dir/host.in" >"$dir/host.out" 2>&1 &
pids+=($!)
exec 3>"$dir/host.in"
wait_for "$dir/host.out" "join "
wait_for "$dir/relay.out" "relay connected"
invite=$(grep -o 'join [A-Za-z0-9_-]*' "$dir/host.out" | cut -d' ' -f2)

# A Go device on the host's own network joins directly.
"$dir/chat" join -name Desk "$invite" <"$dir/go.in" >"$dir/go.out" 2>&1 &
pids+=($!)
exec 4>"$dir/go.in"
wait_for "$dir/host.out" '"Desk" wants to join'
echo y >&3
wait_for "$dir/host.out" "Desk joined (direct)"
wait_for "$dir/go.out" "Joined"

# A Go and a TypeScript device given an invite whose direct address is
# unreachable join through the relay.
ts_invite=$(INVITE="$invite" node -e '
const i = JSON.parse(Buffer.from(process.env.INVITE, "base64url").toString());
i.url = "ws://127.0.0.1:1/";
console.log(Buffer.from(JSON.stringify(i)).toString("base64url"));')
(cd "$root/ts/examples/chat" && exec node chat.ts "$ts_invite" Script) <"$dir/ts.in" >"$dir/ts.out" 2>&1 &
pids+=($!)
exec 5>"$dir/ts.in"
wait_for "$dir/host.out" '"Script" wants to join'
echo y >&3
wait_for "$dir/host.out" "Script joined (through a relay)"
wait_for "$dir/ts.out" "Joined"
"$dir/chat" join -name Far "$ts_invite" <"$dir/far.in" >"$dir/far.out" 2>&1 &
pids+=($!)
exec 6>"$dir/far.in"
wait_for "$dir/host.out" '"Far" wants to join'
echo y >&3
wait_for "$dir/host.out" "Far joined (through a relay)"
wait_for "$dir/far.out" "Joined"

echo "hello from desk" >&4
wait_for "$dir/host.out" "Desk: hello from desk"
wait_for "$dir/ts.out" "Desk: hello from desk"
echo "hello from script" >&5
wait_for "$dir/go.out" "Script: hello from script"
wait_for "$dir/far.out" "Script: hello from script"
echo "hello from host" >&3
wait_for "$dir/go.out" "Host: hello from host"
wait_for "$dir/ts.out" "Host: hello from host"
wait_for "$dir/far.out" "Host: hello from host"
# The host kept its Network, with the devices it let in.
grep -q '"records":\[' "$dir/host/roster.json" && test -s "$dir/host/identity.json" ||
	{ echo "the host kept no Network"; exit 1; }
echo "examples: OK"
