#!/usr/bin/env bash

set -euo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
selector="$script_dir/select-e2e-paths.sh"

check() {
	local expected=$1
	local name=$2
	shift 2

	local actual
	actual=$(printf '%s\0' "$@" | "$selector")
	if [[ "$actual" != "$expected" ]]; then
		echo "$name: expected $expected, got $actual" >&2
		exit 1
	fi
}

check false empty
check false unit-test consensus/state_test.go
check false unit-tests consensus/state_test.go p2p/peer_test.go
check true production-go consensus/state.go
check true unusual-production-go consensus/é.go
check true mixed consensus/state_test.go consensus/state.go
check true e2e-go test/e2e/runner/runner_test.go
check true e2e-config test/e2e/networks/ci.toml
check true go-mod go.mod
check true go-sum go.sum

echo "all e2e path routing tests passed"
