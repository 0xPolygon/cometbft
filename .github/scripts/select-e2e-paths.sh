#!/usr/bin/env bash

set -euo pipefail

selected=false

while IFS= read -r -d '' path; do
	case "$path" in
	test/e2e/* | go.mod | go.sum)
		selected=true
		;;
	*.go)
		if [[ "$path" != *_test.go ]]; then
			selected=true
		fi
		;;
	esac
done

echo "$selected"
