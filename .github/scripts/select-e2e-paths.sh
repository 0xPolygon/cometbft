#!/usr/bin/env bash

set -euo pipefail

while IFS= read -r path; do
	case "$path" in
	test/e2e/* | go.mod | go.sum)
		echo true
		exit 0
		;;
	*.go)
		if [[ "$path" != *_test.go ]]; then
			echo true
			exit 0
		fi
		;;
	esac
done

echo false
