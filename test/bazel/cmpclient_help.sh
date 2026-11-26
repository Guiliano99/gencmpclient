#!/usr/bin/env bash
set -euo pipefail
output="$("$TEST_SRCDIR/$TEST_WORKSPACE/$1" -help)"
grep -Fx 'Usage:' <<< "$output"
grep -Fx 'Available options are:' <<< "$output"
