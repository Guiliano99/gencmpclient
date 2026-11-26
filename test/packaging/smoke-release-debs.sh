#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
shopt -s nullglob

dist=$(realpath "${1:?Usage: smoke-release-debs.sh DIST_DIR}")
for name in libsecutils2 libsecutils-dev libgencmp2 libgencmp-dev cmpclient; do
  files=("$dist/${name}_"*.deb)
  if (( ${#files[@]} != 1 )); then
    printf 'missing or ambiguous package: %s\n' "$name" >&2
    exit 1
  fi
  test "$(dpkg-deb -f "${files[0]}" Package)" = "$name"
  test "$(dpkg-deb -f "${files[0]}" Architecture)" = amd64
done
files=("$dist/"*.deb)
test "${#files[@]}" -eq 5
libs=("$dist/libgencmp2_"*.deb)
deps=$(dpkg-deb -f "${libs[0]}" Depends)
if ! grep -Eq '(^|, )libsecutils2 \(>= 2\.3\)(,|$)' <<<"$deps"; then
  printf '%s\n' 'missing Depends: libsecutils2 (>= 2.3)' >&2
  exit 1
fi

docker run --rm --interactive --platform linux/amd64 --volume "$dist:/debs:ro" ubuntu:24.04 bash -s <<'BASH'
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends /debs/libsecutils2_*.deb /debs/libgencmp2_*.deb /debs/cmpclient_*.deb
/usr/bin/cmpClient -help | grep '^Usage:'
apt-get install -y --no-install-recommends build-essential pkg-config /debs/libsecutils-dev_*.deb /debs/libgencmp-dev_*.deb
flags=$(pkg-config --cflags --libs libgencmp)
read -r -a argv <<<"$flags"
printf '#include <genericCMPClient.h>\nint main(void) { return 0; }\n' >/tmp/check.c
cc /tmp/check.c -o /tmp/check -Wl,--no-as-needed "${argv[@]}"
/tmp/check
BASH

printf '%s\n' 'PASS: five release packages; runtime and development smoke checks'
