#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
shopt -s nullglob

root=$(git rev-parse --show-toplevel)
cd "$root"
dist=$(realpath -m "${1:?Usage: build-release-debs.sh DIST_DIR}")
test "$(dpkg --print-architecture)" = amd64
unset INSTALL_DEB_PKGS USE_LIBCMP GENCMP_NO_SECUTILS GENCMP_NO_TLS SECUTILS_USE_UTA SECUTILS_USE_ICV SECUTILS_NO_TLS
secutils_commit=$(git rev-parse HEAD:libsecutils)
test "$(git -C libsecutils rev-parse HEAD)" = "$secutils_commit"
test -z "$(git -C libsecutils status --porcelain --untracked-files=no)"

main_packages=(libgencmp2 libgencmp-dev cmpclient)
for name in "${main_packages[@]}"; do
  files=("$root/../${name}_"*.deb)
  if (( ${#files[@]} > 0 )); then
    printf 'stale package output in build parent: %s\n' "${files[0]}" >&2
    exit 1
  fi
done
mkdir -- "$dist"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/libsecutils"
git -C libsecutils archive "$secutils_commit" | tar -xf - -C "$work/libsecutils"
# Keep the gitlink intact; fix the missing public header in the companion build only.
patch --batch --forward --fuzz=0 -d "$work/libsecutils" -p1 < "$root/debian/libsecutils-dev-header.patch"
(cd "$work/libsecutils" && dpkg-buildpackage -b -us -uc)
make -f Makefile_v1 deb

stage() {
  local dir=$1 name=$2
  local files=("$dir/${name}_"*.deb)
  if (( ${#files[@]} != 1 )); then
    printf 'missing or ambiguous build output: %s/%s\n' "$dir" "$name" >&2
    return 1
  fi
  install -m 0644 -- "${files[0]}" "$dist/"
}
for name in libsecutils2 libsecutils-dev; do stage "$work" "$name"; done
for name in "${main_packages[@]}"; do stage "$root/.." "$name"; done
lintian --profile debian --fail-on error,warning "$dist/"*.deb
