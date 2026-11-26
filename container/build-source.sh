#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 2 || $(uname -m) != x86_64 ]]; then
    printf 'Usage (Linux x86-64): %s BUILD_DIR STAGE_DIR\n' "$0" >&2
    exit 2
fi
project=$(cd -- "$(dirname -- "$0")/.." && pwd -P)
mkdir -p -- "$1" "$2"
build=$(cd -- "$1" && pwd -P)
stage=$(cd -- "$2" && pwd -P)
jobs=${JOBS:-2}

# Do not reuse a dependency build or copy generated headers from the checkout.
mkdir -- "$build/openssl-src" "$build/source" "$build/bin"
mkdir -- "$build/source/include" "$build/source/libsecutils" "$build/source/test"
cp -a -- "$project"/{.bazelversion,BUILD.bazel,MODULE.bazel,MODULE.bazel.lock,LICENSE.txt,bazel,src} "$build/source/"
cp -a -- "$project/test/bazel" "$build/source/test/"
for header in "$project"/include/*.h "$project"/include/*.h.in; do
    if [[ ${header##*/} != genericCMPClient_config.h ]]; then
        cp -a -- "$header" "$build/source/include/"
    fi
done

verified_input() {
    local cached=$1 url=$2 digest=$3 dest=$4
    if [[ -n $cached ]]; then
        cp -- "$cached" "$dest"
    else
        curl --proto '=https' --fail --silent --show-error --location --retry 3 --output "$dest" "$url"
    fi
    printf '%s  %s\n' "$digest" "$dest" | sha256sum --check --strict
}

openssl_version=4.1.0
libsecutils_rev=384bd5463789fc93e9d3377f1285da5aef20fa4f # v2.3
bazel_version=$(<"$project/.bazelversion")
verified_input "${OPENSSL_TARBALL:-}" \
    "https://github.com/openssl/openssl/releases/download/openssl-$openssl_version/openssl-$openssl_version.tar.gz" \
    50c17baf54cb008f6ce42d50deb4b28050a1aad711636cabd4b241c7e90cc2fd "$build/openssl.tar.gz"
verified_input "${SECUTILS_TARBALL:-}" \
    "https://codeload.github.com/siemens/libsecutils/tar.gz/$libsecutils_rev" \
    a164435ca60034da3425a5c37246ada6a906f2195896f4cc9e16549bb11d2671 "$build/libsecutils.tar.gz"
verified_input "${BAZEL_BINARY:-}" \
    "https://releases.bazel.build/$bazel_version/release/bazel-$bazel_version-linux-x86_64" \
    7ff2b6a675b59a791d007c526977d5262ade8fa52efc8e0d1ff9e18859909fc0 "$build/bin/bazel"
chmod 0755 "$build/bin/bazel"
"$build/bin/bazel" --version

tar -xzf "$build/openssl.tar.gz" --strip-components=1 -C "$build/openssl-src"
tar -xzf "$build/libsecutils.tar.gz" --strip-components=1 -C "$build/source/libsecutils"
(
    cd -- "$build/openssl-src"
    ./Configure linux-x86_64 no-shared no-module no-tests \
        --prefix="$build/openssl" --openssldir=/etc/ssl --libdir=lib -O2
    make -j "$jobs" build_sw
    make -j "$jobs" install_sw
)
"$build/openssl/bin/openssl" version | grep -E '^OpenSSL 4\.1\.0 '
cp -- "$project/container/openssl-sdk.BUILD.bazel" "$build/openssl/BUILD.bazel"
printf '# Source-built OpenSSL SDK\n' > "$build/openssl/REPO.bazel"

cd -- "$build/source"
bazel=("$build/bin/bazel" --output_user_root="$build/bazel-user" --output_base="$build/bazel-out")
options=(-c opt --lockfile_mode=error --jobs="$jobs" --define=gencmp_openssl=source
    --inject_repository=openssl_sdk="$build/openssl")
"${bazel[@]}" build "${options[@]}" //:gencmp //:cmpClient
"${bazel[@]}" test "${options[@]}" --nocache_test_results //...
bin=$("${bazel[@]}" info "${options[@]}" bazel-bin)
test -f "$bin/libgencmp.a"
readelf -d "$bin/cmpClient" > "$build/runtime-dependencies.txt"
if grep -E 'NEEDED.*lib(ssl|crypto)\.so' "$build/runtime-dependencies.txt"; then
    printf 'cmpClient unexpectedly depends on shared OpenSSL libraries\n' >&2
    exit 1
fi

install -Dm0755 "$bin/cmpClient" "$stage/usr/local/bin/cmpClient"
licenses="$stage/usr/local/share/licenses/gencmpclient"
install -Dm0644 "$build/source/LICENSE.txt" "$licenses/gencmpclient.txt"
install -Dm0644 "$build/source/libsecutils/LICENSE.txt" "$licenses/libsecutils.txt"
install -Dm0644 "$build/openssl-src/LICENSE.txt" "$licenses/openssl.txt"
