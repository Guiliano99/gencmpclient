# Verify release packages

The Ubuntu 24.04 `amd64` `.deb` assets published by the Debian release workflow
have GitHub artifact attestations ([SLSA v1.0 Build L2][attestations]). This
claim does not extend to old releases, source archives, or unrelated builds.

Use a current GitHub CLI (`gh auth status` should succeed). Set `TAG` to the
approved tag and `COMMIT` to its full commit SHA from a trusted maintainer
announcement or reviewed checkout. Do not learn the expected commit from the
attestation you are checking. This example pins the upstream repository; do
not substitute a fork unless you intend to trust it.

Run in Bash:

```bash
set -euo pipefail
: "${TAG:?Set TAG to the approved release tag}"
: "${COMMIT:?Set COMMIT to its independently trusted commit SHA}"
repo=siemens/gencmpclient
packages=$(mktemp -d)
gh release download "$TAG" --repo "$repo" --pattern '*.deb' --dir "$packages"
for deb in "$packages/"*.deb; do
  gh attestation verify "$deb" --repo "$repo" \
    --signer-workflow "$repo/.github/workflows/release.yml" \
    --source-ref "refs/tags/$TAG" --source-digest "$COMMIT" \
    --deny-self-hosted-runners --predicate-type https://slsa.dev/provenance/v1
done
sudo apt-get install "$packages"/libsecutils2_*.deb "$packages"/libgencmp2_*.deb "$packages"/cmpclient_*.deb
```

For development, also install the verified `libsecutils-dev` and
`libgencmp-dev` assets together. The companion libsecutils packages are built
from the tagged checkout's submodule pin. The release build applies a small
[packaging patch](../debian/libsecutils-dev-header.patch) to include its generated
public configuration header. Stop if any verification fails. APT does not
check the GitHub attestation, and the `.deb` files do not contain embedded
OpenPGP signatures. Do not assume these packages are compatible with other
Ubuntu or Debian versions. Test tags may have a suffix, but the genCMPClient
package filenames use the version in `debian/changelog`.

[attestations]: https://docs.github.com/en/actions/concepts/security/artifact-attestations#slsa-levels-for-artifact-attestations
