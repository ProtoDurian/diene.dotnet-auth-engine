#!/usr/bin/env bash
set -euo pipefail

tag="${RELEASE_TAG:?release tag required}"
[[ ${tag} =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || {
  echo 'Invalid release tag' >&2
  exit 1
}
commit="$(git rev-parse HEAD)"
[ "${commit}" = "$(git rev-parse "refs/tags/${tag}^{commit}")" ] || {
  echo 'Checkout differs from tag' >&2
  exit 1
}
if [ "${tag}" = v1.2.0 ]; then
  [ "${commit}" = f96369323cb012e5b9f402f82a78a7b532c7bdfe ] || {
    echo 'Unexpected 1.2.0 source' >&2
    exit 1
  }
fi
export GITHUB_REF_NAME="${tag}"
./scripts/validate/dotnet-publish.sh

artifacts=artifacts/github-release
mkdir -p "${artifacts}"
dotnet pack dotnet-base.slnx -c Release --output "${artifacts}" \
  -p:ContinuousIntegrationBuild=true -p:RepositoryCommit="${commit}" -p:SourceRevisionId="${commit}"
./scripts/validate/dotnet-package.sh inventory "${artifacts}" "${tag#v}"
./scripts/validate/auth-engine-package-surface.sh "${artifacts}" "${tag#v}"
(
  cd "${artifacts}"
  printf '# tag=%s commit=%s\n' "${tag}" "${commit}" >SHA256SUMS
  sha256sum -- ./*.nupkg >>SHA256SUMS
  sha256sum --check SHA256SUMS
)
echo "Packed ${tag} from ${commit} for GitHub; not published on nuget.org"
