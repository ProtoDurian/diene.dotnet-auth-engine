#!/usr/bin/env bash
set -euo pipefail

tag="${RELEASE_TAG:?release tag required}"
version="${tag#v}"
test -z "${GITHUB_TOKEN+x}"
test -z "${GH_TOKEN+x}"
scratch="$(mktemp -d)"
trap 'rm -rf "${scratch}"' EXIT
cd "${scratch}"
mkdir feed
base="https://github.com/${GITHUB_REPOSITORY}/releases/download/${tag}"
for file in "AtomiCloud.Diene.AuthEngine.${version}.nupkg" "AtomiCloud.Diene.AuthEngine.TestHelper.${version}.nupkg" SHA256SUMS; do
  curl --disable --fail --location --silent --show-error --retry 3 "${base}/${file}" --output "feed/${file}"
done
(cd feed && sha256sum --check SHA256SUMS)
dotnet new console --framework net10.0 --no-restore --output consumer
cd consumer
dotnet add package AtomiCloud.Diene.AuthEngine --version "${version}" --no-restore
dotnet add package AtomiCloud.Diene.AuthEngine.TestHelper --version "${version}" --no-restore
cat >NuGet.Config <<EOF
<configuration><packageSources><clear />
<add key="release" value="${scratch}/feed" />
<add key="nuget.org" value="https://api.nuget.org/v3/index.json" />
</packageSources></configuration>
EOF
cat >Program.cs <<'EOF'
using AtomiCloud.Diene.AuthEngine.Onboarding;
using AtomiCloud.Diene.AuthEngine.TestHelper.Fakes;
Console.WriteLine(OnboardingPhase.Complete);
Console.WriteLine(new FakeAuthClock(DateTimeOffset.UnixEpoch));
EOF
dotnet restore --packages "${scratch}/packages" --configfile NuGet.Config
dotnet build --no-restore
echo "Anonymous release download, checksum, fresh restore and build passed for ${tag}"
