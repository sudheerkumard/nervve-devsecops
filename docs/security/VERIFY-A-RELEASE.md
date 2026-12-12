# Verify a release

RAT Flea DevSec Product designed and developed by Sudheer Kumar.

Five checks that need no trust in us. You need [cosign](https://docs.sigstore.dev/cosign/installation/), the `gh` command
and `sha256sum`. Replace `<version>` with the release you downloaded and `<owner>` with the account that published it.

## What each release contains

| File | What it is |
|---|---|
| `RELEASE-PROOF-<version>.md` | Our own scan of this release in plain language: what it found, what it left out, what it did not examine. |
| `self-scan-<version>.json`, `self-scan-<version>.sarif` | The same scan, as a summary and as every result. |
| `openvex-<version>.json` | OpenVEX statements for the dependency vulnerabilities the scan reported. |
| `nerve-myelin-<version>.sbom.cdx.json` | CycloneDX SBOM of the container image. |
| `SHA256SUMS` | Checksum of every file. |
| `*.sigstore.json` | A signature bundle for each file above. |

## 1. Files match their checksums

```bash
sha256sum -c SHA256SUMS
```

## 2. Files were signed by the release workflow

```bash
IDENTITY='https://github.com/<owner>/<repository>/.github/workflows/release.yml@refs/tags/v<version>'
for f in self-scan-<version>.json self-scan-<version>.sarif openvex-<version>.json RELEASE-PROOF-<version>.md \
         nerve-myelin-<version>.sbom.cdx.json; do
  cosign verify-blob "$f" --bundle "$f.sigstore.json" --certificate-identity "$IDENTITY" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com
done
gh attestation verify self-scan-<version>.json --repo <owner>/<repository>
```

The signature is keyless: it ties each file to the workflow run and tag that produced it, and the entry is public in the
Sigstore transparency log. No long-lived signing key exists to be stolen.

## 3. The container image is the one the workflow built

```bash
IMAGE=ghcr.io/<owner>/nerve-myelin:<version>
cosign verify "$IMAGE" --certificate-identity "$IDENTITY" --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

The SBOM and the OpenVEX file are also attached to the image as signed statements. The release files in check 2 are the
same documents with their own signatures, so verifying them checks what the image carries.

Deploy by digest (`ghcr.io/<owner>/nerve-myelin@sha256:...`) once it verifies, so the tag cannot move under you.

## 4. The build recorded how it was made

```bash
docker buildx imagetools inspect "$IMAGE" --format '{{json .Provenance}}'
```

The record names the source repository, the commit, the workflow and the builder.

## 5. Repeat our scan

```bash
git clone https://github.com/<owner>/<repository> && cd <repository> && git checkout v<version>
pip install . && myelin scan . --builtin-only --policy policies/myelin-policy.yaml
```

The result should match `self-scan-<version>.json` apart from advisory data that changed after the release. Paths we left
out of the scan are listed in `.myelinignore` and in the proof file.

## What a valid result proves, and what it does not

It proves the files and image came from our release workflow at that tag, were not changed afterwards, and that the scan
and SBOM you read are the ones we published. It does not prove the software has no vulnerabilities: the proof file lists
what our scan found and what it could not examine, and no scan covers everything.
