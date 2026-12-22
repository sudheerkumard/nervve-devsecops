# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
# Called before migrations. A failed online pull must never silently boot a stale cached image.
function Resolve-PlatformImage([string]$Reference, [switch]$Offline) {
  if ([string]::IsNullOrWhiteSpace($Reference)) { throw "No platform image selected." }
  if ($Offline) {
    Write-Host "Offline/pinned startup: $Reference"
  } else {
    Write-Host "Checking the registry for the published platform image: $Reference"
    $oldPreference = $ErrorActionPreference
    try {
      $ErrorActionPreference = "Continue"
      & docker pull $Reference 2>&1 | ForEach-Object { "$_" } | Out-Host
      $pullStatus = $LASTEXITCODE
    } finally { $ErrorActionPreference = $oldPreference }
    if ($pullStatus -ne 0) {
      throw "Could not pull $Reference. Existing containers and volumes were not changed. Check registry access/CI, or explicitly select a known-good local image with -Image and -Offline."
    }
  }
  $json = (& docker image inspect --format '{{json .RepoDigests}}' $Reference) -join ""
  if ($LASTEXITCODE -ne 0) { throw "Platform image is not available locally: $Reference" }
  # Resolve the official channel to its immutable digest for API, migration and worker in this startup.
  # Locally built / loaded custom image tags may not have a registry digest.
  if (-not $Offline -and $Reference -match '^ghcr\.io/sudheerkumard/nerve-myelin:stable-(community|enterprise)$') {
    $digests = @($json | ConvertFrom-Json)
    $digest = @($digests | Where-Object { $_ -match '^ghcr\.io/sudheerkumard/nerve-myelin@sha256:[0-9a-f]{64}$' }) | Select-Object -First 1
    if (-not $digest) { throw "Published channel did not resolve to an immutable registry digest." }
    Write-Host "Using published release digest: $digest"
    return $digest
  }
  return $Reference
}
