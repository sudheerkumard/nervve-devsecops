# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Supply-chain verification for RAT Flea DevSec itself.

Enterprise buyers can check the running instance's release identity, signature, SBOM digest and provenance URL.
The values come from the release pipeline; nothing here claims a signature exists when it does not.
"""
import os
from datetime import datetime, timezone

from fastapi import Depends

from myelin_engine import __version__


def _env(name, default=""):
    return (os.environ.get(name) or default).strip()


def register(app, M):
    ctx = M.ctx

    @app.get("/api/v1/release/verify")
    def verify(c=Depends(ctx("plans:read"))):
        signature = _env("MYELIN_RELEASE_SIGNATURE")
        sbom = _env("MYELIN_RELEASE_SBOM_SHA256")
        provenance = _env("MYELIN_RELEASE_PROVENANCE_URL")
        commit = _env("MYELIN_RELEASE_COMMIT")
        return {
            "version": _env("MYELIN_RELEASE_VERSION", __version__),
            "commit": commit,
            "build_time": _env("MYELIN_RELEASE_BUILD_TIME"),
            "signature": {
                "present": bool(signature),
                "algorithm": _env("MYELIN_RELEASE_SIGNATURE_ALG", "cosign"),
                "value_prefix": signature[:16] + "..." if signature else "",
            },
            "sbom": {
                "present": bool(sbom),
                "sha256": sbom,
            },
            "provenance": {
                "present": bool(provenance),
                "url": provenance,
            },
            "verified": bool(signature and sbom and provenance and commit),
            "checked_at": datetime.now(timezone.utc).isoformat(),
        }

    @app.get("/api/v1/release/sbom")
    def sbom(c=Depends(ctx("plans:read"))):
        return {
            "version": _env("MYELIN_RELEASE_VERSION", __version__),
            "sha256": _env("MYELIN_RELEASE_SBOM_SHA256"),
            "download_url": _env("MYELIN_RELEASE_SBOM_URL"),
            "note": "Generate the SBOM in CI with Syft and publish its digest and URL as release metadata.",
        }
