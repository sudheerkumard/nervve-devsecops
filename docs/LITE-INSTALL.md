# Light-core install

The light core runs the platform's own engines with the smallest set of services: PostgreSQL, the API and, when
you want queued scans, the worker. It starts in minutes and idles at a few gigabytes of memory. You can use your own OIDC provider or built-in local account authentication over loopback HTTPS.

| Always on | Started only when needed |
|---|---|
| PostgreSQL 16, database migration (runs once), API | Worker (`--profile worker`) |
| | Secret vault (`--profile vault`): private-repository tokens and live-scan test accounts |
| | OWASP ZAP (`--profile dast`): deep dynamic scans |
| | Caddy (`--profile local-https`): local HTTPS, without Keycloak |

Nothing is removed from scanning. The built-in secret, git-history, SAST, taint, licence and version engines run
inside the API. The image also carries Trivy, Checkov and Opengrep; each starts only while a scan that
needs it is running, then exits and frees its memory.

## Windows: built-in sign-in (no Keycloak)

From the repository root, with Docker Desktop running:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\windows\start-lite.ps1 -LocalAuth -TrustLocalCA
```

Open `https://localhost:8445`, choose **Create a workspace** (if registration is enabled), and sign in with your own email and password. The local HTTPS proxy is loopback-only. The script generates secrets only for a new deployment, reuses `config/backend/enterprise.env` if present, and selects a tracked YAML containing `providers: []` so no external OIDC issuer is trusted. Authentication and secure cookies stay enabled. `-TrustLocalCA` explicitly imports the proxy's public development CA into the current Windows user's trust store; omit it to trust the CA yourself. The API stays on localhost:8080; use `-ApiPort 8081` if that port is already occupied. Port 8445 must be free.

If you previously encountered `IsADirectoryError` for `/etc/myelin/identity-providers.yaml`, rerun the command above after updating the repository. The script overrides the broken custom mount for this explicitly selected local-account deployment; it does **not** remove your old directories, overwrite an external identity configuration, rotate existing secrets, rebuild images or delete database volumes. Keep using `-LocalAuth` for subsequent local starts. For external OIDC, omit `-LocalAuth` and correct the configured YAML source instead. A compatible image supporting local accounts is required; the launcher checks its authentication endpoint before reporting success.

```powershell
powershell -ExecutionPolicy Bypass -File scripts\windows\start-lite.ps1 -Stop
```

This stops the Light Core project without removing its database, evidence or CA volumes. Do not use `down -v` to repair an identity mount.

## External OIDC and reverse proxy

```bash
cp config/backend/enterprise.env.example config/backend/enterprise.env     # fill the secrets: scripts/ops/gen-secrets.sh
cp config/backend/identity-providers.yaml config/backend/identity-providers.local.yaml
# edit the .local file: your OIDC provider's issuer, client id, role mapping
echo 'MYELIN_IDP_FILE=./config/backend/identity-providers.local.yaml' >> config/backend/enterprise.env
echo 'MYELIN_PUBLIC_URL=https://devsec.example.com' >> config/backend/enterprise.env
docker compose -f docker-compose.lite.yml --env-file config/backend/enterprise.env up -d
```

The API listens on `127.0.0.1:8080` by default. Put your own TLS reverse proxy in front of it and publish the HTTPS address
as `MYELIN_PUBLIC_URL`; sign-in cookies require HTTPS. Sign-in uses your identity provider (Entra ID, Okta,
Google, Keycloak or any OIDC provider), so no identity server is installed. Set `MYELIN_LOCAL_AUTH=0` for SSO-only deployments or retain the built-in account option. `MYELIN_IDP_FILE` must name an existing YAML file, not a directory. Short bind syntax previously created a directory when that file was absent; strict bind mounts now prevent that, and the Windows launcher checks the resolved source before startup. If the old path is already a directory, preserve it and point `MYELIN_IDP_FILE` to a valid configured YAML. Do not silently replace a custom issuer configuration with an empty file.

Add the optional services when you need them:

```bash
docker compose -f docker-compose.lite.yml --env-file config/backend/enterprise.env --profile worker up -d
docker compose -f docker-compose.lite.yml --env-file config/backend/enterprise.env --profile dast up -d    # stop it after the scan
```

## Size the host

These figures are planning estimates, not measurements. Check them in a pilot and adjust.

| Use | CPU | Memory | Disk (SSD) |
|---|---|---|---|
| Pilot: a few repositories, up to about 50 developers | 4 vCPU | 8 GB | 100 GB |
| Standard: up to about 300 developers | 8 vCPU | 16 GB | 250 GB |
| Large: parallel scans across many repositories | 16 vCPU and up | 32 GB and up | 500 GB and up |

Memory limits in the compose file: PostgreSQL 1 GB, API 3 GB, worker 2 GB, secret vault 256 MB, ZAP 1.5 GB.
The API runs one process by default; raise `MYELIN_WORKERS` as concurrent users grow. Disk grows with scan history,
reports and the vulnerability data cache, so keep PostgreSQL and the `scancache` volume on SSD.

## Offline and restricted networks

Pull the images on a connected machine and load them on the target host (`docker save` / `docker load`). Load the
advisory pack as described in [Offline advisory pack](OFFLINE-ADVISORY-PACK.md).

## Git-history secret scanning

The built-in scanner reads the added lines of every commit and reports each distinct secret once, with every commit
and file it appeared in. A secret removed from the current files is still reported, because every clone holds it:
rotate it, then remove it from history. The scan covers the most recent 3,000 commits and stops after three minutes;
the report's coverage section states what was examined.
