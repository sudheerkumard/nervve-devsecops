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

See the [console user guide](CONSOLE-GUIDE.md) for every navigation section, supported scan/report workflow, and how to upgrade to a newly published console image.

## Windows: built-in sign-in (no Keycloak)

From the repository root, with Docker Desktop running:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\windows\start-lite.ps1 -LocalAuth -TrustLocalCA
```

Open `https://localhost:8445`, choose **Create a workspace** (if registration is enabled), and sign in with your own email and password. The local HTTPS proxy is loopback-only. The script generates secrets only for a new deployment, reuses `config/backend/enterprise.env` if present, and selects a tracked YAML containing `providers: []` so no external OIDC issuer is trusted. Authentication and secure cookies stay enabled. `-TrustLocalCA` explicitly imports the proxy's public development CA into the current Windows user's trust store; omit it to trust the CA yourself. The API stays on localhost:8080; use `-ApiPort 8081` if that port is already occupied. Port 8445 must be free.

If you previously encountered `IsADirectoryError` for `/etc/myelin/identity-providers.yaml`, rerun the command above after updating the repository. The script overrides the broken custom mount for this explicitly selected local-account deployment; it does **not** remove your old directories, overwrite an external identity configuration, rotate existing secrets, rebuild images or delete database volumes. Keep using `-LocalAuth` for subsequent local starts. For external OIDC, omit `-LocalAuth` and correct the configured YAML source instead. The historical `1.10.0` image lacks the local-account routes and returns HTTP 404 even though API health is green. Light Core defaults to the gated `stable-enterprise` channel, promoted only after successful main CI. The launcher pulls the selected image on every online start, checks its local-authentication support before migrations and verifies the live authentication endpoint. Only changed layers download; no source build is needed.

For an alternate compatible prebuilt image, pass `-Image ghcr.io/sudheerkumard/nerve-myelin:<tag>` or set `MYELIN_LITE_IMAGE` for Compose. The same image is used for API, migration and worker. Do not override with `1.10.0` for local sign-in. If an image is unavailable, verify registry access and CI promotion rather than removing database data. For a deliberately loaded offline image use `-Image <reference> -Offline` or set the Compose pin and `MYELIN_PLATFORM_PULL_POLICY=missing`. See [upgrading](getting-started/upgrading.md).

```powershell
powershell -ExecutionPolicy Bypass -File scripts\windows\start-lite.ps1 -Stop
```

This stops the Light Core project without removing its database, evidence or CA volumes. Do not use `down -v` to repair an identity mount.

**Windows upgrades:** stop Light Core before a Git pull or branch switch, then start it again. Docker Desktop may retain stale references to individual files after Git replaces them; if an existing mount reports `Stale file handle`, the stop/start sequence safely refreshes the mounts without removing volumes. The database-authentication helper is now streamed from the current host checkout to PostgreSQL over stdin rather than mounted as a long-lived individual file. It continues to validate credentials and permits repair only on explicit request.

## Existing database password mismatch (Windows)

If a previous installation retained the PostgreSQL volume but its configured passwords changed, a healthy PostgreSQL server can still reject migrations with `password authentication failed for user "myelin_owner"`. The launcher checks both database logins over the container network before migration. It never rotates credentials automatically.

For a dedicated local Light Core installation, explicitly synchronize only rejected account passwords to the existing configured values:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\windows\start-lite.ps1 -LocalAuth -RepairDbAuth -TrustLocalCA
```

This stops Light Core database clients, uses existing local owner access and PostgreSQL's password-change command, verifies both logins, and resumes the installation. It does not generate new secrets, remove volumes, create/drop roles, or change permissions or authentication rules. The two configured database passwords remain inside the container. If you have other clients using these accounts, coordinate downtime and ensure their credentials are synchronized first. If the preflight reports a non-password error, the local owner is unavailable, or expected roles are missing, the launcher refuses repair; restore the original secret file or investigate the database manually. Use the command without `-RepairDbAuth` for subsequent normal startups.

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
