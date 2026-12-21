# Light-core install

The light core runs the platform's own engines with the smallest set of services: PostgreSQL, the API and, when
you want queued scans, the worker. It starts in minutes and idles at a few gigabytes of memory.

| Always on | Started only when needed |
|---|---|
| PostgreSQL 16, database migration (runs once), API | Worker (`--profile worker`) |
| | Secret vault (`--profile vault`): private-repository tokens and live-scan test accounts |
| | OWASP ZAP (`--profile dast`): deep dynamic scans |

Nothing is removed from scanning. The built-in secret, git-history, SAST, taint, licence and version engines run
inside the API. The image also carries Trivy, Grype, Checkov and Opengrep; each starts only while a scan that
needs it is running, then exits and frees its memory.

## Install

```bash
cp config/backend/enterprise.env.example config/backend/enterprise.env     # fill the secrets: scripts/ops/gen-secrets.sh
cp config/backend/identity-providers.yaml config/backend/identity-providers.local.yaml
# edit the .local file: your OIDC provider's issuer, client id, role mapping
echo 'MYELIN_IDP_FILE=./config/backend/identity-providers.local.yaml' >> config/backend/enterprise.env
echo 'MYELIN_PUBLIC_URL=https://devsec.example.com' >> config/backend/enterprise.env
docker compose -f docker-compose.lite.yml --env-file config/backend/enterprise.env up -d
```

The API listens on `127.0.0.1:8080`. Put your own TLS reverse proxy in front of it and publish the HTTPS address
as `MYELIN_PUBLIC_URL`; sign-in cookies require HTTPS. Sign-in uses your identity provider (Entra ID, Okta,
Google, Keycloak or any OIDC provider), so no identity server is installed.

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
