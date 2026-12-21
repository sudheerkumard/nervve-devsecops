# Installing on a Linux VM

This is the fast path for a dedicated customer VM. It runs the published platform image, so nothing is compiled on the
VM and a normal start takes minutes, not the 30-60 minutes a source build takes.

There are two stacks. Pick one:

| Stack | Services | Sign-in | Use |
|---|---|---|---|
| **Light core** (default) | PostgreSQL, API (+ optional worker) | Email + password, or your own OIDC (Entra ID, Okta, …) | Customer VM behind your own HTTPS reverse proxy. Lightest; starts fastest. |
| **Enterprise (self-contained)** | adds Keycloak (SSO + MFA) and a TLS proxy | Bundled Keycloak | A quick, all-in-one demo or pilot. Heavier; uses local host names. |

## Prerequisites on the VM

- Linux (Ubuntu 22.04/24.04 LTS or RHEL 9), 64-bit x86
- Docker Engine 24+ and the Docker Compose plugin
- Pilot size: 4 vCPU, 8 GB RAM, 100 GB SSD (see `docs/LITE-INSTALL.md` for sizing)

## Option A — the VM can reach the image registry

```bash
git clone https://github.com/sudheerkumard/nervve-devsecops && cd nervve-devsecops
# sign in once if the image is private:  docker login ghcr.io -u sudheerkumard
PUBLIC_URL=https://devsec.example.com sh scripts/install/install.sh
```

The installer generates secrets, pulls the image only if it is not already present, starts the stack, and waits until
the API answers. For the self-contained stack instead, prefix `STACK=enterprise`.

## Option B — air-gapped VM (no registry access)

On a machine that already has the images (after one `docker pull`, or a build):

```bash
sh scripts/install/make-offline-bundle.sh                 # light core
# STACK=enterprise sh scripts/install/make-offline-bundle.sh   # self-contained stack
```

That writes `dist/rat-flea-devsec-1.10.0-<stack>.tar.gz`. Copy it to the VM and run:

```bash
tar -xzf rat-flea-devsec-1.10.0-lite.tar.gz && cd rat-flea-devsec-1.10.0-lite
PUBLIC_URL=https://devsec.example.com sh scripts/install/install.sh
```

The installer loads the images from `./images/` with `docker load`, so the VM never contacts a registry and never
compiles.

## After it starts

- **Light core:** the API listens on `127.0.0.1:8080`. Put your TLS reverse proxy in front of it and publish the HTTPS
  address as `MYELIN_PUBLIC_URL` (sign-in cookies need HTTPS in production). Register the first account by email and
  password, or add your OIDC provider in `config/backend/identity-providers.yaml`.
- **Stop:** `docker compose -f docker-compose.lite.yml --env-file config/backend/enterprise.env down`

## Building the image from source (only if you need to)

Normal installs never do this. When you do need to rebuild the image (for example to bundle the offline advisory pack
for an air-gapped site), it is an explicit step:

```bash
# add the offline advisory pack with MYELIN_ADVISORY_PACK=1 (first build ~1 hour; otherwise minutes)
docker compose -f docker-compose.enterprise.yml -f docker-compose.build.yml build myelin-api
```
