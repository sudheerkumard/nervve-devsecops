# Upgrading

## Automatic published-image updates (Compose)

This repository uses `ghcr.io/sudheerkumard/nerve-myelin:stable-enterprise`. The other edition has its own release channel.
On a successful main-branch CI run, the exact scanned and signed commit digest is promoted only after
the test, security, browser, image smoke-test and Helm jobs succeed. PRs and failed CI runs cannot
advance the stable channel. Until the first successful promotion, use the previously validated explicit
image or keep the currently running deployment.

1. Finish active scans and schedule a maintenance window. Read the release notes
   if available and back up the database and evidence ([backup and restore](../enterprise/OPERATIONS.md)).
2. On Windows, stop the current stack before pulling source changes, then update and restart:

    === "Light Core"

        ```powershell
        powershell -ExecutionPolicy Bypass -File scripts\windows\start-lite.ps1 -Stop
        git switch main
        git pull --ff-only origin main
        powershell -ExecutionPolicy Bypass -File scripts\windows\start-lite.ps1 -LocalAuth -TrustLocalCA
        ```

    === "Full Windows stack"

        ```powershell
        powershell -ExecutionPolicy Bypass -File scripts\windows\start-enterprise.ps1 -Stop
        git switch main
        git pull --ff-only origin main
        powershell -ExecutionPolicy Bypass -File scripts\windows\start-enterprise.ps1
        ```

    The launchers pull the selected reference every online startup. They resolve the official channel to an
    immutable digest and use it for API, migration and worker; the registry reuses unchanged local layers.
    A registry error aborts before migrations, without replacing existing containers.

3. For direct Compose deployments, `up -d` automatically checks the chosen platform tag (`pull_policy: always`).
   Use `--profile worker` if you normally enable the worker. For more controlled deployments use an exact signed digest:

    ```bash
    docker compose -f docker-compose.enterprise.yml --env-file config/backend/enterprise.env up -d
    ```

4. Verify `/api/health`, `/readyz`, login, scans and the release digest. Compare the running image with:

    ```bash
    docker compose -f docker-compose.enterprise.yml --env-file config/backend/enterprise.env images
    ```

## Controlled releases, Helm and offline

Online Windows updates can be explicitly pinned with `-Image ghcr.io/sudheerkumard/nerve-myelin:<commit>`.
For an already loaded image, add `-Offline`. An offline start never fetches an updated channel.
Compose operators can use `MYELIN_LITE_IMAGE` or `MYELIN_ENTERPRISE_IMAGE` and set
`MYELIN_PLATFORM_PULL_POLICY=missing` for a cached known-good image.
Do not change the downloaded image policy on unattended production systems without a change window.

Production Helm deployments remain pinned to a signed release digest; use:

```bash
helm upgrade myelin deploy/helm/myelin -n nerve-myelin -f values-customer.yaml
```

The migration job runs first as a pre-upgrade hook; API pods roll only after it succeeds.
Migrations are forward-only. Restore from a tested backup if a rollback is not schema-compatible.
Never delete volumes or regenerate existing credentials to perform an upgrade. A running server is not forcibly
restarted remotely; administrators control the maintenance window and the policy for pinned/offline deployments.
