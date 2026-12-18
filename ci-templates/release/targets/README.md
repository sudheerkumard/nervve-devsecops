# Deployment target templates

These reusable GitHub Actions jobs are starting points for the release gate. They are not tied to one customer's network, load balancer or runner setup. Adapt the marked lines before production use.

## What the customer owns

RAT Flea DevSec does not create runner pools, network zones, Entra ID permissions or Key Vault access. The customer platform team configures:

| Area | What to set |
|---|---|
| Runner isolation | A GitHub runner group per application or environment, limited to the repositories that may deploy there. Set `DEPLOY_RUNNER` to that group's label. |
| Protected environments | GitHub environments such as `qa`, `prod-azure`, `prod-onprem`. Add required reviewers if you want GitHub's own approval on top of the RAT Flea DevSec gate. |
| Entra ID / OIDC | Federated credentials for the workflow. Set `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`, `AZURE_SUBSCRIPTION_ID` as repository or environment variables. No stored cloud keys. |
| Key Vault | Store `MYELIN_API_KEY` and target credentials in Key Vault or GitHub environment secrets. The workflow reads them as secrets. |
| Network access | The runner must reach the RAT Flea DevSec server, the target (App Service, Service Fabric, IIS nodes, database) and your package registry. |
| Change control | Enterprise edition only: install the GitHub App as a deployment protection rule on the protected environments. See `docs/enterprise/CHANGE-CONTROL.md`. |

## Placeholders to adapt

| Template | Placeholder | Replace with |
|---|---|---|
| `deploy-app-service-slot.yml` | `webapp`, `resource-group`, `health-url` inputs | Your App Service name, resource group and staging-slot health URL. |
| `deploy-iis-drain.yml` | `# replace with your load balancer call` | Your F5, Application Gateway or ARR drain and return calls. The template stops the site, copies files, starts the site and checks health. |
| `deploy-iis-drain.yml` | `\\$n\deploy\${{ inputs.app }}` | Your IIS deployment path. |
| `deploy-service-fabric.yml` | `cluster`, `application` inputs | Your cluster endpoint and application name. The template uses Entra ID (`-AzureActiveDirectory`). |
| `deploy-database-migration.yml` | Backup point step | Azure SQL uses automatic point-in-time restore; Oracle needs a guaranteed restore point. Add your backup command. |
| `deploy-database-migration.yml` | `sqlpackage` / `sqlplus` | Your database tool path and credentials. |
| All templates | `MYELIN_CLI_PACKAGE` | The CLI package or wheel on your internal index. |
| All templates | `uses:` versions | Pin every action to a full commit SHA in your organisation. |

## What the templates already enforce

- The release gate is checked for the exact commit and stage before deployment.
- The files about to deploy are checked against the sealed release manifest.
- The outcome is reported per target with `myelin deployed`.
- A failed health check reports `failure` or `rolled_back` and keeps the change request open until every target succeeds.
- A later drift check sees files that differ from the approved manifest.
