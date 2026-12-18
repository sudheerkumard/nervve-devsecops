---
description: "RAT Flea DevSec brand naming and compatibility: new ratflea command and RATFLEA_* settings beside the older myelin names."
---

# Brand naming and compatibility

The product name is **RAT Flea DevSec** (RAT Flea Cyber). Early code used the names `myelin` and
`nerve`. Removing them at once would break existing pipelines, installed Helm charts, database
migrations and scripts. New names are added now; old names stay as working aliases.

## What changes now

| Item | New name | Old name still works |
|---|---|---|
| CLI command | `ratflea` | `myelin` |
| Environment settings | `RATFLEA_*` (checked first) | `MYELIN_*` |
| Python distribution name | `ratflea-devsec` | import package `myelin_engine` (unchanged for now) |

Example: `RATFLEA_LOCAL_AUTH=0` works the same as `MYELIN_LOCAL_AUTH=0`. If both are set, the
`RATFLEA_*` value wins.

## What keeps the old name for now

- Python package `myelin_engine` and module paths.
- Database functions (`myelin_current_tenant`, `myelin_local_accounts`, and others) and role names.
- Existing container image tags, Helm release names and the repository URL
  `nervve-devsecops`.
- Cookie names (`__Host-myelin_session`, `__Host-myelin_csrf`). Renaming cookies would sign every
  user out and is planned for a major release.

These are tracked for the next major release. Until then, both names refer to the same product.
