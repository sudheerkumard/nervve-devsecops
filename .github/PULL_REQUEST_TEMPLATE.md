## Summary

<!-- What changes and why. Link the issue if one exists. -->

-

## Type of change

- [ ] Bug fix
- [ ] New detection rule or engine improvement
- [ ] New feature or integration
- [ ] Refactor or cleanup
- [ ] Documentation
- [ ] Deployment or CI

## Security checklist

- [ ] No secrets, credentials, tokens or real customer data are included. Demo data is fictional.
- [ ] Imported VEX or CSAF evidence never closes a finding by itself.
- [ ] Cloud and Kubernetes collectors stay read-only.
- [ ] Tenant-owned data keeps its tenant filter and row-level security.
- [ ] New detection rules have a positive and a negative example in `engine/tests/benchmark/`.

## Checks

- [ ] `python -m pytest -q backend/tests engine/tests` passes.
- [ ] `ruff check --select F,E9 backend engine/myelin_engine scripts` passes.
- [ ] `myelin scan . --repo nervve-devsecops` reports no new blocking findings.
- [ ] Documentation is updated in plain, concise English.

## Screenshots or notes

<!-- For UI changes, list what you looked at and what you did not view. -->
