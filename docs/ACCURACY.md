# Accuracy: how RAT Flea DevSec keeps false positives and misses under control

No static scanner can promise zero false positives on every codebase. RAT Flea DevSec controls them with four mechanisms:

1. **Accuracy gate in CI.** `engine/tests/benchmark/corpus` contains real weaknesses next to safe look-alikes
   (parameterised queries, constant URLs, safe YAML loaders, hardened Dockerfile and Kubernetes manifests, `${VAR}`
   references, password hashes, test fixtures). `backend/tests/test_benchmark.py` requires every expected finding
   (no false negatives) and nothing else (no false positives); bundled engines may never flag a line marked `SAFE`.
   Any rule change that alters the result fails the build until the expectation is reviewed.
2. **Precision by design.** Rules look at structure, not single lines, where it matters (Dockerfile stages, Compose services,
   Kubernetes workloads); references (`${VAR}`, `vault://`, file paths) are not secrets; hashes, e-mails and test folders are
   excluded from credential checks; constant HTML is not an XSS sink; import-only notices are dropped; duplicates from
   different engines are merged.
3. **Evidence for every finding.** CVE / advisory id with source, CVSS when published, fixed version, whether a dependency is
   direct or transitive and through which package, file and line, the matching code (secrets redacted).
4. **Decisions that stick.** *Mark false positive* and *Accept risk* (with reason, kept in the audit trail) are tied to the
   finding's fingerprint, so the same finding stays closed on every later scan. Fixed findings close themselves and reopen
   if the issue returns.

Report suspected false positives with the finding id; each confirmed case becomes a new `SAFE` sample in the corpus.


## Measured against the OWASP Benchmark

The corpus gate above guards against regressions. To show how well the rules find real weaknesses in code they were not
written for, we score them against the public [OWASP Benchmark](https://owasp.org/www-project-benchmark/) projects and
publish the result, including the weak spots.

Reproduce it yourself (about two minutes per project, needs the Opengrep engine the product ships with):

```bash
git clone --depth 1 https://github.com/OWASP-Benchmark/BenchmarkPython /tmp/BenchmarkPython
python3 scripts/benchmark/owasp_benchmark.py /tmp/BenchmarkPython --split odd
```

- **Score** = true-positive rate minus false-positive rate per category, averaged over categories (the official method).
  A case is flagged when a finding with the category's weakness id (or a close sibling) is reported in its file.
- **Java v1.2: 87%** on 2,740 cases. The Java rules were tuned on this set, so this is an upper bound.
- **Python v0.1, held-out half: 40%.** The Python rules were tuned on the even-numbered cases only (44%); the odd-numbered
  cases below were never used, so this is the honest number. Before this work the same engine scored 5% (Semgrep CE
  without the precision pass) to 18% on the full set.

| Category | True positives found | False positive rate | Score |
|---|---|---|---|
| Command injection | 38% | 100% | -62% |
| Code injection | 0% | 0% | 0% |
| Insecure deserialisation | 100% | 31% | 69% |
| Weak hashing | 100% | 0% | 100% |
| LDAP injection | 78% | 33% | 44% |
| Path traversal | 60% | 20% | 40% |
| Open redirect | 67% | 46% | 20% |
| Insecure cookie | 100% | 0% | 100% |
| SQL injection | 33% | 0% | 33% |
| Trust boundary | 20% | 22% | -2% |
| Weak randomness | 100% | 0% | 100% |
| XPath injection | 52% | 17% | 35% |
| Cross-site scripting | 56% | 26% | 30% |
| XML external entities | 100% | 46% | 55% |
| **Average** | | | **40%** |

What this tells you:

- **Strong:** weak hashing, weak randomness, insecure cookies, insecure deserialisation (true positives), SQL, command and
  path injection in Java.
- **Weak, and being worked on:** Python code injection (the Benchmark routes data through configuration objects and lists,
  which the engine does not follow), command injection and XXE false positives, trust boundary. We do not prune
  constant-condition branches in Python the way we do in Java, so safe variants are over-reported there.
- Real code is easier than this benchmark in some ways and harder in others. Run it on your own repositories before you
  rely on any figure, ours included.

Raw numbers: `docs/benchmark/results.json`.
