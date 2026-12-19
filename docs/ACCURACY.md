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

## How far the confidence can be trusted (measured)

Every finding carries a confidence between 0 and 1 and a verdict (confirmed, likely, needs review, likely false positive).
A confidence is only useful if it behaves like a probability: of the findings scored 0.7, about 70 percent should be
real. We measure that against the OWASP Benchmark for Python, using cases the rules were never fitted on:

```bash
python3 scripts/benchmark/fit_rule_precision.py /tmp/BenchmarkPython --split even   # count right and wrong findings per rule
python3 scripts/benchmark/calibration_report.py /tmp/BenchmarkPython --split odd    # test on the other half
```

**How it works.** Each rule starts from its engine's prior and is updated with how often it was right in labelled code:
`confidence = (6 x engine prior + true) / (6 + true + false)`, the mean of a Beta posterior. A rule seen a few times stays
near its prior; a rule seen hundreds of times moves to what the data say. The value is bounded between 0.08 and 0.95,
so no rule can hide a finding on its own, and proof (a live credential, a called vulnerable function, a known malicious
release) still sets the verdict to confirmed. The organisation's own decisions can be added with `MYELIN_RULE_FEEDBACK`
and count three times as much as a benchmark case. `MYELIN_CALIBRATION=0` switches the rule data off.

**Result on the held-out half (411 findings, 166 true):**

| | Fixed confidence | Measured per rule |
|---|---|---|
| Brier score (0.25 means no information) | 0.279 | 0.107 |
| Expected calibration error | 0.196 | 0.081 |

| Verdict | Findings | Share that were true |
|---|---|---|
| likely | 105 | 98% |
| needs review | 86 | 43% |
| likely false positive | 220 | 12% |

Showing only findings with confidence of 0.70 or more gives 98% precision and keeps 62% of the real findings; 0.55 or
more gives 85% and keeps 67%. Findings below the line are still listed, with the reason, and nothing is closed without a person.
Evidence from individual checks (data flow, sanitiser, test code, reachability) is combined in log-odds, so the same
check moves an uncertain finding more than a nearly certain one. Reports list the expected number of false findings in
each confidence band.

Separately, the Python rules now recognise a project's own HTML, XML and URL encoders by name; on the held-out half the
raw false findings fell from 401 to 245 and raw precision rose from 28% to 40% before any confidence is applied. The
rule edits were chosen from even-half cases only. The benchmark's weakness-number matching now treats CWE-95 as a
form of CWE-94 (code injection), which it had counted as a mismatch.

**What this does not show.** Before the change, every code finding had the same confidence (0.60), which carried no
information. The data come from one lab benchmark (Python only; the Java set is too slow to fit in our build
environment), the labels count a finding as false when its weakness number differs from the benchmark's, and the fit
covers 24 rules. Treat the figures as a way to compare versions, and let your own triage decisions tune the rules
(`MYELIN_RULE_FEEDBACK`) before you rely on a threshold for gating. Real repositories are not this benchmark.


## Cross-function taint analysis (measured)

`scripts/benchmark/taint_eval.py` runs the built-in taint engine alone on the OWASP Benchmark projects and scores each
category as true-positive rate minus false-positive rate. Rules were adjusted using the even-numbered test cases only;
the odd-numbered cases were then scored without further changes.

| Language | Categories | Even half (tuned) | Odd half |
|---|---|---|---|
| Python | command, code, SQL, path, XSS, XPath, deserialisation, trust, XML | 100% | 94% |
| Java | command, SQL, path, XSS, XPath, LDAP, trust boundary | 100% | 100% |

Read these figures with care. Both benchmarks are generated from a small number of templates, so the odd half shares its
patterns with the even half and a held-out score on it is higher than real code will give; one Python fix was prompted by
even-half misses. Real projects use frameworks, reflection and idioms the templates do not, so expect lower recall there.
The engine reports flows it can show a path for; it does not claim that code without a finding is safe. Methods are
matched by name and argument count (no type inference), preferring a method defined in the same file.


### Other languages (JavaScript, TypeScript, C#, Go, PHP, Ruby, Kotlin, Scala, Swift, Dart, C, C++, Rust)

These languages share one engine and per-language catalogues. There is no labelled public benchmark for them in this
build, so the figures below are weaker evidence than the table above and should be read that way.

- **Labelled cases.** 94 small cases written by us (vulnerable and safe pairs per language, including sanitisers, parsed
  numbers, parameter binding, allow-list checks and early exits) all pass. They were used while building the engine, so
  they show that known patterns work and guard against regressions; they are not a held-out measure.
- **Known-vulnerable applications.** Run on the training applications NodeGoat (JavaScript), DVWA (PHP), railsgoat (Ruby),
  WebGoat.NET (C#) and govwa (Go), the engine reports the flows those projects document, for example injection into
  `eval`, SQL built from request values, command and file-path flows, open redirects and unescaped output. On DVWA the
  "impossible" (fixed) level produced findings only in the upload example. It does not follow values that pass through
  a shared global variable between separate scripts, so some documented DVWA issues (file inclusion, reflected output
  built in one script and echoed in another) are not reported.
- **What is not covered.** No type information: methods are matched by name and argument count. Framework routing is
  recognised by naming patterns, not by reading framework configuration. Languages without a grammar here (Perl, Lua,
  Visual Basic, shell and others) fall back to the pattern rules.
- **Scala, Swift and Dart** are newer and have been exercised on our own cases only (Swift was also run on a training
  application whose flaws are mostly on-device storage, which this analysis does not target). Dart's grammar is flat, so
  the engine rebuilds member and call chains before analysing; unusual chains may be missed.
- **Includes.** Shared globals are followed for PHP includes only, resolved from the literal part of the path. Other
  languages share state through imports and exports, which are not followed.
- **Python industrial libraries.** Modbus, OPC UA, S7, serial, CAN and MQTT calls are covered by name; a controller client
  with an unusual wrapper name may not be recognised.

### Version matching

Advisory ranges are compared with each ecosystem's own ordering (see `engine/tests/test_versions.py` for the cases).
This removes a class of wrong answers around pre-releases and qualifiers. It does not add advisories: coverage still
depends on the advisory pack and any live lookups available to the scan.
