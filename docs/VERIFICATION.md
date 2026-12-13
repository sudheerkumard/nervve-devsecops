---
description: "How RAT Flea DevSec cuts false alerts: finding verification, function-level reachability and triage memory that reuses your team's decisions."
---

# Finding verification, reachability and triage memory

Three features decide how much attention a finding deserves. All three work offline; a model is optional.

## Verification: a confidence for every finding

Every scan gives each finding a **confidence** (0–100%) and a **verdict**. The finding drawer lists the checks behind them.

| Verdict | Confidence | Meaning |
|---|---|---|
| Confirmed | 90%+ | Proven. Examples: the provider accepted the credential, an attack was reproduced against the running application, a malicious-package advisory names the exact version, or the vulnerable function is called (published advisory data). |
| Likely real | 70–89% | Strong evidence that has not been proven. |
| Needs review | 40–69% | A person should look. |
| Likely false positive | below 40% | The evidence points the other way, for example test or fixture code, a placeholder value, or a vulnerable function that is never called. |

Each engine starts from its own baseline confidence. Each check that applies then raises or lowers it:

- location: production code, test code, examples or documentation;
- untrusted input traced to the dangerous call;
- a sanitiser on the matched line;
- several analysers reporting the same issue;
- reachability;
- a development-only dependency;
- CISA KEV;
- a version detected from a binary rather than a manifest;
- the behaviour score of a package.

The verdict **Confirmed** is used only when something proves the finding.

`myelin scan` prints the counts, for example `Verification: likely 124, needs review 15`. The JSON output carries `verification` and `confidence` on every finding.

### Optional model review

For the findings the built-in checks leave uncertain, a model can read the code around them. It answers the questions a reviewer would ask:

- Can untrusted input reach this code?
- Is there a control in the way?
- Is this test or dead code?
- Is the vulnerable function actually used?

The answer is recorded beside the built-in verdict, as a verdict, a confidence, the reasoning (with line numbers), an exploit scenario and a fix. It never replaces the built-in verdict and never changes a finding's status.

- **CLI:** `myelin scan --ai-verify 25` reviews the 25 most uncertain findings, with the code read where the scan runs.
- **Console:** the **✦ Verify with AI** button in the finding drawer, or `POST /api/v1/ai/verify` for a batch.
- **Automatic:** `MYELIN_AI_AUTOVERIFY=20` makes the model review up to 20 new uncertain findings of every scan, in the background.

Supported providers are Anthropic, OpenAI and Azure OpenAI, or **`local`**. `local` means any OpenAI-compatible model server inside your network (for example vLLM, Ollama or LM Studio); with it, code never leaves an air-gapped site:

```
MYELIN_AI_PROVIDER=local
MYELIN_AI_ENDPOINT=http://models.internal:8000/v1
MYELIN_AI_MODEL=your-model
```

Secret values are never sent, and tokens are redacted from every code window. The console sends code evidence only when `MYELIN_AI_SEND_CODE=true`.

## Function-level reachability

For each vulnerable dependency, the engine first asks whether your code imports the package, and then whether it **calls the vulnerable function**. It uses the vulnerable function names that advisories publish:

- structured data in the advisory: Go vulnerability database symbols, RustSec affected functions, and similar lists;
- function and method names written in the advisory text.

| Reachability | What it means | Effect |
|---|---|---|
| Vulnerable function is called | A call was found. The drawer shows the file, line and code. | `reachable = true` |
| Imported, vulnerable function not called | The advisory publishes the vulnerable functions and none is called | `reachable = false`; the priority drops |
| Package imported | No function-level data, or only names from the advisory text and none found | `reachable = true` |
| Not imported by your code | No first-party file imports the package | `reachable = false` |
| Transitive dependency | Reachable only through the package that pulls it in | unchanged |
| Not determined | Language or import style could not be analysed | unchanged |

Names taken from advisory text are used only to *confirm* a call, never to rule one out. "Not called" lowers a finding's priority but does not close it. Dynamic dispatch, reflection and code generation can call a function without naming it.

The offline advisory pack keeps the published vulnerable-function data, so reachability works without network access.

## Triage memory

Suppose your team marks the same kind of finding as a false positive twice, for example "NM-SEC-010 in `services/*/testdata/` is fixture data". RAT Flea DevSec then **suggests a memory** with:

- the rule;
- the narrowest scope that covers those decisions (repository, path prefix and package);
- the reason that was given.

You can also create a memory from a single finding (`POST /api/v1/triage/memories`).

| State | What happens |
|---|---|
| Suggested | Nothing changes until someone with policy rights approves it (**Governance → Triage memory**). |
| Active · auto | Matching open and new findings are marked as false positives, with the memory as the reason. The change is reversible and audited. Findings that are proven, listed in CISA KEV, critical or a live credential are **never** auto-triaged; they get the memory's advice only. |
| Active · advice only | The memory is shown on matching findings; nothing is changed. |
| Disabled | Kept for the record and no longer applied. |

Memories are applied before the pipeline gate, so a decision your team has already made does not block the next build. Every suggestion, approval, application and deletion is written to the audit log.
