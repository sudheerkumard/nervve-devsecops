# Threat model

RAT Flea DevSec builds a **STRIDE threat model from the repository scan itself** — not from a blank diagram you fill
in by hand. The components, data flows and threats are derived from what the scan actually found, and every threat
cites real evidence: a finding id or a flow between two components that exist. It is advisory: it changes no finding,
gate or deployment.

## Build one

```bash
# from the scan (runs a scan, then builds the model)
myelin threat-model ./my-repo --md threat-model.md --json threat-model.json

# from an existing scan report
myelin scan ./my-repo --json scan.json
myelin threat-model ./my-repo --from-report scan.json --md threat-model.md
```

In the web console, open **Security → Threat model** and choose a repository: a STRIDE heat-map, a data-flow diagram
and the threat list. From an AI assistant, call the `threat_model` MCP tool (see below).

## What it contains

- **Components** — derived from the inventory: application code, data stores, cloud/IaC, AI/LLM code, third-party
  dependencies, the CI/CD pipeline, and the external actors and developers around them. A component only appears when
  the scan found evidence for it.
- **Data flows and trust boundaries** — only between components that exist (Internet edge, data trust zone,
  model-provider boundary, supply-chain boundary, CI/CD boundary).
- **Threats** — two kinds, both grounded:
  - *evidence* — one per group of real findings, mapped to the right STRIDE category by CWE, OWASP-LLM class or engine,
    citing the finding ids and files;
  - *structural* — the threats a reviewer raises for each trust-boundary crossing, even where no finding exists yet,
    citing the flow.

## Optional model enrichment (local / open-source)

With `--ai` (CLI) or `ai=true` (MCP / API), a model proposes additional threats. A **grounding guard** drops anything
that does not name a component the scan actually found, so the model cannot invent components or ungrounded threats.
Configure a provider — a **local open-source model keeps everything in your network**:

```bash
export MYELIN_AI_PROVIDER=local                 # OpenAI-compatible server (Ollama, vLLM, LM Studio)
export MYELIN_AI_ENDPOINT=http://localhost:11434/v1
export MYELIN_AI_MODEL=llama3.1                  # or mistral, qwen2.5-coder, deepseek-coder, gemma, phi …
myelin threat-model ./my-repo --ai --md threat-model.md
```

`anthropic`, `openai` and `azure_openai` providers are also supported. Secrets are never sent to a model, and nothing
the model returns changes a finding without a person.

## From an AI assistant (MCP)

- **Local MCP server** (`myelin mcp`, for coding assistants): the `threat_model` tool scans a folder and returns the
  grounded model; `ai: true` enriches it with your configured local model, offline.
- **Platform MCP gateway** (Enterprise): the read-only `threat_model` tool takes a `repo` (and optional `ai`), served
  with the caller's own permissions and audited — so Claude, GitHub Copilot, Cursor and local/open-source LLM clients
  can pull a repository's threat model on request.

## As a release gate

Treat the threat model as evidence a reviewer signs off for a high-risk change: build it in the pipeline, attach the
Markdown or JSON to the change request, and have a person approve it. The model proposes; a person decides.
