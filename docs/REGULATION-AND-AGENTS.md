---
description: "EU Cyber Resilience Act notification drafts, an Indian regulation readiness view (CERT-In SBOM, RBI, SEBI, DPDP), and MCP server governance for AI agents."
---

# Regulation packs, MCP governance and developer extras

What each feature does, what it does not do, and how to use it.

## EU CRA Article 14 drafts

For a finding that is known to be exploited, or that came from malicious code, the CRA page offers **Draft**. It writes the
three notifications (early warning, notification, final report) as text you can edit, with the clocks from the moment you became
aware: 24 hours, 72 hours, and 14 days after a fix is available. Facts the product cannot know (affected member states,
impact on users, mitigations you have told them about) are left as `[to complete: …]` and counted.

Nothing is submitted. You send the report yourself through the single reporting platform, and record the reference on the CRA
page. The drafts are not legal advice.

API: `GET /api/v1/cra/{finding}/draft?stage=early_warning|notification|final_report|all`.

## Indian regulation

The **Indian regulation** page, and `GET /api/v1/india` (`/api/v1/india/report` for a document you can hand to a risk team),
set the evidence from your scans beside four instruments:

- the CERT-In technical guidelines on software, quantum, cryptographic, AI and hardware bills of materials (version 2.0, July 2025);
- the RBI advisory on those guidelines (11/2024);
- the SEBI cybersecurity and cyber resilience framework circular of August 2024;
- the Digital Personal Data Protection Act 2023 and Rules 2025, whose operational provisions apply from 13 May 2027.

Each control is one of: supported by scan evidence, partly, a gap, or **your evidence needed** (policies, contracts, backups,
log retention, breach-response process and audits are outside what a scan can see). Control titles are our own summaries, not
quotations or clause numbers. The SBOM check reports how many components carry each field the guidelines list that this
product can check, so a gap such as a missing supplier or checksum is visible rather than assumed.

SBOMs now carry **checksums** taken from lockfiles (npm, yarn classic, pnpm, Cargo, Composer; the algorithm is the one the
lockfile states) and a **supplier** where one is known: the publisher named by the package registry on an online scan, or the
organisation in the package's own coordinates (npm scope, Maven group, Composer vendor, Go module path). The basis is recorded
in a `myelin:supplier-basis` property. Where neither exists, for example an unscoped package scanned offline, the field stays
empty rather than guessed, and the page shows the share that is covered.

This is a readiness aid, not an audit opinion. Have your compliance team read the wording against the current text.

## MCP governance

An MCP server tells the model what each tool does in plain text, and the model reads that text as if it were instructions. Two
things go wrong: a description can carry hidden instructions, and a server can change a description after you approved it.

```bash
myelin mcp-guard scan   tools.json --server calc          # flag hidden characters, instructions to the model, secrets, links
myelin mcp-guard pin    tools.json --server calc          # write hashes of the reviewed tools to mcp-tools.lock.json
myelin mcp-guard verify tools.json --server calc          # report added, removed or changed tools since you pinned
```

`tools.json` is the saved result of the server's `tools/list`. Nothing is started or contacted. Exit code 1 means a critical or
high finding. A hash shows a tool did not change, not that it is safe: read a description before you pin it, and treat a change
like a new dependency. The page in the console and `POST /api/v1/mcp-guard/scan` do the same for a pasted list.

## Developer extras

- **Pull request comment.** `GET /api/v1/repos/{repo}/pr-comment` returns Markdown for a pull request: counts, the few findings
  worth acting on, a one-click suggested change where one line changes (otherwise a diff), and a reachability badge. The text is
  returned, not posted; a CI step or the provider's API posts it. Reachability shows what was established. "Not established" does
  not mean unreachable. Posting has not been exercised against a live provider.
- **Team fix rates.** The **Team fix rates** page, and `GET /api/v1/fix-rates`, show per team (business unit, else owner) what is
  still open, what was fixed in the window, the share fixed and the median days to fix. A team with nothing to fix shows a dash.

## Test planner for live APIs

On the **Live app testing** page, **Test plan** turns a registered target into a list of hypotheses for a person to test: object
and function level authorisation, fields a client should not control, fields a response should not carry, server-side requests,
missing limits and repeatable business flows. It reads the attached OpenAPI document, the target's test identities and what
earlier scans found. Each entry says why it was proposed, gives the steps, notes what it needs (for example a second identity)
and whether it can change data.

The planner sends nothing to the application and runs no test. If an AI model is configured and you ask for it (`model=true`),
it may add up to four suggestions, which are labelled as the model's and are never run. A plan is a starting point for a tester,
not a finding. Test only systems you own or have written permission to test, within the agreed window.

API: `GET /api/v1/dast/targets/{id}/test-plan` (`repo=` adds that repository's open injection-type findings).
