---
description: "Optional anonymous usage statistics for RAT Flea DevSec: off by default, exactly what is sent, what is never sent, and how to turn it on or off."
---

# Usage statistics (optional, off by default)

RAT Flea DevSec sends nothing about you or your code unless a person turns statistics on. They help the maintainer see
which versions and engines are used, and nothing else.

## Turn it on or off

```
myelin telemetry show      # the exact payload that would be sent, with example values
myelin telemetry enable    # opt in; creates a random install id
myelin telemetry status
myelin telemetry disable   # opt out; deletes the install id and any queued events
```

Statistics are never sent when `MYELIN_OFFLINE=1` is set or when `DO_NOT_TRACK=1` is set, even after `enable`.

## What is sent after a scan

| Field | Example |
|---|---|
| Random install id | `700eb45a-7520-466f-aa02-7bd9edd94ce9` |
| Product version and edition | `1.10.0`, `community` |
| Operating system family and Python version | `Linux`, `3.13` |
| Engines that ran | `sast`, `sca`, `secrets` |
| Scan time in seconds | `12` |
| Components and findings by severity, rounded | `200`, `{"high": 20}` |
| Day | `2026-12-17` |

Counts above ten are rounded (to the nearest 10, 100 or 1000), so a payload cannot identify a particular project.

## What is never sent

Source code, file or folder names, repository names, package names, finding text, secrets, host or user names. The
receiver does not store IP addresses or request headers, and refuses a payload with any field not listed above.

## How it behaves

- Sent over HTTPS only, to `stats.devsec.ratfleacyber.com` (set `MYELIN_TELEMETRY_URL` to use your own receiver), in the background, with a 3-second limit, so a scan is never slowed or stopped by it.
- A failed send is retried at the next scan. At most 100 events are kept on disk.
- If the build has no receiver address, events stay on your machine and nothing leaves it.
- The Enterprise server never enables it by itself.
