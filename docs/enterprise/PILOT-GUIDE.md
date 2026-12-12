# Pilot guide: a 15-day Enterprise trial on your own pipeline

RAT Flea DevSec Product designed and developed by Sudheer Kumar.

A pilot should prove one thing in two weeks: that release decisions and audit evidence get better on your real systems.
This is the plan we run with every pilot customer.

## Before day 1 (one hour)

1. Install (Helm chart or the single-host stack) and note the installation's `MYELIN_DEPLOYMENT_ID`. The trial licence is
   issued for that one installation.
2. Install the licence key as a secret reference (`MYELIN_LICENSE_REF`); sign-in through your identity provider.
3. Run the preflight and keep the output:

   ```bash
   python3 scripts/pilot/preflight.py https://devsec.your-company.example --key <API key>
   ```

   Every line should pass. A `restricted` or `trial_ended` licence, plain HTTP, or an installation that accepts an
   invalid key is a failure.

## Days 1-3: connect and see

- Connect the source control system and import 5-10 representative repositories; run the scans.
- Open **Your numbers with Enterprise** (Community) or the **command centre** (Enterprise).
- Group repositories into business units and set an SLA goal for each.

## Days 4-8: govern one release

- Pick one service. Put its production deployment behind the release gate (change control page).
- Record the release manifest and approve it; deploy; check release integrity shows no drift.
- Connect the ticketing system; confirm a closed ticket whose issue is still in the code is flagged, not accepted.

## Days 9-12: people and alerts

- Connect SCIM from the identity provider; deactivate a test user and confirm access ends at their next request.
- Turn on Teams or Slack alerts for drift, blocked releases and known-exploited findings.

## Days 13-15: decide

Write down, with the platform owner: releases governed, findings past SLA before and after, minutes from "ticket closed"
to "fix confirmed", audit evidence produced without manual work. Then choose: buy, extend the pilot, or stop. After day 15
the Enterprise capabilities lock and the installation keeps working as the free Community edition; your data stays
readable. To continue, use the contact shown in the console banner.

## What we ask of you

Two named people (a security owner and a pipeline owner), read access to the repositories chosen, and an honest list of
what did not work. Every confirmed false positive becomes a new safe sample in our accuracy corpus.
