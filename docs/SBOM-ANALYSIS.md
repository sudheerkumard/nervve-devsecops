---
description: "Generate and analyse software bills of materials (SBOM) in CycloneDX and SPDX with checksums, suppliers, vulnerabilities, licences and end-of-life status, and produce a customer-ready SBOM report."
---

# SBOM analysis

Upload SBOMs you received (from a supplier, another team or a build system) and get a licence and vulnerability
report for them, without adding anything to the security dashboard.

## Upload

Open **SBOM analysis** in the console, give the project a name and choose the files:

- CycloneDX JSON (1.2 to 1.6) or CycloneDX XML,
- SPDX 2.x JSON,
- a ZIP containing any number of them (folders inside the ZIP are fine; other files are ignored).

All files of one upload become **one project**. A product made of several services or modules therefore gets one
report: components are merged by package and version, and each one lists the SBOM files it came from. Uploading
again with the same project name replaces the project.

Limits: 500 files and 70 MB per upload in the console (100 MB per API request); zip large sets, SBOMs compress well.
XML files with DOCTYPE or entity declarations are rejected.

## What is checked

| Check | How |
|---|---|
| Licence | Each component's SPDX licence expression is evaluated against the licence policy: allowed, needs review or denied, with the specific reason, the obligations (notice, source disclosure, network use) and the action to take. Licences missing from the SBOM are looked up in the package registry (npm, PyPI, Maven Central including parent POMs, NuGet, Packagist, RubyGems, crates.io). |
| Vulnerabilities | Every component version is matched against OSV (and PyPI, NVD, EPSS and CISA KEV enrichment), the same as a repository scan. |

Components without a package URL (purl) cannot be identified and are counted in the file list as skipped.

## Results

The project page shows the files read (and any that could not be), the licence table and the vulnerabilities. Each
project offers:

- **Report**: a self-contained HTML report (prints to PDF) with the licence findings and every vulnerability with its
  numbered mitigation steps.
- **CSV**: licences and vulnerabilities in one sheet for Excel.
- **CycloneDX**: the merged inventory as a CycloneDX 1.5 SBOM.
- **Delete**: removes the project and its report.

The project also appears in **Licence governance** (choose "SBOM: <project>" in the list), so licence review works the
same way for scanned repositories and uploaded SBOMs.

## Licences written as URLs or names

Many SBOM generators do not write an SPDX identifier. Older NuGet packages, for example, carry only a licence URL, and
the SBOM says `Unknown - See URL`. RAT Flea DevSec does not report those as invalid expressions:

| What the SBOM contains | What happens |
|---|---|
| A placeholder (`Unknown - See URL`, `See license`, `LICENSE.txt`, `NOASSERTION`) with a licence URL | The URL is checked. URLs that name their licence (`licenses.nuget.org/MIT`, `opensource.org/licenses/…`, `apache.org/licenses/LICENSE-2.0`, `gnu.org/licenses/…`, the .NET and ASP.NET licence files, Microsoft's .NET Library licence) are mapped offline. |
| A URL that does not name its licence | Online scans ask the package registry and read the licence file (GitHub, GitLab, Bitbucket) to recognise it. Otherwise the component needs review, with the URL linked in the report. |
| A licence name in words (`MIT License`, `Apache License, Version 2.0`) | Mapped to its SPDX identifier. Unknown names are shown as "Name, not SPDX id" for mapping. |
| A real malformed expression (`MIT OR (Apache-2.0`) | Reported as an invalid expression. |

The report shows where each licence came from (SBOM, licence URL, package registry or licence text).

## Combined report for several projects

Tick two or more projects in **SBOM projects** and choose **Combined report**, **Combined CSV** or **Combined
CycloneDX**. A component used by several projects is listed once, with the projects that use it, and the report starts
with a summary per project. **Delete selected** removes several projects at once.


## Every component is accounted for

Nothing is dropped. Each component in an uploaded SBOM, and each dependency a repository declares, gets a status:

| Status | Meaning |
|---|---|
| scanned | Matched against vulnerability, licence and end-of-life data (package URL, operating-system package or CPE). |
| learned | No package URL, but the name was seen in earlier scans as one ecosystem, so it was scanned and marked as identified by learning. |
| container | A container image. End of life is checked from the tag. Vulnerabilities inside an image need an image scan. |
| first-party | Your own application or project. Its code is covered by the code scan, not by vulnerability data. |
| unversioned | A package with no resolvable version, such as an `apt-get install` with no version or a NuGet reference with none. |
| unidentified | No package URL and nothing learned. The report says what to do. |

A repository scan also lists container images (from Dockerfiles and Compose files), operating-system packages installed in
Dockerfiles, `pip` and `npm -g` installs inside them, project references and packages with no version. The **Coverage Gaps**
tab and the `coverage-gap` rows in the CSV list what was not matched and the next step for each.

## Learning from earlier scans

The product remembers which ecosystem each package name belongs to. When a later SBOM lists a name with no package URL and
the name was seen at least twice, always in one ecosystem, it is identified and scanned, and marked in the report. A name
seen in two ecosystems is never guessed. To map one by hand: `myelin sbom map paho-mqtt pypi`. The memory is a plain JSON
file of names and ecosystems; set `MYELIN_LEARNING=0` to switch it off. It never changes rules, policy or code.

## Excel report

Choose **Excel** next to a project, or **Combined Excel** for several, or add `?format=xlsx` to the report endpoints. The
workbook has an Executive Dashboard with charts, an Assessment, a Repos Summary, All Original Component Records (every
record as written, duplicates included), Unique Component Versions, Repository-Component Mapping, a Component and
Vulnerability Correlation Matrix, an Input Inventory, and Vulnerabilities, Licences, End of Life and Coverage Gaps tabs.
The findings page has **Export Excel** with the same layout plus Findings and Findings by Rule tabs; there the component tabs
list components that have findings, and the full inventory is the repository SBOM. A workbook is a snapshot; run the
analysis again for current data. CSV stays available for tools that need flat rows.

## API

```text
POST   /api/v1/sbom-projects                 {"name": "...", "files": [{"filename": "x.zip", "content_b64": "..."}]}
GET    /api/v1/sbom-projects
GET    /api/v1/sbom-projects/{name}
GET    /api/v1/sbom-projects/{name}/report?format=html|csv|cyclonedx
GET    /api/v1/sbom-report?projects=A&projects=B&format=html|csv|cyclonedx      combined report
DELETE /api/v1/sbom-projects/{name}
```

Uploading needs the scan-write permission; reading needs findings-read. The licence decisions are triage, not legal
advice.

## Checksums and suppliers

SBOMs carry component checksums taken from lockfiles (npm, yarn classic, pnpm, Cargo, Composer) and a supplier where one is known:
the publisher named by the package registry on an online scan, or the organisation in the package's own coordinates (npm scope,
Maven group, Composer vendor, Go module path). Where neither exists the field is left empty rather than guessed. The Indian
regulation page reports the share of components that carry each field.
