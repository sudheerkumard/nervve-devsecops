# RAT Flea DevSec for VS Code

Shows the open security findings for the repository you have open, in the Problems panel, on the file and line they refer to.
Findings that run in your cluster are marked, and the ones reachable from outside say so.

## Set up

1. Install the packaged `.vsix` (`code --install-extension rat-flea-devsec-1.10.0.vsix`), or press F5 in this folder to try it.
2. Settings: `ratflea.url` (your server). The repository name is taken from the git remote; set `ratflea.repository` to override it.
3. Run **RAT Flea DevSec: Set API key**. The key is kept in the editor's secret storage and is never written to settings. A key with read access to findings is enough; the fix preview also needs the fix permission.

## What it does

- Findings appear as errors (critical, high), warnings (medium) and information (low), with the CVE and the fixed version where one exists.
- The status bar shows the count, and how many are exploitable here. Click it to refresh.
- **Preview all safe fixes** shows the combined patch the platform would put in one pull request. Opening the pull request stays in the console, where it is approved and recorded.

It makes read-only calls except for the preview, which changes nothing in the repository. No source code leaves the editor.

## Build

No build step and no dependencies. To package: `npx @vscode/vsce package`. Tests: `node test/lib.test.js`.
