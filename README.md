# Bomb Squad

**Find what runs before anyone chooses to run it.**

[![CI](https://github.com/danielguillaumont/bomb-squad/actions/workflows/ci.yml/badge.svg)](https://github.com/danielguillaumont/bomb-squad/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/danielguillaumont/bomb-squad)](https://github.com/danielguillaumont/bomb-squad/releases/latest)
![Python 3.12](https://img.shields.io/badge/python-3.12-blue)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

Most supply-chain attacks don't wait for you to run anything. `npm install` runs a package's `postinstall` script, `pip install` runs its `setup.py`, and importing a package runs its top-level code. CI runs its workflows, and an AI coding agent follows its instruction files and starts its MCP servers.

Bomb Squad finds that code before it runs. It follows what each entry point reaches, and it reports what the code could do: read credentials, collect the environment, reach the network, start programs, or decode and run hidden code. Each report gives the exact source line and the path that gets there. **It never runs anything it scans.**

[**Explainer site**](https://danielguillaumont.github.io/bomb-squad/) · [How accurate it is](#how-accurate-it-is) · [Methodology](docs/methodology.md) · [Benchmark write-up](docs/research/guarddog-benchmark.md) · [Threat model](docs/threat-model.md)

## What it does

- **`scan`** lists the entry points in a package, repository or pasted command. It reads the code each one reaches, in JavaScript and TypeScript, Python, shell and PowerShell, and reports what that code could do. Output is text, JSON or SARIF.
- **`diff`** downloads two versions from npm or PyPI and reports what the update newly gains. It verifies both downloads against the registry's hash, and it can also compare the published package with its GitHub source.
- **`gate`** runs as a GitHub Action on pull requests. It reports what the pull request newly runs, including what each dependency or action update gains.
- **`detonate`** installs a package in a throwaway container with fake credentials and a network that reaches only a local sink. It then compares what the package did with what the static scan predicted. Its gaps become new static rules.

## How it works

```mermaid
flowchart LR
    A["Package, repository,<br/>update or pull request"] --> B["Find entry points<br/>install hooks, setup.py, main module,<br/>workflows, git hooks, agent configs"]
    B --> C["Follow the code they reach<br/>parsed with tree-sitter, ast and<br/>PowerShell's parser, never run"]
    C --> D["Rules<br/>credentials, environment, network,<br/>processes, decode-and-run, obfuscation"]
    D --> E["Findings<br/>level, source line, the path<br/>from the entry point, limits"]
    E -.-> F["Sandbox detonation<br/>what it really did"]
    F -.->|"gaps become rules"| D
```

## Example

A harmless demo package whose `postinstall` script serialises the environment and the host name and passes them to a module that makes an HTTPS request. This is real output, trimmed:

```text
$ bombsquad scan demo-package --package
Runs without being asked (2 entry points)
  demo-package/package.json:6  postinstall script
      runs on: npm install, including when installed as a dependency
      runs: node scripts/setup.js
      reaches: demo-package/scripts/setup.js
      reaches: demo-package/scripts/send.js
  demo-package/package.json:1  main module
      runs on: require or import of the package
      reaches: demo-package/index.js

demo-package/package.json
  6:5  high    BS-EX-001  Collects secrets and can send them out
      via: runs on npm install, including when installed as a dependency: postinstall script in demo-package/package.json:6
      via: collects: collects all environment variables at demo-package/scripts/setup.js:2 (JSON.stringify({ env: process.env, host: os.hostname() }))
      via: network: opens network connections at demo-package/scripts/send.js:1 (require('https'))
  6:5  high    BS-RC-001  Sends who and where it runs
      via: collects: reads who and where it runs at demo-package/scripts/setup.js:2 (os.hostname())
  ...
5 findings (2 high, 2 review, 1 info) in 4 of 4 files (4 read).
Static analysis only: nothing in the input was run, imported or installed.
No findings does not mean safe.
```

Findings describe what the code can do, not a verdict on whether it is malicious.

## How accurate it is

Measured against GuardDog 3.2.0 on the same packages, in a held-out run on 2026-11-29 ([run 46211970976](https://github.com/danielguillaumont/bomb-squad/actions/runs/46211970976), `main` at `d494f63`) whose protocol was fixed before it ran. The packages were 200 npm and 200 PyPI samples from the DataDog malicious-software-packages-dataset at commit `72c723be5470` (2026-11-05), and 200 npm and 199 PyPI releases of popular packages. None of them was in the earlier development or held-out samples, and no rule was changed after seeing them.

| | Malicious found, Bomb Squad | Malicious found, GuardDog | Popular releases flagged, Bomb Squad | Popular releases flagged, GuardDog |
|---|---|---|---|---|
| npm, review or high (GuardDog: suspicious or high risk) | 36.0% (72/200) | 64.5% (129/200) | 1.0% (2/200) | 1.0% (2/200) |
| npm, high (GuardDog: high risk) | 29.0% (58/200) | 58.5% (117/200) | 0.5% (1/200) | 0.0% (0/200) |
| PyPI, review or high (GuardDog: suspicious or high risk) | 70.5% (141/200) | 83.5% (167/200) | 9.5% (19/199) | 15.1% (30/199) |
| PyPI, high (GuardDog: high risk) | 63.0% (126/200) | 83.0% (166/200) | 4.0% (8/199) | 9.5% (19/199) |

GuardDog finds more. Bomb Squad reports what runs on install or when the package is loaded, and the code that reaches. It flags none of the 51 npm and 14 PyPI samples where it found no entry point; GuardDog labels 37 and 8 of them. The tools also miss different packages: either one finds 71.0% (142/200) on npm and 91.5% (183/200) on PyPI. 66 of the PyPI samples share one pattern from early 2023 that both tools catch at their highest level. Without them, Bomb Squad finds 56.0% (75/134) at review or high, and GuardDog 75.4% (101/134).

The sample is held out by package, not by campaign: the same PyPI pattern was in the development sample, which shaped the rules. The dataset was mostly found by GuardDog, and there is no after-cutoff measure yet. A first held-out run on 2026-11-27, with older rules and another sample, is in the [write-up](docs/research/guarddog-benchmark.md) with the full tables, where Bomb Squad loses, its false positives checked by hand, and the pins.

## Design choices

- **Parse, never execute.** Static engines only parse their input. Even PowerShell is parsed in a separate process with `using` statements blanked, because the parser opens the files they name ([threat model](docs/threat-model.md)).
- **Reachability, not grep.** A finding counts at full level only when an entry point that really runs reaches it. A published package's workflows and git hooks are listed at info, because installing it doesn't run them.
- **Capabilities, not verdicts.** Every finding names what was matched, where, how it was reached and what the analysis could not see.
- **Measured honestly.** Accuracy comes from a benchmark against GuardDog on the same packages, run on CI. It uses a held-out sample whose protocol was recorded before it ran, and it publishes where Bomb Squad loses.
- **Closing the loop.** Detonating malicious samples in a disposable Azure VM showed which behaviour the static rules missed. Rules written from those gaps raised recall on the development sample, and the held-out sample then measured the result.
- **Human review stays in charge.** The daily watch records reviews in an append-only, hash-chained flag log. Optional LLM triage can reorder findings but never drop one.

## Use it

Requires Python 3.12. PowerShell files and command lines also need PowerShell: PowerShell 7 (`pwsh`) on any OS, or Windows PowerShell 5.1.

```powershell
uv tool install git+https://github.com/danielguillaumont/bomb-squad@v2.1.0
bombsquad scan .\some-package               # files or directories
Get-Clipboard | bombsquad scan -             # check a pasted command before running it
bombsquad scan .\unpacked-pkg --package      # as a published package: workflows and hooks in it are info
bombsquad scan . --format sarif -o bombsquad.sarif --fail-on high
bombsquad diff npm:some-package@1.4.2..1.4.3   # what an update newly gains
bombsquad diff pypi:some-package@2.0..2.1 --format json
bombsquad diff npm:some-package@1.4.2..1.4.3 --source --record tags.json
bombsquad diff old.tgz new.tgz                 # two local folders or archives
bombsquad detonate npm:some-package@1.4.3      # Linux with Docker: run it in a sandbox
```

Output is text, JSON or SARIF 2.1.0 (for GitHub code scanning). JSON and SARIF are UTF-8 in a file (`-o`) and ASCII with escapes on standard output, so they stay valid when piped on Windows. `--fail-on high|review|info` sets a non-zero exit code for CI.

`bombsquad diff` downloads both versions from npm or PyPI, checks each against the registry's hash, unpacks them without running anything, and scans both. It reports new and changed entry points, new findings, code files that gained a minified line, and publish signals: a different publisher or maintainers, provenance that went missing, a changed repository, and how recently the new version was published. With `--source` it also compares the new version with its GitHub repository at the release tag, listing files only in the package or changed from the source, and with `--record` it keeps each tag's commit so a tag that later moves is reported.

`bombsquad detonate` is the one command that runs a package, and only inside a throwaway container:
- **Isolation:** no host folders are mounted, and its network reaches only a local sink.
- **Bait:** fake credentials are placed where stealers look.
- **What it records:** which fake credentials were read or sent, network attempts and programs started, set against what the static scan predicted. Something predicted but not observed is not cleared.

It runs only on Linux, and is meant for disposable CI runners ([methodology](docs/methodology.md#detonation)).

`bombsquad triage report.json` is opt-in LLM triage of a JSON report from `scan` or `diff`. It needs the `triage` extra and an Anthropic API key.
- **What it sends:** only the flagged excerpts.
- **What it returns:** every finding, in a suggested reading order. It never drops one.
- **Text aimed at the reviewer:** an excerpt that addresses a reviewer raises its finding ([methodology](docs/methodology.md#llm-triage)).

### In pull requests

`bombsquad gate` reports what a pull request newly runs: new entry points and findings in the repository, what each dependency version its lockfiles newly pin gains from the registry, and what each updated action gains between its old and new commit. As a GitHub Action:

```yaml
on: pull_request
permissions:
  contents: read
jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          fetch-depth: 0
          persist-credentials: false
      - uses: danielguillaumont/bomb-squad@<commit SHA>
        with:
          fail-on: high
```

It writes the report to the job summary and outputs the paths of Markdown, JSON and SARIF files. [`gate.yml`](.github/workflows/gate.yml) shows how to post the Markdown as a comment from a separate job, the only one with write access.

## What it finds

49 rules, listed by `bombsquad rules`.

**In GitHub Actions**, a deliberately narrow set of trust-boundary rules (zizmor is the reference for a full audit):

- `pull_request_target`, `workflow_run` or `issue_comment` workflows that check out the pull request's code;
- issue titles, comment bodies, branch names and other attacker-controlled text expanded into `run:` or `github-script`;
- secrets sent to the network from a step, the shape of the GhostAction workflows;
- `write-all` or missing token permissions, `id-token: write`, and self-hosted runners;
- third-party actions, reusable workflows, images and hook repositories referenced by a tag or branch instead of a commit SHA.

**In editor and hook configuration:** VS Code tasks that run when the folder opens, dev container commands that run on the host, and git hooks, with their commands analysed like any other entry point.

**In AI coding agents' files** (`AGENTS.md`, `CLAUDE.md`, Copilot and Cursor rules, skills, slash commands, `.claude/settings.json`, `.mcp.json` and other MCP configs):

- instructions to skip confirmation, to hide actions from the user or ignore other instructions, to read credentials, or to fetch from or send to a URL, with stronger findings when they hide in an HTML comment or invisible Unicode tags;
- the code blocks in those files, analysed like any other code;
- hooks, status lines, credential helpers and `` !`command` `` lines that run shell commands on agent events;
- settings that approve tool calls, shell commands, MCP servers or automatic tasks in advance, redirect the agent's API traffic, or make programs load code through `NODE_OPTIONS`, `LD_PRELOAD` and similar;
- MCP servers launched through `npx`, `uvx` or `docker run` without a pinned version, and the archived reference servers.

**In code an entry point reaches** (JavaScript and TypeScript, Python, shell, and code embedded with `node -e`, `python -c`, `sh -c` or a PowerShell command line, including workflow `run:` steps):

- network access, and downloads piped into a shell;
- credential files and token variables (`~/.npmrc`, `~/.aws/credentials`, `GITHUB_TOKEN`), and code that collects the whole environment;
- both of those reachable from one entry point, reported once at the entry point as **BS-EX-001**;
- code that sends who and where it runs: shell that gives a network tool `$(whoami)` or `$(hostname)`, or JavaScript or Python that reads `os.hostname()` or `getpass.getuser()` and reaches the network, as **BS-RC-001**;
- text evaluated as code, and decoded data that is then run;
- packed or obfuscated code, and other programs started.

**In any text file:** invisible or direction-changing Unicode (Trojan Source and similar), and code hidden after a long run of whitespace.

**In PowerShell**, wherever it is (the language of most paste-and-run attacks, read with PowerShell's own parser):

- deletion, registry and autostart writes, accounts, scheduled tasks and services;
- Defender settings and exclusions, and AMSI or script-logging tampering;
- downloads, and downloads that are run, including through a variable;
- `Invoke-Expression`, script blocks, compiled C#, assemblies and modules loaded from a path;
- `-EncodedCommand`, `-Command` text and base64 literals, decoded and analysed;
- names assembled from string literals, aliases, native tools, and en and em dashes in place of `-`.

Every finding carries its source location, the evidence, how it was reached and what the analysis could not see. **No findings does not mean safe.**

## How it stays safe

Scanning treats the input as data, never code:

- PowerShell is parsed by `Parser.ParseInput` in a separate process, in an empty working directory. `using module` and `using assembly` statements are blanked first, because the parser opens the files they name.
- JavaScript, TypeScript and shell are parsed with tree-sitter, and Python with the standard library's `ast`. Nothing is imported or evaluated.
- YAML is composed into nodes with PyYAML's safe loader and never constructed into objects. VS Code's JSON with comments is read by Bomb Squad's own reader. Markdown is split into prose, code and comments without rendering it.
- Only files inside the scanned directories are followed, and symlinked files are skipped.
- `bombsquad detonate` is the exception, and runs a package only inside a container: no mounts, an unprivileged user with no capabilities, and a network that reaches only the sink. See the [threat model](docs/threat-model.md).
- `bombsquad diff` fetches only over HTTPS from the npm and PyPI hosts, and from GitHub with `--source`, refuses artifacts whose hash differs from the registry's, and unpacks only regular files that stay inside a temporary folder.

See the [threat model](docs/threat-model.md) for the rest, and [methodology](docs/methodology.md) for what each rule matches and its limits.

## Version 1

[Bomb Squad v1.0.0](https://github.com/danielguillaumont/bomb-squad/releases/tag/v1.0.0), the WinUI desktop inspector, is frozen at its tag and release.

v1 matched 12 PowerShell command names and `iex` by exact name. The constructs it missed are now regression tests in [`tests/test_powershell_rules.py`](tests/test_powershell_rules.py). Its six-finding sample still produces the same six findings.

**Built with:** Python · PowerShell AST · tree-sitter · PyYAML · pytest · ruff · uv · GitHub Actions. [Development](docs/development.md).
