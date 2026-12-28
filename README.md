# ha-customs

Customs control for Home Assistant **custom integrations**. They run inside the Home Assistant
process with no sandbox, and the new Marketplace does not audit them. `ha-customs` gives each one a
risk score with the evidence behind it.

> A score is triage, not a safety certificate. Static analysis cannot prove an integration is safe,
> and a low score only means these rules found nothing.

## Status

**Maintenance mode** since December 2026. Bugs, false positives and breakage with new Home Assistant
versions still get fixed, and reports are welcome. No new rules or features are planned unless users ask for them.

If you want a single tool that covers the most ground, dashboard cards included, start with
[Barkley](https://github.com/ha-barkley/ha-barkley). [Similar projects](#similar-projects) says when
Customs is still the better fit.

Implemented (v0.5): manifest checks, AST-based code checks with import-alias resolution,
writes outside the integration folder, network host inventory, optional OSV dependency lookup, age of added PyPI packages,
optional GitHub project-health signals, **diff between two versions**, **release zip against its tag**,
**optional LLM review** (off by default), scoring, CLI, **versioned JSON and Markdown reports**, **a GitHub Action that audits each release**,
**a Home Assistant integration** with reviews, a dashboard card and a check of the installed files.

## Usage

```bash
pip install -e ".[dev]"
ha-customs scan path/to/repo                   # human-readable
ha-customs scan path/to/repo --json            # machine-readable (same as --format json)
ha-customs scan path/to/repo --format markdown # for a page or a pull request comment
ha-customs scan path/to/repo --fail-above 24   # CI gate
ha-customs scan path/to/repo --online          # also look up pinned requirements on osv.dev
ha-customs scan path/to/repo --github OWNER/REPO   # also add project-health signals from GitHub
pytest
```

`--online` is opt-in. It sends package names and exact versions of `==`-pinned requirements to
`api.osv.dev` in one request, nothing else. If the lookup fails it says so (`DEP000`); it never
reports "no vulnerabilities" by default. For `diff` and `update` it also asks `pypi.org`, by name, when the
packages the new version adds were first published (`DIFF005`).

`--github` calls `api.github.com` (about 8 requests per repository; set `GITHUB_TOKEN` to go past the
60 an hour anonymous limit, the token is only sent to api.github.com) and `pypi.org` for the current
Home Assistant version. The raw facts land in `health` in the JSON report.

## Diff between versions

Compromises arrive with updates, so this reports only what changes in the risk profile.

```bash
ha-customs diff OWNER/REPO v1.2.0 v1.3.0      # or a local git repository
ha-customs diff . v1.2.0 HEAD --json
ha-customs diff OWNER/REPO v1 v2 --fail-above 4
```

The score counts only what is new. A changed argument counts as new; a moved line or a moved file does
not. Exit code 2 means the diff could not run, which is not a verdict. Every command exits 2 on an
unexpected error, never 1, which means "above the threshold".

| rule | what changed | scored |
|---|---|---|
| any rule above | a finding that did not exist in the old version | as above |
| DIFF001 / DIFF003 | new dependency / dependency pin loosened | MEDIUM / LOW |
| DIFF002 / DIFF004 | dependency version changed / removed | info only |
| DIFF005 | new dependency whose package was first published on PyPI less than 30 days ago, or is not there (`--online`; always on in Home Assistant) | HIGH |
| DIFF010 | a host the old version never named | LOW |
| DIFF020 | `codeowners` changed | LOW |
| DIFF030 | binary, script or archive added or changed (not analysed) | MEDIUM |
| DIFF040 | new integration directory | MEDIUM |
| DIFF050 | symlink, submodule or unextractable path: not audited | MEDIUM |
| DIFF060 | a file holding existing risky calls was modified | LOW if HIGH or worse, else info |
| DIFF070 | the installed folder is not the old version as it is published today: the whole new version is scored | info only |
| DIFF031 / 032 / 033 | JavaScript changed / CI workflow changed / installs come from a release zip | info only |

Versions are read with git plumbing (`ls-tree`, `cat-file`), never `git archive` or a checkout: a
repository cannot hide a file with `export-ignore`, and no filter runs.

**What a diff does not see:**
- When `hacs.json` sets `zip_release`, users install the release asset, not this git tree. A diff of
  a GitHub repository compares both; a diff of a local directory cannot (`DIFF033` says so).
- JavaScript is listed, not analysed.
- A change that only alters the data reaching an existing risky call shows up as `DIFF060` at best.
- The old version is read from the repository today, where a tag can be moved and a release file
  replaced. The command line has only that; the Home Assistant integration compares it with the
  installed folder first (`DIFF070`).

## What an update brings

```bash
ha-customs update OWNER/REPO v1.3.0                   # diff from the release users come from
ha-customs update OWNER/REPO v1.3.0 --previous v1.1.0 # or from a ref you choose
```

`update` asks GitHub for the previous release and runs the diff above. A stable release is compared
with the previous stable one; a pre-release with whatever was published just before it, since beta
testers come from either. Drafts never count. A first release is compared with nothing: every
finding is new, and the rules that only describe a change (`DIFF001`-`004`, `010`, `020`, `040`,
`060`) are left out. If the releases cannot be listed, it stops with exit code 2 instead of
guessing.

## GitHub Action

Add a job to the workflow that publishes your release. If that workflow uploads the release zip,
make the audit wait for the upload, or it will report the zip as missing:

```yaml
  audit:
    needs: zip                # the job that attaches the release asset, if any
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: dasimon135/ha-customs@main   # pin a commit for a reproducible audit
        with:
          tag: ${{ github.event.release.tag_name || inputs.tag }}
          # fail-above: "24"               # optional: fail the job above this score
```

It runs `ha-customs update` and writes the Markdown report to the job summary, uploads the JSON
and Markdown as the `ha-customs-report` artifact, and sets the outputs `score`, `level`,
`previous` and `report` (the JSON path). With `fail-above` the job fails when what is new scores
above it; a run that could not audit (exit 2) also fails, and says it is not a verdict. Inputs:
`repository`, `tag`, `previous`, `fail-above`, `online`, `python-version`, `artifact-name`, `token`.

The Action only reads: it clones the public repository, reads the release through the GitHub API
and downloads its asset. It never calls a language model. Private repositories are not supported.

## Home Assistant integration

`custom_components/customs/` brings the same analysis into Home Assistant. It only reads: it never
writes under `custom_components/`, never blocks an update and never installs anything. Add this
repository as a custom repository (category Integration) in the Marketplace (Settings >
Marketplace; HACS before Home Assistant 2026.11), install it, then add **Customs** from
Settings > Devices & services.

![The Customs card: four installed integrations at or above the Repair threshold, each with its score, level, number of findings and what its code can do, then the pending updates and a rescan button. The names of third-party integrations are greyed out](https://raw.githubusercontent.com/dasimon135/ha-customs/main/docs/images/card_en.png)

- **Risk score**: one device per installed custom integration, with a sensor scoring its installed
  code (0 to 100, kept in the history). Rescanned once a day and after each start of Home
  Assistant, which does not wait for it: until then the last score is shown, or none if the integration
  or ha-customs changed version since. No network involved.
  Its `coverage_complete` attribute is false when part of the code was not read (JavaScript,
  binaries, a file that does not parse): the score only speaks for what was.
- **Update risk**: when the Marketplace proposes an update of an installed custom integration, the integration
  runs the equivalent of `ha-customs update` from the installed version to the proposed one. The
  sensor shows the score of what changes. Its `status` attribute reads `none`, `pending`, `audited`,
  `failed` or `not_audited`; `error` gives the cause of a failure and `reason` why an update was not
  audited (`ambiguous`: its repository is installed in several folders; `no_release_url`: the update
  names no release tag).
- **Repair**: an update whose score reaches the threshold raises a Repair with the three most severe
  findings, the capabilities the new version adds, what the audit could not read, a link to GitHub's
  comparison of the two versions and one to the release notes. The threshold is an option, 15 by default (one HIGH
  finding, or three MEDIUM ones). The Repair goes away when the update is installed, skipped, or
  replaced by a newer release, which is then audited.
- **Installed files**: an audit reads GitHub, and the install downloads from it again later. Once an
  audited update is installed, and at every scan after that, the files that can run (Python, binaries,
  scripts, JavaScript, the manifest) are compared with the ones the audit read. A file that changed or was
  added raises a Repair that names it: a tag moved, a release file was replaced, or someone edited the
  folder. The risk score sensor's `installed_files` attribute reads `as_audited`, `different`, or
  `not_checked` when Customs did not audit that version.
- **`customs.scan`**: rescans and returns the reports in report schema v1, the same contract as the
  command line, for every installed custom integration or for one `domain`. **`customs.report`**
  returns the reports of the last scan without scanning again.
- **Reviews**: `customs.mark_reviewed` records that you looked at an installed integration. Its risk
  score sensor's `review` attribute then reads `reviewed` instead of `pending` (at or above the
  threshold) or `not_needed`. What a review vouches for is a fingerprint of the findings that weigh
  on the score (without their line numbers, since any edit moves them) and of the capabilities: when
  that changes, `review` reads `changed`. `customs.clear_review` forgets a review.
- **Card**: the integration ships a dashboard card, `custom:customs-card`, registered as a dashboard
  resource for you (add it from the card picker, or as `type: custom:customs-card`; `title` is
  optional). In English or French, after each viewer's profile language. It shows what needs a decision:
  each update above the threshold, with the capabilities it adds and buttons to compare it on GitHub,
  skip it (`update.skip`) or install it after a confirmation; then each installed integration at or
  above the threshold that you have not reviewed, with its capabilities, its findings on demand and a
  button to mark it reviewed. Reviewed integrations, other pending updates and a rescan button follow.

What to know:

- A failed audit (network, GitHub rate limit, clone) raises no Repair: the risk is unknown, and
  false alarms teach people to ignore the real ones. The sensor says why, and the audit is retried
  at the next change of the update, or after 6 hours. An unexpected error is a failure too, with
  its trace in the log; a folder the scanner cannot handle is reported as not analysed.
- Audits remembered across restarts are dropped when ha-customs itself changes version, so new
  rules also reach the updates already pending.
- The installed files check says that what was installed is what was audited, not that it is safe. It
  covers the updates Customs audited before they were installed: not a first install, nor an update whose
  audit failed. A missing file is only listed in the diagnostics, since GitHub's archive of a tag may
  leave some out (`.gitattributes`). Data files and `__pycache__` are not compared: integrations and
  Python write there. Code of your own deployed over an audited version is reported too: ignore that Repair.
- When an update adds a dependency, Customs asks `pypi.org`, by package name, when it was first published
  (DIFF005). Home Assistant would download that package to install the update anyway. An author who
  publishes a library of their own along with the update is flagged too: read what it is, then decide.
- Update audits clone from GitHub with `git`. Home Assistant OS and the container image ship it. On
  an install without git, a Repair says so and only the installed code is scored.
- GitHub is called without a token (60 requests an hour). The options accept a read-only token,
  which is only sent to api.github.com. The integration never reads the token the Marketplace holds.
- Only integrations are audited. The Marketplace also updates cards and themes, which are JavaScript, and
  ha-customs analyses Python: auditing them would suggest a safety it does not provide.
  For cards, see [Barkley](#similar-projects).
- An update is matched to an installed folder through the GitHub URL in its manifest
  (`issue_tracker` or `documentation`). An update that matches several folders is shown as
  `not_audited` on each; one that matches none has no sensor, and is listed in the diagnostics
  (Settings > Devices & services > Customs > Download diagnostics), with the scores, coverage and
  audit status of every folder. The GitHub token is redacted there. A repository renamed since its manifest was written does not match:
  GitHub redirects the old name, but the integration compares names.
  A folder that is a link to another installed folder, like the sub integrations Spook links into
  `custom_components/`, is not scored twice.
- There is no LLM review. An API key must live in an environment variable, never in a file, and a
  config entry is stored in `.storage/`. The LLM review stays available from the command line and
  the Action.
- Audits start one minute after Home Assistant has started, run one at a time, and are cached, so a
  restart clones nothing again. Changing an option reloads the integration: the Repairs follow the
  new threshold about a minute later.
- Reviews are kept in `.storage/customs.reviews` and survive restarts. A new version of ha-customs
  whose rules weigh differently on an integration shows its review as `changed`, like a change of
  the integration would. A review is not a verdict from the tool: it records that a person looked.
- The card is the one part of the integration written in JavaScript, which ha-customs does not
  analyse. Customs therefore scores its own folder with incomplete coverage and the
  `serves_frontend` capability, and says so. Everything the card shows from an audited repository
  (names, messages, file paths) is escaped, and its only outbound links go to `https://github.com/`.

## Release zip against its tag

When `hacs.json` sets `zip_release`, users install a release asset that is uploaded separately from
the git tag. Nothing forces them to match.

```bash
ha-customs release OWNER/REPO v1.3.0
```

`ha-customs diff OWNER/REPO old new` does this for both versions automatically (`--no-release` to skip)
and reports only discrepancies the new archive adds.

| rule | what | scored |
|---|---|---|
| ZIP001 / ZIP002 | file only in the zip / differing from the tag | Python or executable: HIGH, each. Other files: one grouped line, LOW at most (docs: info) |
| ZIP002 | `manifest.json` declares other requirements / differs beyond `version` | HIGH / MEDIUM |
| any code rule | found only in the zip's version of the code | as that rule |
| ZIP005 | host named only in the zip | LOW |
| ZIP006 | symlink, unsafe or duplicate entry in the zip | MEDIUM |
| ZIP000 | the zip could not be audited: over a size limit (HIGH), missing asset or bad archive (MEDIUM), lookup failed (info) | |
| ZIP003 / ZIP004 / ZIP007 | tag files absent from the zip / only the version was set / no `zip_release` | info only |

Line endings and JSON layout are ignored. The archive is never `extractall`ed, is size-bounded, and is
downloaded without any token. On the corpus, 13 repositories install from a zip: 10 match their tag
exactly or differ only in `version`, 3 add built frontends or other files, 1 of those an Android `.apk`.

## Optional LLM review

Static rules are blind to dubious logic, disguised exfiltration and obfuscation they do not know. A
language model can read for that. It is **off by default**, and the tool is fully usable without it.

```bash
pip install -e ".[llm]"
export HA_CUSTOMS_ANTHROPIC_API_KEY=...                    # environment only, never written anywhere
ha-customs diff OWNER/REPO v1.2.0 v1.3.0 --llm --dry-run   # what would be sent, and the estimated cost
ha-customs diff OWNER/REPO v1.2.0 v1.3.0 --llm
ha-customs scan path/to/repo --llm
```

The key is read from `HA_CUSTOMS_ANTHROPIC_API_KEY`, or from `ANTHROPIC_API_KEY` if the former is not
set. Prefer the former: other tools read `ANTHROPIC_API_KEY` too. Claude Code, for one, ranks it
[above a subscription login](https://code.claude.com/docs/en/authentication#authentication-precedence),
so your coding sessions could end up billed to that API key.

**Read this before trusting it.** The analysis is probabilistic. It can be wrong in both directions:
report harmless code, and miss real malice. It can be fooled by a motivated attacker who writes code
and comments for the model. "No finding" from the model means nothing more than that.

What the tool guarantees whatever the model answers:

- It **never lowers the score or removes a finding**. Model findings are kept apart, under `llm` in the
  report, with `source: "llm"`, a confidence and their own score. `--fail-above` ignores them.
- The audited code is declared **hostile data** to the model and sent between markers whose id depends
  on the content, so a file cannot close its own block.
- A finding is kept only if it names a file and line that were sent and **quotes text really there**.
  Others are discarded and counted. Rule ids and severities come from a closed list (no CRITICAL).
- A failed, refused, truncated or malformed answer is reported as failed, never as "nothing found".
- A symlink in the audited folder cannot make your own files part of the upload.

**What leaves your machine:** `diff` sends the changed hunks (new files whole) of the changed
integration files and CI workflows, plus noteworthy code found only in the release zip. `scan` sends
only the files the static rules already flagged. Translations and binaries are never sent. The list
and a cost estimate are printed (to stderr) before anything is sent. `--llm-max-chars` bounds the
size (default 120000 characters; 40000 per file, long lines cut); whatever is left out is listed.

| rule | category the model chose |
|---|---|
| LLM001 / LLM002 | exfiltration / obfuscation |
| LLM003 / LLM004 | remote code execution / destructive action |
| LLM005 / LLM006 | suspicious logic / text trying to manipulate a reviewer |

**Reproducibility and cost.** The default model is `claude-opus-5-5` (`--llm-model` to change it).
Current Claude models refuse a `temperature` setting, so it is not set; instead answers are cached by
a hash of the content, the prompt version, the provider and the model (`--no-llm-cache` to skip), and
the report records all of them. If the model declines a request, the API may serve it with a fallback
model; `served_model` says which one answered.

Another provider, a local model included, only has to implement `LLMClient` in `llm.py`; the core has
no SDK dependency. Only the Anthropic client exists today.

**How this is tested.** The test suite never calls an API: it uses a stand-in model with hand-written replies,
and check the real SDK's request against a local transport. They prove the guarantees above. They
cannot prove that a real model resists prompt injection; `tests/test_llm_live.py` asks one, costs
money, and only runs with `HA_CUSTOMS_LIVE_LLM=1`.

## Report formats

`--format text` (default) is for a terminal. `--format json` (or `--json`) and `--format markdown`
work with `scan`, `diff` and `release`.

**JSON** follows [`report.schema.json`](src/ha_customs/report.schema.json), shipped in the package.
Every report starts with `schema_version` (an integer, `1` today), `kind` (`scan`, `diff` or
`release`) and `tool` (name and version). The contract for anyone storing these reports:

- Within a `schema_version`, fields are only ever added. Renaming or removing a field, or changing
  what one means, bumps it. Ignore fields you do not know.
- Output is deterministic: the same input gives the same bytes. Findings are sorted (most severe
  first, then file, line and rule). There is no timestamp; stamp reports when you store them.
- Paths are relative and use `/`. A local `scan` reports them inside the scanned folder, never
  where that folder sits on the machine. Files from a release archive carry a `zip:` prefix.
- `message` and `snippet` quote the audited repository: treat them as untrusted text.
- `llm` is `null` unless `--llm` ran, and its score is never folded into the top-level `score`.
- `capabilities` lists what the code can do (`process_exec`, `dynamic_code`, `native_code`,
  `raw_socket`, `fs_outside`, `sensitive_ref`, `ha_credentials`, `runtime_install`,
  `serves_frontend`), read from the findings and never scored. A diff adds `capabilities_added`:
  what the new version can do that the old one could not, its release zip included.
- `coverage` says what was read: `complete` is true only when every file that can run was analysed.
  It counts the Python files read, names those that were not (`not_read`), and counts JavaScript and
  other binaries, which are never analysed. A score only speaks for what was read. For a diff, it is
  about the files that changed.

**Markdown** is for people: a registry page, a pull request comment. Everything quoted from the
audited repository is escaped or put in code spans, so it cannot add a link, an image, HTML, a
GitHub mention or an issue reference to the page. Checked against GitHub's own renderer.

## What it checks

| rule | what | scored |
|---|---|---|
| MAN001-003 | manifest missing, unreadable (not an object, requirements not a list of strings), or lacking domain/name/version | yes |
| MAN010 | requirement installed from a URL or VCS instead of PyPI | yes |
| MAN011 / MAN012 | requirement with no version constraint / with a range (`>=`) | LOW / info only |
| MAN020-022 | no codeowners, no documentation, no `iot_class` | LOW |
| CODE000 / CODE099 | file does not parse (too deeply nested included) / not read: a link leaving the integration, not a regular file, an encoding Python cannot decode (MEDIUM), over 64 MB (HIGH) | yes |
| CODE001-003 | `eval`/`exec`, `runpy`, `compile`, `__import__`, `importlib` loading a module from a file | yes |
| CODE004 | an attribute of `os`, `subprocess`, `builtins`, `ctypes`, `importlib`... looked up by a computed name (`getattr`, `vars(m)[...]`, `m.__dict__[...]`) | MEDIUM |
| CODE010, CODE011 | `os.system`/`popen`/`exec*`/`spawn*`/`posix_spawn*`, `pty.spawn`; `subprocess` (incl. `asyncio`) | yes |
| CODE020 | `pickle` / `marshal` loads | HIGH |
| CODE030 | references `secrets.yaml`, `.storage/auth`, `core.config_entries`, the Supervisor token, Nabu Casa's `.cloud` login | HIGH |
| CODE031 | `hass.auth` creates a system user, a refresh token or an access token | MEDIUM |
| CODE040 | decodes an encoded payload (base64, hex, zlib, lzma, bz2, gzip, codecs) and `eval`/`exec`s it in the same file | CRITICAL |
| CODE041 | one function names a file of Home Assistant secrets and calls the network (CRITICAL); or the Supervisor token or a token it creates, next to a public host (HIGH) | yes |
| CODE060 | loads a native library through `ctypes` | MEDIUM |
| CODE070 | compiled module Python can import: `.so`, `.pyd`, `.pyc` outside `__pycache__` | HIGH |
| CODE080 | installs a package at runtime (`install_package`, `pip`) | HIGH |
| CODE090 | serves files or JavaScript to the browser (static paths, `add_extra_js_url`, a custom panel) | info only |
| CODE100 | invisible Unicode characters that reorder the displayed code (bidirectional controls, "Trojan Source"), once per file | MEDIUM |
| CODE101 | a declared source encoding (`# coding:`) under which the ASCII text of the file means something else, such as a line break hidden in a comment. The rules read the file as Python decodes it | HIGH |
| CODE050 / CODE051 | writes / deletes a path provably outside the integration folder | yes |
| NET001 / NET002 | URL with a public raw IP / plain HTTP to a public host | yes |
| NET010 | public host named in a URL literal (the host inventory, `hosts` in the report) | info only |
| NET020 | opens a raw network connection (`socket`, `asyncio.open_connection`) | info only |
| DEP001 | pinned requirement with known vulnerabilities (`--online`) | yes |
| HEALTH001 | repository archived (`--github`) | MEDIUM |
| HEALTH002 | last commit more than 365 days ago (LOW) / 730 days (MEDIUM) | yes |
| HEALTH003 | owner account younger than 180 days (LOW) / 30 days (MEDIUM) | yes |
| HEALTH004 | no release and no tag | LOW |
| HEALTH005 / HEALTH006 | single contributor / repository is a fork | info only |
| HEALTH007 | `hacs.json` requires a Home Assistant newer than the current release | MEDIUM |
| HEALTH000 | repository not found (MEDIUM), or the lookup failed so health is unknown (info) | |

Names are resolved per file: import aliases (`import os as o`, `from subprocess import run as r`),
`from os import *`, a dangerous callable bound to another name (`run = os.system`), `builtins.`,
`getattr(os, "system")` and `importlib.import_module("os")` / `__import__("os")` with a literal name.

## Limits (read these)

- CODE041 means "in the same function", not "proven to be sent". Secrets read in one function and sent by
  another are not seen as such: each half is still reported on its own (CODE030, and the host in NET010).
- No data-flow analysis. A path, URL or name built at runtime is not seen: `getattr` and
  `import_module` are followed only with a literal name (a computed name on a dangerous module is
  CODE004). Resolution is not flow-sensitive: a name bound to `os.system` anywhere in a file is read
  as `os.system` everywhere in it, and a name re-bound after its import is still read as the import.
  A dangerous callable is seen where it is called or handed to a call as an argument
  (`hass.async_add_executor_job(os.system, cmd)`), not when it travels through a list, a dict or an
  attribute first.
- Path checks only flag what is provably outside the integration (absolute, `..`, or climbing above
  the root from `__file__`). `hass.config.path()` is Home Assistant's own mechanism and is not flagged.
- The host inventory covers URL literals only, not hosts assembled in code or fetched at runtime.
- DIFF005 looks at the age of a package, not of its version: a new version of an old package, even one
  published by someone who took it over, is not flagged.
- OSV hits are reported at one fixed severity: the batch endpoint returns advisory ids, not severity.
- Health describes how likely a problem is to go unnoticed, not whether there is one. Real
  compatibility with the current Home Assistant cannot be established statically: `HEALTH007` only
  catches a declared minimum that is too new. The staleness thresholds were never exercised: every
  corpus repository had a commit within the last 8 months.
- An organisation created recently for a new project (two corpus cases) scores LOW on account age.
  That is weak evidence and is kept at one point.
- Rules were calibrated on a 36-repository corpus (`calibration/`) containing **no known-malicious
  integration**. False positives are measured; detection is only exercised on hand-written samples
  (`tests/malicious_samples.py`).

## Similar projects

[Barkley](https://github.com/ha-barkley/ha-barkley) came before this project and covers more ground. It
runs as a Home Assistant app or a standalone container. Described here from its documentation, as of
version 0.15.1:

- **Choose Barkley** to check dashboard cards, which ha-customs does not analyse, to search the
  Marketplace and check a project before its first install, or to have the dependencies of what you
  installed checked every day against newly published vulnerabilities.
- **Choose Customs** if you want an integration rather than an app: scores as sensors, Repairs for risky
  updates, and a check that the installed files are the ones that were audited. Barkley has no access
  to the configuration folder, by design, so it does not make that last check.

Both compare an update with the version you run, and they can be used side by side. They do not rate the
same thing: Customs scores what the code can do, while Barkley lists that without scoring it, and rates signs of
malice and exposure. Neither replaces reading the code.

## Calibration

`calibration/corpus.json` pins 36 repositories to exact commits: 15 popular and 15 obscure
integrations sampled from `hacs/default`, plus the maintainer's own six. It is the regression set:

```bash
python calibration/run.py            # clone (shallow, read-only), scan, print tables
python calibration/run.py --online   # same, with the OSV lookup
python calibration/run.py --health   # same, with GitHub health (time-dependent, not in baseline.json)
python calibration/diff_run.py       # diff the two latest releases of each: how noisy is a diff?
python calibration/release_run.py    # compare each latest release zip with its tag
```

Cloned sources are only parsed with `ast`, never imported or executed.

## Principles

- Read-only, minimal network (GitHub, registry, OSV, PyPI; the LLM provider only with `--llm`).
- Every finding carries a rule id, a location and a reason; authors must be able to contest it.
- Zero runtime dependencies for the core library.
