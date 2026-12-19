# Home Assistant integration: design

Date: 2026-12-18. Status: validated, implemented on `feat/ha-integration`. The implementation
changed a few points: see "Amendments" at the end.

Step 7b of the roadmap: risk sensors, a Repair when a HACS update is risky,
and a `customs.scan` service.

## Shape

- `custom_components/customs/` lives in this repository.
- The library is published on PyPI and pinned in the manifest
  (`"requirements": ["ha-customs==X.Y.Z"]`).
- The integration holds no analysis logic. It calls the library, which stays
  the single source of truth.
- One config entry (`single_config_entry`), set up from the UI. No YAML.
- Read-only, like the library. The integration never writes under
  `custom_components/`, never blocks an update and never installs anything.

## Two analyses

| Analysis | Input | Network | When |
| --- | --- | --- | --- |
| Installed code | each folder of `custom_components/` | none | at startup, then daily |
| Pending update | HACS `update.*` entity whose `latest_version` differs from `installed_version` | GitHub API + git | when that entity changes |

For a pending update, the owner, repository and tag are read from the
entity's `release_url`. The integration then runs the equivalent of
`ha-customs update OWNER/REPO <latest> --previous <installed>`.

- Audits run in the executor, one at a time. A debounce absorbs the burst of
  HACS states at startup.
- Results are cached by (repository, from, to) in a `Store`, so a restart
  clones nothing again.
- GitHub is used without authentication (60 requests per hour). The options
  accept a GitHub token. The integration never reads the token HACS holds.

### Scope

Only custom integrations are audited. HACS also proposes updates for cards and
themes, but ha-customs analyses Python. Auditing JavaScript with it would
suggest a safety it does not provide.

An update is matched to an installed folder by comparing the repository of
`release_url` with the `documentation` and `issue_tracker` URLs of the
installed manifest. An update that matches no folder is not audited, and a
debug log says so.

### No language model

The integration offers no LLM review. The rule is that an API key lives in an
environment variable only, never in a file. A config entry is stored in
`.storage/`, which is a file. The LLM review stays available from the command
line and the GitHub Action.

### git missing

HA OS and the container image ship git. A Core install in a bare virtualenv
may not. When git is missing, one explicit Repair says so and update audits
are suspended. The installed-code scan keeps running.

## Entities

Each installed custom integration gets a device (`entry_type=SERVICE`) with
two sensors:

- **Risk score**: score of the installed code, 0 to 100,
  `state_class: measurement` so the recorder keeps a history. Attributes: the
  level (low, medium or high) and the number of findings.
- **Update risk**: score of what the pending update changes. `unknown` when no
  update is pending. Attributes: the from and to versions.

Devices follow what is installed. A device disappears at the next scan after
its integration is removed, and manual removal is allowed
(`async_remove_config_entry_device`).

Full reports are not stored in attributes, which would weigh on the database.
They come from the service.

## Service `customs.scan`

- Rescans and refreshes the sensors.
- Optional field `domain`. Without it, every installed custom integration is
  scanned.
- Returns a response (`SupportsResponse.OPTIONAL`) built on report schema v1,
  the same contract as the command line:
  `{"integrations": {domain: report}, "updates": {domain: diff report}}`.
- An unknown domain raises `ServiceValidationError`. A failed scan raises
  `HomeAssistantError`.

## Repair

- Raised when the score of a pending update reaches the threshold.
- Threshold: an option, integer from 1 to 100, default 15 (one HIGH finding, or
  three MEDIUM ones). Changing it re-evaluates the Repairs from the cache,
  without a new audit.
- Issue id `risky_update_<domain>`. Severity `warning`, or `error` when the
  level is high.
- Not fixable through a flow. The native Ignore button is enough.
- Content: integration name, from and to versions, score, the three most
  severe findings, and a "Learn more" link to the release notes.
- Finding text comes from the audited code, so from a hostile author, and
  Repairs render Markdown. It goes through `markdown.text()`, which already
  neutralises links, images, mentions and references.
- Cleared when the update is installed, skipped in HACS, or replaced by a
  newer release, which is then audited.

Below the threshold there is no Repair. The details stay on the sensor.

## Errors

- A failed audit (network, GitHub rate limit, clone) raises no Repair: the
  risk is unknown, and false alarms teach people to ignore the real ones.
  The Update risk sensor reads `unknown`, with `status: failed` and the cause
  in `error` (see Amendments: an unavailable entity loses its attributes).
- The log warns once per cause.
- Retry on the next change of the HACS entity, or after 6 hours at most.
  After a rate limit, wait for the reset time GitHub announces.
- All blocking work (git, file reads) runs in the executor.

The open point on clone duration is settled: every git call of the library now
stops after 300 s and becomes a `GitError` (see Amendments).

## Tests

Every behaviour gets a positive and a negative test, with
pytest-homeassistant-custom-component:

- config flow and options (threshold);
- devices created and removed;
- Repair raised above the threshold, absent below it;
- Repair cleared when the update is installed, skipped or superseded;
- a hostile finding neutralised in the Repair text;
- service response valid against the schema;
- the git-missing Repair.

CI adds hassfest and HACS validation. No test touches the network.

Before any publication, the integration runs on a real Home Assistant:
sensors for the installed custom integrations first, then a real Repair from a
real pending update.

## Delivery order

1. This document, a worktree, a detailed plan.
2. Library: a Python entry point for the update audit, so the integration does
   not go through the command line. Version bump.
3. Integration, tests, CI.
4. PyPI release through trusted publishing. The first time, the maintainer
   declares the pending publisher on pypi.org.
5. Real Home Assistant test, then a GitHub release.

## Amendments

Made while planning and implementing, on 2026-12-18. Each one is covered by a
test.

- **Update entities.** HACS update entities have the platform `marketplace`
  since HACS moved into Core in 2026.11, and `hacs` before. Both are audited;
  any other platform is ignored.
- **Failed audit.** The Update risk sensor stays available and reads
  `unknown`, with `status: failed` and the cause in `error`. Home Assistant
  drops the attributes of an unavailable entity, and the cause must stay
  visible. `status` reads `none`, `pending`, `audited` or `failed`.
- **git time limit.** `gittree.git()` had no timeout, so a stuck clone would
  hold an executor thread forever. Every git call now stops after 300 s.
- **GitHub token.** The library gained `health.github_fetcher(token)`, so the
  token from the options reaches the GitHub API without being set in the Home
  Assistant process environment.
- **Audit cache.** It is saved as soon as an audit ends, not after a delay.
  Changing an option reloads the entry, and a delayed save lost the cache, so
  the update was cloned and audited again.
- **Threshold change.** It takes effect after the startup delay (60 s), since
  the options reload the entry. No new audit runs: the Repairs are
  re-evaluated from the cache.
- **Devices.** A device whose integration was removed while Home Assistant was
  stopped is removed at the first scan after startup, not only when a folder
  disappears between two scans.
- **Ambiguous match.** An update whose repository matches several installed
  folders is not audited, rather than audited against the wrong one.
- **Linked folders.** Found on a real Home Assistant: Spook links its sub
  integrations from `spook/integrations/` into `custom_components/`. Scored
  as installed integrations, they added seven devices, and their manifests,
  which all name `frenck/spook`, made the update of Spook ambiguous, so it
  was not audited. A folder that links inside `custom_components/` is now
  skipped; a link to code outside it is the only copy and is still scored.
- **Seen on a real Home Assistant, kept as limits.** Magic Areas is not
  audited: HACS names `jseidl/magic-areas`, its manifest the old name
  `jseidl/hass-magic_areas`. HA-MCP is not audited: `ha_mcp_tools` and
  `mcp_proxy` both name `homeassistant-ai/ha-mcp`. The debug log now tells
  "no match" from "several matches".
- **Device removal.** Home Assistant 2026.12 deprecates
  `async_update_device(remove_config_entry_id=...)` (it stops working in
  2027.8). Devices are removed with `async_remove_device`.
