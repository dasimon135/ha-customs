# ha-customs

Customs control for Home Assistant **custom integrations**. They run inside the Home Assistant
process with no sandbox, and the new Marketplace does not audit them. `ha-customs` gives each one a
risk score with the evidence behind it.

> A score is triage, not a safety certificate. Static analysis cannot prove an integration is safe.

## Status

Early skeleton (v0.1). Implemented: manifest checks, AST-based code checks, scoring, CLI.

## Usage

```bash
pip install -e ".[dev]"
ha-customs scan path/to/repo            # human-readable
ha-customs scan path/to/repo --json     # machine-readable
ha-customs scan path/to/repo --fail-above 24   # CI gate
pytest
```

## Roadmap

1. More rules: dependency CVEs (OSV), network host inventory, hassfest / quality scale.
2. Project health: last commit, maintainers, releases, HA version compatibility.
3. **Diff between versions** (the most valuable check: compromises happen on updates).
4. Public report registry (CI audits Marketplace repos on each release, publishes JSON).
5. Thin Home Assistant integration: risk sensors, Repairs on risky updates, `customs.scan` service.

## Principles

- Read-only, minimal network (GitHub, registry, OSV).
- Every finding carries a rule id, a location and a reason; authors must be able to contest it.
- Zero runtime dependencies for the core library.
