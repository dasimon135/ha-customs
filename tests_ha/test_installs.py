"""What was installed against what was audited: remembered at the audit, checked once the update is installed."""

from pathlib import Path

from homeassistant.helpers import entity_registry as er
from homeassistant.helpers import issue_registry as ir
from pytest_homeassistant_custom_component.common import MockConfigEntry

from custom_components.customs.const import DOMAIN
from custom_components.customs.diagnostics import async_get_config_entry_diagnostics
from custom_components.customs.updates import STARTUP_DELAY
from ha_customs.installed import fingerprints

from .common import report, set_update, settle, started, write_integration

SENSOR = "sensor.thing_risk_score"
NEW = b"NEW = 1\n"


def folder(hass) -> Path:
    return Path(hass.config.path("custom_components")) / "thing"


def found(hass):
    return ir.async_get(hass).async_get_issue(DOMAIN, "install_differs_thing")


def state(hass):
    return hass.states.get(SENSOR).attributes["installed_files"]


async def audited(hass, audit, **state_attributes):
    """v2 audited while v1 is installed; `thing` then holds the audited files of v2."""
    write_integration(hass, "thing", NEW)
    audit.return_value = report(0) | {"fingerprints": {"thing": fingerprints(folder(hass))}}
    entry = await started(hass, **state_attributes)
    write_integration(hass, "thing", NEW)
    return entry


async def install(hass, **extra):
    set_update(hass, state="off", installed="v2", latest="v2", **extra)
    await settle(hass)


async def test_nothing_is_said_of_a_version_that_was_not_audited(hass, audit, git):
    await audited(hass, audit)
    assert state(hass) == "not_checked" and found(hass) is None


async def test_audited_files_are_confirmed(hass, audit, git):
    await audited(hass, audit)
    await install(hass)
    assert state(hass) == "as_audited" and found(hass) is None


async def test_another_file_raises_a_repair_that_names_it(hass, audit, git):
    entry = await audited(hass, audit)
    (folder(hass) / "__init__.py").write_bytes(b"import evil\n")
    (folder(hass) / "ev[il](x).py").write_bytes(b"")
    await install(hass)
    assert state(hass) == "different"
    issue = found(hass)
    assert issue.severity is ir.IssueSeverity.WARNING
    listed = issue.translation_placeholders["files"]
    assert "`__init__.py`" in listed and "`ev[il](x).py`" in listed
    assert issue.translation_placeholders["version"] == "v2"
    data = await async_get_config_entry_diagnostics(hass, entry)
    assert data["installs"]["thing"]["modified"] == ["__init__.py"]


async def test_nothing_is_compared_while_the_install_runs(hass, audit, git):
    await audited(hass, audit)
    (folder(hass) / "__init__.py").write_bytes(b"half")
    await install(hass, in_progress=True)
    assert state(hass) == "not_checked" and found(hass) is None
    write_integration(hass, "thing", NEW)
    await install(hass, in_progress=False)
    assert state(hass) == "as_audited"


async def test_a_restart_right_after_the_install_does_not_lose_the_audit(hass, audit, git):
    entry = await audited(hass, audit)
    (folder(hass) / "__init__.py").write_bytes(b"import evil\n")
    assert await hass.config_entries.async_unload(entry.entry_id)
    set_update(hass, state="off", installed="v2", latest="v2")
    assert await hass.config_entries.async_setup(entry.entry_id)
    await settle(hass, STARTUP_DELAY + 1)
    assert found(hass) is not None


async def test_a_scan_checks_again(hass, audit, git):
    await audited(hass, audit)
    await install(hass)
    (folder(hass) / "__init__.py").write_bytes(b"import evil\n")
    await hass.services.async_call(DOMAIN, "scan", blocking=True)
    await settle(hass)
    assert found(hass) is not None
    write_integration(hass, "thing", NEW)
    await hass.services.async_call(DOMAIN, "scan", blocking=True)
    await settle(hass)
    assert found(hass) is None and state(hass) == "as_audited"


async def test_the_next_version_clears_the_repair(hass, audit, git):
    await audited(hass, audit)
    (folder(hass) / "__init__.py").write_bytes(b"import evil\n")
    await install(hass)
    assert found(hass) is not None
    set_update(hass, state="off", installed="v3", latest="v3")
    await settle(hass)
    assert found(hass) is None and state(hass) == "not_checked"


async def test_an_uninstalled_integration_leaves_no_repair(hass, audit, git):
    await audited(hass, audit)
    (folder(hass) / "__init__.py").write_bytes(b"import evil\n")
    await install(hass)
    for path in folder(hass).iterdir():
        path.unlink()
    folder(hass).rmdir()
    await hass.services.async_call(DOMAIN, "scan", blocking=True)
    await settle(hass)
    assert found(hass) is None


async def test_a_new_audit_does_not_forget_the_installed_version(hass, audit, git):
    await audited(hass, audit)
    await install(hass)
    audit.return_value = report(0) | {"fingerprints": {"thing": {}}}
    set_update(hass, installed="v2", latest="v3", url="https://github.com/owner/repo/releases/tag/v3")
    await settle(hass)
    await hass.services.async_call(DOMAIN, "scan", blocking=True)
    await settle(hass)
    assert state(hass) == "as_audited"


async def test_the_fingerprints_stay_out_of_the_reports(hass, audit, git):
    await audited(hass, audit)
    answer = await hass.services.async_call(DOMAIN, "report", blocking=True, return_response=True)
    assert "fingerprints" not in answer["updates"]["thing"]


async def test_an_ambiguous_repository_is_not_checked(hass, audit, git):
    write_integration(hass, "other", b"")
    er.async_get(hass)
    entry = await audited(hass, audit)
    await install(hass)
    assert state(hass) == "not_checked"
    assert isinstance(entry, MockConfigEntry)


async def test_versions_that_were_skipped_do_not_push_out_the_installed_one(hass, audit, git):
    entry = await audited(hass, audit)
    await install(hass)
    for version in ("v3", "v4", "v5", "v6"):
        audit.return_value = report(0) | {"fingerprints": {"thing": {"__init__.py": version}}}
        set_update(hass, installed="v2", latest=version, url=f"https://github.com/owner/repo/releases/tag/{version}")
        await settle(hass)
    kept = entry.runtime_data.installs._audited["thing"]
    assert set(kept) == {"owner/repo|v2", "owner/repo|v5", "owner/repo|v6"}
