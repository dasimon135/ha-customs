from unittest.mock import patch

import pytest

from .common import report


@pytest.fixture(autouse=True)
def auto_enable_custom_integrations(enable_custom_integrations):
    yield


@pytest.fixture
def hass_config_dir(tmp_path) -> str:
    """An empty config directory per test.

    The default is the harness's shared testing_config: a folder written under its custom_components/
    would leak into the next test, and it already holds a test integration of its own.
    """
    return str(tmp_path)


@pytest.fixture
def audit():
    """The update audit, without the network: a score-15 report unless a test says otherwise."""
    with patch("custom_components.customs.logic.audit_update", return_value=report(15)) as audit:
        yield audit


@pytest.fixture
def git():
    with patch("custom_components.customs.updates.shutil.which", return_value="/usr/bin/git") as which:
        yield which
