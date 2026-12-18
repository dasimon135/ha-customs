import pytest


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
